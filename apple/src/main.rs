use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{
        AppToken, AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse,
    },
    dev::{developer_session::DeveloperSession, devices::DevicesApi},
    sideload::{SideloaderBuilder, TeamSelection, builder::MaxCertsBehavior},
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        keyring_storage::KeyringStorage,
    },
};
mod certificates;
mod network_phone;
use certificates::{certificate_action, signing_lock};
use network_phone::{Endpoint, Identity, Route};
use rootcause::option_ext::OptionExt;
use rootcause::prelude::*;
use serde_json::{Value, json};
use std::io::{self, Write};

fn receive() -> Result<Value, Report> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}

fn emit(value: Value) {
    println!("{value}");
    let _ = io::stdout().flush();
}

async fn run() -> Result<(), Report> {
    let login = receive()?;
    let email = login["email"].as_str().ok_or_report()?.to_owned();
    let password = login["password"].as_str().unwrap_or("");
    if email.is_empty() || (password.is_empty() && login["resume"].is_null()) {
        bail!("missing input");
    }
    let provider = RemoteV3AnisetteProvider::new(
        "https://ani.iloader.app",
        Box::new(KeyringStorage::new("IPA Desk Anisette".into())),
        "0".into(),
    )?;
    let mut account = AppleAccount::builder(&email)
        .anisette_provider(provider)
        .build()
        .await?;
    let (token, adsid) = if let Some(saved) = login["resume"].as_object() {
        (
            AppToken {
                token: saved["token"].as_str().ok_or_report()?.to_owned(),
                duration: saved["duration"].as_u64().ok_or_report()?,
                expiry: saved["expiry"].as_u64().ok_or_report()?,
            },
            saved["adsid"].as_str().ok_or_report()?.to_owned(),
        )
    } else {
        account
            .login(password, async |params: TwoFactorCallbackParams| {
                emit(json!({"event":"code","sms":params.sms,"retry":params.last_error.is_some()}));
                let reply = receive()?;
                let code = reply["code"].as_str().ok_or_report()?;
                if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("invalid code");
                }
                Ok(TwoFactorCallbackResponse::SubmitCode(code.to_owned()))
            })
            .await?;
        let token = account.get_app_token("xcode.auth").await?;
        let adsid = account
            .spd
            .as_ref()
            .and_then(|d| d.get("adsid"))
            .and_then(|v| v.as_string())
            .ok_or_report()?
            .to_owned();
        (token, adsid)
    };
    let saved =
        json!({"token":token.token,"duration":token.duration,"expiry":token.expiry,"adsid":adsid});
    drop(login);
    let dev = DeveloperSession::new(
        token,
        adsid,
        account.grandslam_client.clone(),
        account.anisette_generator.clone(),
    );
    drop(account);
    let mut loader=SideloaderBuilder::<MaxCertsCallbackBox,ExtensionsBehaviorCallbackBox>::new(dev,email)
        .storage(Box::new(KeyringStorage::new("IPA Desk Signing".into())))
        .machine_name("Signflow".into())
        .delete_app_after_install(false)
        .team_selection(TeamSelection::PromptOnce(|teams|{
            emit(json!({"event":"teams","items":teams.iter().map(|t|json!({"id":t.team_id,"name":t.name})).collect::<Vec<_>>()}));
            let reply=receive().ok()?;
            teams.iter().find(|t|t.team_id==reply["team"].as_str().unwrap_or("")).map(|t|t.team_id.clone())
        }))
        .max_certs_behavior(MaxCertsBehavior::Error).build();
    let team = loader.get_team().await?;
    emit(json!({"event":"ready","team":team.team_id,"resume":saved}));
    while let Ok(req) = receive() {
        let _lock = match signing_lock() {
            Ok(lock) => lock,
            Err(_) => {
                let mut event = json!({"event":"install_failed","reason":"busy"});
                if req["action"] == "install" {
                    event["install_state"] = json!("not_dispatched");
                }
                emit(event);
                continue;
            }
        };
        if matches!(
            req["action"].as_str(),
            Some("certificates" | "clear_pending" | "revoke_certificate")
        ) {
            let email = loader.get_email().to_owned();
            let storage = KeyringStorage::new("IPA Desk Signing".into());
            match certificate_action(&req, loader.get_dev_session(), &team, &email, &storage).await
            {
                Ok(data) => emit(data),
                Err(err) => {
                    let mut event = failure(&err);
                    event["event"] = json!("install_failed");
                    emit(event);
                }
            }
            continue;
        }
        if req["action"] != "install" {
            break;
        }
        // Use the exact same bound Apple mux endpoint for both wired and Wi-Fi installs.
        let result = async {
            let udid = req["udid"].as_str().ok_or_report()?;
            let path = req["path"].as_str().ok_or_report()?;
            let route = Route::parse(req["transport"].as_str())?;
            let expected = Identity::read(&req)?;
            emit(json!({"event":"progress","stage":"device"}));
            let endpoint = Endpoint::open(udid, route, network_phone::requested_id(&req)?).await?;
            let phone = endpoint.phone().await?;
            let name = phone["ProductName"].as_str().ok_or_report()?;
            emit(json!({"event":"progress","stage":"register"}));
            loader.get_dev_session()
                .ensure_device_registered(&team, name, udid, None)
                .await.context("Failed to register device")?;
            emit(json!({"event":"progress","stage":"sign"}));
            let signed = loader.sign_app(path.into(), Some(team.clone()), false, Some(|_: f32| async {}))
                .await.context("Failed to sign app")?;
            endpoint.install(&signed, &expected, true).await?;
            Ok::<_, Report>(endpoint.confirmed())
        }.await;
        match result {
            Ok(data) => emit(data),
            Err(err) => {
                let mut event = failure(&err);
                event["install_state"] = json!(network_phone::install_state(&err));
                let route_failure = network_phone::reason(&err);
                if route_failure != "device" {
                    event["reason"] = json!(route_failure);
                }
                event["event"] = json!("install_failed");
                emit(event);
            }
        }
    }
    Ok(())
}

fn failure(error: &Report) -> Value {
    use isideload::SideloadError;
    let apple = error.iter_reports().find_map(|node| {
        match node.downcast_current_context::<SideloadError>()? {
            SideloadError::DeveloperError(code, _) | SideloadError::AuthWithMessage(code, _) => {
                Some(*code)
            }
            _ => None,
        }
    });
    // Never forward raw reports, which can include account or device data.
    let report = format!("{error:?}").to_ascii_lowercase();
    let device_code = report
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|s| {
            s.starts_with("0xe8") && s.len() == 10 && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
        });
    let reason = if apple == Some(7460) {
        "certificate_limit"
    } else {
        [
            ("signing lock", "busy"),
            ("certificate revocation", "revocation"),
            ("certificate state changed", "changed"),
            ("certificate request pending", "pending"),
            ("certificate lookup after submission", "pending"),
            ("certificate submission", "submission"),
            ("certificate lookup", "lookup"),
            ("usb connection", "usb"),
            ("usb disconnected", "usb"),
            ("usb list", "usb"),
            ("failed to install app on device", "device"),
            ("failed to retrieve certificate identity", "certificate"),
            ("failed to download provisioning profile", "profile"),
            ("failed to modify app bundle", "bundle"),
            ("invalid bundle", "bundle"),
            ("failed to sign app", "sign"),
            ("install request", "prepare"),
        ]
        .into_iter()
        .find(|(text, _)| report.contains(text))
        .map_or("unknown", |(_, reason)| reason)
    };
    let code = apple.map_or_else(|| json!(device_code), |n| json!(n));
    json!({"event":"error","reason":reason,"code":code})
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let Some(flag) = std::env::args().nth(1) {
        if flag != "--iphone-bridge" || std::env::args_os().count() != 2 {
            std::process::exit(2);
        }
        let request = receive();
        let install = request.as_ref().is_ok_and(|value| value["action"] == "install_ipa");
        let result = match request {
            Ok(req) => network_phone::bridge(req).await,
            Err(err) => Err(err),
        };
        match result {
            Ok(data) => emit(data),
            Err(err) => {
                let mut event = json!({"event":"device_error","reason":network_phone::reason(&err)});
                if install {
                    event["install_state"] = json!(network_phone::install_state(&err));
                }
                emit(event);
                std::process::exit(1);
            }
        }
        return;
    }
    if let Err(error) = async {
        isideload::init()?;
        run().await
    }
    .await
    {
        emit(failure(&error));
        std::process::exit(1);
    }
}
