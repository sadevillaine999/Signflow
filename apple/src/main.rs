use idevice::usbmuxd::{UsbmuxdAddr, UsbmuxdConnection};
use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{
        AppToken, AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse,
    },
    dev::developer_session::DeveloperSession,
    sideload::{SideloaderBuilder, TeamSelection, builder::MaxCertsBehavior},
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        keyring_storage::KeyringStorage,
    },
};
mod certificates;
use certificates::{certificate_action, signing_lock};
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
        .machine_name("IPA Desk".into())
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
                emit(json!({"event":"install_failed","reason":"busy"}));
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
        let udid = req["udid"].as_str().ok_or_report()?;
        let path = req["path"].as_str().ok_or_report()?;
        let mut mux = UsbmuxdConnection::default()
            .await
            .context("USB connection")?;
        let devices = mux.get_devices().await.context("USB list")?;
        let dev = devices
            .iter()
            .find(|d| d.udid == udid)
            .ok_or_report()
            .context("USB disconnected")?;
        let provider = dev.to_provider(UsbmuxdAddr::from_env_var()?, "IPA Desk");
        if let Err(err) = loader
            .install_app(&provider, path.into(), false, Some(|_: f32| async {}))
            .await
            .context("Install request")
        {
            let mut event = failure(&err.into());
            if matches!(
                event["reason"].as_str(),
                Some("certificate_limit" | "lookup" | "pending" | "submission")
            ) {
                event["event"] = json!("install_failed");
                emit(event);
                continue;
            }
            emit(event);
            return Ok(());
        }
        emit(json!({"event":"installed"}));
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
