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
mod usbmux;
use certificates::{CertError, certificate_action, signing_lock};
use network_phone::{Endpoint, Identity, Route};
use rootcause::option_ext::OptionExt;
use rootcause::prelude::*;
use serde_json::{Value, json};
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppErrorKind {
    Prepare,
    Sign,
}

impl AppErrorKind {
    fn reason(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::Sign => "sign",
        }
    }
}

impl std::fmt::Display for AppErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prepare => f.write_str("Failed to register device"),
            Self::Sign => f.write_str("Failed to sign app"),
        }
    }
}

const MAX_STDIN_LINE: usize = 1_048_576;

fn receive() -> Result<Value, Report> {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let n = io::stdin()
        .lock()
        .take((MAX_STDIN_LINE + 1) as u64)
        .read_line(&mut line)?;
    if n == 0 {
        bail!("stdin closed");
    }
    if line.len() > MAX_STDIN_LINE {
        bail!("stdin line exceeds maximum length");
    }
    Ok(serde_json::from_str(&line)?)
}

async fn receive_async() -> Result<Value, Report> {
    tokio::task::spawn_blocking(receive)
        .await
        .context("stdin reader task failed")?
}

fn emit(value: Value) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

async fn acquire_signing_lock() -> Result<std::fs::File, Report> {
    tokio::task::spawn_blocking(signing_lock)
        .await
        .context("Signing lock worker failed")?
}

async fn run() -> Result<(), Report> {
    let mut login = receive_async().await?;
    let email = login["email"].as_str().ok_or_report()?.to_owned();
    let has_resume = login["resume"].is_object();
    if !login["resume"].is_null() && !has_resume {
        bail!("invalid resume");
    }
    let mut password = Zeroizing::new(login["password"].as_str().unwrap_or("").to_owned());
    if let Some(Value::String(pw)) = login.get_mut("password") {
        pw.zeroize();
    }
    if email.is_empty() || (!has_resume && password.is_empty()) {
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
        password.zeroize();
        (
            AppToken {
                token: saved["token"].as_str().ok_or_report()?.to_owned(),
                duration: saved["duration"].as_u64().ok_or_report()?,
                expiry: saved["expiry"].as_u64().ok_or_report()?,
            },
            saved["adsid"].as_str().ok_or_report()?.to_owned(),
        )
    } else {
        let tried_unknown = Arc::new(AtomicBool::new(false));
        let login_res = account
            .login(&password, move |params: TwoFactorCallbackParams| {
                let tried_unknown = Arc::clone(&tried_unknown);
                async move {
                    if params.unknown {
                        if !tried_unknown.swap(true, Ordering::SeqCst) {
                            if let Some(first) = params.numbers.first() {
                                return Ok(TwoFactorCallbackResponse::SendSms(first.id));
                            }
                            return Ok(TwoFactorCallbackResponse::SendToDevices);
                        }
                        bail!("unable to determine 2FA method");
                    }
                    emit(json!({
                        "event": "code",
                        "sms": params.sms,
                        "retry": params.last_error.is_some(),
                        "numbers": params.numbers.len(),
                    }));
                    let reply = receive_async().await?;
                    let code = reply["code"].as_str().ok_or_report()?;
                    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                        bail!("invalid code");
                    }
                    Ok(TwoFactorCallbackResponse::SubmitCode(code.to_owned()))
                }
            })
            .await;
        password.zeroize();
        login_res?;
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
            let reply = tokio::task::block_in_place(receive).ok()?;
            teams.iter().find(|t|t.team_id==reply["team"].as_str().unwrap_or("")).map(|t|t.team_id.clone())
        }))
        .max_certs_behavior(MaxCertsBehavior::Error).build();
    let team = loader.get_team().await?;
    emit(json!({"event":"ready","team":team.team_id,"resume":saved}));
    while let Ok(req) = receive_async().await {
        if matches!(
            req["action"].as_str(),
            Some("certificates" | "clear_pending" | "revoke_certificate")
        ) {
            let lock = match acquire_signing_lock().await {
                Ok(lock) => lock,
                Err(err) => {
                    let mut event = failure(&err);
                    event["event"] = json!("install_failed");
                    emit(event);
                    continue;
                }
            };
            let email = loader.get_email().to_owned();
            let storage = KeyringStorage::new("IPA Desk Signing".into());
            let action_res =
                certificate_action(&req, loader.get_dev_session(), &team, &email, &storage).await;
            drop(lock);
            match action_res {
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
            let req_id = network_phone::requested_id(&req)?;
            let lock = acquire_signing_lock().await?;
            emit(json!({"event":"progress","stage":"device"}));
            let endpoint = Endpoint::open(udid, route, req_id).await?;
            let phone = endpoint.phone().await?;
            let name = phone["ProductName"].as_str().ok_or_report()?;
            emit(json!({"event":"progress","stage":"register"}));
            loader
                .get_dev_session()
                .ensure_device_registered(&team, name, udid, None)
                .await
                .context(AppErrorKind::Prepare)?;
            emit(json!({"event":"progress","stage":"sign"}));
            let signed = loader
                .sign_app(
                    path.into(),
                    Some(team.clone()),
                    false,
                    Some(|_: f32| async {}),
                )
                .await
                .context(AppErrorKind::Sign)?;
            drop(lock);
            endpoint.install(signed.path(), &expected, true).await?;
            Ok::<_, Report>(endpoint.confirmed())
        }
        .await;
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
    let typed_cert = error
        .iter_reports()
        .find_map(|node| node.downcast_current_context::<CertError>().copied());
    let typed_app = error
        .iter_reports()
        .find_map(|node| node.downcast_current_context::<AppErrorKind>().copied());
    // Never forward raw reports, which can include account or device data.
    let report = format!("{error:?}").to_ascii_lowercase();
    let device_code = network_phone::rejection_code(error)
        .map(str::to_owned)
        .or_else(|| {
            report
                .split(|c: char| !c.is_ascii_alphanumeric())
                .find(|s| {
                    s.starts_with("0xe8")
                        && s.len() == 10
                        && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
                })
                .map(str::to_owned)
        });
    let reason = if apple == Some(7460) {
        "certificate_limit"
    } else if let Some(cert_err) = typed_cert {
        cert_err.reason()
    } else if let Some(app_err) = typed_app {
        app_err.reason()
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
async fn main() -> ExitCode {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let Some(flag) = std::env::args().nth(1) {
        if flag == "--usbmux-daemon" && std::env::args_os().count() == 2 {
            return match usbmux::run_daemon().await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    emit(json!({"event": "daemon_error", "error": format!("{err:#}")}));
                    ExitCode::from(1)
                }
            };
        }
        if flag != "--iphone-bridge" || std::env::args_os().count() != 2 {
            return ExitCode::from(2);
        }
        let request = receive_async().await;
        let install = request.as_ref().is_ok_and(|value| value["action"] == "install_ipa");
        let result = match request {
            Ok(req) => network_phone::bridge(req).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(data) => {
                emit(data);
                ExitCode::SUCCESS
            }
            Err(err) => {
                let mut event = json!({"event":"device_error","reason":network_phone::reason(&err)});
                if let Some(code) = network_phone::rejection_code(&err) {
                    event["code"] = json!(code);
                }
                if install {
                    event["install_state"] = json!(network_phone::install_state(&err));
                }
                emit(event);
                ExitCode::from(1)
            }
        };
    }
    if let Err(error) = async {
        isideload::init()?;
        run().await
    }
    .await
    {
        emit(failure(&error));
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    fn combine_install_failure(err: &Report) -> Value {
        let mut event = failure(err);
        event["install_state"] = json!(network_phone::install_state(err));
        let route_failure = network_phone::reason(err);
        if route_failure != "device" {
            event["reason"] = json!(route_failure);
        }
        event["event"] = json!("install_failed");
        event
    }

    #[test]
    fn signing_error_containing_changed_is_not_overwritten_as_disconnected() {
        let err: Report = Err::<(), _>(report!("Apple error: Certificate state changed"))
            .context("Failed to sign app")
            .unwrap_err()
            .into_dynamic();
        let event = combine_install_failure(&err);
        assert_eq!(
            event["reason"],
            json!("changed"),
            "Certificate state changed must not be hijacked as disconnected"
        );

        let err_with_code: Report =
            report!("Failed to install app on device: 0xe8008029 (profile changed)")
                .into_dynamic();
        let code_event = combine_install_failure(&err_with_code);
        assert_eq!(code_event["code"], json!("0xe8008029"));
        assert_ne!(
            code_event["reason"],
            json!("disconnected"),
            "generic 'changed' text must not overwrite 0xe8008029 device failure as disconnected"
        );

        for route_msg in [
            "selected Wi-Fi route changed",
            "selected device route changed",
            "selected device identity changed",
        ] {
            let route_err: Report = report!("{route_msg}").into_dynamic();
            assert_eq!(
                network_phone::reason(&route_err),
                "disconnected",
                "genuine route/identity change {route_msg:?} must still map to disconnected"
            );
        }
    }
}
