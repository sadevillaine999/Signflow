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
        if req["action"] != "install" {
            break;
        }
        let udid = req["udid"].as_str().ok_or_report()?;
        let path = req["path"].as_str().ok_or_report()?;
        let mut mux = UsbmuxdConnection::default().await?;
        let devices = mux.get_devices().await?;
        let dev = devices.iter().find(|d| d.udid == udid).ok_or_report()?;
        let provider = dev.to_provider(UsbmuxdAddr::from_env_var()?, "IPA Desk");
        loader
            .install_app(&provider, path.into(), false, Some(|_: f32| async {}), None)
            .await?;
        emit(json!({"event":"installed"}));
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if isideload::init().is_err() || run().await.is_err() {
        emit(json!({"event":"error"}));
        std::process::exit(1);
    }
}
