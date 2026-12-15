use isideload::{dev::certificates::CertificatesApi, sideload::cert_identity::CertificateIdentity};
use isideload::{dev::teams::DeveloperTeam, util::storage::SideloadingStorage};
use rootcause::{option_ext::OptionExt, prelude::*};
use serde_json::{Value, json};

pub async fn certificate_action(
    req: &Value,
    api: &mut (impl CertificatesApi + Send),
    team: &DeveloperTeam,
    email: &str,
    storage: &dyn SideloadingStorage,
) -> Result<Value, Report> {
    let certs = api
        .list_ios_certs(team)
        .await
        .context("Certificate lookup")?;
    let (key, matched) = CertificateIdentity::inventory(email, storage, &certs)?;
    let pending_key = CertificateIdentity::pending_key(email, team);
    let pending = storage.retrieve(&pending_key)?;
    match req["action"].as_str() {
        Some("clear_pending") => {
            if matched || pending.is_none() || req["pending"].as_str() != pending.as_deref() {
                bail!("Certificate state changed");
            }
            storage.delete(&pending_key)?;
            Ok(json!({"event":"cleared"}))
        }
        Some("revoke_certificate") => {
            let serial = req["serial"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("Certificate state changed")?;
            if req["confirmed"] != true
                || req["team"] != team.team_id
                || !certs
                    .iter()
                    .any(|c| c.serial_number.as_deref() == Some(serial))
            {
                bail!("Certificate state changed");
            }
            api.revoke_development_cert(team, serial, None)
                .await
                .context("Certificate revocation")?;
            Ok(json!({"event":"revoked"}))
        }
        Some("certificates") => {
            let mut items = Vec::new();
            for c in &certs {
                let (issued, expires) = CertificateIdentity::dates(c)?;
                items.push(json!({"machine":c.machine_name, "serial":c.serial_number, "issued":issued,"expires":expires}));
            }
            let tagged = certs
                .iter()
                .filter(|c| c.machine_name.as_deref() == Some("IPA Desk"))
                .count();
            Ok(
                json!({"event":"certificates","total":certs.len(),"tagged":tagged,"key":key,"matched":matched,"items":items,"pending":pending}),
            )
        }
        _ => bail!("Certificate state changed"),
    }
}

pub fn signing_lock() -> Result<std::fs::File, Report> {
    let folder =
        std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_report()?).join("IPA Desk");
    std::fs::create_dir_all(&folder)?;
    let file = std::fs::File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(folder.join("signing.lock"))?;
    file.try_lock().context("Signing lock")?;
    Ok(file)
}
