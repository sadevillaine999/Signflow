use isideload::{dev::certificates::CertificatesApi, sideload::cert_identity::CertificateIdentity};
use isideload::{dev::teams::DeveloperTeam, util::storage::SideloadingStorage};
use rootcause::{option_ext::OptionExt, prelude::*};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    Busy,
    Lookup,
    Revocation,
    StateChanged,
}

impl CertError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Lookup => "lookup",
            Self::Revocation => "revocation",
            Self::StateChanged => "changed",
        }
    }
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("Signing lock"),
            Self::Lookup => f.write_str("Certificate lookup"),
            Self::Revocation => f.write_str("Certificate revocation"),
            Self::StateChanged => f.write_str("Certificate state changed"),
        }
    }
}

pub async fn certificate_action(
    req: &Value,
    api: &mut (impl CertificatesApi + Send),
    team: &DeveloperTeam,
    email: &str,
    storage: &dyn SideloadingStorage,
) -> Result<Value, Report> {
    let certs = api.list_ios_certs(team).await.context(CertError::Lookup)?;
    let (key, matched) = CertificateIdentity::inventory(email, storage, &certs)?;
    let pending_key = CertificateIdentity::pending_key(email, team);
    let pending = storage.retrieve(&pending_key)?;
    match req["action"].as_str() {
        Some("clear_pending") => {
            if matched || pending.is_none() || req["pending"].as_str() != pending.as_deref() {
                bail!(CertError::StateChanged);
            }
            storage.delete(&pending_key)?;
            Ok(json!({"event":"cleared"}))
        }
        Some("revoke_certificate") => {
            let serial = req["serial"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context(CertError::StateChanged)?;
            if req["confirmed"] != true
                || req["team"] != team.team_id
                || !certs
                    .iter()
                    .any(|c| c.serial_number.as_deref() == Some(serial))
            {
                bail!(CertError::StateChanged);
            }
            api.revoke_development_cert(team, serial, None)
                .await
                .context(CertError::Revocation)?;
            Ok(json!({"event":"revoked"}))
        }
        Some("certificates") => {
            let mut items = Vec::with_capacity(certs.len());
            for c in &certs {
                let (issued, expires) = match CertificateIdentity::dates(c) {
                    Ok((issued, expires)) => (json!(issued), json!(expires)),
                    Err(_) => (Value::Null, Value::Null),
                };
                items.push(json!({
                    "machine": c.machine_name,
                    "serial": c.serial_number,
                    "issued": issued,
                    "expires": expires,
                }));
            }
            let tagged = certs
                .iter()
                .filter(|c| matches!(c.machine_name.as_deref(), Some("Signflow" | "IPA Desk")))
                .count();
            Ok(json!({
                "event": "certificates",
                "total": certs.len(),
                "tagged": tagged,
                "key": key,
                "matched": matched,
                "items": items,
                "pending": pending,
            }))
        }
        _ => bail!(CertError::StateChanged),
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
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(report!(CertError::Busy).into_dynamic()),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(report!(err).context("Signing lock IO failure").into_dynamic())
        }
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use isideload::{
        dev::{
            certificates::DevelopmentCertificate,
            developer_session::DeveloperSession,
        },
        util::storage::InMemoryStorage,
    };

    struct StubCertsApi {
        certs: Vec<DevelopmentCertificate>,
    }

    impl CertificatesApi for StubCertsApi {
        fn developer_session(&mut self) -> &mut DeveloperSession {
            unreachable!("StubCertsApi overrides list_ios_certs")
        }

        fn list_ios_certs<'life0, 'life1, 'async_trait>(
            &'life0 mut self,
            _team: &'life1 DeveloperTeam,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<DevelopmentCertificate>, Report>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let certs = self.certs.clone();
            Box::pin(async move { Ok(certs) })
        }
    }

    #[tokio::test]
    async fn certificates_module_tags_signflow_and_tolerates_missing_der() {
        let generated = rcgen::generate_simple_self_signed(vec!["Apple Development".into()]).unwrap();
        let valid_der = generated.cert.der().to_vec();
        let mut api = StubCertsApi {
            certs: vec![
                DevelopmentCertificate {
                    name: Some("Apple Development: Signflow".into()),
                    certificate_id: Some("C1".into()),
                    serial_number: Some("112233".into()),
                    machine_id: None,
                    machine_name: Some("Signflow".into()),
                    cert_content: Some(plist::Data::new(valid_der)),
                    certificate_platform: None,
                    certificate_type: None,
                    status: Some("Issued".into()),
                    status_code: Some(0),
                    expiration_date: None,
                },
                DevelopmentCertificate {
                    name: Some("Apple Development: Missing DER".into()),
                    certificate_id: Some("C2".into()),
                    serial_number: Some("445566".into()),
                    machine_id: None,
                    machine_name: Some("Xcode".into()),
                    cert_content: None,
                    certificate_platform: None,
                    certificate_type: None,
                    status: Some("Issued".into()),
                    status_code: Some(0),
                    expiration_date: None,
                },
            ],
        };
        let team = DeveloperTeam {
            name: Some("Team".into()),
            team_id: "TEAM123".into(),
            r#type: None,
            status: None,
        };
        let storage = InMemoryStorage::new();
        let res = certificate_action(
            &json!({"action": "certificates"}),
            &mut api,
            &team,
            "user@example.com",
            &storage,
        )
        .await
        .expect("certificate listing must tolerate missing cert_content DER");

        assert_eq!(res["event"], json!("certificates"));
        assert_eq!(res["total"], json!(2));
        assert_eq!(
            res["tagged"],
            json!(1),
            "certificates module must tag Signflow certificates"
        );
        assert_eq!(res["items"].as_array().map(Vec::len), Some(2));
    }

    #[tokio::test]
    async fn k9_corrupted_local_key_does_not_brick_certificate_listing_or_revocation() {
        let mut api = StubCertsApi {
            certs: vec![DevelopmentCertificate {
                name: Some("Apple Development: Valid".into()),
                certificate_id: Some("C1".into()),
                serial_number: Some("112233".into()),
                machine_id: None,
                machine_name: Some("Signflow".into()),
                cert_content: None,
                certificate_platform: None,
                certificate_type: None,
                status: Some("Issued".into()),
                status_code: Some(0),
                expiration_date: None,
            }],
        };
        let team = DeveloperTeam {
            name: Some("Team".into()),
            team_id: "TEAM123".into(),
            r#type: None,
            status: None,
        };
        let storage = InMemoryStorage::new();
        // Seed corrupted DER key bytes under the email key_id.
        let key_digest = {
            use sha2::{Digest, Sha256};
            format!(
                "{}/key",
                Sha256::digest(b"user@example.com")
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        };
        storage.store_data(&key_digest, b"corrupt-der-bytes").unwrap();

        let res = certificate_action(
            &json!({"action": "certificates"}),
            &mut api,
            &team,
            "user@example.com",
            &storage,
        )
        .await
        .expect("corrupted local key must not brick certificate listing");
        assert_eq!(res["event"], json!("certificates"));
        assert_eq!(res["key"], json!(false));
        assert_eq!(res["matched"], json!(false));
    }
}
