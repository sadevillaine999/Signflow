use crate::dev::{
    developer_session::DeveloperSession,
    device_type::{DeveloperDeviceType, dev_url},
    teams::DeveloperTeam,
};
use plist::{Data, Date};
use plist_macro::plist;
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DevelopmentCertificate {
    pub name: Option<String>,
    pub certificate_id: Option<String>,
    pub serial_number: Option<String>,
    pub machine_id: Option<String>,
    pub machine_name: Option<String>,
    pub cert_content: Option<Data>,
    pub certificate_platform: Option<String>,
    pub certificate_type: Option<CertificateType>,
    pub status: Option<String>,
    pub status_code: Option<i64>,
    pub expiration_date: Option<Date>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CertificateType {
    pub certificate_type_display_id: Option<String>,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub permission_type: Option<String>,
    pub distribution_type: Option<String>,
    pub distribution_method: Option<String>,
    pub owner_type: Option<String>,
    pub days_overlap: Option<i64>,
    pub max_active_certs: Option<i64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CertRequest {
    pub cert_request_id: String,
}

// the automatic debug implementation spams the console with the cert content bytes
impl std::fmt::Debug for DevelopmentCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("DevelopmentCertificate");
        s.field("name", &self.name)
            .field("certificate_id", &self.certificate_id)
            .field("serial_number", &self.serial_number)
            .field("machine_id", &self.machine_id)
            .field("machine_name", &self.machine_name)
            .field(
                "cert_content",
                &self
                    .cert_content
                    .as_ref()
                    .map(|c| format!("Some([{} bytes])", c.as_ref().len()))
                    .unwrap_or("None".to_string()),
            )
            .field("certificate_platform", &self.certificate_platform)
            .field("certificate_type", &self.certificate_type)
            .field("status", &self.status)
            .field("status_code", &self.status_code)
            .field("expiration_date", &self.expiration_date)
            .finish()
    }
}

#[cfg_attr(feature = "wasm", async_trait::async_trait(?Send))]
#[cfg_attr(not(feature = "wasm"), async_trait::async_trait)]
pub trait CertificatesApi {
    fn developer_session(&mut self) -> &mut DeveloperSession;

    async fn list_all_development_certs(
        &mut self,
        team: &DeveloperTeam,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<Vec<DevelopmentCertificate>, Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
        });

        let certs: Vec<DevelopmentCertificate> = self
            .developer_session()
            .send_dev_request(
                &dev_url("listAllDevelopmentCerts", device_type),
                body,
                "certificates",
            )
            .await
            .context("Failed to list development certificates")?;

        Ok(certs)
    }

    async fn list_ios_certs(
        &mut self,
        team: &DeveloperTeam,
    ) -> Result<Vec<DevelopmentCertificate>, Report> {
        let certs = self
            .list_all_development_certs(team, DeveloperDeviceType::Ios)
            .await?;

        Ok(certs
            .into_iter()
            .filter(|c| {
                if let Some(platform) = &c.certificate_platform {
                    platform.eq_ignore_ascii_case("ios")
                } else if let Some(cert_type) = &c.certificate_type {
                    if let Some(platform) = &cert_type.platform {
                        platform.eq_ignore_ascii_case("ios")
                    } else {
                        // Cross-platform "Apple Development" certificates report platform = None.
                        true
                    }
                } else {
                    true
                }
            })
            .collect())
    }

    async fn revoke_development_cert(
        &mut self,
        team: &DeveloperTeam,
        serial_number: &str,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<(), Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
            "serialNumber": serial_number,
        });

        self.developer_session()
            .send_dev_request_no_response(
                &dev_url("revokeDevelopmentCert", device_type),
                Some(body),
            )
            .await
            .context("Failed to revoke development certificate")?;

        Ok(())
    }

    async fn submit_development_csr(
        &mut self,
        team: &DeveloperTeam,
        csr_content: String,
        machine_name: String,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<CertRequest, Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
            "csrContent": csr_content,
            "machineName": machine_name,
            "machineId": Uuid::new_v4().to_string().to_uppercase(),
        });

        let cert: CertRequest = self
            .developer_session()
            .send_dev_request(
                &dev_url("submitDevelopmentCSR", device_type),
                body,
                "certRequest",
            )
            .await
            .context("Failed to submit development CSR")?;

        Ok(cert)
    }
}

impl CertificatesApi for DeveloperSession {
    fn developer_session(&mut self) -> &mut DeveloperSession {
        self
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    struct StubCertsApi {
        certs: Vec<DevelopmentCertificate>,
    }

    #[async_trait::async_trait]
    impl CertificatesApi for StubCertsApi {
        fn developer_session(&mut self) -> &mut DeveloperSession {
            unreachable!("StubCertsApi overrides list_all_development_certs")
        }

        async fn list_all_development_certs(
            &mut self,
            _team: &DeveloperTeam,
            _device_type: impl Into<Option<DeveloperDeviceType>> + Send,
        ) -> Result<Vec<DevelopmentCertificate>, Report> {
            Ok(self.certs.clone())
        }
    }

    #[test]
    fn list_ios_certs_keeps_apple_development_certificates() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut api = StubCertsApi {
                certs: vec![
                    DevelopmentCertificate {
                        name: Some("Apple Development: Test".into()),
                        certificate_id: Some("C1".into()),
                        serial_number: Some("1111".into()),
                        machine_id: None,
                        machine_name: Some("Signflow".into()),
                        cert_content: None,
                        certificate_platform: None,
                        certificate_type: Some(CertificateType {
                            certificate_type_display_id: Some("DK48".into()),
                            name: Some("Apple Development".into()),
                            platform: None,
                            permission_type: None,
                            distribution_type: None,
                            distribution_method: None,
                            owner_type: None,
                            days_overlap: None,
                            max_active_certs: None,
                        }),
                        status: Some("Issued".into()),
                        status_code: Some(0),
                        expiration_date: None,
                    },
                    DevelopmentCertificate {
                        name: Some("iOS Development: Legacy".into()),
                        certificate_id: Some("C2".into()),
                        serial_number: Some("2222".into()),
                        machine_id: None,
                        machine_name: Some("Signflow".into()),
                        cert_content: None,
                        certificate_platform: Some("ios".into()),
                        certificate_type: None,
                        status: Some("Issued".into()),
                        status_code: Some(0),
                        expiration_date: None,
                    },
                    DevelopmentCertificate {
                        name: Some("Mac Development".into()),
                        certificate_id: Some("C3".into()),
                        serial_number: Some("3333".into()),
                        machine_id: None,
                        machine_name: Some("Mac".into()),
                        cert_content: None,
                        certificate_platform: Some("macOS".into()),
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
            let ios = api.list_ios_certs(&team).await.unwrap();
            let serials: Vec<&str> = ios
                .iter()
                .filter_map(|c| c.serial_number.as_deref())
                .collect();
            assert_eq!(
                serials,
                vec!["1111", "2222"],
                "list_ios_certs must retain Apple Development certs with platform=None alongside iOS certs"
            );
        });
    }
}
