use plist::Dictionary;
use plist_macro::plist;
use reqwest::header::{HeaderMap, HeaderValue};
use rootcause::prelude::*;
use serde::de::DeserializeOwned;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tracing::{error, warn};
use uuid::Uuid;

use crate::{
    SideloadError,
    anisette::{AnisetteDataGenerator, AnisetteProvider},
    auth::{
        apple_account::{AppToken, AppleAccount},
        grandslam::GrandSlam,
    },
    util::plist::PlistDataExtract,
};

pub use super::app_groups::*;
pub use super::app_ids::*;
pub use super::certificates::*;
pub use super::device_type::DeveloperDeviceType;
pub use super::devices::*;
pub use super::teams::*;

#[derive(Clone)]
pub struct DeveloperSession {
    token: AppToken,
    adsid: String,
    client: Arc<GrandSlam>,
    anisette_generator: AnisetteDataGenerator,
    registered_devices: Arc<Mutex<HashSet<(String, String)>>>,
}

impl DeveloperSession {
    pub fn new(
        token: AppToken,
        adsid: String,
        client: Arc<GrandSlam>,
        anisette_generator: AnisetteDataGenerator,
    ) -> Self {
        DeveloperSession {
            token,
            adsid,
            client,
            anisette_generator,
            registered_devices: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub(crate) fn is_device_registered_cached(&self, team_id: &str, udid: &str) -> bool {
        let guard = self
            .registered_devices
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.contains(&(team_id.to_owned(), udid.to_owned()))
    }

    pub(crate) fn mark_device_registered(&self, team_id: &str, udid: &str) {
        let mut guard = self
            .registered_devices
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert((team_id.to_owned(), udid.to_owned()));
    }

    pub async fn from_account(account: &mut AppleAccount) -> Result<Self, Report> {
        let token = account
            .get_app_token("xcode.auth")
            .await
            .context("Failed to get xcode token from Apple account")?;

        let spd = account
            .spd
            .as_ref()
            .ok_or_else(|| report!("SPD not available, cannot get adsid"))?;

        Ok(DeveloperSession::new(
            token,
            spd.get_string("adsid")?,
            account.grandslam_client.clone(),
            account.anisette_generator.clone(),
        ))
    }

    pub async fn get_headers(&mut self) -> Result<HeaderMap, Report> {
        let mut headers = self
            .anisette_generator
            .get_anisette_data(self.client.clone())
            .await?
            .get_header_map()?;

        headers.insert(
            "X-Apple-GS-Token",
            HeaderValue::from_str(&self.token.token)?,
        );
        headers.insert("X-Apple-I-Identity-Id", HeaderValue::from_str(&self.adsid)?);

        Ok(headers)
    }

    pub fn get_grandslam_client(&self) -> Arc<GrandSlam> {
        self.client.clone()
    }

    async fn send_dev_request_internal(
        &mut self,
        url: &str,
        body: impl Into<Option<Dictionary>>,
    ) -> Result<(Dictionary, Option<SideloadError>), Report> {
        let body = body.into().unwrap_or_else(Dictionary::new);

        let base = plist!(dict {
            "clientId": "XABBG36SBA",
            "protocolVersion": "QH65B2",
            "requestId": Uuid::new_v4().to_string().to_uppercase(),
            "userLocale": ["en_US"],
        });

        let body = base.into_iter().chain(body).collect::<Dictionary>();
        let mut xml_buf = Vec::new();
        plist::to_writer_xml(&mut xml_buf, &body)
            .map_err(|e| SideloadError::PlistParseError(format!("Failed to serialize developer request plist: {e}")))?;

        let text = self
            .client
            .post(url)?
            .body(xml_buf)
            .headers(
                self.get_headers()
                    .await
                    .context("Failed to get anisette headers")?,
            )
            .send()
            .await?
            .error_for_status()
            .context("Developer request failed")?
            .text()
            .await
            .context("Failed to read developer request response text")?;

        let dict: Dictionary = plist::from_bytes(text.as_bytes())
            .context("Failed to parse developer request plist")?;

        // All this error handling is here to ensure that:
        // 1. We always warn/log errors from the server even if it returns the expected data
        // 2. We return server errors whenever resultCode != 0
        // 3. We return parsing errors if there is no server error but the expected data is missing
        let response_code = dict.get("resultCode").and_then(|v| v.as_signed_integer());
        let mut server_error: Option<SideloadError> = None;
        if let Some(code) = response_code {
            if code != 0 {
                let result_string = dict
                    .get("resultString")
                    .and_then(|v| v.as_string())
                    .unwrap_or("No error message given.");
                let user_string = dict
                    .get("userString")
                    .and_then(|v| v.as_string())
                    .unwrap_or(result_string);
                server_error = Some(SideloadError::DeveloperError(code, user_string.to_string()));

                error!(
                    "Developer request returned error code {}: {} ({})",
                    code, user_string, result_string
                );
            }
        } else {
            warn!("No resultCode in developer request response");
        }

        Ok((dict, server_error))
    }

    pub async fn send_dev_request<T: DeserializeOwned>(
        &mut self,
        url: &str,
        body: impl Into<Option<Dictionary>>,
        response_key: &str,
    ) -> Result<T, Report> {
        let (dict, server_error) = self.send_dev_request_internal(url, body).await?;
        if let Some(err) = server_error {
            bail!(err);
        }

        let result: T = dict
            .get_struct(response_key)
            .context("Failed to extract developer request result")?;

        Ok(result)
    }

    pub async fn send_dev_request_no_response(
        &mut self,
        url: &str,
        body: impl Into<Option<Dictionary>>,
    ) -> Result<Dictionary, Report> {
        let (dict, server_error) = self.send_dev_request_internal(url, body).await?;

        if let Some(err) = server_error {
            bail!(err);
        }

        Ok(dict)
    }

    pub fn get_anisette_provider(&self) -> Arc<RwLock<dyn AnisetteProvider + Send + Sync>> {
        self.anisette_generator.get_provider()
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::{
        anisette::{AnisetteClientInfo, AnisetteDataGenerator, remote_v3::RemoteV3AnisetteProvider},
        util::storage::{InMemoryStorage, SideloadingStorage},
    };
    use plist_macro::plist_to_xml_string;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn k13_dev_session_errors_on_nonzero_result_code_and_uid_without_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 { break; }
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let (ct, body) = if req.contains("GsService2") {
                            let bag = plist!(dict { "urls": { "gsService": "https://gsa.apple.com/grandslam/GsService2" } });
                            ("text/x-xml-plist", plist_to_xml_string(&bag))
                        } else if req.contains("/v3/get_headers") {
                            ("application/json", r#"{"result":"Headers","X-Apple-I-MD-M":"bQ==","X-Apple-I-MD":"b3Rw","X-Apple-I-MD-RINFO":"17106176"}"#.to_string())
                        } else {
                            let err = plist!(dict {
                                "resultCode": 1100,
                                "userString": "Your session has expired.",
                                "certificates": [],
                            });
                            ("text/x-xml-plist", plist_to_xml_string(&err))
                        };
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let base_url = format!("http://{addr}");
        let storage = InMemoryStorage::new();
        let state_plist = r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>keychain_identifier</key><data>AQEBAQEBAQEBAQEBAQEBAQ==</data><key>adi_pb</key><data>AQIDBA==</data></dict></plist>"#;
        storage.store_data(crate::anisette::remote_v3::ANISETTE_STATE_KEY, state_plist.as_bytes()).unwrap();
        let provider = RemoteV3AnisetteProvider::new(&base_url, Box::new(storage), "0".into()).unwrap();
        let anisette = AnisetteDataGenerator::new(Arc::new(RwLock::new(provider)));
        let info = AnisetteClientInfo {
            client_info: "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into(),
            user_agent: "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0".into(),
        };
        let gs = Arc::new(GrandSlam::new(info, true, Some(format!("{base_url}/?url="))).await.unwrap());
        let mut dev = DeveloperSession::new(
            AppToken { token: "tok".into(), duration: 3600, expiry: 9_999_999_999 },
            "adsid".into(),
            gs,
            anisette,
        );

        let err = dev
            .send_dev_request::<Vec<Dictionary>>("https://developerservices2.apple.com/test", None, "certificates")
            .await
            .expect_err("non-zero resultCode with empty response array MUST fail instead of returning Ok([])");
        assert!(format!("{err:?}").contains("1100"));

        // Passing Value::Uid in plist body must return clean Err, NOT panic inside plist_to_xml_string().
        let mut bad_body = Dictionary::new();
        bad_body.insert("uid".into(), plist::Value::Uid(plist::Uid::new(1)));
        let uid_res = dev
            .send_dev_request_no_response("https://developerservices2.apple.com/uid", bad_body)
            .await;
        assert!(uid_res.is_err(), "Value::Uid in XML plist request must return clean Err");
        server.abort();
    }
}
