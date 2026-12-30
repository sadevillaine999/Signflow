use crate::{
    dev::{
        developer_session::DeveloperSession,
        device_type::{DeveloperDeviceType, dev_url},
        normalize_app_names,
        teams::DeveloperTeam,
    },
    util::plist::SensitivePlistAttachment,
};
use plist::{Data, Date, Dictionary, Value};
use plist_macro::plist;
use reqwest::header::HeaderValue;
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppId {
    pub app_id_id: String,
    pub identifier: String,
    pub name: String,
    pub features: Dictionary,
    pub expiration_date: Option<Date>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListAppIdsResponse {
    pub app_ids: Vec<AppId>,
    pub max_quantity: Option<u64>,
    pub available_quantity: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub encoded_profile: Data,
    pub filename: String,
    pub provisioning_profile_id: String,
    pub name: String,
    pub status: String,
    pub r#type: String,
    pub distribution_method: String,
    pub pro_pro_platorm: Option<String>,
    #[serde(rename = "UUID")]
    pub uuid: String,
    pub date_expire: Date,
    pub managing_app: Option<String>,
    pub app_id_id: String,
    pub is_template_profile: bool,
    pub is_team_profile: Option<bool>,
    pub is_free_provisioning_profile: Option<bool>,
}

#[cfg_attr(feature = "wasm", async_trait::async_trait(?Send))]
#[cfg_attr(not(feature = "wasm"), async_trait::async_trait)]
pub trait AppIdsApi {
    fn developer_session(&mut self) -> &mut DeveloperSession;

    async fn add_app_id(
        &mut self,
        team: &DeveloperTeam,
        name: &str,
        identifier: &str,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<AppId, Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
            "identifier": identifier,
            "name": normalize_app_names(name),
        });

        let app_id: AppId = self
            .developer_session()
            .send_dev_request(&dev_url("addAppId", device_type), body, "appId")
            .await
            .context("Failed to add developer app ID")?;

        Ok(app_id)
    }

    async fn list_app_ids(
        &mut self,
        team: &DeveloperTeam,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<ListAppIdsResponse, Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
        });

        let response: Value = self
            .developer_session()
            .send_dev_request_no_response(&dev_url("listAppIds", device_type), body)
            .await
            .context("Failed to list developer app IDs")?
            .into();

        let app_ids: ListAppIdsResponse = plist::from_value(&response).map_err(|e| {
            report!("Failed to deserialize app id response: {:?}", e).attach(
                SensitivePlistAttachment::new(
                    response
                        .as_dictionary()
                        .unwrap_or(&Dictionary::new())
                        .clone(),
                ),
            )
        })?;

        Ok(app_ids)
    }

    async fn update_app_id(
        &mut self,
        team: &DeveloperTeam,
        app_id: &AppId,
        features: Dictionary,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<AppId, Report> {
        let mut body = plist!(dict {
            "teamId": &team.team_id,
            "appIdId": &app_id.app_id_id
        });

        for (key, value) in features {
            body.insert(key.clone(), value.clone());
        }

        Ok(self
            .developer_session()
            .send_dev_request(&dev_url("updateAppId", device_type), body, "appId")
            .await
            .context("Failed to update developer app ID")?)
    }

    async fn delete_app_id(
        &mut self,
        team: &DeveloperTeam,
        app_id_id: &str,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<(), Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
            "appIdId": app_id_id,
        });

        self.developer_session()
            .send_dev_request_no_response(&dev_url("deleteAppId", device_type), body)
            .await
            .context("Failed to delete developer app ID")?;

        Ok(())
    }

    async fn download_team_provisioning_profile(
        &mut self,
        team: &DeveloperTeam,
        app_id: &AppId,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<Profile, Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
            "appIdId": &app_id.app_id_id,
        });

        let response: Profile = self
            .developer_session()
            .send_dev_request(
                &dev_url("downloadTeamProvisioningProfile", device_type),
                body,
                "provisioningProfile",
            )
            .await
            .context("Failed to download provisioning profile")?;

        Ok(response)
    }

    async fn add_increased_memory_limit(
        &mut self,
        team: &DeveloperTeam,
        app_id: &AppId,
    ) -> Result<(), Report> {
        if app_id.app_id_id.is_empty()
            || app_id.app_id_id.len() > 64
            || !app_id.app_id_id.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            bail!("Invalid App ID identifier for entitlement request");
        }
        let dev_session = self.developer_session();

        let mut headers = dev_session
            .get_headers()
            .await
            .context("Failed to get anisette headers")?;
        headers.insert(
            "Content-Type",
            HeaderValue::from_static("application/vnd.api+json"),
        );
        headers.insert(
            "Accept",
            HeaderValue::from_static("application/vnd.api+json"),
        );

        let payload = serde_json::json!({
            "data": {
                "relationships": {
                    "bundleIdCapabilities": {
                        "data": [
                            {
                                "relationships": {
                                    "capability": {
                                        "data": {
                                            "id": "INCREASED_MEMORY_LIMIT",
                                            "type": "capabilities"
                                        }
                                    }
                                },
                                "type": "bundleIdCapabilities",
                                "attributes": {
                                    "settings": [],
                                    "enabled": true
                                }
                            }
                        ]
                    }
                },
                "id": app_id.app_id_id,
                "attributes": {
                    "hasExclusiveManagedCapabilities": false,
                    "teamId": team.team_id,
                    "bundleType": "bundle",
                    "identifier": app_id.identifier,
                    "seedId": team.team_id,
                    "name": app_id.name
                },
                "type": "bundleIds"
            }
        });

        dev_session
            .get_grandslam_client()
            .patch(&format!(
                "https://developerservices2.apple.com/services/v1/bundleIds/{}",
                app_id.app_id_id
            ))?
            .headers(headers)
            .body(payload.to_string())
            .send()
            .await
            .context("Failed to request increased memory entitlement")?
            .error_for_status()
            .context("Failed to add increased memory entitlement")?;

        Ok(())
    }
}

impl AppIdsApi for DeveloperSession {
    fn developer_session(&mut self) -> &mut DeveloperSession {
        self
    }
}

impl AppId {
    pub async fn ensure_group_feature(
        &mut self,
        dev_session: &mut DeveloperSession,
        team: &DeveloperTeam,
    ) -> Result<(), Report> {
        let app_group_feature_enabled = self
            .features
            .get("APG3427HIY")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);

        if !app_group_feature_enabled {
            let body = plist!(dict {
                "APG3427HIY": true,
            });
            let new_features = dev_session
                .update_app_id(team, self, body, None)
                .await?
                .features;
            self.features = new_features;
        }

        Ok(())
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::{
        anisette::{AnisetteClientInfo, AnisetteDataGenerator, remote_v3::RemoteV3AnisetteProvider},
        auth::grandslam::GrandSlam,
        dev::developer_session::DeveloperSession,
        auth::apple_account::AppToken,
        util::storage::{InMemoryStorage, SideloadingStorage},
    };
    use plist_macro::plist_to_xml_string;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::RwLock,
    };

    async fn read_http_req(stream: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let content_len = headers_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let body_start = header_end + 4;
        while buf.len() < body_start + content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[body_start..body_start + content_len.min(buf.len() - body_start)].to_vec();
        Some((headers_str, body))
    }

    #[test]
    fn add_increased_memory_limit_emits_valid_escaped_json() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let captured_patch_body: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
            let captured_clone = captured_patch_body.clone();

            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let captured = captured_clone.clone();
                    tokio::spawn(async move {
                        while let Some((headers, body)) = read_http_req(&mut stream).await {
                            let req_line = headers.lines().next().unwrap_or("");
                            let (content_type, resp_body) = if req_line.contains("GsService2") {
                                let bag = plist!(dict {
                                    "urls": {
                                        "gsService": "https://gsa.apple.com/grandslam/GsService2",
                                    }
                                });
                                ("text/x-xml-plist", plist_to_xml_string(&bag))
                            } else if req_line.contains("/v3/get_headers") {
                                (
                                    "application/json",
                                    r#"{"result":"Headers","X-Apple-I-MD-M":"bQ==","X-Apple-I-MD":"b3Rw","X-Apple-I-MD-RINFO":"17106176"}"#.to_string(),
                                )
                            } else if req_line.contains("bundleIds") {
                                *captured.lock().unwrap() = Some(body);
                                ("application/vnd.api+json", "{}".to_string())
                            } else {
                                ("text/plain", String::new())
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            if stream.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });

            let base_url = format!("http://{}", addr);
            let proxy_prefix = format!("{base_url}/?url=");
            let storage = InMemoryStorage::new();
            let state_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>keychain_identifier</key>
    <data>AQEBAQEBAQEBAQEBAQEBAQ==</data>
    <key>adi_pb</key>
    <data>AQIDBA==</data>
</dict>
</plist>"#;
            storage
                .store_data(crate::anisette::remote_v3::ANISETTE_STATE_KEY, state_plist.as_bytes())
                .unwrap();
            let provider = RemoteV3AnisetteProvider::new(&base_url, Box::new(storage), "0".into())
                .unwrap();
            let anisette = AnisetteDataGenerator::new(Arc::new(RwLock::new(provider)));
            let client_info = AnisetteClientInfo {
                client_info: "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into(),
                user_agent: "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0".into(),
            };
            let gs = Arc::new(
                GrandSlam::new(client_info, true, Some(proxy_prefix))
                    .await
                    .unwrap(),
            );
            let mut dev = DeveloperSession::new(
                AppToken {
                    token: "tok".into(),
                    duration: 3600,
                    expiry: 9_999_999_999,
                },
                "adsid-1".into(),
                gs,
                anisette,
            );
            let team = DeveloperTeam {
                name: Some("Team".into()),
                team_id: "TEAM123".into(),
                r#type: None,
                status: None,
            };
            let app_id = AppId {
                app_id_id: "APPID123".into(),
                identifier: "com.example.app".into(),
                name: "bad\"\\name".into(),
                features: Dictionary::new(),
                expiration_date: None,
            };

            dev.add_increased_memory_limit(&team, &app_id)
                .await
                .unwrap();

            let body = captured_patch_body
                .lock()
                .unwrap()
                .take()
                .expect("PATCH body must be sent");
            let parsed: serde_json::Value = serde_json::from_slice(&body)
                .expect("add_increased_memory_limit payload must be valid JSON");
            assert_eq!(
                parsed["data"]["attributes"]["name"].as_str(),
                Some("bad\"\\name")
            );
            assert_eq!(parsed["data"]["id"].as_str(), Some("APPID123"));
            server.abort();
        });
    }

    #[tokio::test]
    async fn k13_add_increased_memory_limit_blocks_app_id_path_injection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let patch_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let patch_seen_c = Arc::clone(&patch_seen);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let patch_seen_c = Arc::clone(&patch_seen_c);
                tokio::spawn(async move {
                    while let Some((headers, _)) = read_http_req(&mut stream).await {
                        let req_line = headers.lines().next().unwrap_or("");
                        let (ct, body) = if req_line.contains("GsService2") {
                            let bag = plist!(dict { "urls": { "gsService": "https://gsa.apple.com/grandslam/GsService2" } });
                            ("text/x-xml-plist", plist_to_xml_string(&bag))
                        } else if req_line.contains("/v3/get_headers") {
                            ("application/json", r#"{"result":"Headers","X-Apple-I-MD-M":"bQ==","X-Apple-I-MD":"b3Rw","X-Apple-I-MD-RINFO":"17106176"}"#.to_string())
                        } else {
                            patch_seen_c.store(true, std::sync::atomic::Ordering::SeqCst);
                            ("application/vnd.api+json", "{}".to_string())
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
        let team = DeveloperTeam { name: None, team_id: "TEAM1".into(), r#type: None, status: None };
        let evil = AppId {
            app_id_id: "../../evil?x=1".into(),
            identifier: "com.example.app".into(),
            name: "App".into(),
            features: Dictionary::new(),
            expiration_date: None,
        };
        assert!(dev.add_increased_memory_limit(&team, &evil).await.is_err());
        assert!(!patch_seen.load(std::sync::atomic::Ordering::SeqCst), "path traversal app_id_id must fail before HTTP PATCH");
        server.abort();
    }
}
