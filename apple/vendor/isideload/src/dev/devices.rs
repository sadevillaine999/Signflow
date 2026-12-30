use crate::{
    SideloadError,
    dev::{
        developer_session::DeveloperSession,
        device_type::{DeveloperDeviceType, dev_url},
        normalize_app_names,
        teams::DeveloperTeam,
    },
};
use plist_macro::plist;
use rootcause::prelude::*;
use serde::Deserialize;
use tracing::info;

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DeveloperDevice {
    pub name: Option<String>,
    pub device_id: Option<String>,
    pub device_number: String,
    pub status: Option<String>,
}

#[cfg_attr(feature = "wasm", async_trait::async_trait(?Send))]
#[cfg_attr(not(feature = "wasm"), async_trait::async_trait)]
pub trait DevicesApi {
    fn developer_session(&mut self) -> &mut DeveloperSession;

    async fn list_devices(
        &mut self,
        team: &DeveloperTeam,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<Vec<DeveloperDevice>, Report> {
        let body = plist!(dict {
            "teamId": &team.team_id,
        });

        let devices: Vec<DeveloperDevice> = self
            .developer_session()
            .send_dev_request(&dev_url("listDevices", device_type), body, "devices")
            .await
            .context("Failed to list developer devices")?;

        Ok(devices)
    }

    async fn add_device(
        &mut self,
        team: &DeveloperTeam,
        name: &str,
        udid: &str,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<DeveloperDevice, Report> {
        let sanitized_name = normalize_app_names(name);
        let body = plist!(dict {
            "teamId": &team.team_id,
            "name": sanitized_name,
            "deviceNumber": udid,
        });

        let device: DeveloperDevice = self
            .developer_session()
            .send_dev_request(&dev_url("addDevice", device_type), body, "device")
            .await
            .context("Failed to add developer device")?;

        Ok(device)
    }

    /// Check if the device is a development device, and add it if not
    async fn ensure_device_registered(
        &mut self,
        team: &DeveloperTeam,
        name: &str,
        udid: &str,
        device_type: impl Into<Option<DeveloperDeviceType>> + Send,
    ) -> Result<(), Report> {
        if self
            .developer_session()
            .is_device_registered_cached(&team.team_id, udid)
        {
            info!("Device is a cached development device");
            return Ok(());
        }

        let device_type = device_type.into();
        let devices = self.list_devices(team, device_type.clone()).await?;

        if devices.iter().any(|d| d.device_number == udid) {
            info!("Device is a development device");
            self.developer_session()
                .mark_device_registered(&team.team_id, udid);
            return Ok(());
        }

        info!("Registering development device");
        if let Err(e) = self.add_device(team, name, udid, device_type.clone()).await {
            let err_35 = e
                .iter_reports()
                .find_map(|node| node.downcast_current_context::<SideloadError>())
                .is_some_and(|err| matches!(err, SideloadError::DeveloperError(35, _)));
            if !err_35 {
                return Err(e);
            }
            let recheck = self.list_devices(team, device_type).await?;
            if !recheck.iter().any(|d| d.device_number == udid) {
                return Err(e);
            }
            info!("Device already registered on team");
        }

        self.developer_session()
            .mark_device_registered(&team.team_id, udid);
        Ok(())
    }
}

impl DevicesApi for DeveloperSession {
    fn developer_session(&mut self) -> &mut DeveloperSession {
        self
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::{
        anisette::{AnisetteClientInfo, AnisetteDataGenerator, remote_v3::RemoteV3AnisetteProvider},
        auth::{apple_account::AppToken, grandslam::GrandSlam},
        dev::developer_session::DeveloperSession,
        util::storage::{InMemoryStorage, SideloadingStorage},
    };
    use plist::Dictionary;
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
    fn add_device_sanitizes_non_ascii_device_name_for_apple() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let captured_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
            let captured_clone = captured_bodies.clone();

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
                            } else if req_line.contains("addDevice") {
                                captured.lock().unwrap().push(body);
                                let reply = plist!(dict {
                                    "resultCode": 0,
                                    "device": {
                                        "deviceNumber": "00008110-0011223344556677",
                                        "name": "iPhone",
                                    }
                                });
                                ("text/x-xml-plist", plist_to_xml_string(&reply))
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

            dev.add_device(&team, "iPhone Миши 🔥", "00008110-0011223344556677", None)
                .await
                .unwrap();
            dev.add_device(&team, "Миша 🔥", "00008110-0011223344556678", None)
                .await
                .unwrap();

            let bodies = captured_bodies.lock().unwrap().clone();
            assert_eq!(bodies.len(), 2);

            let first: Dictionary = plist::from_bytes(&bodies[0]).unwrap();
            let first_name = first.get("name").and_then(|v| v.as_string()).unwrap();
            assert!(!first_name.is_empty());
            assert!(
                first_name.is_ascii()
                    && first_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')),
                "device name sent to Apple must be sanitized ASCII, got {first_name:?}"
            );
            assert!(
                first_name.contains("iPhone"),
                "sanitized device name should retain ASCII prefix, got {first_name:?}"
            );

            let second: Dictionary = plist::from_bytes(&bodies[1]).unwrap();
            let second_name = second.get("name").and_then(|v| v.as_string()).unwrap();
            assert!(
                !second_name.is_empty() && second_name.is_ascii(),
                "all-non-ASCII device name must fall back to non-empty ASCII, got {second_name:?}"
            );

            server.abort();
        });
    }
}
