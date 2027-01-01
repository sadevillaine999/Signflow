use crate::pairing::{ParsedPairing, reject_symlinks_along_path};
use idevice::{
    Idevice, IdeviceError, IdeviceService,
    afc::{AfcClient, errors::AfcError, opcode::AfcFopenMode},
    installation_proxy::InstallationProxyClient,
};
use plist::{Dictionary, Value as Plist};
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    fs::File,
    io::AsyncReadExt,
    net::TcpStream,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;
use rustls::{ClientConfig, pki_types::ServerName};

pub const DEFAULT_LOOPBACK_HOST: &str = "10.7.0.1";
pub const LOCKDOWND_PORT: u16 = 62078;
pub const IO_DEADLINE: Duration = Duration::from_secs(10);
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_APPS_LOOKUP_BYTES: usize = 16 * 1024 * 1024;
const MAX_INSTALL_FRAMES: usize = 2048;
const INSTALL_TOTAL_DEADLINE: Duration = Duration::from_secs(300);
const AFC_UPLOAD_CHUNK_BYTES: usize = 256 * 1024;
const MAX_BUNDLE_FILES: usize = 10_000;
const MAX_BUNDLE_DEPTH: usize = 16;
pub(crate) const HEARTBEAT_SERVICE: &str = "com.apple.mobile.heartbeat";
const HEARTBEAT_INIT_TIMEOUT: Duration = Duration::from_secs(4);
const HEARTBEAT_DEFAULT_WAIT: Duration = Duration::from_secs(45);

pub(crate) struct HeartbeatGuard {
    task: JoinHandle<()>,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HeartbeatGuard {
    pub(crate) async fn start(mut stream: Idevice) -> Result<Self, Report> {
        let first = read_plist_frame_limit(&mut stream, HEARTBEAT_INIT_TIMEOUT, MAX_FRAME_BYTES).await?;
        if first.get("Command").and_then(Plist::as_string) != Some("Marco") {
            bail!("unexpected heartbeat initial frame");
        }
        let mut wait_limit = first
            .get("Interval")
            .and_then(Plist::as_unsigned_integer)
            .map_or(HEARTBEAT_DEFAULT_WAIT, |secs| {
                Duration::from_secs(secs.clamp(5, 60).saturating_mul(3))
            });
        let mut polo = Dictionary::new();
        polo.insert("Command".into(), "Polo".into());
        send_plist_frame(&mut stream, &polo, IO_DEADLINE).await?;
        let task = tokio::spawn(async move {
            loop {
                let Ok(msg) = read_plist_frame_limit(&mut stream, wait_limit, MAX_FRAME_BYTES).await
                else {
                    break;
                };
                if let Some(secs) = msg.get("Interval").and_then(Plist::as_unsigned_integer) {
                    wait_limit = Duration::from_secs(secs.clamp(5, 60).saturating_mul(3));
                }
                match msg.get("Command").and_then(Plist::as_string) {
                    Some("Marco") => {
                        let mut reply = Dictionary::new();
                        reply.insert("Command".into(), "Polo".into());
                        if send_plist_frame(&mut stream, &reply, IO_DEADLINE).await.is_err() {
                            break;
                        }
                    }
                    Some("SleepyTime") => break,
                    _ => {}
                }
            }
        });
        Ok(Self { task })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopbackProbeInfo {
    pub udid: String,
    pub host: String,
    pub port: u16,
    pub device_name: String,
    pub product_version: String,
    pub session_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub bundle_id: String,
    pub name: String,
    pub version: String,
    pub build: String,
    #[serde(default)]
    pub signer_identity: String,
}

/// Strictly validates that `host` resolves WITHOUT DNS to a local/VPN loopback IP literal
/// (`10.7.0.1`, `127.0.0.0/8`, or `::1`). All remote/LAN addresses are rejected fail-closed.
pub fn parse_loopback_ip(host: &str) -> Result<IpAddr, Report> {
    let trimmed = host.trim();
    let parsed: IpAddr = trimmed
        .parse()
        .context("loopback host must be a strict IP literal")?;
    let canonical = match parsed {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    let allowed = match canonical {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(10, 7, 0, 1) || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    if !allowed {
        bail!("refusing non-loopback lockdown host: {trimmed}");
    }
    Ok(canonical)
}

async fn send_plist_frame(device: &mut Idevice, dict: &Dictionary, limit: Duration) -> Result<(), Report> {
    let mut frame = vec![0u8; 4];
    plist::to_writer_xml(&mut frame, dict).context("failed to encode plist frame")?;
    let len = u32::try_from(frame.len().saturating_sub(4))
        .context("plist frame exceeds u32 length")?;
    frame[..4].copy_from_slice(&len.to_be_bytes());
    timeout(limit, device.send_raw(&frame))
        .await
        .context("timed out sending plist frame")?
        .context("failed sending plist frame")?;
    Ok(())
}

async fn read_plist_frame_limit(
    device: &mut Idevice,
    limit: Duration,
    max_bytes: usize,
) -> Result<Dictionary, Report> {
    let hdr = timeout(limit, device.read_raw(4))
        .await
        .context("timed out reading plist frame header")?
        .context("failed reading plist frame header")?;
    let arr: [u8; 4] = hdr
        .as_slice()
        .try_into()
        .map_err(|_| report!("short plist frame header"))?;
    let size = u32::from_be_bytes(arr) as usize;
    if size == 0 || size > max_bytes {
        bail!("invalid lockdown plist frame size: {size}");
    }
    let body = timeout(limit, device.read_raw(size))
        .await
        .context("timed out reading plist frame body")?
        .context("failed reading plist frame body")?;
    let dict: Dictionary = plist::from_bytes(&body).context("failed to decode plist frame")?;
    Ok(dict)
}

async fn connect_tcp(ip: IpAddr, port: u16) -> Result<Idevice, Report> {
    if port == 0 {
        bail!("service port cannot be zero");
    }
    let addr = SocketAddr::new(ip, port);
    let tcp = timeout(IO_DEADLINE, TcpStream::connect(addr))
        .await
        .context("timed out connecting to loopback service")?
        .context("failed connecting to loopback service")?;
    let _ = tcp.set_nodelay(true);
    Ok(Idevice::new(Box::new(tcp), ParsedPairing::label()))
}

async fn upgrade_pinned_tls(device: Idevice, tls_cfg: &Arc<ClientConfig>) -> Result<Idevice, Report> {
    let stream = device
        .get_socket()
        .ok_or_else(|| report!("missing socket before TLS upgrade"))?;
    let server_name =
        ServerName::try_from("Device").context("invalid static TLS server name")?;
    let tls = timeout(
        IO_DEADLINE,
        TlsConnector::from(Arc::clone(tls_cfg)).connect(server_name, stream),
    )
    .await
    .context("TLS handshake with device timed out")?
    .context("pinned TLS handshake with device failed")?;
    Ok(Idevice::new(Box::new(tls), ParsedPairing::label()))
}

pub struct LoopbackLockdown {
    ip: IpAddr,
    port: u16,
    udid: String,
    session_id: Option<String>,
    tls_cfg: Arc<ClientConfig>,
    lockdown: Idevice,
    _heartbeat: Option<HeartbeatGuard>,
}

impl LoopbackLockdown {
    pub async fn connect_loopback(
        host: &str,
        port: u16,
        pairing: &ParsedPairing,
    ) -> Result<Self, Report> {
        let ip = parse_loopback_ip(host)?;
        let tls_cfg = pairing.build_pinned_tls_config()?;
        let mut dev = connect_tcp(ip, port).await?;

        let mut req = Dictionary::new();
        req.insert("Label".into(), Plist::String(ParsedPairing::label().into()));
        req.insert("Request".into(), Plist::String("StartSession".into()));
        req.insert("HostID".into(), Plist::String(pairing.host_id().into()));
        req.insert(
            "SystemBUID".into(),
            Plist::String(pairing.system_buid().into()),
        );
        send_plist_frame(&mut dev, &req, IO_DEADLINE).await?;
        let reply = read_plist_frame_limit(&mut dev, IO_DEADLINE, MAX_FRAME_BYTES).await?;
        if let Some(err) = reply.get("Error").and_then(Plist::as_string) {
            bail!("lockdownd StartSession rejected: {err}");
        }
        if reply.get("EnableSessionSSL").and_then(Plist::as_boolean) != Some(true) {
            bail!("lockdownd refused EnableSessionSSL over loopback");
        }
        let session_id = reply
            .get("SessionID")
            .and_then(Plist::as_string)
            .map(str::to_owned);
        let mut lockdown = upgrade_pinned_tls(dev, &tls_cfg).await?;

        // Fail closed unless lockdown proves the exact expected UDID after pinned TLS.
        let udid_val = Self::get_string_value(&mut lockdown, "UniqueDeviceID").await?;
        if udid_val != pairing.udid() {
            bail!("device UDID mismatch on loopback session");
        }

        Ok(Self {
            ip,
            port,
            udid: pairing.udid().to_owned(),
            session_id,
            tls_cfg,
            lockdown,
            _heartbeat: None,
        })
    }

    async fn get_string_value(lockdown: &mut Idevice, key: &str) -> Result<String, Report> {
        let mut req = Dictionary::new();
        req.insert("Label".into(), Plist::String(ParsedPairing::label().into()));
        req.insert("Request".into(), Plist::String("GetValue".into()));
        req.insert("Key".into(), Plist::String(key.into()));
        send_plist_frame(lockdown, &req, IO_DEADLINE).await?;
        let reply = read_plist_frame_limit(lockdown, IO_DEADLINE, MAX_FRAME_BYTES).await?;
        if let Some(err) = reply.get("Error").and_then(Plist::as_string) {
            bail!("lockdownd GetValue({key}) failed: {err}");
        }
        reply
            .get("Value")
            .and_then(Plist::as_string)
            .map(str::to_owned)
            .ok_or_else(|| report!("lockdownd GetValue({key}) omitted string Value"))
    }

    pub async fn probe_device_info(&mut self) -> Result<LoopbackProbeInfo, Report> {
        let verified_udid = Self::get_string_value(&mut self.lockdown, "UniqueDeviceID").await?;
        if verified_udid != self.udid {
            bail!("lockdown UDID changed mid-session");
        }
        let device_name = Self::get_string_value(&mut self.lockdown, "DeviceName")
            .await
            .unwrap_or_else(|_| "iPhone".to_owned());
        let product_version = Self::get_string_value(&mut self.lockdown, "ProductVersion")
            .await
            .unwrap_or_default();
        Ok(LoopbackProbeInfo {
            udid: self.udid.clone(),
            host: self.ip.to_string(),
            port: self.port,
            device_name,
            product_version,
            session_verified: true,
        })
    }

    async fn start_pinned_service_raw(&mut self, service_name: &str) -> Result<Idevice, Report> {
        let mut req = Dictionary::new();
        req.insert("Label".into(), Plist::String(ParsedPairing::label().into()));
        req.insert("Request".into(), Plist::String("StartService".into()));
        req.insert("Service".into(), Plist::String(service_name.into()));
        send_plist_frame(&mut self.lockdown, &req, IO_DEADLINE).await?;
        let reply =
            read_plist_frame_limit(&mut self.lockdown, IO_DEADLINE, MAX_FRAME_BYTES).await?;
        if let Some(err) = reply.get("Error").and_then(Plist::as_string) {
            bail!("StartService({service_name}) rejected: {err}");
        }
        let svc_port = reply
            .get("Port")
            .and_then(Plist::as_unsigned_integer)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .ok_or_else(|| report!("StartService({service_name}) returned invalid port"))?;
        if reply.get("EnableServiceSSL").and_then(Plist::as_boolean) != Some(true) {
            bail!("StartService({service_name}) refused TLS encryption");
        }
        let raw = connect_tcp(self.ip, svc_port).await?;
        upgrade_pinned_tls(raw, &self.tls_cfg).await
    }

    async fn ensure_heartbeat(&mut self) {
        if self._heartbeat.is_some() {
            return;
        }
        if let Ok(stream) = self.start_pinned_service_raw(HEARTBEAT_SERVICE).await
            && let Ok(guard) = HeartbeatGuard::start(stream).await
        {
            self._heartbeat = Some(guard);
        }
    }

    pub async fn start_pinned_service(&mut self, service_name: &str) -> Result<Idevice, Report> {
        if service_name != HEARTBEAT_SERVICE {
            self.ensure_heartbeat().await;
        }
        self.start_pinned_service_raw(service_name).await
    }

    pub async fn list_installed_user_apps(&mut self) -> Result<Vec<InstalledAppInfo>, Report> {
        let mut stream = self
            .start_pinned_service(&InstallationProxyClient::service_name())
            .await?;
        let mut opts = Dictionary::new();
        opts.insert("ApplicationType".into(), Plist::String("User".into()));
        opts.insert(
            "ReturnAttributes".into(),
            Plist::Array(vec![
                "CFBundleIdentifier".into(),
                "CFBundleDisplayName".into(),
                "CFBundleName".into(),
                "CFBundleExecutable".into(),
                "CFBundleShortVersionString".into(),
                "CFBundleVersion".into(),
                "SignerIdentity".into(),
            ]),
        );
        let mut req = Dictionary::new();
        req.insert("Command".into(), Plist::String("Lookup".into()));
        req.insert("ClientOptions".into(), Plist::Dictionary(opts));
        send_plist_frame(&mut stream, &req, IO_DEADLINE).await?;
        let reply = read_plist_frame_limit(&mut stream, IO_DEADLINE, MAX_APPS_LOOKUP_BYTES).await?;
        if proxy_has_error(&reply) {
            bail!("installation_proxy Lookup failed");
        }
        let map = reply
            .get("LookupResult")
            .and_then(Plist::as_dictionary)
            .ok_or_else(|| report!("installation_proxy Lookup missing LookupResult"))?;

        let mut out = Vec::with_capacity(map.len());
        for (fallback_id, val) in map {
            let Some(dict) = val.as_dictionary() else {
                continue;
            };
            let bundle_id = dict
                .get("CFBundleIdentifier")
                .and_then(Plist::as_string)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback_id.as_str())
                .to_owned();
            let name = ["CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"]
                .into_iter()
                .find_map(|k| {
                    dict.get(k)
                        .and_then(Plist::as_string)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or(bundle_id.as_str())
                .to_owned();
            let version = dict
                .get("CFBundleShortVersionString")
                .and_then(Plist::as_string)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let build = dict
                .get("CFBundleVersion")
                .and_then(Plist::as_string)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let signer_identity = dict
                .get("SignerIdentity")
                .and_then(Plist::as_string)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            out.push(InstalledAppInfo {
                bundle_id,
                name,
                version,
                build,
                signer_identity,
            });
        }
        out.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
        Ok(out)
    }

    pub async fn stage_and_install_app(&mut self, signed_app_dir: &Path) -> Result<(), Report> {
        reject_symlinks_along_path(signed_app_dir)?;
        let meta = std::fs::symlink_metadata(signed_app_dir)
            .context("signed app bundle path not found")?;
        if !meta.is_dir() {
            bail!("signed app bundle path is not a directory");
        }
        let dir_name = signed_app_dir
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| {
                !s.is_empty()
                    && !s.contains(['/', '\\', '\0'])
                    && *s != "."
                    && *s != ".."
                    && s.ends_with(".app")
            })
            .ok_or_else(|| report!("invalid signed .app bundle directory name"))?;
        let remote_root = format!(
            "PublicStaging/SignflowRefresh-{}-{dir_name}",
            uuid::Uuid::new_v4().simple()
        );

        let afc_stream = self
            .start_pinned_service(&AfcClient::service_name())
            .await?;
        let mut afc = AfcClient::new(afc_stream);
        let install_res = async {
            upload_bundle_dir(&mut afc, signed_app_dir, &remote_root).await?;

            let mut inst_stream = self
                .start_pinned_service(&InstallationProxyClient::service_name())
                .await?;
            let mut opts = Dictionary::new();
            opts.insert("PackageType".into(), Plist::String("Developer".into()));
            let mut req = Dictionary::new();
            req.insert("Command".into(), Plist::String("Install".into()));
            req.insert("PackagePath".into(), Plist::String(remote_root.clone()));
            req.insert("ClientOptions".into(), Plist::Dictionary(opts));
            send_plist_frame(&mut inst_stream, &req, IO_DEADLINE).await?;

            let deadline = Instant::now() + INSTALL_TOTAL_DEADLINE;
            for _ in 0..MAX_INSTALL_FRAMES {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    bail!("loopback install confirmation timed out");
                }
                let reply = read_plist_frame_limit(&mut inst_stream, rem, MAX_FRAME_BYTES).await?;
                if proxy_has_error(&reply) {
                    let err_name = reply
                        .get("Error")
                        .and_then(Plist::as_string)
                        .unwrap_or("InstallRejected");
                    bail!("device rejected installation: {err_name}");
                }
                if reply.get("Status").and_then(Plist::as_string) == Some("Complete") {
                    return Ok(());
                }
            }
            bail!("installation proxy exceeded status frame limit")
        }
        .await;
        let _ = timeout(IO_DEADLINE, afc.remove_all(&remote_root)).await;
        install_res
    }

    pub async fn close(mut self) {
        let mut req = Dictionary::new();
        req.insert("Label".into(), Plist::String(ParsedPairing::label().into()));
        req.insert("Request".into(), Plist::String("StopSession".into()));
        if let Some(sid) = &self.session_id {
            req.insert("SessionID".into(), Plist::String(sid.clone()));
        }
        let _ = send_plist_frame(&mut self.lockdown, &req, Duration::from_secs(2)).await;
        drop(self._heartbeat.take());
    }
}

fn proxy_has_error(reply: &Dictionary) -> bool {
    reply.contains_key("Error")
        || reply.contains_key("ErrorDescription")
        || reply.get("ErrorCode").is_some_and(|code| {
            code.as_unsigned_integer() != Some(0) && code.as_string() != Some("0")
        })
}

async fn afc_mkdir_idempotent(afc: &mut AfcClient, remote: &str) -> Result<(), Report> {
    match timeout(IO_DEADLINE, afc.mk_dir(remote)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(IdeviceError::Afc(AfcError::ObjectExists))) => Ok(()),
        Ok(Err(err)) => Err(err).context("AFC mkdir failed")?,
        Err(_) => bail!("AFC mkdir timed out"),
    }
}

async fn upload_bundle_dir(
    afc: &mut AfcClient,
    local_root: &Path,
    remote_root: &str,
) -> Result<(), Report> {
    afc_mkdir_idempotent(afc, "PublicStaging").await?;
    let _ = timeout(IO_DEADLINE, afc.remove_all(remote_root)).await;
    afc_mkdir_idempotent(afc, remote_root).await?;

    let mut stack: Vec<(PathBuf, String, usize)> = vec![(local_root.to_owned(), remote_root.to_owned(), 0)];
    let mut visited = 0usize;
    let mut created_dirs: HashSet<String> = HashSet::new();
    let mut buf = vec![0u8; AFC_UPLOAD_CHUNK_BYTES];

    while let Some((dir_path, remote_dir, depth)) = stack.pop() {
        if depth > MAX_BUNDLE_DEPTH {
            bail!("signed app bundle exceeds maximum nesting depth");
        }
        let mut entries = std::fs::read_dir(&dir_path).context("failed to read bundle dir")?;
        for entry_res in &mut entries {
            visited += 1;
            if visited > MAX_BUNDLE_FILES {
                bail!("signed app bundle exceeds file limit");
            }
            let entry = entry_res.context("failed to read bundle entry")?;
            let meta = std::fs::symlink_metadata(entry.path())
                .context("failed to stat bundle entry")?;
            if meta.file_type().is_symlink() {
                bail!("refusing symlink inside signed bundle");
            }
            let name_os = entry.file_name();
            let name = name_os
                .to_str()
                .filter(|s| !s.is_empty() && !s.contains(['/', '\\', '\0']) && *s != "." && *s != "..")
                .ok_or_else(|| report!("unsafe filename inside signed bundle"))?;
            let remote_child = format!("{remote_dir}/{name}");
            if meta.is_dir() {
                if created_dirs.insert(remote_child.clone()) {
                    afc_mkdir_idempotent(afc, &remote_child).await?;
                }
                stack.push((entry.path(), remote_child, depth + 1));
            } else if meta.is_file() {
                let mut file = File::open(entry.path())
                    .await
                    .context("failed to open signed bundle file")?;
                let mut fd = timeout(IO_DEADLINE, afc.open(&remote_child, AfcFopenMode::WrOnly))
                    .await
                    .context("AFC open timed out")?
                    .context("AFC open failed")?;
                let write_res: Result<(), Report> = async {
                    loop {
                        let n = file.read(&mut buf).await.context("bundle file read failed")?;
                        if n == 0 {
                            break;
                        }
                        timeout(IO_DEADLINE, fd.write_entire(&buf[..n]))
                            .await
                            .context("AFC write timed out")?
                            .context("AFC write failed")?;
                    }
                    Ok(())
                }
                .await;
                let close_res = timeout(IO_DEADLINE, fd.close()).await;
                write_res?;
                close_res
                    .context("AFC close timed out")?
                    .context("AFC close failed")?;
            }
        }
    }
    Ok(())
}
