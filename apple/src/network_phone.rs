#[path = "afc_upload.rs"]
mod afc_upload;
#[path = "device_manager.rs"]
mod device_manager;
#[path = "transfer_ipa.rs"]
mod transfer_ipa;
use idevice::{
    Idevice, IdeviceError, IdeviceService,
    afc::AfcClient,
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    pairing_file::PairingFile,
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection, UsbmuxdDevice},
};
use plist::{Dictionary, Value as Plist};
use rootcause::{option_ext::OptionExt, prelude::*};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs,
    io::AsyncReadExt,
    sync::OnceCell,
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;

const LABEL: &str = "Signflow";
const IO_DEADLINE: Duration = Duration::from_secs(8);
const INSTALL_TOTAL_DEADLINE: Duration = Duration::from_secs(600);
const INSTALL_MAX_FRAMES: usize = 2048;
pub(crate) const HEARTBEAT_SERVICE: &str = "com.apple.mobile.heartbeat";
const HEARTBEAT_INIT_TIMEOUT: Duration = Duration::from_secs(4);
const HEARTBEAT_DEFAULT_WAIT: Duration = Duration::from_secs(45);

pub(crate) struct HeartbeatGuard {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HeartbeatGuard {
    pub(crate) async fn start(mut stream: Idevice) -> Result<Self, Report> {
        let first = read_frame(&mut stream, HEARTBEAT_INIT_TIMEOUT).await?;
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
        send_frame(&mut stream, &polo, IO_DEADLINE).await?;
        let task = tokio::spawn(async move {
            loop {
                let Ok(msg) = read_frame(&mut stream, wait_limit).await else {
                    break;
                };
                if let Some(secs) = msg.get("Interval").and_then(Plist::as_unsigned_integer) {
                    wait_limit = Duration::from_secs(secs.clamp(5, 60).saturating_mul(3));
                }
                match msg.get("Command").and_then(Plist::as_string) {
                    Some("Marco") => {
                        let mut reply = Dictionary::new();
                        reply.insert("Command".into(), "Polo".into());
                        if send_frame(&mut stream, &reply, IO_DEADLINE).await.is_err() {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DeviceError {
    BridgeUnavailable,
    Stalled,
    WiFiUntrusted,
    UsbUntrusted,
    NotEncrypted,
    Unconfirmed,
    RouteDisconnected(&'static str),
    MultipleDevices,
}

impl DeviceError {
    fn reason_code(&self) -> &'static str {
        match self {
            Self::BridgeUnavailable => "bridge",
            Self::Stalled => "stalled",
            Self::WiFiUntrusted => "untrusted",
            Self::UsbUntrusted => "usb_untrusted",
            Self::NotEncrypted => "not_encrypted",
            Self::Unconfirmed => "unconfirmed",
            Self::RouteDisconnected(_) => "disconnected",
            Self::MultipleDevices => "multiple",
        }
    }
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BridgeUnavailable => f.write_str("Apple bridge unavailable"),
            Self::Stalled => f.write_str("transfer stalled"),
            Self::WiFiUntrusted => f.write_str("Wi-Fi trust required"),
            Self::UsbUntrusted => f.write_str("USB trust required"),
            Self::NotEncrypted => f.write_str("Wi-Fi service not encrypted"),
            Self::Unconfirmed => f.write_str("device inventory unconfirmed"),
            Self::RouteDisconnected(msg) => f.write_str(msg),
            Self::MultipleDevices => f.write_str("ambiguous device route"),
        }
    }
}

// Network services use the device leaf from Apple's existing local pairing record.
// Unlike the general idevice convenience path, both the leaf and its handshake proof
// are verified. No advertising address, caller host, Pair, tunnel, or fallback route.
#[derive(Debug)]
struct PairedLeaf {
    cert: CertificateDer<'static>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PairedLeaf {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if leaf.as_ref() != self.cert.as_ref() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls12_signature(message, cert, signature, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls13_signature(message, cert, signature, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

// Use the same Apple-compatible ring cipher/signature provider as the existing helper.
#[allow(deprecated)]
fn apple_crypto() -> crypto::CryptoProvider {
    crypto::ring::default_provider()
}

fn build_pinned_tls_config(pair: &PairingFile) -> Result<Arc<ClientConfig>, Report> {
    let algs = apple_crypto().signature_verification_algorithms;
    let verifier = PairedLeaf {
        cert: pair.device_certificate.clone(),
        algs,
    };
    let config = ClientConfig::builder_with_provider(Arc::new(apple_crypto()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(
            vec![pair.host_certificate.clone()],
            PrivateKeyDer::from_pem_slice(&pair.host_private_key)?,
        )?;
    Ok(Arc::new(config))
}

async fn pinned_tls_with_config(
    device: Idevice,
    config: &Arc<ClientConfig>,
) -> Result<Idevice, Report> {
    let stream = device.get_socket().ok_or_report()?;
    let tls = timeout(
        IO_DEADLINE,
        TlsConnector::from(Arc::clone(config)).connect(ServerName::try_from("Device")?, stream),
    )
    .await??;
    Ok(Idevice::new(Box::new(tls), LABEL))
}

#[allow(dead_code)]
async fn pinned_tls(device: Idevice, pair: &PairingFile) -> Result<Idevice, Report> {
    let config = build_pinned_tls_config(pair)?;
    pinned_tls_with_config(device, &config).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Usb,
    Network,
}

impl Route {
    pub fn parse(token: Option<&str>) -> Result<Self, Report> {
        match token {
            Some("USB") => Ok(Self::Usb),
            Some("Network") => Ok(Self::Network),
            _ => bail!("invalid device transport"),
        }
    }

    fn of(device: &UsbmuxdDevice) -> Option<Self> {
        match device.connection_type {
            Connection::Usb => Some(Self::Usb),
            Connection::Network(_) => Some(Self::Network),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Usb => "USB",
            Self::Network => "Network",
        }
    }
}

fn valid_udid(udid: &str) -> bool {
    !udid.is_empty()
        && udid.len() <= 64
        && udid.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn select<'a>(
    devices: &'a [UsbmuxdDevice],
    udid: &str,
    route: Route,
) -> Result<&'a UsbmuxdDevice, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    // Never use a network alias when this same phone is currently available over USB.
    if route == Route::Network
        && devices
            .iter()
            .any(|d| d.udid == udid && Route::of(d) == Some(Route::Usb))
    {
        bail!(DeviceError::RouteDisconnected("selected Wi-Fi route changed"));
    }
    let mut matched = devices
        .iter()
        .filter(|d| d.udid == udid && Route::of(d) == Some(route));
    let dev = matched
        .next()
        .ok_or_report()
        .context(DeviceError::RouteDisconnected("selected device disconnected"))?;
    if matched.next().is_some() {
        bail!(DeviceError::MultipleDevices);
    }
    Ok(dev)
}

async fn connect_mux_nodelay(
    addr: &UsbmuxdAddr,
    tag: u32,
) -> Result<UsbmuxdConnection, idevice::IdeviceError> {
    let socket: Box<dyn idevice::ReadWrite> = match addr {
        #[cfg(unix)]
        UsbmuxdAddr::UnixSocket(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
        UsbmuxdAddr::TcpSocket(sock_addr) => {
            let stream = tokio::net::TcpStream::connect(sock_addr).await?;
            let _ = stream.set_nodelay(true);
            Box::new(stream)
        }
    };
    Ok(UsbmuxdConnection::new(socket, tag))
}

async fn read_pair_record_nodelay(
    addr: &UsbmuxdAddr,
    tag: u32,
    udid: &str,
) -> Result<PairingFile, idevice::IdeviceError> {
    let mut mux = connect_mux_nodelay(addr, tag).await?;
    mux.get_pair_record(udid).await
}

async fn connect_device_nodelay(
    addr: &UsbmuxdAddr,
    tag: u32,
    device_id: u32,
    port: u16,
) -> Result<Idevice, idevice::IdeviceError> {
    let mux = connect_mux_nodelay(addr, tag).await?;
    mux.connect_to_device(device_id, port, LABEL).await
}

async fn devices(addr: &UsbmuxdAddr) -> Result<Vec<UsbmuxdDevice>, Report> {
    let mut mux = timeout(IO_DEADLINE, connect_mux_nodelay(addr, 0))
        .await
        .context(DeviceError::BridgeUnavailable)?
        .context(DeviceError::BridgeUnavailable)?;
    let devices = timeout(IO_DEADLINE, mux.get_devices())
        .await
        .context(DeviceError::BridgeUnavailable)?
        .context(DeviceError::BridgeUnavailable)?;
    Ok(devices)
}

const MAX_LOCKDOWN_VALUE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) async fn lock_get_value(
    client: &mut LockdownClient,
    key: Option<&str>,
    domain: Option<&str>,
    deadline: Duration,
) -> Result<Plist, Report> {
    let mut req = Dictionary::new();
    req.insert("Label".into(), Plist::String(LABEL.into()));
    req.insert("Request".into(), Plist::String("GetValue".into()));
    if let Some(k) = key {
        req.insert("Key".into(), Plist::String(k.into()));
    }
    if let Some(d) = domain {
        req.insert("Domain".into(), Plist::String(d.into()));
    }
    send_frame(&mut client.idevice, &req, deadline).await?;
    let reply = read_frame_with_limit(&mut client.idevice, deadline, MAX_LOCKDOWN_VALUE_BYTES).await?;
    if let Some(err) = reply.get("Error").and_then(Plist::as_string) {
        if err.eq_ignore_ascii_case("PasswordProtected") {
            bail!(IdeviceError::UnexpectedResponse("PasswordProtected".into()));
        }
        bail!("lockdown GetValue failed: {err}");
    }
    reply
        .get("Value")
        .cloned()
        .ok_or_else(|| report!("lockdown GetValue missing Value"))
}

pub(crate) async fn lock_set_value(
    client: &mut LockdownClient,
    key: &str,
    value: Plist,
    domain: Option<&str>,
    deadline: Duration,
) -> Result<(), Report> {
    let mut req = Dictionary::new();
    req.insert("Label".into(), Plist::String(LABEL.into()));
    req.insert("Request".into(), Plist::String("SetValue".into()));
    req.insert("Key".into(), Plist::String(key.into()));
    req.insert("Value".into(), value);
    if let Some(d) = domain {
        req.insert("Domain".into(), Plist::String(d.into()));
    }
    send_frame(&mut client.idevice, &req, deadline).await?;
    let reply = read_frame(&mut client.idevice, deadline).await?;
    if let Some(err) = reply.get("Error").and_then(Plist::as_string) {
        if err.eq_ignore_ascii_case("PasswordProtected") {
            bail!(IdeviceError::UnexpectedResponse("PasswordProtected".into()));
        }
        bail!("lockdown SetValue failed: {err}");
    }
    Ok(())
}

pub(crate) async fn lock_start_service(
    client: &mut LockdownClient,
    service: &str,
    deadline: Duration,
) -> Result<(u16, bool), Report> {
    let mut req = Dictionary::new();
    req.insert("Label".into(), Plist::String(LABEL.into()));
    req.insert("Request".into(), Plist::String("StartService".into()));
    req.insert("Service".into(), Plist::String(service.into()));
    send_frame(&mut client.idevice, &req, deadline).await?;
    let reply = read_frame(&mut client.idevice, deadline).await?;
    if let Some(err) = reply.get("Error").and_then(Plist::as_string) {
        if err.eq_ignore_ascii_case("PasswordProtected") {
            bail!(IdeviceError::UnexpectedResponse("PasswordProtected".into()));
        }
        bail!("lockdown StartService failed: {err}");
    }
    let port = reply
        .get("Port")
        .and_then(Plist::as_unsigned_integer)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| report!("lockdown StartService missing Port"))?;
    let ssl = reply
        .get("EnableServiceSSL")
        .and_then(Plist::as_boolean)
        .unwrap_or(false);
    Ok((port, ssl))
}

pub(crate) async fn lock_unpair(
    client: &mut LockdownClient,
    host_id: &str,
    deadline: Duration,
) -> Result<(), Report> {
    let mut pair_rec = Dictionary::new();
    pair_rec.insert("HostID".into(), Plist::String(host_id.into()));
    let mut req = Dictionary::new();
    req.insert("Label".into(), Plist::String(LABEL.into()));
    req.insert("Request".into(), Plist::String("Unpair".into()));
    req.insert("PairRecord".into(), Plist::Dictionary(pair_rec));
    send_frame(&mut client.idevice, &req, deadline).await?;
    let _ = read_frame(&mut client.idevice, deadline).await?;
    Ok(())
}

async fn lock_value(client: &mut LockdownClient, key: &str) -> Result<String, Report> {
    let value = lock_get_value(client, Some(key), None, IO_DEADLINE).await?;
    Ok(value.as_string().ok_or_report()?.to_owned())
}

async fn send_frame(
    device: &mut Idevice,
    value: &Dictionary,
    limit: Duration,
) -> Result<(), Report> {
    let mut frame = vec![0u8; 4];
    plist::to_writer_xml(&mut frame, value)?;
    let len = u32::try_from(frame.len() - 4)?;
    frame[..4].copy_from_slice(&len.to_be_bytes());
    timeout(limit, device.send_raw(&frame)).await??;
    Ok(())
}

async fn read_frame_with_limit(
    device: &mut Idevice,
    limit: Duration,
    max_bytes: usize,
) -> Result<Dictionary, Report> {
    let header = timeout(limit, device.read_raw(4)).await??;
    let size = u32::from_be_bytes(header.as_slice().try_into()?) as usize;
    if size == 0 || size > max_bytes {
        bail!("invalid device frame");
    }
    Ok(plist::from_bytes(
        &timeout(limit, device.read_raw(size)).await??,
    )?)
}

async fn read_frame(device: &mut Idevice, limit: Duration) -> Result<Dictionary, Report> {
    read_frame_with_limit(device, limit, 1_048_576).await
}

fn proxy_error(reply: &Dictionary) -> bool {
    reply.contains_key("Error")
        || reply.contains_key("ErrorDescription")
        || reply.get("ErrorCode").is_some_and(|code| {
            code.as_unsigned_integer() != Some(0) && code.as_string() != Some("0")
        })
}

#[derive(Debug)]
struct Rejected {
    reason: &'static str,
    code: Option<String>,
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}

fn rejection(error: &Report) -> Option<&'static str> {
    error
        .iter_reports()
        .find_map(|node| node.downcast_current_context::<Rejected>().map(|r| r.reason))
}

pub fn rejection_code(error: &Report) -> Option<&str> {
    error.iter_reports().find_map(|node| {
        node.downcast_current_context::<Rejected>()
            .and_then(|r| r.code.as_deref())
    })
}

fn find_e8_hex_token(text: &str) -> Option<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .find(|s| {
            s.len() == 10
                && s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("0xe8"))
                && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(str::to_ascii_lowercase)
}

fn extract_device_code(reply: &Dictionary) -> Option<String> {
    if let Some(code_val) = reply.get("ErrorCode") {
        if let Some(bits) = code_val
            .as_unsigned_integer()
            .and_then(|u| u32::try_from(u).ok())
            .or_else(|| {
                code_val.as_signed_integer().and_then(|s| {
                    u32::try_from(s)
                        .ok()
                        .or_else(|| i32::try_from(s).ok().map(|v| v as u32))
                })
            })
            && (bits & 0xff00_0000) == 0xe800_0000
        {
            return Some(format!("0x{bits:08x}"));
        }
        if let Some(s) = code_val.as_string()
            && let Some(tok) = find_e8_hex_token(s)
        {
            return Some(tok);
        }
    }
    for key in ["ErrorDescription", "ErrorDetail", "Error"] {
        if let Some(s) = reply.get(key).and_then(Plist::as_string)
            && let Some(tok) = find_e8_hex_token(s)
        {
            return Some(tok);
        }
    }
    None
}

fn install_complete(reply: &Dictionary) -> Result<bool, Report> {
    if proxy_error(reply) {
        let reason = match reply.get("Error").and_then(Plist::as_string) {
            Some("ApplicationVerificationFailed" | "PackageInspectionFailed") => {
                "verification_failed"
            }
            Some(
                "MismatchedApplicationIdentifierEntitlement"
                | "UpgradeApplicationIdentifierMismatch",
            ) => "identity_mismatch",
            Some("DeviceOSVersionTooLow") => "ios_version",
            Some("DeviceStorageFull" | "NoSpaceLeftOnDevice") => "storage_full",
            _ => "rejected",
        };
        let code = extract_device_code(reply);
        bail!(Rejected { reason, code });
    }
    Ok(reply.get("Status").and_then(Plist::as_string) == Some("Complete"))
}

#[derive(Debug)]
struct InstallPossiblyDispatched;

impl std::fmt::Display for InstallPossiblyDispatched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("install outcome unknown")
    }
}

pub fn install_state(error: &Report) -> &'static str {
    if rejection(error).is_some() {
        return "rejected";
    }
    if error.iter_reports().any(|node| {
        node.downcast_current_context::<InstallPossiblyDispatched>()
            .is_some()
    }) {
        "possibly_dispatched"
    } else {
        "not_dispatched"
    }
}

fn after_install_dispatch<T>(result: Result<T, Report>) -> Result<T, Report> {
    Ok(result.context(InstallPossiblyDispatched)?)
}

async fn install_package(
    proxy: &mut InstallationProxyClient,
    remote: &str,
    bundle: bool,
    upgrade: bool,
) -> Result<(), Report> {
    let mut options = Dictionary::new();
    if bundle {
        options.insert("PackageType".into(), "Developer".into());
    }
    let mut request = Dictionary::new();
    request.insert(
        "Command".into(),
        if upgrade { "Upgrade" } else { "Install" }.into(),
    );
    request.insert("PackagePath".into(), remote.into());
    request.insert("ClientOptions".into(), Plist::Dictionary(options));
    // A write failure can follow a partial or even complete Install frame.
    after_install_dispatch(
        async {
            send_frame(&mut proxy.idevice, &request, IO_DEADLINE).await?;
            let status_deadline = Duration::from_secs(120);
            let total_deadline = Instant::now() + INSTALL_TOTAL_DEADLINE;
            let mut frames = 0usize;
            loop {
                frames += 1;
                if frames > INSTALL_MAX_FRAMES {
                    bail!("install status frame limit exceeded");
                }
                let remaining = total_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    bail!("install total deadline exceeded");
                }
                let frame_limit = status_deadline.min(remaining);
                if install_complete(&read_frame(&mut proxy.idevice, frame_limit).await?)? {
                    return Ok(());
                }
            }
        }
        .await,
    )
}

async fn start_lockdown_session_frame(
    raw: &mut Idevice,
    pair: &PairingFile,
) -> Result<Option<String>, Report> {
    let mut request = Dictionary::new();
    for (key, value) in [
        ("Request", "StartSession"),
        ("Label", LABEL),
        ("HostID", pair.host_id.as_str()),
        ("SystemBUID", pair.system_buid.as_str()),
    ] {
        request.insert(key.into(), Plist::String(value.to_owned()));
    }
    send_frame(raw, &request, IO_DEADLINE).await?;
    let response = read_frame(raw, IO_DEADLINE).await?;
    if let Some(err_msg) = response.get("Error").and_then(Plist::as_string) {
        if matches!(err_msg, "PasswordProtected" | "DeviceLocked") {
            bail!(device_manager::DeviceActionError::PasswordProtected);
        }
        bail!("trusted session unavailable");
    }
    if response.get("EnableSessionSSL").and_then(Plist::as_boolean) != Some(true) {
        bail!("trusted session unavailable");
    }
    Ok(response
        .get("SessionID")
        .and_then(Plist::as_string)
        .map(str::to_owned))
}

async fn begin_pinned_session_with_config(
    mut raw: Idevice,
    pair: &PairingFile,
    config: &Arc<ClientConfig>,
) -> Result<LockdownClient, Report> {
    let session_id = start_lockdown_session_frame(&mut raw, pair).await?;
    let mut session = LockdownClient::new(pinned_tls_with_config(raw, config).await?);
    session.session_id = session_id;
    Ok(session)
}

#[allow(dead_code)]
async fn begin_pinned_session(
    raw: Idevice,
    pair: &PairingFile,
) -> Result<LockdownClient, Report> {
    let config = build_pinned_tls_config(pair)?;
    begin_pinned_session_with_config(raw, pair, &config).await
}

#[cfg(windows)]
#[path = "bonjour.rs"]
mod bonjour;

enum Link {
    Mux {
        chosen: UsbmuxdDevice,
    },
    #[cfg(windows)]
    Direct(Box<bonjour::Target>),
}

struct TrustBundle {
    pair: PairingFile,
    tls: Option<Arc<ClientConfig>>,
}

pub struct Endpoint {
    addr: UsbmuxdAddr,
    route: Route,
    link: Link,
    trust_cache: OnceCell<TrustBundle>,
    phone_cache: OnceCell<Value>,
}

impl Endpoint {
    pub async fn open(udid: &str, route: Route, expected_id: Option<u32>) -> Result<Self, Report> {
        let addr = usbmux_addr();
        #[cfg(windows)]
        if route == Route::Network
            && expected_id.is_none()
            && devices(&addr).await?.is_empty()
        {
            let target = bonjour::discover_target(Some(udid))
                .await
                .context(DeviceError::RouteDisconnected("selected device disconnected"))?;
            if target.id != udid {
                bail!(DeviceError::RouteDisconnected(
                    "selected device identity changed"
                ));
            }
            let tls = Some(
                build_pinned_tls_config(&target.pair).context(DeviceError::WiFiUntrusted)?,
            );
            let trust_cache = OnceCell::from(TrustBundle {
                pair: target.pair.clone(),
                tls,
            });
            return Ok(Self {
                addr,
                route,
                link: Link::Direct(Box::new(target)),
                trust_cache,
                phone_cache: OnceCell::new(),
            });
        }
        Self::open_at(addr, udid, route, expected_id).await
    }

    async fn open_at(
        addr: UsbmuxdAddr,
        udid: &str,
        route: Route,
        expected_id: Option<u32>,
    ) -> Result<Self, Report> {
        let chosen = select(&devices(&addr).await?, udid, route)?.clone();
        if expected_id.is_some_and(|id| id != chosen.device_id) {
            bail!(DeviceError::RouteDisconnected(
                "selected device route changed"
            ));
        }
        let trust_cache = if route == Route::Network {
            let pair = timeout(
                IO_DEADLINE,
                read_pair_record_nodelay(&addr, chosen.device_id, &chosen.udid),
            )
            .await
            .context(DeviceError::WiFiUntrusted)?
            .context(DeviceError::WiFiUntrusted)?;
            if pair.udid.as_deref().is_some_and(|id| id != udid) {
                bail!(DeviceError::WiFiUntrusted);
            }
            let tls = Some(build_pinned_tls_config(&pair).context(DeviceError::WiFiUntrusted)?);
            OnceCell::from(TrustBundle { pair, tls })
        } else {
            OnceCell::new()
        };
        Ok(Self {
            addr,
            route,
            link: Link::Mux { chosen },
            trust_cache,
            phone_cache: OnceCell::new(),
        })
    }

    fn id(&self) -> &str {
        match &self.link {
            Link::Mux { chosen } => &chosen.udid,
            #[cfg(windows)]
            Link::Direct(t) => &t.id,
        }
    }

    fn trust_error(&self) -> DeviceError {
        match self.route {
            Route::Network => DeviceError::WiFiUntrusted,
            Route::Usb => DeviceError::UsbUntrusted,
        }
    }

    async fn ensure_trust(&self) -> Result<&TrustBundle, Report> {
        self.trust_cache
            .get_or_try_init(|| async {
                let err_kind = self.trust_error();
                let pair = match &self.link {
                    Link::Mux { chosen } => timeout(
                        IO_DEADLINE,
                        read_pair_record_nodelay(&self.addr, chosen.device_id, &chosen.udid),
                    )
                    .await
                    .context(err_kind.clone())?
                    .context(err_kind.clone())?,
                    #[cfg(windows)]
                    Link::Direct(t) => t.pair.clone(),
                };
                if pair.udid.as_deref().is_some_and(|id| id != self.id()) {
                    bail!(err_kind);
                }
                let tls = Some(
                    build_pinned_tls_config(&pair).context(err_kind.clone())?,
                );
                Ok(TrustBundle { pair, tls })
            })
            .await
    }

    fn with_route(&self, mut value: Value) -> Value {
        if let Link::Mux { chosen } = &self.link {
            value["MuxDeviceID"] = json!(chosen.device_id);
        }
        value
    }

    async fn assert_route(&self) -> Result<(), Report> {
        let list = devices(&self.addr).await?;
        match &self.link {
            Link::Mux { chosen } => {
                let current = select(&list, &chosen.udid, self.route)?;
                if current.device_id != chosen.device_id
                    || current.connection_type != chosen.connection_type
                {
                    bail!(DeviceError::RouteDisconnected(
                        "selected device route changed"
                    ));
                }
            }
            #[cfg(windows)]
            Link::Direct(target) => {
                if list.iter().any(|d| d.udid == target.id) {
                    bail!(DeviceError::RouteDisconnected(
                        "selected device route changed"
                    ));
                }
            }
        }
        Ok(())
    }

    async fn connect_port(&self, port: u16) -> Result<Idevice, Report> {
        match &self.link {
            Link::Mux { chosen } => Ok(timeout(
                IO_DEADLINE,
                connect_device_nodelay(&self.addr, chosen.device_id, chosen.device_id, port),
            )
            .await??),
            #[cfg(windows)]
            Link::Direct(t) => timeout(IO_DEADLINE, t.connect(port)).await?,
        }
    }

    async fn lockdown(&self) -> Result<LockdownClient, Report> {
        let trust = self.ensure_trust().await?;
        let raw = self.connect_port(LockdownClient::LOCKDOWND_PORT).await?;
        let trust_err = self.trust_error();

        let tls_cfg = trust
            .tls
            .as_ref()
            .ok_or_else(|| report!(trust_err.clone()))?;
        let mut client = begin_pinned_session_with_config(raw, &trust.pair, tls_cfg)
            .await
            .context(trust_err.clone())?;

        let observed = lock_value(&mut client, "UniqueDeviceID")
            .await
            .context(trust_err)?;
        if observed != self.id() {
            bail!(DeviceError::RouteDisconnected(
                "selected device identity changed"
            ));
        }
        Ok(client)
    }

    async fn populate_phone_from_lockdown(&self, session: &mut LockdownClient) -> Result<Value, Report> {
        if let Some(cached) = self.phone_cache.get() {
            return Ok(cached.clone());
        }
        let product = lock_value(session, "ProductType").await?;
        if !product.starts_with("iPhone") {
            let _ = self.phone_cache.set(Value::Null);
            return Ok(Value::Null);
        }
        let version = lock_value(session, "ProductVersion").await?;
        if version.is_empty() {
            bail!("missing device version");
        }
        let device_name = lock_value(session, "DeviceName")
            .await
            .unwrap_or_else(|_| "iPhone".into());
        let info = self.with_route(json!({
            "Udid": self.id(), "ProductType": product, "ProductVersion": version,
            "ProductName": device_name, "ConnectionType": self.route.label(),
        }));
        let _ = self.phone_cache.set(info.clone());
        Ok(info)
    }

    pub async fn phone(&self) -> Result<Value, Report> {
        if let Some(cached) = self.phone_cache.get() {
            return Ok(cached.clone());
        }
        self.assert_route().await?;
        let mut session = self.lockdown().await?;
        self.populate_phone_from_lockdown(&mut session).await
    }

    async fn open_service_on_lockdown(
        &self,
        lockdown: &mut LockdownClient,
        name: &str,
    ) -> Result<Idevice, Report> {
        let (port, ssl) = lock_start_service(lockdown, name, IO_DEADLINE).await?;
        if port == 0 {
            bail!("device service unavailable");
        }
        if self.route == Route::Network && !ssl {
            bail!(DeviceError::NotEncrypted);
        }
        let raw = self.connect_port(port).await?;
        if !ssl {
            return Ok(raw);
        }
        let trust = self.ensure_trust().await?;
        let tls_cfg = trust
            .tls
            .as_ref()
            .ok_or_else(|| report!(self.trust_error()))?;
        Ok(pinned_tls_with_config(raw, tls_cfg)
            .await
            .context(self.trust_error())?)
    }

    async fn start_wifi_heartbeat(&self, lockdown: &mut LockdownClient) -> Option<HeartbeatGuard> {
        if self.route != Route::Network {
            return None;
        }
        let stream = self
            .open_service_on_lockdown(lockdown, HEARTBEAT_SERVICE)
            .await
            .ok()?;
        HeartbeatGuard::start(stream).await.ok()
    }

    async fn inventory(&self) -> Result<InstallationProxyClient, Report> {
        let mut lockdown = self.lockdown().await?;
        let stream = self
            .open_service_on_lockdown(&mut lockdown, &InstallationProxyClient::service_name())
            .await?;
        Ok(InstallationProxyClient::new(stream))
    }

    pub fn confirmed(&self) -> Value {
        self.with_route(json!({"event":"installed","Udid":self.id(),
               "ConnectionType":self.route.label(),"confirmed":true}))
    }

    async fn lookup_on_proxy(
        proxy: &mut InstallationProxyClient,
        identity: &Identity<'_>,
    ) -> Result<Option<Plist>, Report> {
        let mut options = Dictionary::new();
        options.insert("ApplicationType".into(), "User".into());
        options.insert(
            "BundleIDs".into(),
            Plist::Array(vec![identity.bundle_id.into()]),
        );
        options.insert(
            "ReturnAttributes".into(),
            Plist::Array(vec![
                "CFBundleIdentifier".into(),
                "CFBundleShortVersionString".into(),
                "CFBundleVersion".into(),
            ]),
        );
        let mut request = Dictionary::new();
        request.insert("Command".into(), "Lookup".into());
        request.insert("ClientOptions".into(), Plist::Dictionary(options));
        send_frame(&mut proxy.idevice, &request, IO_DEADLINE).await?;
        let reply = read_frame(&mut proxy.idevice, IO_DEADLINE).await?;

        if proxy_error(&reply) {
            bail!(DeviceError::Unconfirmed);
        }
        let apps = reply
            .get("LookupResult")
            .and_then(Plist::as_dictionary)
            .context(DeviceError::Unconfirmed)?;
        let entry = apps.get(identity.bundle_id);
        if let Some(value) = entry
            && value
                .as_dictionary()
                .and_then(|d| d.get("CFBundleIdentifier"))
                .and_then(Plist::as_string)
                != Some(identity.bundle_id)
        {
            bail!(DeviceError::Unconfirmed);
        }
        Ok(entry.cloned())
    }

    pub async fn confirm(&self, identity: &Identity<'_>) -> Result<(), Report> {
        self.assert_route().await.context(DeviceError::Unconfirmed)?;
        let mut lockdown = self.lockdown().await.context(DeviceError::Unconfirmed)?;
        let _heartbeat = self.start_wifi_heartbeat(&mut lockdown).await;
        let stream = self
            .open_service_on_lockdown(&mut lockdown, &InstallationProxyClient::service_name())
            .await
            .context(DeviceError::Unconfirmed)?;
        drop(lockdown);
        let mut proxy = InstallationProxyClient::new(stream);
        let entry = Self::lookup_on_proxy(&mut proxy, identity)
            .await
            .context(DeviceError::Unconfirmed)?;
        if !entry.as_ref().is_some_and(|app| identity.matches(app)) {
            bail!(DeviceError::Unconfirmed);
        }
        self.assert_route().await.context(DeviceError::Unconfirmed)?;
        Ok(())
    }

    pub async fn install(
        &self,
        path: &Path,
        identity: &Identity<'_>,
        bundle: bool,
    ) -> Result<(), Report> {
        self.assert_route().await?;
        if !bundle && !fs::metadata(path).await.is_ok_and(|m| m.is_file()) {
            bail!("device install request invalid");
        }
        let archive = if bundle {
            crate::emit(json!({"event":"progress","stage":"pack"}));
            let source = path.to_owned();
            let store_only = self.route == Route::Usb;
            Some(
                tokio::task::spawn_blocking(move || {
                    transfer_ipa::pack_with_options(&source, store_only)
                })
                .await??,
            )
        } else {
            None
        };
        let upload_path = archive.as_ref().map_or(path, |temp| temp.path());
        let total = if let Some(temp) = archive.as_ref() {
            temp.as_file().metadata()?.len()
        } else {
            fs::metadata(upload_path).await?.len()
        };

        let mut lockdown = self.lockdown().await?;
        let phone = self.populate_phone_from_lockdown(&mut lockdown).await?;
        if phone.is_null() {
            bail!("device install request invalid");
        }
        if bundle {
            crate::emit(json!({"event":"progress","stage":"services"}));
        }

        let _heartbeat = self.start_wifi_heartbeat(&mut lockdown).await;

        let proxy_stream = self
            .open_service_on_lockdown(&mut lockdown, &InstallationProxyClient::service_name())
            .await?;
        let mut proxy = InstallationProxyClient::new(proxy_stream);
        let upgrade = Self::lookup_on_proxy(&mut proxy, identity)
            .await
            .context(DeviceError::Unconfirmed)?
            .is_some();

        let afc_stream = self
            .open_service_on_lockdown(&mut lockdown, &AfcClient::service_name())
            .await?;
        drop(lockdown);
        let mut afc = AfcClient::new(afc_stream);

        static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
        let stem = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let remote = format!(
            "PublicStaging/Signflow-{}-{stem}-{seq}.ipa",
            std::process::id()
        );
        let result = async {
            let mut transfer = Transfer {
                total,
                ..Default::default()
            };
            if bundle {
                transfer.report(0);
            }
            afc_upload::make_dir_best_effort(&mut afc, "PublicStaging").await;
            if let Some(temp) = archive.as_ref() {
                let std_file = temp.reopen()?;
                afc_upload::upload_file_handle(&mut afc, std_file, &remote, |n| {
                    if bundle {
                        transfer.report(n);
                    }
                })
                .await?;
            } else {
                upload_file(&mut afc, upload_path, &remote, bundle.then_some(&mut transfer)).await?;
            }
            self.assert_route().await?;
            if bundle {
                crate::emit(json!({"event":"progress","stage":"install"}));
            }
            install_package(&mut proxy, &remote, false, upgrade)
                .await
                .context("device install rejected")?;
            if bundle {
                crate::emit(json!({"event":"progress","stage":"verify"}));
            }
            after_install_dispatch(async {
                let entry = match Self::lookup_on_proxy(&mut proxy, identity).await {
                    Ok(entry) => entry,
                    Err(_) => {
                        self.assert_route().await.context(DeviceError::Unconfirmed)?;
                        let mut fresh_proxy =
                            self.inventory().await.context(DeviceError::Unconfirmed)?;
                        Self::lookup_on_proxy(&mut fresh_proxy, identity)
                            .await
                            .context(DeviceError::Unconfirmed)?
                    }
                };
                if !entry.as_ref().is_some_and(|app| identity.matches(app)) {
                    bail!(DeviceError::Unconfirmed);
                }
                self.assert_route().await.context(DeviceError::Unconfirmed)?;
                Ok(())
            }.await)
        }
        .await;
        // Best effort on the already-open channel, no reconnect, and only our unique staging path.
        afc_upload::remove_path_best_effort(&mut afc, &remote).await;
        result
    }
}

#[derive(Default)]
struct Transfer {
    total: u64,
    sent: u64,
    last: Option<u64>,
}

impl Transfer {
    fn advance(&mut self, bytes: u64) -> Option<u64> {
        self.sent = self.sent.saturating_add(bytes);
        if self.total == 0 {
            return None;
        }
        let pct = (u128::from(self.sent) * 100 / u128::from(self.total)).min(100);
        let percent = u64::try_from(pct).ok()?;
        if self.last == Some(percent) {
            return None;
        }
        self.last = Some(percent);
        Some(percent)
    }
    fn report(&mut self, bytes: u64) {
        if let Some(percent) = self.advance(bytes) {
            crate::emit(json!({"event":"progress","stage":"upload","percent":percent}));
        }
    }
}

#[test]
fn transfer_counts_acknowledged_bytes_across_files() {
    let mut t = Transfer {
        total: 4096,
        ..Default::default()
    };
    assert_eq!(t.advance(0), Some(0));
    assert_eq!(t.advance(1), None);
    assert_eq!(t.advance(2047), Some(50));
    assert_eq!(t.advance(2048), Some(100));
}

async fn upload_file(
    afc: &mut AfcClient,
    path: &Path,
    remote: &str,
    mut progress: Option<&mut Transfer>,
) -> Result<(), Report> {
    afc_upload::upload_path(afc, path, remote, |acked| {
        if let Some(t) = progress.as_mut() {
            t.report(acked);
        }
    })
    .await
}

pub struct Identity<'a> {
    pub bundle_id: &'a str,
    version: &'a str,
    build: &'a str,
}

impl<'a> Identity<'a> {
    pub fn read(request: &'a Value) -> Result<Self, Report> {
        Ok(Self {
            bundle_id: text(request, "bundle_id")?,
            version: text(request, "version")?,
            build: text(request, "build")?,
        })
    }

    fn matches(&self, entry: &Plist) -> bool {
        let Some(info) = entry.as_dictionary() else {
            return false;
        };
        let build_matches = match info.get("CFBundleVersion") {
            Some(Plist::String(s)) => s == self.build,
            Some(Plist::Integer(i)) => {
                i.as_unsigned().is_some_and(|n| n.to_string() == self.build)
                    || i.as_signed().is_some_and(|n| n.to_string() == self.build)
            }
            Some(Plist::Real(f)) => {
                f.is_finite()
                    && (f.to_string() == self.build
                        || (f.fract() == 0.0 && format!("{f:.0}") == self.build))
            }
            _ => false,
        };
        info.get("CFBundleIdentifier").and_then(Plist::as_string) == Some(self.bundle_id)
            && info
                .get("CFBundleShortVersionString")
                .and_then(Plist::as_string)
                == Some(self.version)
            && build_matches
    }
}

fn text<'a>(request: &'a Value, field: &str) -> Result<&'a str, Report> {
    Ok(request[field]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_report()?)
}

pub fn requested_id(request: &Value) -> Result<Option<u32>, Report> {
    match request.get("mux_device_id") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let id = u32::try_from(value.as_u64().ok_or_report()?)?;
            if id == 0 {
                bail!("invalid device route");
            }
            Ok(Some(id))
        }
    }
}

pub fn reason(error: &Report) -> &'static str {
    // Do not emit underlying errors, filenames, pair records, addresses or certificates.
    if let Some(reason) = rejection(error) {
        return reason;
    }
    if let Some(reason) = device_manager::action_reason(error) {
        return reason;
    }
    if let Some(kind) = error
        .iter_reports()
        .find_map(|node| node.downcast_current_context::<DeviceError>())
    {
        return kind.reason_code();
    }
    for node in error.iter_reports() {
        let msg = format!("{}", node.format_current_context_unhooked());
        let trimmed = msg.trim();
        for (context, code) in [
            ("apple bridge unavailable", "bridge"),
            ("transfer stalled", "stalled"),
            ("wi-fi trust required", "untrusted"),
            ("usb trust required", "usb_untrusted"),
            ("wi-fi service not encrypted", "not_encrypted"),
            ("device inventory unconfirmed", "unconfirmed"),
            ("selected device disconnected", "disconnected"),
            ("selected wi-fi route changed", "disconnected"),
            ("selected device route changed", "disconnected"),
            ("selected device identity changed", "disconnected"),
            ("device disconnected", "disconnected"),
            ("ambiguous device route", "multiple"),
        ] {
            if trimmed.eq_ignore_ascii_case(context) {
                return code;
            }
        }
    }
    "device"
}

fn usbmux_addr_from(raw: Option<&str>) -> UsbmuxdAddr {
    if let Some(value) = raw
        && let Ok(sa) = value.trim().parse::<SocketAddr>()
        && sa.port() != 0
    {
        let canonical = match sa {
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    if !v4.is_loopback() {
                        return UsbmuxdAddr::default();
                    }
                    SocketAddr::new(std::net::IpAddr::V4(v4), v6.port())
                } else if v6.ip().is_loopback() {
                    sa
                } else {
                    return UsbmuxdAddr::default();
                }
            }
            SocketAddr::V4(v4) if v4.ip().is_loopback() => sa,
            SocketAddr::V4(_) => return UsbmuxdAddr::default(),
        };
        return UsbmuxdAddr::TcpSocket(canonical);
    }
    UsbmuxdAddr::default()
}

pub fn usbmux_addr() -> UsbmuxdAddr {
    usbmux_addr_from(std::env::var("SIGNFLOW_USBMUX_ADDR").ok().as_deref())
}

pub async fn bridge(request: Value) -> Result<Value, Report> {
    let addr = usbmux_addr();
    match request["action"].as_str() {
        Some("list") => {
            let devices = devices(&addr).await?;
            #[cfg(windows)]
            if devices.is_empty() && request["usb_only"].as_bool() != Some(true)
                && let Some(target) = bonjour::discover_target(None).await
            {
                return Ok(
                    json!({"event":"device_list","devices":[{"Udid":target.id,"ConnectionType":"Network"}]}),
                );
            }
            let known = devices
                .into_iter()
                .filter_map(|d| Route::of(&d).map(|r| (d.udid, r, d.device_id)))
                .filter(|(id, route, device_id)| {
                    valid_udid(id)
                        && *device_id > 0
                        && (request["usb_only"].as_bool() != Some(true) || *route == Route::Usb)
                })
                .map(|(id, route, device_id)| {
                    json!({"Udid": id, "ConnectionType": route.label(), "MuxDeviceID": device_id})
                })
                .collect::<Vec<_>>();
            Ok(json!({"event":"device_list", "devices": known}))
        }
        Some("describe" | "install_ipa" | "confirm") => {
            let udid = text(&request, "udid")?;
            let route = Route::parse(request["transport"].as_str())?;
            let expected_id = requested_id(&request)?;
            match request["action"].as_str() {
                Some("describe") => {
                    let endpoint = Endpoint::open(udid, route, expected_id).await?;
                    Ok(json!({"event":"device", "phone":endpoint.phone().await?}))
                }
                Some("install_ipa") => {
                    let path_str = text(&request, "path")?;
                    let path = Path::new(path_str);
                    if !path
                        .extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("ipa"))
                        || !fs::metadata(path).await.is_ok_and(|m| m.is_file())
                    {
                        bail!("expected a signed IPA");
                    }
                    let identity = Identity::read(&request)?;
                    let endpoint = Endpoint::open(udid, route, expected_id).await?;
                    endpoint.install(path, &identity, false).await?;
                    Ok(endpoint.confirmed())
                }
                Some("confirm") => {
                    let identity = Identity::read(&request)?;
                    let endpoint = Endpoint::open(udid, route, expected_id).await?;
                    endpoint.confirm(&identity).await?;
                    Ok(endpoint.confirmed())
                }
                _ => unreachable!(),
            }
        }
        Some("devices_overview") => {
            device_manager::devices_overview_on(
                &addr,
                request["usb_only"].as_bool() == Some(true),
            )
            .await
        }
        Some("pair_device") => {
            let udid = text(&request, "udid")?;
            let expected_id = requested_id(&request)?;
            let timeout_secs = request["timeout_secs"].as_u64().unwrap_or(60);
            device_manager::pair_device_on(
                &addr,
                udid,
                expected_id,
                timeout_secs,
                Duration::from_secs(1),
            )
            .await
        }
        Some("unpair_device") => {
            let udid = text(&request, "udid")?;
            device_manager::unpair_device_on(&addr, udid).await
        }
        Some("set_wifi_sync") => {
            let udid = text(&request, "udid")?;
            let enabled = request["enabled"].as_bool().ok_or_report()?;
            device_manager::set_wifi_sync_on(&addr, udid, enabled).await
        }
        Some("reveal_developer_mode" | "list_apps" | "uninstall_app" | "device_power") => {
            let udid = text(&request, "udid")?;
            let route = Route::parse(request["transport"].as_str())?;
            let expected_id = requested_id(&request)?;
            match request["action"].as_str() {
                Some("reveal_developer_mode") => {
                    device_manager::reveal_developer_mode_on(&addr, udid, route, expected_id).await
                }
                Some("list_apps") => {
                    device_manager::list_apps_on(&addr, udid, route, expected_id).await
                }
                Some("uninstall_app") => {
                    let bundle_id = text(&request, "bundle_id")?;
                    device_manager::uninstall_app_on(
                        &addr,
                        udid,
                        route,
                        expected_id,
                        bundle_id,
                    )
                    .await
                }
                Some("device_power") => {
                    let command = text(&request, "command")?;
                    device_manager::device_power_on(&addr, udid, route, expected_id, command).await
                }
                _ => unreachable!(),
            }
        }
        Some("export_pairing") => {
            let udid = text(&request, "udid")?;
            let path = text(&request, "path")?;
            device_manager::export_pairing_record_on(&addr, udid, Path::new(path)).await
        }
        Some("provision_companion") => {
            let udid = text(&request, "udid")?;
            let bundle_id = text(&request, "bundle_id")?;
            let expected_id = requested_id(&request)?;
            device_manager::provision_companion_pairing_on(&addr, udid, bundle_id, expected_id)
                .await
        }
        Some("sync_companion") => {
            let udid = text(&request, "udid")?;
            let route = Route::parse(request["transport"].as_str())?;
            let expected_id = requested_id(&request)?;
            let ipa_path = request["ipa_path"].as_str().map(std::path::Path::new);
            let remote_name = request["remote_name"].as_str();
            let provision_pairing = request["provision_pairing"].as_bool() == Some(true);
            device_manager::sync_companion_ipa_on(
                &addr,
                udid,
                route,
                expected_id,
                ipa_path,
                remote_name,
                provision_pairing,
            )
            .await
        }
        _ => bail!("unsupported device request"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idevice::afc::opcode::AfcFopenMode;
    use std::net::{IpAddr, Ipv4Addr};

    fn endpoint(udid: &str, connection_type: Connection, device_id: u32) -> UsbmuxdDevice {
        UsbmuxdDevice {
            connection_type,
            udid: udid.into(),
            device_id,
        }
    }

    fn lan() -> Connection {
        Connection::Network(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    }

    #[test]
    fn exact_route_requires_same_udid_no_fallback_and_usb_wins_alias() {
        let rows = [
            endpoint("PH-A", lan(), 7),
            endpoint("PH-A", Connection::Usb, 8),
            endpoint("PH-B", lan(), 9),
            endpoint("PH-C", Connection::Unknown("other".into()), 10),
        ];
        assert_eq!(
            select(&rows, "PH-A", Route::Usb)
                .expect("exact cable")
                .device_id,
            8
        );
        assert!(select(&rows, "PH-A", Route::Network).is_err());
        assert_eq!(
            select(&rows, "PH-B", Route::Network)
                .expect("exact LAN")
                .device_id,
            9
        );
        assert!(select(&rows, "PH-B", Route::Usb).is_err());
        assert!(select(&rows, "PH-C", Route::Network).is_err());
        assert!(select(&rows, "PH-D", Route::Network).is_err());
        assert!(
            select(
                &[endpoint("PH-A", lan(), 1), endpoint("PH-A", lan(), 2)],
                "PH-A",
                Route::Network
            )
            .is_err()
        );
    }

    #[test]
    fn tls_verifier_never_accepts_another_leaf() {
        let paired = PairedLeaf {
            cert: CertificateDer::from(vec![1, 2, 3]),
            algs: apple_crypto().signature_verification_algorithms,
        };
        let server = ServerName::try_from("Device").expect("label");
        let another = CertificateDer::from(vec![1, 2, 4]);
        let now = UnixTime::since_unix_epoch(Duration::from_secs(456));
        assert!(
            paired
                .verify_server_cert(&another, &[], &server, &[], now)
                .is_err()
        );
        assert!(
            paired
                .verify_server_cert(&paired.cert, &[], &server, &[], now)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn pinned_tls_proves_the_paired_leaf_and_rejects_another() {
        use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
        use tokio::io::duplex;
        use tokio_rustls::TlsAcceptor;
        let paired = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let host = rcgen::generate_simple_self_signed(vec!["test-host".into()]).unwrap();
        let pair = PairingFile {
            device_certificate: paired.cert.der().clone(),
            host_certificate: host.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            root_certificate: host.cert.der().clone(),
            root_private_key: Vec::new(),
            host_id: "synthetic-host".into(),
            system_buid: "synthetic-buid".into(),
            escrow_bag: None,
            wifi_mac_address: String::new(),
            udid: Some("PH-A".into()),
        };
        for (peer, accepted) in [(&paired, true), (&other, false)] {
            let (client, server) = duplex(16_384);
            let config = ServerConfig::builder_with_provider(Arc::new(apple_crypto()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![peer.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(peer.signing_key.serialize_der()).into(),
                )
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let (client, server) = tokio::join!(
                pinned_tls(Idevice::new(Box::new(client), LABEL), &pair),
                acceptor.accept(server),
            );
            assert_eq!(client.is_ok(), accepted);
            assert_eq!(server.is_ok(), accepted);
        }
    }

    #[tokio::test]
    async fn paired_wifi_reads_only_exact_record_and_does_not_connect_when_it_is_missing() {
        use idevice::usbmuxd::RawPacket;
        use tokio::{
            io::AsyncWriteExt,
            net::{TcpListener, TcpStream},
        };
        async fn receive(socket: &mut TcpStream) -> RawPacket {
            let mut packet = vec![0; 16];
            socket.read_exact(&mut packet).await.unwrap();
            let size = u32::from_le_bytes(packet[..4].try_into().unwrap()) as usize;
            packet.resize(size, 0);
            socket.read_exact(&mut packet[16..]).await.unwrap();
            RawPacket::try_from(packet.as_slice()).unwrap()
        }
        async fn reply(socket: &mut TcpStream, tag: u32, payload: Dictionary) {
            socket
                .write_all(&Vec::from(RawPacket::new(payload, 1, 8, tag)))
                .await
                .unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
        let simulation = async {
            let (mut mux, _) = listener.accept().await.unwrap();
            let request = receive(&mut mux).await;
            assert_eq!(
                request.plist["MessageType"].as_string(),
                Some("ListDevices")
            );
            let mut row = Dictionary::new();
            let mut props = Dictionary::new();
            props.insert("SerialNumber".into(), "PH-A".into());
            props.insert("ConnectionType".into(), "Network".into());
            props.insert(
                "NetworkAddress".into(),
                Plist::Data(vec![16, 2, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            );
            row.insert("DeviceID".into(), 17u64.into());
            row.insert("Properties".into(), Plist::Dictionary(props));
            let mut list = Dictionary::new();
            list.insert(
                "DeviceList".into(),
                Plist::Array(vec![Plist::Dictionary(row)]),
            );
            reply(&mut mux, request.tag, list).await;

            let (mut mux, _) = listener.accept().await.unwrap();
            let request = receive(&mut mux).await;
            assert_eq!(
                request.plist["MessageType"].as_string(),
                Some("ReadPairRecord")
            );
            assert_eq!(request.plist["PairRecordID"].as_string(), Some("PH-A"));
            let mut absence = Dictionary::new();
            absence.insert("Number".into(), 2u64.into());
            reply(&mut mux, request.tag, absence).await;
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
        };
        let (result, _) = tokio::join!(
            Endpoint::open_at(addr, "PH-A", Route::Network, None),
            simulation
        );
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("missing trust was accepted"),
        };
        assert_eq!(reason(&error), "untrusted");
    }

    #[tokio::test]
    async fn wired_cutoff_cannot_connect_or_verify_over_late_wifi_or_new_mux_id() {
        use idevice::usbmuxd::RawPacket;
        use tokio::{io::AsyncWriteExt, net::TcpListener};
        fn row(udid: &str, id: u32, route: &str) -> Plist {
            let mut props = Dictionary::new();
            props.insert("SerialNumber".into(), udid.into());
            props.insert("ConnectionType".into(), route.into());
            if route == "Network" {
                props.insert(
                    "NetworkAddress".into(),
                    Plist::Data(vec![16, 2, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
                );
            }
            let mut row = Dictionary::new();
            row.insert("DeviceID".into(), u64::from(id).into());
            row.insert("Properties".into(), Plist::Dictionary(props));
            Plist::Dictionary(row)
        }
        let identity = json!({"bundle_id":"org.invalid.fixture","version":"2.1","build":"42"});
        let identity = Identity::read(&identity).unwrap();
        for late in [
            row("PH-A", 17, "Network"),
            row("PH-A", 19, "USB"),
            row("PH-C", 17, "USB"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
            let simulation = async {
                let wired = row("PH-A", 17, "USB");
                for candidate in [wired, late.clone(), late.clone(), late] {
                    let (mut mux, _) = listener.accept().await.unwrap();
                    let mut packet = vec![0; 16];
                    mux.read_exact(&mut packet).await.unwrap();
                    let size = u32::from_le_bytes(packet[..4].try_into().unwrap()) as usize;
                    packet.resize(size, 0);
                    mux.read_exact(&mut packet[16..]).await.unwrap();
                    let request = RawPacket::try_from(packet.as_slice()).unwrap();
                    // No ReadPairRecord, lockdown, AFC or inventory commands after loss of the pin.
                    assert_eq!(
                        request.plist["MessageType"].as_string(),
                        Some("ListDevices")
                    );
                    let mut list = Dictionary::new();
                    list.insert(
                        "DeviceList".into(),
                        Plist::Array(vec![candidate, row("PH-B", 23, "USB")]),
                    );
                    mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, request.tag)))
                        .await
                        .unwrap();
                }
                assert!(
                    timeout(Duration::from_millis(80), listener.accept())
                        .await
                        .is_err()
                );
            };
            let exercise = async {
                let endpoint = Endpoint::open_at(addr.clone(), "PH-A", Route::Usb, Some(17))
                    .await
                    .unwrap();
                let preflight = endpoint
                    .install(Path::new("not-opened-synthetic.ipa"), &identity, false)
                    .await
                    .unwrap_err();
                assert_eq!(reason(&preflight), "disconnected");
                assert_eq!(install_state(&preflight), "not_dispatched");
                assert_eq!(
                    reason(&endpoint.confirm(&identity).await.unwrap_err()),
                    "unconfirmed"
                );
                let reconnect = Endpoint::open_at(addr, "PH-A", Route::Usb, Some(17)).await;
                assert!(reconnect.is_err());
            };
            timeout(Duration::from_secs(3), async {
                tokio::join!(exercise, simulation);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn dispatch_frame_followed_by_disconnect_proves_unknown_result() {
        use tokio::io::duplex;
        let (client, peer) = duplex(4096);
        let mut proxy = InstallationProxyClient::new(Idevice::new(Box::new(client), LABEL));
        let simulation = async move {
            let mut peer = Idevice::new(Box::new(peer), LABEL);
            let request = read_frame(&mut peer, Duration::from_secs(2)).await.unwrap();
            assert_eq!(request["Command"].as_string(), Some("Install"));
            assert_eq!(
                request["PackagePath"].as_string(),
                Some("PublicStaging/synthetic.ipa")
            );
            // The one Install was accepted by our synthetic peer. No status is delivered.
        };
        let (result, _) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                install_package(&mut proxy, "PublicStaging/synthetic.ipa", false, false),
                simulation
            )
        })
        .await
        .unwrap();
        assert_eq!(install_state(&result.unwrap_err()), "possibly_dispatched");

        // A route loss after Complete during inventory confirmation has the same ambiguity.
        let result = after_install_dispatch::<()>(Err(report!("device inventory unconfirmed")));
        let error = result.unwrap_err();
        assert_eq!(reason(&error), "unconfirmed");
        assert_eq!(install_state(&error), "possibly_dispatched");
    }

    #[tokio::test]
    async fn upgrade_preserves_explicit_rejection() {
        let (client, peer) = tokio::io::duplex(4096);
        let mut proxy = InstallationProxyClient::new(Idevice::new(Box::new(client), LABEL));
        let simulation = async move {
            let mut peer = Idevice::new(Box::new(peer), LABEL);
            let request = read_frame(&mut peer, IO_DEADLINE).await.unwrap();
            assert_eq!(request["Command"].as_string(), Some("Upgrade"));
            let mut reply = Dictionary::new();
            reply.insert("Error".into(), "ApplicationVerificationFailed".into());
            send_frame(&mut peer, &reply, IO_DEADLINE).await.unwrap();
        };
        let (result, _) = tokio::join!(
            install_package(&mut proxy, "PublicStaging/test.app", true, true),
            simulation
        );
        let e = result.unwrap_err();
        assert_eq!(install_state(&e), "rejected");
        assert_eq!(reason(&e), "verification_failed");
    }

    #[test]
    fn install_confirmation_rejects_error_even_with_complete() {
        let mut reply = Dictionary::new();
        reply.insert("Status".into(), "Installing".into());
        assert!(!install_complete(&reply).unwrap());
        reply.insert("Status".into(), "Complete".into());
        assert!(install_complete(&reply).unwrap());
        reply.insert("Error".into(), "ApplicationVerificationFailed".into());
        assert!(install_complete(&reply).is_err());
    }

    #[test]
    fn inventory_requires_exact_bundle_version_and_build() {
        let request = json!({"bundle_id":"org.invalid.fixture","version":"2.1","build":"42"});
        let id = Identity::read(&request).expect("fixture metadata");
        let mut entry = Dictionary::new();
        entry.insert("CFBundleIdentifier".into(), "org.invalid.fixture".into());
        entry.insert("CFBundleShortVersionString".into(), "2.1".into());
        entry.insert("CFBundleVersion".into(), 42u64.into());
        assert!(id.matches(&Plist::Dictionary(entry.clone())));
        for (key, wrong) in [
            ("CFBundleIdentifier", "org.invalid.other"),
            ("CFBundleShortVersionString", "2.0"),
            ("CFBundleVersion", "41"),
        ] {
            let mut outdated = entry.clone();
            outdated.insert(key.into(), wrong.into());
            assert!(!id.matches(&Plist::Dictionary(outdated)));
        }
    }

    fn build_afc_packet(
        packet_num: u64,
        opcode: u64,
        header_payload: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let header_payload_len = 40u64 + header_payload.len() as u64;
        let entire_len = header_payload_len + payload.len() as u64;
        let mut out = Vec::with_capacity(entire_len as usize);
        out.extend_from_slice(&idevice::afc::MAGIC.to_le_bytes());
        out.extend_from_slice(&entire_len.to_le_bytes());
        out.extend_from_slice(&header_payload_len.to_le_bytes());
        out.extend_from_slice(&packet_num.to_le_bytes());
        out.extend_from_slice(&opcode.to_le_bytes());
        out.extend_from_slice(header_payload);
        out.extend_from_slice(payload);
        out
    }

    async fn read_afc_packet<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
    ) -> std::io::Result<Option<(u64, u64, Vec<u8>, Vec<u8>)>> {
        let mut hdr = [0u8; 40];
        let mut filled = 0usize;
        while filled < hdr.len() {
            let n = reader.read(&mut hdr[filled..]).await?;
            if n == 0 {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated AFC header",
                ));
            }
            filled += n;
        }
        let magic = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        assert_eq!(magic, idevice::afc::MAGIC, "invalid AFC magic");
        let entire_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap()) as usize;
        let header_payload_len = u64::from_le_bytes(hdr[16..24].try_into().unwrap()) as usize;
        let packet_num = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let operation = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
        assert!(header_payload_len >= 40 && entire_len >= header_payload_len);
        let mut header_payload = vec![0u8; header_payload_len - 40];
        reader.read_exact(&mut header_payload).await?;
        let mut payload = vec![0u8; entire_len - header_payload_len];
        reader.read_exact(&mut payload).await?;
        Ok(Some((packet_num, operation, header_payload, payload)))
    }

    #[tokio::test]
    async fn pipelined_afc_upload_overlaps_writes_and_finishes_fast() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::{
            io::AsyncWriteExt,
            net::{TcpListener, TcpStream},
            sync::mpsc,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut expected = vec![0u8; 8 * 1024 * 1024];
        let mut state = 0x9E37_79B9u32;
        for b in &mut expected {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *b = ((state >> 16) ^ state) as u8;
        }
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &expected).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.into_split();
            let in_flight = Arc::new(AtomicUsize::new(0));
            let max_in_flight = Arc::new(AtomicUsize::new(0));
            let (tx, mut rx) =
                mpsc::unbounded_channel::<(Option<tokio::time::Instant>, bool, Vec<u8>)>();

            let in_flight_writer = in_flight.clone();
            let responder = tokio::spawn(async move {
                while let Some((deadline, is_write, pkt)) = rx.recv().await {
                    if let Some(until) = deadline {
                        tokio::time::sleep_until(until).await;
                    }
                    if is_write {
                        in_flight_writer.fetch_sub(1, Ordering::SeqCst);
                    }
                    writer.write_all(&pkt).await.unwrap();
                    writer.flush().await.unwrap();
                }
            });

            let mut captured = Vec::new();
            let mut prev_pkt_num: Option<u64> = None;
            let mut monotonic = true;
            let mut opened = false;
            let mut closed = false;

            while let Some((packet_num, operation, header_payload, payload)) =
                read_afc_packet(&mut reader).await.unwrap()
            {
                if prev_pkt_num.is_some_and(|prev| packet_num <= prev) {
                    monotonic = false;
                }
                prev_pkt_num = Some(packet_num);

                match operation {
                    0x19 | 0x1a => {
                        let ack = build_afc_packet(packet_num, 0x01, &0u64.to_le_bytes(), &[]);
                        tx.send((None, false, ack)).unwrap();
                    }
                    0x0d => {
                        assert!(!opened);
                        let mode = u64::from_le_bytes(header_payload[..8].try_into().unwrap());
                        assert_eq!(mode, AfcFopenMode::WrOnly as u64);
                        let path = String::from_utf8_lossy(&header_payload[8..]);
                        assert_eq!(path.trim_end_matches('\0'), "PublicStaging/pipelined.ipa");
                        opened = true;
                        let open_res = build_afc_packet(packet_num, 0x0e, &1u64.to_le_bytes(), &[]);
                        tx.send((None, false, open_res)).unwrap();
                    }
                    0x10 => {
                        assert!(opened && !closed);
                        let fd = u64::from_le_bytes(header_payload[..8].try_into().unwrap());
                        assert_eq!(fd, 1);
                        captured.extend_from_slice(&payload);
                        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(cur, Ordering::SeqCst);
                        let ack = build_afc_packet(packet_num, 0x01, &0u64.to_le_bytes(), &[]);
                        let until = tokio::time::Instant::now() + Duration::from_millis(5);
                        tx.send((Some(until), true, ack)).unwrap();
                    }
                    0x14 => {
                        assert!(opened && !closed);
                        let fd = u64::from_le_bytes(header_payload[..8].try_into().unwrap());
                        assert_eq!(fd, 1);
                        closed = true;
                        let ack = build_afc_packet(packet_num, 0x01, &0u64.to_le_bytes(), &[]);
                        let until = tokio::time::Instant::now() + Duration::from_millis(5);
                        tx.send((Some(until), false, ack)).unwrap();
                    }
                    other => panic!("unexpected AFC opcode {other:#x}"),
                }
            }
            drop(tx);
            responder.await.unwrap();
            (
                captured,
                opened,
                closed,
                monotonic,
                max_in_flight.load(Ordering::SeqCst),
            )
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut afc = AfcClient::new(Idevice::new(Box::new(stream), LABEL));
        let started = tokio::time::Instant::now();
        upload_file(&mut afc, tmp.path(), "PublicStaging/pipelined.ipa", None)
            .await
            .expect("upload_file must succeed");
        let elapsed = started.elapsed();
        drop(afc);

        let (captured, opened, closed, monotonic, max_in_flight) =
            timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
        assert!(opened && closed, "AFC session must FileOpen and cleanly FileClose");
        assert!(monotonic, "AFC packet_num must be strictly monotonic");
        assert_eq!(captured, expected, "uploaded payload bytes must match exactly");
        assert!(
            max_in_flight >= 2,
            "pipelined AFC upload must overlap writes (max_in_flight={max_in_flight})"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "8 MiB pipelined upload w/ 5ms RTT should finish < 200ms, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn afc_upload_error_does_not_corrupt_stdout() {
        use tokio::{
            io::AsyncWriteExt,
            net::{TcpListener, TcpStream},
        };

        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), vec![0x5au8; 512 * 1024]).unwrap();

        for drop_mid_stream in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                while let Some((packet_num, operation, _hdr, _payload)) =
                    read_afc_packet(&mut stream).await.unwrap()
                {
                    match operation {
                        0x19 | 0x1a => {
                            let ack = build_afc_packet(packet_num, 0x01, &0u64.to_le_bytes(), &[]);
                            stream.write_all(&ack).await.unwrap();
                        }
                        0x0d => {
                            let open_res =
                                build_afc_packet(packet_num, 0x0e, &1u64.to_le_bytes(), &[]);
                            stream.write_all(&open_res).await.unwrap();
                        }
                        0x10 => {
                            if drop_mid_stream {
                                drop(stream);
                                break;
                            }
                            let err_pkt =
                                build_afc_packet(packet_num, 0x01, &1u64.to_le_bytes(), &[]);
                            let _ = stream.write_all(&err_pkt).await;
                            let _ = stream.flush().await;
                            break;
                        }
                        _ => break,
                    }
                }
            });

            let stream = TcpStream::connect(addr).await.unwrap();
            let mut afc = AfcClient::new(Idevice::new(Box::new(stream), LABEL));
            let res = upload_file(&mut afc, tmp.path(), "PublicStaging/err.ipa", None).await;
            assert!(
                res.is_err(),
                "AFC upload failure (drop={drop_mid_stream}) must return Err cleanly without FileDescriptor::drop panic/println"
            );
            drop(afc);
            let _ = timeout(Duration::from_secs(2), server).await;
        }
    }

    #[tokio::test]
    async fn endpoint_install_reuses_pair_record_and_lockdown_session() {
        use idevice::usbmuxd::RawPacket;
        use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::{
            io::{AsyncRead, AsyncWrite, AsyncWriteExt},
            net::TcpListener,
        };
        use tokio_rustls::TlsAcceptor;

        let _ = apple_crypto().install_default();

        async fn recv_mux<S: AsyncRead + Unpin>(socket: &mut S) -> Option<RawPacket> {
            let mut packet = vec![0; 16];
            if socket.read_exact(&mut packet).await.is_err() {
                return None;
            }
            let size = u32::from_le_bytes(packet[..4].try_into().unwrap()) as usize;
            packet.resize(size, 0);
            socket.read_exact(&mut packet[16..]).await.ok()?;
            RawPacket::try_from(packet.as_slice()).ok()
        }

        async fn send_plist_frame<S: AsyncWrite + Unpin>(
            stream: &mut S,
            dict: &Dictionary,
        ) -> std::io::Result<()> {
            let mut payload = Vec::new();
            plist::to_writer_xml(&mut payload, dict).unwrap();
            let len = u32::try_from(payload.len()).unwrap();
            stream.write_all(&len.to_be_bytes()).await?;
            stream.write_all(&payload).await?;
            stream.flush().await
        }

        async fn read_plist_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Dictionary> {
            let mut len_buf = [0u8; 4];
            if stream.read_exact(&mut len_buf).await.is_err() {
                return None;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).await.ok()?;
            plist::from_bytes(&payload).ok()
        }

        let paired = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let host = rcgen::generate_simple_self_signed(vec!["test-host".into()]).unwrap();
        let pair = PairingFile {
            device_certificate: paired.cert.der().clone(),
            host_certificate: host.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            root_certificate: host.cert.der().clone(),
            root_private_key: host.signing_key.serialize_pem().into_bytes(),
            host_id: "synthetic-host".into(),
            system_buid: "synthetic-buid".into(),
            escrow_bag: None,
            wifi_mac_address: String::new(),
            udid: Some("PH-A".into()),
        };
        let pair_bytes = pair.clone().serialize().unwrap();

        let server_cfg = ServerConfig::builder_with_provider(Arc::new(apple_crypto()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![paired.cert.der().clone()],
                PrivatePkcs8KeyDer::from(paired.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let list_devices_count = Arc::new(AtomicUsize::new(0));
        let read_pair_record_count = Arc::new(AtomicUsize::new(0));
        let start_session_count = Arc::new(AtomicUsize::new(0));
        let install_proxy_connect_count = Arc::new(AtomicUsize::new(0));
        let installed = Arc::new(AtomicBool::new(false));

        let ld_cnt = list_devices_count.clone();
        let rpr_cnt = read_pair_record_count.clone();
        let ss_cnt = start_session_count.clone();
        let ip_cnt = install_proxy_connect_count.clone();
        let inst_flag = installed.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else {
                    break;
                };
                let pair_bytes = pair_bytes.clone();
                let tls_acceptor = tls_acceptor.clone();
                let ld_cnt = ld_cnt.clone();
                let rpr_cnt = rpr_cnt.clone();
                let ss_cnt = ss_cnt.clone();
                let ip_cnt = ip_cnt.clone();
                let inst_flag = inst_flag.clone();

                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                ld_cnt.fetch_add(1, Ordering::SeqCst);
                                let mut props = Dictionary::new();
                                props.insert("SerialNumber".into(), "PH-A".into());
                                props.insert("ConnectionType".into(), "USB".into());
                                let mut row = Dictionary::new();
                                row.insert("DeviceID".into(), 17u64.into());
                                row.insert("Properties".into(), Plist::Dictionary(props));
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![Plist::Dictionary(row)]));
                                let pkt = RawPacket::new(list, 1, 8, req.tag);
                                if mux.write_all(&Vec::from(pkt)).await.is_err() {
                                    break;
                                }
                            }
                            Some("ReadPairRecord") => {
                                rpr_cnt.fetch_add(1, Ordering::SeqCst);
                                let mut resp = Dictionary::new();
                                resp.insert("PairRecordData".into(), Plist::Data(pair_bytes.clone()));
                                let pkt = RawPacket::new(resp, 1, 8, req.tag);
                                if mux.write_all(&Vec::from(pkt)).await.is_err() {
                                    break;
                                }
                            }
                            Some("Connect") => {
                                let port_raw = req.plist["PortNumber"].as_unsigned_integer().unwrap() as u16;
                                let port = u16::from_be(port_raw);
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let pkt = RawPacket::new(ok, 1, 1, req.tag);
                                if mux.write_all(&Vec::from(pkt)).await.is_err() {
                                    break;
                                }

                                match port {
                                    62078 => {
                                        enum LockdownConn {
                                            Plain(tokio::net::TcpStream),
                                            Tls(Box<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>),
                                        }
                                        let mut conn = Some(LockdownConn::Plain(mux));
                                        loop {
                                            let frame = match conn.as_mut() {
                                                Some(LockdownConn::Plain(s)) => read_plist_frame(s).await,
                                                Some(LockdownConn::Tls(s)) => read_plist_frame(s).await,
                                                None => break,
                                            };
                                            let Some(req) = frame else {
                                                break;
                                            };
                                            let mut reply = Dictionary::new();
                                            match req.get("Request").and_then(Plist::as_string) {
                                                Some("GetValue") => {
                                                    let val = match req.get("Key").and_then(Plist::as_string) {
                                                        Some("ProductVersion") => "18.0",
                                                        Some("UniqueDeviceID") => "PH-A",
                                                        Some("ProductType") => "iPhone16,1",
                                                        Some("DeviceName") => "SignflowPhone",
                                                        _ => "",
                                                    };
                                                    reply.insert("Value".into(), val.into());
                                                }
                                                Some("StartSession") => {
                                                    ss_cnt.fetch_add(1, Ordering::SeqCst);
                                                    reply.insert("EnableSessionSSL".into(), true.into());
                                                    reply.insert("SessionID".into(), "sess-1".into());
                                                    if let Some(LockdownConn::Plain(mut plain)) = conn.take() {
                                                        let _ = send_plist_frame(&mut plain, &reply).await;
                                                        let accepted = tls_acceptor.accept(plain).await.unwrap();
                                                        conn = Some(LockdownConn::Tls(Box::new(accepted)));
                                                    }
                                                    continue;
                                                }
                                                Some("StartService") => {
                                                    let svc = req.get("Service").and_then(Plist::as_string).unwrap_or("");
                                                    let svc_port = if svc == "com.apple.afc" { 50002u64 } else { 50001u64 };
                                                    reply.insert("Port".into(), svc_port.into());
                                                    reply.insert("EnableServiceSSL".into(), true.into());
                                                }
                                                Some("StopSession") => {}
                                                _ => {}
                                            }
                                            let sent = match conn.as_mut() {
                                                Some(LockdownConn::Plain(s)) => send_plist_frame(s, &reply).await,
                                                Some(LockdownConn::Tls(s)) => send_plist_frame(s, &reply).await,
                                                None => break,
                                            };
                                            if sent.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    50002 => {
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        while let Ok(Some((pkt_num, op, _hdr, _payload))) =
                                            read_afc_packet(&mut tls).await
                                        {
                                            let resp = match op {
                                                0x0d => build_afc_packet(pkt_num, 0x0e, &1u64.to_le_bytes(), &[]),
                                                _ => build_afc_packet(pkt_num, 0x01, &0u64.to_le_bytes(), &[]),
                                            };
                                            if tls.write_all(&resp).await.is_err() {
                                                break;
                                            }
                                            let _ = tls.flush().await;
                                        }
                                    }
                                    50001 => {
                                        ip_cnt.fetch_add(1, Ordering::SeqCst);
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        while let Some(req) = read_plist_frame(&mut tls).await {
                                            let mut reply = Dictionary::new();
                                            match req.get("Command").and_then(Plist::as_string) {
                                                Some("Lookup") => {
                                                    let mut apps = Dictionary::new();
                                                    if inst_flag.load(Ordering::SeqCst) {
                                                        let mut entry = Dictionary::new();
                                                        entry.insert("CFBundleIdentifier".into(), "org.invalid.fixture".into());
                                                        entry.insert("CFBundleShortVersionString".into(), "2.1".into());
                                                        entry.insert("CFBundleVersion".into(), "42".into());
                                                        apps.insert("org.invalid.fixture".into(), Plist::Dictionary(entry));
                                                    }
                                                    reply.insert("LookupResult".into(), Plist::Dictionary(apps));
                                                }
                                                Some("Install" | "Upgrade") => {
                                                    inst_flag.store(true, Ordering::SeqCst);
                                                    reply.insert("Status".into(), "Complete".into());
                                                }
                                                _ => {}
                                            }
                                            if send_plist_frame(&mut tls, &reply).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    other => panic!("unexpected mux port {other}"),
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let ipa = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ipa.path(), vec![0x50u8; 4096]).unwrap();
        let req = json!({"bundle_id":"org.invalid.fixture","version":"2.1","build":"42"});
        let identity = Identity::read(&req).unwrap();

        timeout(Duration::from_secs(10), async {
            let endpoint = Endpoint::open_at(addr, "PH-A", Route::Usb, Some(17))
                .await
                .unwrap();
            endpoint.install(ipa.path(), &identity, false).await.unwrap();
        })
        .await
        .unwrap();

        server.abort();
        assert!(installed.load(Ordering::SeqCst));
        let rpr = read_pair_record_count.load(Ordering::SeqCst);
        let ss = start_session_count.load(Ordering::SeqCst);
        let ip = install_proxy_connect_count.load(Ordering::SeqCst);
        assert!(
            rpr <= 1,
            "Endpoint::install must read pair record at most once, got {rpr}"
        );
        assert!(
            ss <= 1,
            "Endpoint::install must perform at most 1 Lockdown StartSession handshake, got {ss}"
        );
        assert!(
            ip <= 2,
            "Endpoint::install must reuse InstallationProxy connection across lookup+install, got {ip}"
        );
    }

    #[test]
    fn h5_usbmux_addr_accepts_loopback_and_rejects_remote_or_invalid() {
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::TcpSocket("127.0.0.1:41234".parse().unwrap())),
            format!("{:?}", usbmux_addr_from(Some("127.0.0.1:41234")))
        );
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::TcpSocket("[::1]:41234".parse().unwrap())),
            format!("{:?}", usbmux_addr_from(Some("[::1]:41234")))
        );
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::default()),
            format!("{:?}", usbmux_addr_from(Some("192.168.1.10:27015")))
        );
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::default()),
            format!("{:?}", usbmux_addr_from(Some("0.0.0.0:27015")))
        );
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::default()),
            format!("{:?}", usbmux_addr_from(Some("127.0.0.1:0")))
        );
    }

    #[tokio::test]
    async fn k5_usb_legacy_product_version_4x_cannot_bypass_tls_pinning() {
        use idevice::usbmuxd::RawPacket;
        use rustls::{
            ServerConfig,
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        };
        use tokio::{
            io::AsyncWriteExt,
            net::{TcpListener, TcpStream},
        };
        use tokio_rustls::TlsAcceptor;

        async fn recv_mux(socket: &mut TcpStream) -> Option<RawPacket> {
            let mut packet = vec![0; 16];
            if socket.read_exact(&mut packet).await.is_err() {
                return None;
            }
            let size = u32::from_le_bytes(packet[..4].try_into().unwrap()) as usize;
            packet.resize(size, 0);
            socket.read_exact(&mut packet[16..]).await.ok()?;
            RawPacket::try_from(packet.as_slice()).ok()
        }

        let _ = apple_crypto().install_default();
        let paired = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let rogue = rcgen::generate_simple_self_signed(vec!["RogueDevice".into()]).unwrap();
        let host = rcgen::generate_simple_self_signed(vec!["test-host".into()]).unwrap();
        let pair_bytes = PairingFile {
            device_certificate: paired.cert.der().clone(),
            host_certificate: host.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            root_certificate: host.cert.der().clone(),
            root_private_key: Vec::new(),
            host_id: "h-k5".into(),
            system_buid: "b-k5".into(),
            escrow_bag: None,
            wifi_mac_address: "aa:bb:cc:dd:ee:05".into(),
            udid: Some("PH-K5".into()),
        }
        .serialize()
        .unwrap();

        let rogue_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(apple_crypto()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![rogue.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        rogue.signing_key.serialize_der(),
                    )),
                )
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(rogue_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let pair_bytes = pair_bytes.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut props = Dictionary::new();
                                props.insert("SerialNumber".into(), "PH-K5".into());
                                props.insert("ConnectionType".into(), "USB".into());
                                let mut row = Dictionary::new();
                                row.insert("DeviceID".into(), 91u64.into());
                                row.insert("Properties".into(), Plist::Dictionary(props));
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![Plist::Dictionary(row)]));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                            }
                            Some("ReadPairRecord") => {
                                let mut resp = Dictionary::new();
                                resp.insert("PairRecordData".into(), Plist::Data(pair_bytes.clone()));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                            }
                            Some("Connect") => {
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                let mut plain = Some(mux);
                                let mut tls_opt: Option<tokio_rustls::server::TlsStream<TcpStream>> = None;
                                loop {
                                    let frame = if let Some(s) = plain.as_mut() {
                                        read_plist_frame_raw(s).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        read_plist_frame_raw(s).await
                                    } else {
                                        break;
                                    };
                                    let Some(msg) = frame else { break };
                                    let mut reply = Dictionary::new();
                                    match msg.get("Request").and_then(Plist::as_string) {
                                        Some("GetValue") => match msg.get("Key").and_then(Plist::as_string) {
                                            Some("ProductVersion") => {
                                                reply.insert("Value".into(), "4.3.5".into());
                                            }
                                            Some("UniqueDeviceID") => {
                                                reply.insert("Value".into(), "PH-K5".into());
                                            }
                                            Some("ProductType") => {
                                                reply.insert("Value".into(), "iPhone16,2".into());
                                            }
                                            _ => {}
                                        },
                                        Some("StartSession") => {
                                            reply.insert("EnableSessionSSL".into(), true.into());
                                            reply.insert("SessionID".into(), "sess-rogue".into());
                                            if let Some(mut p) = plain.take() {
                                                let _ = send_plist_frame_raw(&mut p, &reply).await;
                                                tls_opt = Some(acceptor.accept(p).await.unwrap());
                                            }
                                            continue;
                                        }
                                        _ => {}
                                    }
                                    let sent = if let Some(s) = plain.as_mut() {
                                        send_plist_frame_raw(s, &reply).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        send_plist_frame_raw(s, &reply).await
                                    } else {
                                        break;
                                    };
                                    if sent.is_err() { break; }
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        async fn send_plist_frame_raw<S: tokio::io::AsyncWrite + Unpin>(s: &mut S, d: &Dictionary) -> std::io::Result<()> {
            let mut payload = Vec::new();
            plist::to_writer_xml(&mut payload, d).unwrap();
            s.write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes()).await?;
            s.write_all(&payload).await?;
            s.flush().await
        }
        async fn read_plist_frame_raw<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<Dictionary> {
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.ok()?;
            let len = u32::from_be_bytes(hdr) as usize;
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await.ok()?;
            plist::from_bytes(&buf).ok()
        }

        let endpoint = Endpoint::open_at(addr, "PH-K5", Route::Usb, Some(91))
            .await
            .unwrap();
        let err = endpoint
            .phone()
            .await
            .expect_err("spoofed ProductVersion 4.3.5 MUST NOT bypass pinned USB TLS verification");
        srv.abort();
        assert_eq!(reason(&err), "usb_untrusted");
    }

    #[test]
    fn k6_usbmux_addr_canonicalizes_ipv4_mapped_loopback_and_transfer_overflow_safe() {
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::TcpSocket("127.0.0.1:41234".parse().unwrap())),
            format!("{:?}", usbmux_addr_from(Some("[::ffff:127.0.0.1]:41234")))
        );
        assert_eq!(
            format!("{:?}", UsbmuxdAddr::default()),
            format!("{:?}", usbmux_addr_from(Some("[::ffff:1.2.3.4]:41234")))
        );
        let mut t = Transfer {
            total: u64::MAX,
            ..Default::default()
        };
        assert_eq!(t.advance(u64::MAX), Some(100));

        let mut d = Dictionary::new();
        d.insert("ErrorCode".into(), (0x1_e800_8015_i64).into());
        assert_eq!(extract_device_code(&d), None);

        let unrelated: Report = report!("path C:\\tmp\\apple bridge unavailable in name").into_dynamic();
        assert_eq!(reason(&unrelated), "device");
    }

    #[tokio::test]
    async fn c5_p4_lock_value_rejects_oversized_frame_without_waiting_on_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let (client_io, mut server_io) = duplex(8192);
        tokio::spawn(async move {
            let mut len_buf = [0u8; 4];
            if server_io.read_exact(&mut len_buf).await.is_ok() {
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut req = vec![0u8; len];
                let _ = server_io.read_exact(&mut req).await;
                // Advertise a 64 MiB + 1 byte Lockdown frame and keep socket open without sending payload.
                let _ = server_io.write_all(&(64u32 * 1024 * 1024 + 1).to_be_bytes()).await;
                let _ = server_io.flush().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let mut client = LockdownClient::new(Idevice::new(Box::new(client_io), LABEL));
        let res = timeout(
            Duration::from_millis(300),
            lock_value(&mut client, "DeviceName"),
        )
        .await;
        assert!(
            matches!(res, Ok(Err(_))),
            "lock_value must fail fast on >MAX frame header without waiting or allocating 64 MiB: {res:?}"
        );
    }

    #[tokio::test]
    async fn wifi_heartbeat_guard_responds_marco_polo_and_aborts_on_drop() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let mut peer = Idevice::new(Box::new(server_io), LABEL);

        let server = tokio::spawn(async move {
            let mut marco1 = Dictionary::new();
            marco1.insert("Command".into(), "Marco".into());
            marco1.insert("Interval".into(), 10u64.into());
            send_frame(&mut peer, &marco1, IO_DEADLINE).await.unwrap();

            let polo1 = read_frame(&mut peer, IO_DEADLINE).await.unwrap();
            assert_eq!(polo1.get("Command").and_then(Plist::as_string), Some("Polo"));

            let mut marco2 = Dictionary::new();
            marco2.insert("Command".into(), "Marco".into());
            marco2.insert("Interval".into(), 10u64.into());
            send_frame(&mut peer, &marco2, IO_DEADLINE).await.unwrap();

            let polo2 = read_frame(&mut peer, IO_DEADLINE).await.unwrap();
            assert_eq!(polo2.get("Command").and_then(Plist::as_string), Some("Polo"));

            // After guard is dropped, reading the next frame fails promptly with EOF.
            read_frame(&mut peer, Duration::from_secs(2)).await
        });

        let guard = HeartbeatGuard::start(Idevice::new(Box::new(client_io), LABEL))
            .await
            .expect("initial Marco/Polo handshake must succeed");
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(guard);

        let after_drop = timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert!(after_drop.is_err(), "dropping HeartbeatGuard must close peer stream cleanly");
    }
}
