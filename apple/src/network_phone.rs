#[path = "transfer_ipa.rs"]
mod transfer_ipa;
use idevice::{
    Idevice, IdeviceService,
    afc::{AfcClient, opcode::AfcFopenMode},
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    pairing_file::PairingFile,
    provider::{IdeviceProvider, UsbmuxdProvider},
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdDevice},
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
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{fs, io::AsyncReadExt, time::timeout};
use tokio_rustls::TlsConnector;

const LABEL: &str = "Signflow";
const IO_DEADLINE: Duration = Duration::from_secs(8);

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

async fn pinned_tls(device: Idevice, pair: &PairingFile) -> Result<Idevice, Report> {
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
    let stream = device.get_socket().ok_or_report()?;
    let tls = timeout(
        IO_DEADLINE,
        TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("Device")?, stream),
    )
    .await??;
    Ok(Idevice::new(Box::new(tls), LABEL))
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
        bail!("selected Wi-Fi route changed");
    }
    let mut matched = devices
        .iter()
        .filter(|d| d.udid == udid && Route::of(d) == Some(route));
    let dev = matched
        .next()
        .ok_or_report()
        .context("selected device disconnected")?;
    if matched.next().is_some() {
        bail!("ambiguous device route");
    }
    Ok(dev)
}

async fn devices(addr: &UsbmuxdAddr) -> Result<Vec<UsbmuxdDevice>, Report> {
    let mut mux = timeout(IO_DEADLINE, addr.connect(0))
        .await
        .context("Apple bridge unavailable")?
        .context("Apple bridge unavailable")?;
    let devices = timeout(IO_DEADLINE, mux.get_devices())
        .await
        .context("Apple bridge unavailable")?
        .context("Apple bridge unavailable")?;
    Ok(devices)
}

async fn lock_value(client: &mut LockdownClient, key: &str) -> Result<String, Report> {
    let value = timeout(IO_DEADLINE, client.get_value(Some(key), None)).await??;
    Ok(value.as_string().ok_or_report()?.to_owned())
}

async fn send_frame(
    device: &mut Idevice,
    value: &Dictionary,
    limit: Duration,
) -> Result<(), Report> {
    let mut payload = Vec::new();
    plist::to_writer_xml(&mut payload, value)?;
    let len = u32::try_from(payload.len())?;
    timeout(limit, device.send_raw(&len.to_be_bytes())).await??;
    timeout(limit, device.send_raw(&payload)).await??;
    Ok(())
}

async fn read_frame(device: &mut Idevice, limit: Duration) -> Result<Dictionary, Report> {
    let header = timeout(limit, device.read_raw(4)).await??;
    let size = u32::from_be_bytes(header.as_slice().try_into()?) as usize;
    if size == 0 || size > 1_048_576 {
        bail!("invalid device frame");
    }
    Ok(plist::from_bytes(
        &timeout(limit, device.read_raw(size)).await??,
    )?)
}

fn proxy_error(reply: &Dictionary) -> bool {
    reply.contains_key("Error")
        || reply.contains_key("ErrorDescription")
        || reply.get("ErrorCode").is_some_and(|code| {
            code.as_unsigned_integer() != Some(0) && code.as_string() != Some("0")
        })
}

#[derive(Debug)]
struct Rejected(&'static str);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

fn rejection(error: &Report) -> Option<&'static str> {
    error
        .iter_reports()
        .find_map(|node| node.downcast_current_context::<Rejected>().map(|r| r.0))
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
        bail!(Rejected(reason));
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
            loop {
                if install_complete(&read_frame(&mut proxy.idevice, status_deadline).await?)? {
                    return Ok(());
                }
            }
        }
        .await,
    )
}

async fn begin_pinned_session(
    mut raw: Idevice,
    pair: &PairingFile,
) -> Result<LockdownClient, Report> {
    // Frame StartSession on the selected Apple-mux stream, then change to pinned TLS.
    let mut request = Dictionary::new();
    for (key, value) in [
        ("Request", "StartSession"),
        ("Label", LABEL),
        ("HostID", pair.host_id.as_str()),
        ("SystemBUID", pair.system_buid.as_str()),
    ] {
        request.insert(key.into(), Plist::String(value.to_owned()));
    }
    send_frame(&mut raw, &request, IO_DEADLINE).await?;
    let response = read_frame(&mut raw, IO_DEADLINE).await?;
    if response.contains_key("Error")
        || response.get("EnableSessionSSL").and_then(Plist::as_boolean) != Some(true)
    {
        bail!("trusted Wi-Fi session unavailable");
    }
    let mut session = LockdownClient::new(pinned_tls(raw, pair).await?);
    session.session_id = response
        .get("SessionID")
        .and_then(Plist::as_string)
        .map(str::to_owned);
    Ok(session)
}

#[cfg(windows)]
#[path = "bonjour.rs"]
mod bonjour;

enum Link {
    Mux {
        chosen: UsbmuxdDevice,
        provider: UsbmuxdProvider,
    },
    #[cfg(windows)]
    Direct(bonjour::Target),
}

pub struct Endpoint {
    addr: UsbmuxdAddr,
    route: Route,
    link: Link,
    pair: Option<PairingFile>,
}

impl Endpoint {
    pub async fn open(udid: &str, route: Route, expected_id: Option<u32>) -> Result<Self, Report> {
        #[cfg(windows)]
        if route == Route::Network
            && expected_id.is_none()
            && devices(&UsbmuxdAddr::default()).await?.is_empty()
        {
            let target = bonjour::discover().await.context("device disconnected")?;
            if target.id != udid {
                bail!("selected device identity changed");
            }
            return Ok(Self {
                addr: UsbmuxdAddr::default(),
                route,
                link: Link::Direct(target),
                pair: None,
            });
        }
        Self::open_at(UsbmuxdAddr::default(), udid, route, expected_id).await // local only; ignore overrides
    }

    async fn open_at(
        addr: UsbmuxdAddr,
        udid: &str,
        route: Route,
        expected_id: Option<u32>,
    ) -> Result<Self, Report> {
        let chosen = select(&devices(&addr).await?, udid, route)?.clone();
        if expected_id.is_some_and(|id| id != chosen.device_id) {
            bail!("selected device route changed");
        }
        let provider = chosen.to_provider(addr.clone(), LABEL);
        let pair = if route == Route::Network {
            let pair = timeout(IO_DEADLINE, provider.get_pairing_file())
                .await
                .context("Wi-Fi trust required")?
                .context("Wi-Fi trust required")?;
            if pair.udid.as_deref().is_some_and(|id| id != udid) {
                bail!("Wi-Fi trust required");
            }
            Some(pair)
        } else {
            None
        };
        Ok(Self {
            addr,
            route,
            link: Link::Mux { chosen, provider },
            pair,
        })
    }

    fn id(&self) -> &str {
        match &self.link {
            Link::Mux { chosen, .. } => &chosen.udid,
            #[cfg(windows)]
            Link::Direct(t) => &t.id,
        }
    }

    fn trust(&self) -> Option<&PairingFile> {
        match &self.link {
            Link::Mux { .. } => self.pair.as_ref(),
            #[cfg(windows)]
            Link::Direct(t) => Some(&t.pair),
        }
    }

    fn with_route(&self, mut value: Value) -> Value {
        if let Link::Mux { chosen, .. } = &self.link {
            value["MuxDeviceID"] = json!(chosen.device_id);
        }
        value
    }

    async fn assert_route(&self) -> Result<(), Report> {
        let list = devices(&self.addr).await?;
        match &self.link {
            Link::Mux { chosen, .. } => {
                let current = select(&list, &chosen.udid, self.route)?;
                if current.device_id != chosen.device_id
                    || current.connection_type != chosen.connection_type
                {
                    bail!("selected device route changed");
                }
            }
            #[cfg(windows)]
            Link::Direct(_) => {
                if !list.is_empty() {
                    bail!("selected device route changed");
                }
            }
        }
        Ok(())
    }

    async fn connect(&self, port: u16) -> Result<Idevice, Report> {
        self.assert_route().await?;
        match &self.link {
            Link::Mux { provider, .. } => Ok(timeout(IO_DEADLINE, provider.connect(port)).await??),
            #[cfg(windows)]
            Link::Direct(t) => timeout(IO_DEADLINE, t.connect(port)).await?,
        }
    }

    async fn lockdown(&self) -> Result<(LockdownClient, bool), Report> {
        let raw = self.connect(LockdownClient::LOCKDOWND_PORT).await?;
        let (mut client, legacy) = if let Some(pair) = self.trust() {
            (
                begin_pinned_session(raw, pair)
                    .await
                    .context("Wi-Fi trust required")?,
                false,
            )
        } else {
            // Traditional USB lockdown uses Apple's existing pairing and session rules.
            // Verify identity inside that session before opening an application service.
            let pair = self.usb_pair().await?;
            let mut client = LockdownClient::new(raw);
            let legacy = timeout(IO_DEADLINE, client.start_session(&pair))
                .await
                .context("USB trust required")?
                .context("USB trust required")?;
            (client, legacy)
        };
        let observed = lock_value(&mut client, "UniqueDeviceID").await?;
        if observed != self.id() {
            bail!("selected device identity changed");
        }
        Ok((client, legacy))
    }

    async fn usb_pair(&self) -> Result<PairingFile, Report> {
        let Link::Mux { provider, .. } = &self.link else {
            bail!("USB trust required")
        };
        let pair = timeout(IO_DEADLINE, provider.get_pairing_file())
            .await
            .context("USB trust required")?
            .context("USB trust required")?;
        if pair.udid.as_deref().is_some_and(|id| id != self.id()) {
            bail!("USB trust required");
        }
        Ok(pair)
    }

    pub async fn phone(&self) -> Result<Value, Report> {
        let (mut session, _) = self.lockdown().await?;
        let product = lock_value(&mut session, "ProductType").await?;
        if !product.starts_with("iPhone") {
            return Ok(Value::Null);
        }
        let version = lock_value(&mut session, "ProductVersion").await?;
        if version.is_empty() {
            bail!("missing device version");
        }
        let device_name = lock_value(&mut session, "DeviceName")
            .await
            .unwrap_or_else(|_| "iPhone".into());
        Ok(self.with_route(json!({
            "Udid": self.id(), "ProductType": product, "ProductVersion": version,
            "ProductName": device_name, "ConnectionType": self.route.label(),
        })))
    }

    async fn service(&self, name: &str) -> Result<Idevice, Report> {
        let (mut lockdown, legacy) = self.lockdown().await?;
        let (port, ssl) = timeout(IO_DEADLINE, lockdown.start_service(name)).await??;
        if port == 0 {
            bail!("device service unavailable");
        }
        if self.route == Route::Network && !ssl {
            bail!("Wi-Fi service not encrypted");
        }
        // DeviceID is immutable for this transfer. Every new service connects through
        // the very same provider, not a fresh UDID-only selection (even on USB).
        let mut raw = self.connect(port).await?;
        if !ssl {
            return Ok(raw); // Apple permits some services without SSL on the physical cable.
        }
        if let Some(pair) = self.trust() {
            return Ok(pinned_tls(raw, pair)
                .await
                .context("Wi-Fi trust required")?);
        }
        let pair = self.usb_pair().await?;
        timeout(IO_DEADLINE, raw.start_session(&pair, legacy)).await??;
        Ok(raw)
    }

    async fn afc(&self) -> Result<AfcClient, Report> {
        Ok(AfcClient::new(
            self.service(&AfcClient::service_name()).await?,
        ))
    }

    async fn inventory(&self) -> Result<InstallationProxyClient, Report> {
        Ok(InstallationProxyClient::new(
            self.service(&InstallationProxyClient::service_name())
                .await?,
        ))
    }

    pub fn confirmed(&self) -> Value {
        self.with_route(json!({"event":"installed","Udid":self.id(),
               "ConnectionType":self.route.label(),"confirmed":true}))
    }

    async fn lookup(&self, identity: &Identity<'_>) -> Result<Option<Plist>, Report> {
        let mut client = self
            .inventory()
            .await
            .context("device inventory unconfirmed")?;
        let mut options = Dictionary::new();
        options.insert("ApplicationType".into(), "User".into());
        options.insert(
            "BundleIDs".into(),
            Plist::Array(vec![identity.bundle_id.into()]),
        );
        let mut request = Dictionary::new();
        request.insert("Command".into(), "Lookup".into());
        request.insert("ClientOptions".into(), Plist::Dictionary(options));
        send_frame(&mut client.idevice, &request, IO_DEADLINE).await?;
        let reply = read_frame(&mut client.idevice, IO_DEADLINE).await?;

        if proxy_error(&reply) {
            bail!("device inventory unconfirmed");
        }
        let apps = reply
            .get("LookupResult")
            .and_then(Plist::as_dictionary)
            .context("device inventory unconfirmed")?;
        let entry = apps.get(identity.bundle_id);
        if let Some(value) = entry {
            if value
                .as_dictionary()
                .and_then(|d| d.get("CFBundleIdentifier"))
                .and_then(Plist::as_string)
                != Some(identity.bundle_id)
            {
                bail!("device inventory unconfirmed");
            }
        }
        Ok(entry.cloned())
    }

    pub async fn confirm(&self, identity: &Identity<'_>) -> Result<(), Report> {
        let entry = self
            .lookup(identity)
            .await
            .context("device inventory unconfirmed")?;
        if !entry.as_ref().is_some_and(|app| identity.matches(app)) {
            bail!("device inventory unconfirmed");
        }
        self.assert_route()
            .await
            .context("device inventory unconfirmed")?;
        Ok(())
    }

    pub async fn install(
        &self,
        path: &Path,
        identity: &Identity<'_>,
        bundle: bool,
    ) -> Result<(), Report> {
        let archive = if bundle {
            crate::emit(json!({"event":"progress","stage":"pack"}));
            let source = path.to_owned();
            Some(tokio::task::spawn_blocking(move || transfer_ipa::pack(&source)).await??)
        } else {
            None
        };
        let path = archive.as_ref().map_or(path, |temp| temp.path());
        let phone = self.phone().await?;
        if phone.is_null() || !path.is_file() {
            bail!("device install request invalid");
        }
        if bundle {
            crate::emit(json!({"event":"progress","stage":"services"}));
        }
        let upgrade = self
            .lookup(identity)
            .await
            .context("device inventory unconfirmed")?
            .is_some();
        let mut afc = self.afc().await?;

        let stem = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let remote = format!("PublicStaging/Signflow-{}-{stem}.ipa", std::process::id());
        let result = async {
            let mut transfer = Transfer {
                total: fs::metadata(path).await?.len(),
                ..Default::default()
            };
            if bundle {
                transfer.report(0);
            }
            upload_file(&mut afc, path, &remote, bundle.then_some(&mut transfer)).await?;
            self.assert_route().await?;
            let mut proxy = self.inventory().await?;
            if bundle {
                crate::emit(json!({"event":"progress","stage":"install"}));
            }
            install_package(&mut proxy, &remote, false, upgrade)
                .await
                .context("device install rejected")?;
            if bundle {
                crate::emit(json!({"event":"progress","stage":"verify"}));
            }
            drop(proxy);
            after_install_dispatch(self.confirm(identity).await)
        }
        .await;
        // Best effort on the already-open channel, no reconnect, and only our unique staging path.
        let _ = timeout(Duration::from_secs(2), afc.remove(&remote)).await;
        result
    }
}

async fn afc_io<T>(
    operation: impl Future<Output = Result<T, idevice::IdeviceError>>,
) -> Result<T, Report> {
    Ok(timeout(Duration::from_secs(60), operation)
        .await
        .context("transfer stalled")??)
}

#[derive(Default)]
struct Transfer {
    total: u64,
    sent: u64,
    last: Option<u64>,
}

impl Transfer {
    fn advance(&mut self, bytes: u64) -> Option<u64> {
        self.sent += bytes;
        let percent = (self.sent * 100).checked_div(self.total)?.min(100);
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
    let mut source = fs::File::open(path).await?;
    let mut target = afc_io(afc.open(remote, AfcFopenMode::WrOnly)).await?;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let size = source.read(&mut buffer).await?;
        if size == 0 {
            break;
        }
        afc_io(target.write_entire(&buffer[..size])).await?;
        if let Some(t) = progress.as_mut() {
            t.report(size as u64);
        }
    }
    afc_io(target.close()).await?;
    Ok(())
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
        let build = info.get("CFBundleVersion");
        info.get("CFBundleIdentifier").and_then(Plist::as_string) == Some(self.bundle_id)
            && info
                .get("CFBundleShortVersionString")
                .and_then(Plist::as_string)
                == Some(self.version)
            && (build.and_then(Plist::as_string) == Some(self.build)
                || build
                    .and_then(Plist::as_unsigned_integer)
                    .is_some_and(|n| n.to_string() == self.build))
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
        None => Ok(None),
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
    let flat = format!("{error:#}").to_lowercase();
    for (context, code) in [
        ("apple bridge unavailable", "bridge"),
        ("transfer stalled", "stalled"),
        ("wi-fi trust required", "untrusted"),
        ("usb trust required", "usb_untrusted"),
        ("wi-fi service not encrypted", "not_encrypted"),
        ("device inventory unconfirmed", "unconfirmed"),
        ("disconnected", "disconnected"),
        ("changed", "disconnected"),
        ("ambiguous", "multiple"),
    ] {
        if flat.contains(context) {
            return code;
        }
    }
    "device"
}

pub async fn bridge(request: Value) -> Result<Value, Report> {
    match request["action"].as_str() {
        Some("list") => {
            let devices = devices(&UsbmuxdAddr::default()).await?;
            #[cfg(windows)]
            if devices.is_empty() && request["usb_only"].as_bool() != Some(true) {
                if let Some(target) = bonjour::discover().await {
                    return Ok(
                        json!({"event":"device_list","devices":[{"Udid":target.id,"ConnectionType":"Network"}]}),
                    );
                }
            }
            let known = devices
                .into_iter()
                .filter_map(|d| Route::of(&d).map(|r| (d.udid, r, d.device_id)))
                .filter(|(id, route, device_id)| valid_udid(id) && *device_id > 0 &&
                    (request["usb_only"].as_bool() != Some(true) || *route == Route::Usb))
                .map(|(id, route, device_id)| json!({"Udid": id, "ConnectionType": route.label(), "MuxDeviceID": device_id}))
                .collect::<Vec<_>>();
            Ok(json!({"event":"device_list", "devices": known}))
        }
        Some("describe" | "install_ipa" | "confirm") => {
            let udid = text(&request, "udid")?;
            let route = Route::parse(request["transport"].as_str())?;
            let endpoint = Endpoint::open(udid, route, requested_id(&request)?).await?;
            match request["action"].as_str() {
                Some("describe") => Ok(json!({"event":"device", "phone":endpoint.phone().await?})),
                Some("install_ipa") => {
                    let path = Path::new(text(&request, "path")?);
                    if !path
                        .extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("ipa"))
                    {
                        bail!("expected a signed IPA");
                    }
                    endpoint
                        .install(path, &Identity::read(&request)?, false)
                        .await?;
                    Ok(endpoint.confirmed())
                }
                Some("confirm") => {
                    endpoint.confirm(&Identity::read(&request)?).await?;
                    Ok(endpoint.confirmed())
                }
                _ => unreachable!(),
            }
        }
        _ => bail!("unsupported device request"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
