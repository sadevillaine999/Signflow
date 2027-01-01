use super::{
    IO_DEADLINE, LABEL, Route, begin_pinned_session_with_config, build_pinned_tls_config,
    connect_device_nodelay, connect_mux_nodelay, devices, lock_get_value, lock_set_value,
    lock_start_service, lock_unpair, pinned_tls_with_config, read_frame, read_frame_with_limit,
    read_pair_record_nodelay, select, send_frame, valid_udid,
};
use idevice::{
    Idevice, IdeviceError, IdeviceService,
    afc::{AfcClient, errors::AfcError, opcode::AfcFopenMode},
    amfi::AmfiClient,
    diagnostics_relay::DiagnosticsRelayClient,
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    pairing_file::PairingFile,
    usbmuxd::{UsbmuxdAddr, UsbmuxdDevice},
};
use plist::{Dictionary, Value as Plist};
use rootcause::{option_ext::OptionExt, prelude::*};
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs1::DecodeRsaPublicKey,
    pkcs1v15::SigningKey,
    pkcs8::{EncodePrivateKey, LineEnding, SubjectPublicKeyInfo},
    rand_core::RngCore,
    traits::PublicKeyParts,
};
use rustls::ClientConfig;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, sleep, timeout};
use x509_cert::{
    builder::{Builder, CertificateBuilder, Profile},
    der::{EncodePem, asn1::GeneralizedTime},
    name::Name,
    serial_number::SerialNumber,
    time::{Time, Validity},
};
use zeroize::Zeroizing;

const MAX_PAIR_TIMEOUT_SECS: u64 = 90;
const MIN_PAIR_TIMEOUT_SECS: u64 = 5;
const DEVICE_PROBE_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DeviceActionError {
    PasswordProtected,
    UserDeniedPairing,
    PairTimeout,
    NotPaired,
    UsbRequired,
    InvalidBundleId,
    SystemAppForbidden,
    UnsupportedCommand,
    ServiceUnavailable(&'static str),
    InvalidHostId,
}

impl DeviceActionError {
    pub(crate) fn reason_code(&self) -> &'static str {
        match self {
            Self::PasswordProtected => "password_protected",
            Self::UserDeniedPairing => "user_denied",
            Self::PairTimeout => "pair_timeout",
            Self::NotPaired => "not_paired",
            Self::UsbRequired => "usb_required",
            Self::InvalidBundleId => "invalid_bundle_id",
            Self::SystemAppForbidden => "system_app_forbidden",
            Self::UnsupportedCommand => "unsupported_command",
            Self::ServiceUnavailable(_) => "service_unavailable",
            Self::InvalidHostId => "invalid_host_id",
        }
    }
}

impl std::fmt::Display for DeviceActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PasswordProtected => f.write_str("device is passcode-locked"),
            Self::UserDeniedPairing => f.write_str("user denied pairing trust"),
            Self::PairTimeout => f.write_str("pairing confirmation timed out"),
            Self::NotPaired => f.write_str("device is not paired with this PC"),
            Self::UsbRequired => f.write_str("USB connection is required"),
            Self::InvalidBundleId => f.write_str("invalid application bundle identifier"),
            Self::SystemAppForbidden => f.write_str("refusing to uninstall Apple system app"),
            Self::UnsupportedCommand => f.write_str("unsupported device power command"),
            Self::ServiceUnavailable(svc) => write!(f, "device service unavailable: {svc}"),
            Self::InvalidHostId => f.write_str("pairing record is missing a valid HostID"),
        }
    }
}

pub(crate) fn action_reason(error: &Report) -> Option<&'static str> {
    error
        .iter_reports()
        .find_map(|node| node.downcast_current_context::<DeviceActionError>())
        .map(DeviceActionError::reason_code)
}

pub(crate) fn model_name(product_type: &str) -> &str {
    match product_type {
        "iPhone10,1" | "iPhone10,4" => "iPhone 8",
        "iPhone10,2" | "iPhone10,5" => "iPhone 8 Plus",
        "iPhone10,3" | "iPhone10,6" => "iPhone X",
        "iPhone11,2" => "iPhone XS",
        "iPhone11,4" | "iPhone11,6" => "iPhone XS Max",
        "iPhone11,8" => "iPhone XR",
        "iPhone12,1" => "iPhone 11",
        "iPhone12,3" => "iPhone 11 Pro",
        "iPhone12,5" => "iPhone 11 Pro Max",
        "iPhone12,8" => "iPhone SE (2nd gen)",
        "iPhone13,1" => "iPhone 12 mini",
        "iPhone13,2" => "iPhone 12",
        "iPhone13,3" => "iPhone 12 Pro",
        "iPhone13,4" => "iPhone 12 Pro Max",
        "iPhone14,2" => "iPhone 13 Pro",
        "iPhone14,3" => "iPhone 13 Pro Max",
        "iPhone14,4" => "iPhone 13 mini",
        "iPhone14,5" => "iPhone 13",
        "iPhone14,6" => "iPhone SE (3rd gen)",
        "iPhone14,7" => "iPhone 14",
        "iPhone14,8" => "iPhone 14 Plus",
        "iPhone15,2" => "iPhone 14 Pro",
        "iPhone15,3" => "iPhone 14 Pro Max",
        "iPhone15,4" => "iPhone 15",
        "iPhone15,5" => "iPhone 15 Plus",
        "iPhone16,1" => "iPhone 15 Pro",
        "iPhone16,2" => "iPhone 15 Pro Max",
        "iPhone17,1" => "iPhone 16 Pro",
        "iPhone17,2" => "iPhone 16 Pro Max",
        "iPhone17,3" => "iPhone 16",
        "iPhone17,4" => "iPhone 16 Plus",
        "iPhone17,5" => "iPhone 16e",
        "iPhone18,1" => "iPhone 17 Pro",
        "iPhone18,2" => "iPhone 17 Pro Max",
        "iPhone18,3" => "iPhone 17",
        "iPhone18,4" => "iPhone 17 Air",
        "iPad13,18" | "iPad13,19" => "iPad (10th gen)",
        "iPad14,3" | "iPad14,4" => "iPad Pro 11-inch (4th gen)",
        "iPad14,5" | "iPad14,6" => "iPad Pro 12.9-inch (6th gen)",
        "iPad16,3" | "iPad16,4" => "iPad Pro 11-inch (M4)",
        "iPad16,5" | "iPad16,6" => "iPad Pro 13-inch (M4)",
        other => other,
    }
}

fn validate_user_bundle_id(bundle_id: &str) -> Result<(), Report> {
    if bundle_id.is_empty()
        || bundle_id.len() > 255
        || bundle_id.starts_with('.')
        || bundle_id.ends_with('.')
        || bundle_id.contains("..")
        || !bundle_id.contains('.')
        || !bundle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!(DeviceActionError::InvalidBundleId);
    }
    let lowered = bundle_id.to_ascii_lowercase();
    if lowered == "com.apple" || lowered.starts_with("com.apple.") {
        bail!(DeviceActionError::SystemAppForbidden);
    }
    Ok(())
}

struct PairCerts {
    root_cert: Vec<u8>,
    root_priv: Vec<u8>,
    host_cert: Vec<u8>,
    host_priv: Vec<u8>,
    dev_cert: Vec<u8>,
}

fn random_serial(rng: &mut impl RngCore) -> Result<SerialNumber, Report> {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    SerialNumber::new(&bytes).map_err(|e| report!("invalid serial number: {e}").into_dynamic())
}

async fn generate_pair_certificates(device_public_key_pem: Vec<u8>) -> Result<PairCerts, Report> {
    tokio::task::spawn_blocking(move || -> Result<PairCerts, Report> {
        let pem_str = std::str::from_utf8(&device_public_key_pem)
            .context("device public key is not valid UTF-8 PEM")?;
        let device_public_key = RsaPublicKey::from_pkcs1_pem(pem_str)
            .map_err(|e| report!("invalid device RSA PKCS#1 public key: {e}"))?;
        let bits = device_public_key.size().saturating_mul(8);
        if !(1024..=16384).contains(&bits) {
            bail!("unsupported device RSA key length ({bits} bits)");
        }

        let mut rng = rsa::rand_core::OsRng;
        let root_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| report!("failed to generate root pairing keypair: {e}"))?;
        let host_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| report!("failed to generate host pairing keypair: {e}"))?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let not_before = now.saturating_sub(Duration::from_secs(24 * 60 * 60));
        let not_after = now + Duration::from_secs(365 * 10 * 24 * 60 * 60);
        let validity = Validity {
            not_before: Time::GeneralTime(
                GeneralizedTime::from_unix_duration(not_before)
                    .map_err(|e| report!("invalid not_before time: {e}"))?,
            ),
            not_after: Time::GeneralTime(
                GeneralizedTime::from_unix_duration(not_after)
                    .map_err(|e| report!("invalid not_after time: {e}"))?,
            ),
        };

        let root_signing_key = SigningKey::<Sha256>::new(root_key.clone());
        let root_subject = Name::from_str("CN=Signflow Root CA")
            .map_err(|e| report!("invalid root CA subject name: {e}"))?;
        let host_subject = Name::from_str("CN=Signflow Host")
            .map_err(|e| report!("invalid host cert subject name: {e}"))?;
        let dev_subject = Name::from_str("CN=Device")
            .map_err(|e| report!("invalid device cert subject name: {e}"))?;

        let root_spki = SubjectPublicKeyInfo::from_key(RsaPublicKey::from(&root_key))
            .map_err(|e| report!("failed to encode root public key SPKI: {e}"))?;
        let host_spki = SubjectPublicKeyInfo::from_key(RsaPublicKey::from(&host_key))
            .map_err(|e| report!("failed to encode host public key SPKI: {e}"))?;
        let dev_spki = SubjectPublicKeyInfo::from_key(device_public_key)
            .map_err(|e| report!("failed to encode device public key SPKI: {e}"))?;

        let root_cert = CertificateBuilder::new(
            Profile::Root,
            random_serial(&mut rng)?,
            validity,
            root_subject.clone(),
            root_spki,
            &root_signing_key,
        )
        .map_err(|e| report!("failed to initialize root cert builder: {e}"))?
        .build()
        .map_err(|e| report!("failed to sign root CA cert: {e}"))?;

        let host_cert = CertificateBuilder::new(
            Profile::Leaf {
                issuer: root_subject.clone(),
                enable_key_agreement: false,
                enable_key_encipherment: true,
            },
            random_serial(&mut rng)?,
            validity,
            host_subject,
            host_spki,
            &root_signing_key,
        )
        .map_err(|e| report!("failed to initialize host cert builder: {e}"))?
        .build()
        .map_err(|e| report!("failed to sign host cert: {e}"))?;

        let dev_cert = CertificateBuilder::new(
            Profile::Leaf {
                issuer: root_subject,
                enable_key_agreement: false,
                enable_key_encipherment: true,
            },
            random_serial(&mut rng)?,
            validity,
            dev_subject,
            dev_spki,
            &root_signing_key,
        )
        .map_err(|e| report!("failed to initialize device cert builder: {e}"))?
        .build()
        .map_err(|e| report!("failed to sign device cert: {e}"))?;

        let root_cert_pem = root_cert
            .to_pem(LineEnding::LF)
            .map_err(|e| report!("failed to serialize root cert PEM: {e}"))?;
        let host_cert_pem = host_cert
            .to_pem(LineEnding::LF)
            .map_err(|e| report!("failed to serialize host cert PEM: {e}"))?;
        let dev_cert_pem = dev_cert
            .to_pem(LineEnding::LF)
            .map_err(|e| report!("failed to serialize device cert PEM: {e}"))?;
        let root_priv_pem = root_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| report!("failed to serialize root private key PEM: {e}"))?;
        let host_priv_pem = host_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| report!("failed to serialize host private key PEM: {e}"))?;

        Ok(PairCerts {
            root_cert: root_cert_pem.into_bytes(),
            root_priv: root_priv_pem.as_bytes().to_vec(),
            host_cert: host_cert_pem.into_bytes(),
            host_priv: host_priv_pem.as_bytes().to_vec(),
            dev_cert: dev_cert_pem.into_bytes(),
        })
    })
    .await
    .context("pairing keygen worker failed")?
}

enum DeviceTransport {
    Mux { addr: UsbmuxdAddr, device_id: u32 },
    #[cfg(windows)]
    Direct(Box<super::bonjour::Target>),
}

impl DeviceTransport {
    async fn connect_port(&self, port: u16) -> Result<Idevice, Report> {
        match self {
            Self::Mux { addr, device_id } => Ok(timeout(
                IO_DEADLINE,
                connect_device_nodelay(addr, *device_id, *device_id, port),
            )
            .await??),
            #[cfg(windows)]
            Self::Direct(target) => timeout(IO_DEADLINE, target.connect(port)).await?,
        }
    }
}

struct TrustedSession {
    transport: DeviceTransport,
    lockdown: LockdownClient,
    tls_cfg: Arc<ClientConfig>,
    route: Route,
    _heartbeat: Option<super::HeartbeatGuard>,
}

impl TrustedSession {
    async fn open_service_raw(&mut self, service_name: &str) -> Result<Idevice, Report> {
        let (port, ssl) = lock_start_service(&mut self.lockdown, service_name, IO_DEADLINE)
            .await
            .map_err(|_| report!(DeviceActionError::ServiceUnavailable("start_service")))?;
        if port == 0 {
            bail!(DeviceActionError::ServiceUnavailable("port zero"));
        }
        let raw = self.transport.connect_port(port).await?;
        if !ssl {
            if self.route == Route::Network {
                bail!(super::DeviceError::NotEncrypted);
            }
            return Ok(raw);
        }
        pinned_tls_with_config(raw, &self.tls_cfg).await
    }

    async fn ensure_wifi_heartbeat(&mut self) {
        if self.route != Route::Network || self._heartbeat.is_some() {
            return;
        }
        if let Ok(stream) = self.open_service_raw(super::HEARTBEAT_SERVICE).await
            && let Ok(guard) = super::HeartbeatGuard::start(stream).await
        {
            self._heartbeat = Some(guard);
        }
    }

    async fn open_service(&mut self, service_name: &str) -> Result<Idevice, Report> {
        if service_name != super::HEARTBEAT_SERVICE {
            self.ensure_wifi_heartbeat().await;
        }
        self.open_service_raw(service_name).await
    }
}

async fn verify_lockdown_udid(lockdown: &mut LockdownClient, expected_udid: &str) -> Result<(), Report> {
    let mut req = Dictionary::new();
    req.insert("Label".into(), Plist::String(LABEL.into()));
    req.insert("Request".into(), Plist::String("GetValue".into()));
    req.insert("Key".into(), Plist::String("UniqueDeviceID".into()));
    send_frame(&mut lockdown.idevice, &req, IO_DEADLINE)
        .await
        .context(super::DeviceError::RouteDisconnected(
            "selected device identity changed",
        ))?;
    let reply = read_frame(&mut lockdown.idevice, IO_DEADLINE)
        .await
        .context(super::DeviceError::RouteDisconnected(
            "selected device identity changed",
        ))?;
    if reply.contains_key("Error") {
        bail!(super::DeviceError::RouteDisconnected(
            "selected device identity changed",
        ));
    }
    if reply.get("Value").and_then(Plist::as_string) != Some(expected_udid) {
        bail!(super::DeviceError::RouteDisconnected(
            "selected device identity changed",
        ));
    }
    Ok(())
}

async fn begin_pair_verified_session(
    raw: Idevice,
    pair: &PairingFile,
    tls_cfg: &Arc<ClientConfig>,
    expected_udid: &str,
) -> Result<LockdownClient, Report> {
    let mut lockdown = match begin_pinned_session_with_config(raw, pair, tls_cfg).await {
        Ok(session) => session,
        Err(err) => {
            if action_reason(&err) == Some("password_protected") {
                return Err(err);
            }
            return Err(err.context(DeviceActionError::NotPaired).into());
        }
    };
    verify_lockdown_udid(&mut lockdown, expected_udid).await?;
    Ok(lockdown)
}

async fn open_trusted_session(
    addr: &UsbmuxdAddr,
    udid: &str,
    route: Route,
    expected_id: Option<u32>,
) -> Result<TrustedSession, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    let mux_list = devices(addr).await?;
    if mux_list.is_empty() && route == Route::Network && expected_id.is_none() {
        #[cfg(windows)]
        {
            let target = super::bonjour::discover_target(Some(udid))
                .await
                .context(super::DeviceError::RouteDisconnected(
                    "selected device disconnected",
                ))?;
            if target.id != udid {
                bail!(super::DeviceError::RouteDisconnected(
                    "selected device identity changed",
                ));
            }
            let pair = target.pair.clone();
            let tls_cfg = build_pinned_tls_config(&pair).context(DeviceActionError::NotPaired)?;
            let transport = DeviceTransport::Direct(Box::new(target));
            let raw = transport.connect_port(LockdownClient::LOCKDOWND_PORT).await?;
            let lockdown = begin_pair_verified_session(raw, &pair, &tls_cfg, udid).await?;
            return Ok(TrustedSession {
                transport,
                lockdown,
                tls_cfg,
                route,
                _heartbeat: None,
            });
        }
    }

    if route == Route::Usb
        && !mux_list
            .iter()
            .any(|d| d.udid == udid && Route::of(d) == Some(Route::Usb))
        && mux_list
            .iter()
            .any(|d| d.udid == udid && Route::of(d) == Some(Route::Network))
    {
        bail!(DeviceActionError::UsbRequired);
    }

    let chosen = select(&mux_list, udid, route)?.clone();
    if expected_id.is_some_and(|id| id != chosen.device_id) {
        bail!(super::DeviceError::RouteDisconnected(
            "selected device route changed",
        ));
    }

    let pair = timeout(
        IO_DEADLINE,
        read_pair_record_nodelay(addr, chosen.device_id, &chosen.udid),
    )
    .await
    .context(DeviceActionError::NotPaired)?
    .context(DeviceActionError::NotPaired)?;
    if pair.host_id.is_empty() {
        bail!(DeviceActionError::InvalidHostId);
    }
    if pair.udid.as_deref().is_some_and(|id| id != udid) {
        bail!(DeviceActionError::NotPaired);
    }
    let tls_cfg = build_pinned_tls_config(&pair).context(DeviceActionError::NotPaired)?;
    let transport = DeviceTransport::Mux {
        addr: addr.clone(),
        device_id: chosen.device_id,
    };
    let raw = transport.connect_port(LockdownClient::LOCKDOWND_PORT).await?;
    let lockdown = begin_pair_verified_session(raw, &pair, &tls_cfg, udid).await?;

    Ok(TrustedSession {
        transport,
        lockdown,
        tls_cfg,
        route,
        _heartbeat: None,
    })
}

async fn read_device_info_fields(
    lockdown: &mut LockdownClient,
) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    if let Ok(Plist::Dictionary(dict)) =
        lock_get_value(lockdown, None, None, Duration::from_secs(2)).await
    {
        let get_str = |k: &str| dict.get(k).and_then(Plist::as_string).map(str::to_owned);
        return (
            get_str("DeviceName"),
            get_str("ProductType"),
            get_str("ProductVersion"),
            get_str("BuildVersion"),
        );
    }
    let mut name = None;
    let mut product = None;
    let mut version = None;
    let mut build = None;
    for (slot, key) in [
        (&mut name, "DeviceName"),
        (&mut product, "ProductType"),
        (&mut version, "ProductVersion"),
        (&mut build, "BuildVersion"),
    ] {
        if let Ok(val) = lock_get_value(lockdown, Some(key), None, Duration::from_secs(1)).await {
            *slot = val.as_string().map(str::to_owned);
        }
    }
    (name, product, version, build)
}

fn plist_u64(val: &Plist) -> Option<u64> {
    val.as_unsigned_integer()
        .or_else(|| val.as_signed_integer().and_then(|s| u64::try_from(s).ok()))
}

async fn probe_single_mux_device(addr: &UsbmuxdAddr, dev: &UsbmuxdDevice) -> Value {
    let route = Route::of(dev).unwrap_or(Route::Usb);
    let mut name: Option<String> = None;
    let mut product: Option<String> = None;
    let mut version: Option<String> = None;
    let mut build: Option<String> = None;

    if route == Route::Usb
        && let Ok(Ok(raw)) = timeout(
            Duration::from_secs(2),
            connect_device_nodelay(addr, dev.device_id, dev.device_id, LockdownClient::LOCKDOWND_PORT),
        )
        .await
    {
        let mut plain = LockdownClient::new(raw);
        let (n, p, v, b) = read_device_info_fields(&mut plain).await;
        name = n;
        product = p;
        version = v;
        build = b;
    }

    let mut paired = false;
    let mut trusted = false;
    let mut pair_status = "unpaired";
    let mut wifi_sync: Option<bool> = None;
    let mut battery_level: Option<u64> = None;
    let mut battery_charging: Option<bool> = None;
    let mut disk_total: Option<u64> = None;
    let mut disk_free: Option<u64> = None;
    let mut dev_mode: Option<bool> = None;

    if let Ok(Ok(pair)) = timeout(
        Duration::from_secs(2),
        read_pair_record_nodelay(addr, dev.device_id, &dev.udid),
    )
    .await
    {
        paired = true;
        pair_status = "untrusted";
        if let Ok(tls_cfg) = build_pinned_tls_config(&pair)
            && let Ok(Ok(raw)) = timeout(
                Duration::from_secs(2),
                connect_device_nodelay(
                    addr,
                    dev.device_id,
                    dev.device_id,
                    LockdownClient::LOCKDOWND_PORT,
                ),
            )
            .await
            && let Ok(mut lockdown) = begin_pinned_session_with_config(raw, &pair, &tls_cfg).await
        {
            trusted = true;
            pair_status = "trusted";
            if name.is_none() || product.is_none() || version.is_none() || build.is_none() {
                let (n, p, v, b) = read_device_info_fields(&mut lockdown).await;
                if name.is_none() {
                    name = n;
                }
                if product.is_none() {
                    product = p;
                }
                if version.is_none() {
                    version = v;
                }
                if build.is_none() {
                    build = b;
                }
            }
            if let Ok(v) = lock_get_value(
                &mut lockdown,
                Some("EnableWifiConnections"),
                Some("com.apple.mobile.wireless_lockdown"),
                Duration::from_secs(2),
            )
            .await
            {
                wifi_sync = v.as_boolean();
            }
            if let Ok(Plist::Dictionary(bdict)) = lock_get_value(
                &mut lockdown,
                None,
                Some("com.apple.mobile.battery"),
                Duration::from_secs(2),
            )
            .await
            {
                battery_level = bdict.get("BatteryCurrentCapacity").and_then(plist_u64);
                battery_charging = bdict.get("BatteryIsCharging").and_then(Plist::as_boolean);
            }
            if let Ok(Plist::Dictionary(ddict)) = lock_get_value(
                &mut lockdown,
                None,
                Some("com.apple.disk_usage"),
                Duration::from_secs(2),
            )
            .await
            {
                disk_total = ddict.get("TotalDataCapacity").and_then(plist_u64);
                disk_free = ddict.get("TotalDataAvailable").and_then(plist_u64);
            }
            let mut ts = TrustedSession {
                transport: DeviceTransport::Mux {
                    addr: addr.clone(),
                    device_id: dev.device_id,
                },
                lockdown,
                tls_cfg,
                route,
                _heartbeat: None,
            };
            if let Ok(mut stream) = ts.open_service(&AmfiClient::service_name()).await {
                let mut req = Dictionary::new();
                req.insert("action".into(), 3u64.into());
                if send_frame(&mut stream, &req, Duration::from_secs(2))
                    .await
                    .is_ok()
                    && let Ok(reply) = read_frame(&mut stream, Duration::from_secs(2)).await
                    && reply.get("success").and_then(Plist::as_boolean) == Some(true)
                {
                    dev_mode = reply.get("status").and_then(Plist::as_boolean);
                }
            }
        }
    }

    let prod = product.as_deref().unwrap_or("iPhone");
    json!({
        "Udid": dev.udid,
        "ConnectionType": route.label(),
        "MuxDeviceID": dev.device_id,
        "DeviceName": name.unwrap_or_else(|| "iPhone".into()),
        "ProductType": prod,
        "ModelName": model_name(prod),
        "ProductVersion": version.unwrap_or_default(),
        "BuildVersion": build.unwrap_or_default(),
        "Paired": paired,
        "Trusted": trusted,
        "PairStatus": pair_status,
        "WifiSyncEnabled": wifi_sync,
        "BatteryLevel": battery_level,
        "BatteryCharging": battery_charging,
        "DiskTotalBytes": disk_total,
        "DiskFreeBytes": disk_free,
        "DeveloperModeEnabled": dev_mode,
    })
}

fn degraded_mux_entry(dev: &UsbmuxdDevice, route: Route) -> Value {
    json!({
        "Udid": dev.udid,
        "ConnectionType": route.label(),
        "MuxDeviceID": dev.device_id,
        "DeviceName": "iPhone",
        "ProductType": "iPhone",
        "ModelName": "iPhone",
        "ProductVersion": "",
        "BuildVersion": "",
        "Paired": false,
        "Trusted": false,
        "PairStatus": "untrusted",
        "WifiSyncEnabled": Value::Null,
        "BatteryLevel": Value::Null,
        "BatteryCharging": Value::Null,
        "DiskTotalBytes": Value::Null,
        "DiskFreeBytes": Value::Null,
        "DeveloperModeEnabled": Value::Null,
    })
}

pub(crate) async fn devices_overview_on(
    addr: &UsbmuxdAddr,
    usb_only: bool,
) -> Result<Value, Report> {
    let raw_devices = devices(addr).await?;
    #[cfg(windows)]
    if raw_devices.is_empty()
        && !usb_only
        && let Some(target) = super::bonjour::discover_target(None).await
    {
        let mut entry = json!({
            "Udid": target.id,
            "ConnectionType": "Network",
            "MuxDeviceID": Value::Null,
            "DeviceName": "iPhone",
            "ProductType": "iPhone",
            "ModelName": "iPhone",
            "ProductVersion": "",
            "BuildVersion": "",
            "Paired": true,
            "Trusted": false,
            "PairStatus": "untrusted",
            "WifiSyncEnabled": Value::Null,
            "BatteryLevel": Value::Null,
            "BatteryCharging": Value::Null,
            "DiskTotalBytes": Value::Null,
            "DiskFreeBytes": Value::Null,
            "DeveloperModeEnabled": Value::Null,
        });
        if let Ok(tls_cfg) = build_pinned_tls_config(&target.pair)
            && let Ok(Ok(raw)) =
                timeout(Duration::from_secs(2), target.connect(LockdownClient::LOCKDOWND_PORT))
                    .await
            && let Ok(mut lockdown) =
                begin_pinned_session_with_config(raw, &target.pair, &tls_cfg).await
        {
            let (n, p, v, b) = read_device_info_fields(&mut lockdown).await;
            let prod = p.as_deref().unwrap_or("iPhone");
            entry["DeviceName"] = json!(n.unwrap_or_else(|| "iPhone".into()));
            entry["ProductType"] = json!(prod);
            entry["ModelName"] = json!(model_name(prod));
            entry["ProductVersion"] = json!(v.unwrap_or_default());
            entry["BuildVersion"] = json!(b.unwrap_or_default());
            entry["Trusted"] = json!(true);
            entry["PairStatus"] = json!("trusted");
            if let Ok(v) = lock_get_value(
                &mut lockdown,
                Some("EnableWifiConnections"),
                Some("com.apple.mobile.wireless_lockdown"),
                Duration::from_secs(2),
            )
            .await
            {
                entry["WifiSyncEnabled"] = json!(v.as_boolean());
            }
            if let Ok(Plist::Dictionary(bdict)) = lock_get_value(
                &mut lockdown,
                None,
                Some("com.apple.mobile.battery"),
                Duration::from_secs(2),
            )
            .await
            {
                entry["BatteryLevel"] =
                    json!(bdict.get("BatteryCurrentCapacity").and_then(plist_u64));
                entry["BatteryCharging"] =
                    json!(bdict.get("BatteryIsCharging").and_then(Plist::as_boolean));
            }
            if let Ok(Plist::Dictionary(ddict)) = lock_get_value(
                &mut lockdown,
                None,
                Some("com.apple.disk_usage"),
                Duration::from_secs(2),
            )
            .await
            {
                entry["DiskTotalBytes"] =
                    json!(ddict.get("TotalDataCapacity").and_then(plist_u64));
                entry["DiskFreeBytes"] =
                    json!(ddict.get("TotalDataAvailable").and_then(plist_u64));
            }
            let mut ts = TrustedSession {
                transport: DeviceTransport::Direct(Box::new(target)),
                lockdown,
                tls_cfg,
                route: Route::Network,
                _heartbeat: None,
            };
            if let Ok(mut stream) = ts.open_service(&AmfiClient::service_name()).await {
                let mut req = Dictionary::new();
                req.insert("action".into(), 3u64.into());
                if send_frame(&mut stream, &req, Duration::from_secs(2))
                    .await
                    .is_ok()
                    && let Ok(reply) = read_frame(&mut stream, Duration::from_secs(2)).await
                    && reply.get("success").and_then(Plist::as_boolean) == Some(true)
                {
                    entry["DeveloperModeEnabled"] =
                        json!(reply.get("status").and_then(Plist::as_boolean));
                }
            }
        }
        return Ok(json!({"event": "devices_overview", "devices": [entry]}));
    }

    let mut set = tokio::task::JoinSet::new();
    let mut index = 0usize;
    for dev in raw_devices {
        let Some(route) = Route::of(&dev) else {
            continue;
        };
        if !valid_udid(&dev.udid) || dev.device_id == 0 || (usb_only && route != Route::Usb) {
            continue;
        }
        let idx = index;
        index += 1;
        let addr_c = addr.clone();
        set.spawn(async move {
            let entry = timeout(DEVICE_PROBE_TIMEOUT, probe_single_mux_device(&addr_c, &dev))
                .await
                .unwrap_or_else(|_| degraded_mux_entry(&dev, route));
            (idx, entry)
        });
    }

    let mut collected = Vec::with_capacity(index);
    while let Some(res) = set.join_next().await {
        if let Ok(pair) = res {
            collected.push(pair);
        }
    }
    collected.sort_by_key(|(idx, _)| *idx);
    let out = collected.into_iter().map(|(_, entry)| entry).collect::<Vec<_>>();
    Ok(json!({"event": "devices_overview", "devices": out}))
}

pub(crate) async fn pair_device_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    expected_id: Option<u32>,
    timeout_secs: u64,
    poll_interval: Duration,
) -> Result<Value, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    let mux_list = devices(addr).await?;
    if !mux_list
        .iter()
        .any(|d| d.udid == udid && Route::of(d) == Some(Route::Usb))
        && mux_list
            .iter()
            .any(|d| d.udid == udid && Route::of(d) == Some(Route::Network))
    {
        bail!(DeviceActionError::UsbRequired);
    }
    let chosen = select(&mux_list, udid, Route::Usb)?.clone();
    if expected_id.is_some_and(|id| id != chosen.device_id) {
        bail!(super::DeviceError::RouteDisconnected(
            "selected device route changed",
        ));
    }

    let raw = timeout(
        IO_DEADLINE,
        connect_device_nodelay(
            addr,
            chosen.device_id,
            chosen.device_id,
            LockdownClient::LOCKDOWND_PORT,
        ),
    )
    .await??;
    let mut lockdown = LockdownClient::new(raw);

    let pub_key_val = lock_get_value(&mut lockdown, Some("DevicePublicKey"), None, IO_DEADLINE)
        .await
        .context("failed to read DevicePublicKey")?;
    let pub_key_pem = pub_key_val
        .as_data()
        .ok_or_else(|| report!("missing DevicePublicKey bytes"))?
        .to_vec();

    let wifi_mac = match lock_get_value(&mut lockdown, Some("WiFiAddress"), None, IO_DEADLINE).await {
        Ok(val) => val.as_string().unwrap_or("00:00:00:00:00:00").to_owned(),
        Err(_) => "00:00:00:00:00:00".to_owned(),
    };

    let certs = generate_pair_certificates(pub_key_pem.clone()).await?;
    let system_buid = {
        let mut buid_mux = timeout(IO_DEADLINE, connect_mux_nodelay(addr, chosen.device_id)).await??;
        timeout(IO_DEADLINE, buid_mux.get_buid()).await??
    };
    let host_id = uuid::Uuid::new_v4().to_string().to_uppercase();

    // Wire PairRecord MUST NOT include HostPrivateKey or RootPrivateKey.
    let mut wire_pair_record = Dictionary::new();
    wire_pair_record.insert("DevicePublicKey".into(), Plist::Data(pub_key_pem));
    wire_pair_record.insert("DeviceCertificate".into(), Plist::Data(certs.dev_cert));
    wire_pair_record.insert("HostCertificate".into(), Plist::Data(certs.host_cert));
    wire_pair_record.insert("HostID".into(), Plist::String(host_id.clone()));
    wire_pair_record.insert("RootCertificate".into(), Plist::Data(certs.root_cert));
    wire_pair_record.insert("WiFiMACAddress".into(), Plist::String(wifi_mac));
    wire_pair_record.insert("SystemBUID".into(), Plist::String(system_buid));

    let mut opts = Dictionary::new();
    opts.insert("ExtendedPairingErrors".into(), Plist::Boolean(true));
    let mut pair_req = Dictionary::new();
    pair_req.insert("Label".into(), Plist::String(LABEL.into()));
    pair_req.insert("Request".into(), Plist::String("Pair".into()));
    pair_req.insert("HostName".into(), Plist::String(LABEL.into()));
    pair_req.insert("ProtocolVersion".into(), Plist::String("2".into()));
    pair_req.insert("PairingOptions".into(), Plist::Dictionary(opts));
    pair_req.insert("PairRecord".into(), Plist::Dictionary(wire_pair_record.clone()));

    let wait_budget =
        Duration::from_secs(timeout_secs.clamp(MIN_PAIR_TIMEOUT_SECS, MAX_PAIR_TIMEOUT_SECS));
    let deadline = Instant::now() + wait_budget;
    let poll = poll_interval.clamp(Duration::from_millis(10), Duration::from_secs(2));

    let response = loop {
        send_frame(&mut lockdown.idevice, &pair_req, IO_DEADLINE).await?;
        let reply = read_frame(&mut lockdown.idevice, IO_DEADLINE).await?;
        if let Some(err_str) = reply.get("Error").and_then(Plist::as_string) {
            match err_str {
                "PairingDialogResponsePending" => {
                    let now = Instant::now();
                    if now >= deadline {
                        bail!(DeviceActionError::PairTimeout);
                    }
                    sleep(poll.min(deadline - now)).await;
                    continue;
                }
                "PasswordProtected" | "DeviceLocked" => {
                    bail!(DeviceActionError::PasswordProtected);
                }
                "UserDeniedPairing" | "UserDenied" => {
                    bail!(DeviceActionError::UserDeniedPairing);
                }
                other => bail!("device rejected pairing: {other}"),
            }
        }
        break reply;
    };

    let mut local_pair_record = wire_pair_record;
    local_pair_record.insert("RootPrivateKey".into(), Plist::Data(certs.root_priv));
    local_pair_record.insert("HostPrivateKey".into(), Plist::Data(certs.host_priv));
    if let Some(escrow) = response.get("EscrowBag").and_then(Plist::as_data) {
        local_pair_record.insert("EscrowBag".into(), Plist::Data(escrow.to_vec()));
    }
    local_pair_record.insert("UDID".into(), Plist::String(udid.to_owned()));

    let pairing_file = PairingFile::from_value(&Plist::Dictionary(local_pair_record))?;
    let tls_cfg = build_pinned_tls_config(&pairing_file)?;
    let mut verified_session =
        begin_pinned_session_with_config(lockdown.idevice, &pairing_file, &tls_cfg).await?;
    let mut stop_req = Dictionary::new();
    stop_req.insert("Label".into(), Plist::String(LABEL.into()));
    stop_req.insert("Request".into(), Plist::String("StopSession".into()));
    if let Some(sid) = &verified_session.session_id {
        stop_req.insert("SessionID".into(), Plist::String(sid.clone()));
    }
    if send_frame(&mut verified_session.idevice, &stop_req, IO_DEADLINE)
        .await
        .is_ok()
    {
        let _ = read_frame(&mut verified_session.idevice, IO_DEADLINE).await;
    }

    let serialized = pairing_file.serialize()?;
    let mut save_mux = timeout(IO_DEADLINE, connect_mux_nodelay(addr, chosen.device_id)).await??;
    timeout(IO_DEADLINE, save_mux.save_pair_record(udid, serialized)).await??;

    Ok(json!({
        "event": "paired",
        "udid": udid,
        "host_id": host_id,
        "trusted": true,
    }))
}

pub(crate) async fn unpair_device_on(addr: &UsbmuxdAddr, udid: &str) -> Result<Value, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    let existing_pair = timeout(IO_DEADLINE, read_pair_record_nodelay(addr, 0, udid))
        .await
        .ok()
        .and_then(Result::ok);

    if let Some(pair) = &existing_pair
        && !pair.host_id.is_empty()
        && let Ok(mux_list) = devices(addr).await
        && let Some(usb_dev) = mux_list
            .into_iter()
            .find(|d| d.udid == udid && Route::of(d) == Some(Route::Usb))
        && let Ok(Ok(raw)) = timeout(
            IO_DEADLINE,
            connect_device_nodelay(
                addr,
                usb_dev.device_id,
                usb_dev.device_id,
                LockdownClient::LOCKDOWND_PORT,
            ),
        )
        .await
    {
        let mut client = LockdownClient::new(raw);
        let _ = lock_unpair(&mut client, &pair.host_id, IO_DEADLINE).await;
    }

    let mut mux = timeout(IO_DEADLINE, connect_mux_nodelay(addr, 0)).await??;
    timeout(IO_DEADLINE, mux.delete_pair_record(udid)).await??;

    Ok(json!({"event": "unpaired", "udid": udid}))
}

pub(crate) async fn set_wifi_sync_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    enabled: bool,
) -> Result<Value, Report> {
    let mut session = open_trusted_session(addr, udid, Route::Usb, None).await?;
    lock_set_value(
        &mut session.lockdown,
        "EnableWifiConnections",
        Plist::Boolean(enabled),
        Some("com.apple.mobile.wireless_lockdown"),
        IO_DEADLINE,
    )
    .await?;
    let confirmed = lock_get_value(
        &mut session.lockdown,
        Some("EnableWifiConnections"),
        Some("com.apple.mobile.wireless_lockdown"),
        IO_DEADLINE,
    )
    .await
    .ok()
    .and_then(|v| v.as_boolean())
    .unwrap_or(enabled);

    Ok(json!({
        "event": "wifi_sync",
        "udid": udid,
        "enabled": confirmed,
    }))
}

pub(crate) async fn reveal_developer_mode_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    route: Route,
    expected_id: Option<u32>,
) -> Result<Value, Report> {
    let mut session = open_trusted_session(addr, udid, route, expected_id).await?;
    let mut stream = session.open_service(&AmfiClient::service_name()).await?;
    let mut req = Dictionary::new();
    req.insert("action".into(), 0u64.into());
    send_frame(&mut stream, &req, IO_DEADLINE).await?;
    let reply = read_frame(&mut stream, IO_DEADLINE).await?;
    if reply.get("success").and_then(Plist::as_boolean) != Some(true) {
        bail!("failed to reveal developer mode option");
    }

    let mut status_req = Dictionary::new();
    status_req.insert("action".into(), 3u64.into());
    let enabled = if send_frame(&mut stream, &status_req, IO_DEADLINE).await.is_ok()
        && let Ok(status_reply) = read_frame(&mut stream, IO_DEADLINE).await
        && status_reply.get("success").and_then(Plist::as_boolean) == Some(true)
    {
        status_reply
            .get("status")
            .and_then(Plist::as_boolean)
            .unwrap_or(false)
    } else {
        false
    };

    Ok(json!({
        "event": "developer_mode",
        "udid": udid,
        "revealed": true,
        "enabled": enabled,
    }))
}

fn app_text(dict: &Dictionary, key: &str) -> String {
    match dict.get(key) {
        Some(Plist::String(s)) => s.trim().to_owned(),
        Some(Plist::Integer(i)) => i.to_string(),
        Some(Plist::Real(f)) if f.is_finite() => {
            if f.fract() == 0.0 {
                format!("{f:.0}")
            } else {
                f.to_string()
            }
        }
        _ => String::new(),
    }
}

pub(crate) async fn list_apps_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    route: Route,
    expected_id: Option<u32>,
) -> Result<Value, Report> {
    let mut session = open_trusted_session(addr, udid, route, expected_id).await?;
    let mut stream = session
        .open_service(&InstallationProxyClient::service_name())
        .await?;
    let mut options = Dictionary::new();
    options.insert("ApplicationType".into(), "User".into());
    options.insert(
        "ReturnAttributes".into(),
        Plist::Array(vec![
            "CFBundleIdentifier".into(),
            "CFBundleDisplayName".into(),
            "CFBundleName".into(),
            "CFBundleExecutable".into(),
            "CFBundleShortVersionString".into(),
            "CFBundleVersion".into(),
        ]),
    );
    let mut req = Dictionary::new();
    req.insert("Command".into(), "Lookup".into());
    req.insert("ClientOptions".into(), Plist::Dictionary(options));
    send_frame(&mut stream, &req, IO_DEADLINE).await?;
    let reply = read_frame_with_limit(&mut stream, IO_DEADLINE, 16 * 1024 * 1024).await?;
    if super::proxy_error(&reply) {
        bail!("installation proxy lookup failed");
    }
    let raw_apps = reply
        .get("LookupResult")
        .and_then(Plist::as_dictionary)
        .ok_or_else(|| report!("missing LookupResult in installation proxy reply"))?
        .clone();

    let mut apps = raw_apps
        .into_iter()
        .filter_map(|(key, val)| {
            let dict = val.as_dictionary()?;
            let bundle_id = match dict.get("CFBundleIdentifier").and_then(Plist::as_string) {
                Some(s) if !s.trim().is_empty() => s.trim().to_owned(),
                _ => key,
            };
            let display = ["CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"]
                .into_iter()
                .map(|k| app_text(dict, k))
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| bundle_id.clone());
            let version = app_text(dict, "CFBundleShortVersionString");
            let build = app_text(dict, "CFBundleVersion");
            Some((display, bundle_id, version, build))
        })
        .collect::<Vec<_>>();
    apps.sort_by(|a, b| {
        a.0.to_ascii_lowercase()
            .cmp(&b.0.to_ascii_lowercase())
            .then_with(|| a.1.cmp(&b.1))
    });

    let rows = apps
        .into_iter()
        .map(|(name, bundle_id, version, build)| {
            json!({
                "bundle_id": bundle_id,
                "name": name,
                "version": version,
                "build": build,
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({"event": "apps", "udid": udid, "apps": rows}))
}

pub(crate) async fn uninstall_app_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    route: Route,
    expected_id: Option<u32>,
    bundle_id: &str,
) -> Result<Value, Report> {
    validate_user_bundle_id(bundle_id)?;
    let mut session = open_trusted_session(addr, udid, route, expected_id).await?;
    let mut stream = session
        .open_service(&InstallationProxyClient::service_name())
        .await?;
    let mut req = Dictionary::new();
    req.insert("Command".into(), "Uninstall".into());
    req.insert("ApplicationIdentifier".into(), bundle_id.into());
    send_frame(&mut stream, &req, IO_DEADLINE).await?;
    let deadline = Instant::now() + Duration::from_secs(60);
    for _ in 0..super::INSTALL_MAX_FRAMES {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("uninstall timed out");
        }
        let reply = read_frame(&mut stream, rem).await?;
        if super::proxy_error(&reply) {
            bail!("device rejected uninstall");
        }
        if reply.get("Status").and_then(Plist::as_string) == Some("Complete") {
            return Ok(json!({"event": "uninstalled", "udid": udid, "bundle_id": bundle_id}));
        }
    }
    bail!("uninstall status frame limit exceeded")
}

pub(crate) async fn device_power_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    route: Route,
    expected_id: Option<u32>,
    command: &str,
) -> Result<Value, Report> {
    let is_restart = match command {
        "restart" => true,
        "shutdown" => false,
        _ => bail!(DeviceActionError::UnsupportedCommand),
    };
    let mut session = open_trusted_session(addr, udid, route, expected_id).await?;
    let mut stream = session
        .open_service(&DiagnosticsRelayClient::service_name())
        .await?;
    let mut req = Dictionary::new();
    req.insert(
        "Request".into(),
        if is_restart { "Restart" } else { "Shutdown" }.into(),
    );
    send_frame(&mut stream, &req, IO_DEADLINE).await?;
    let reply = read_frame(&mut stream, IO_DEADLINE).await?;
    if reply.get("Status").and_then(Plist::as_string) != Some("Success") {
        bail!("diagnostics power request rejected");
    }
    let mut bye = Dictionary::new();
    bye.insert("Request".into(), "Goodbye".into());
    let _ = send_frame(&mut stream, &bye, Duration::from_secs(1)).await;
    Ok(json!({"event": "power", "udid": udid, "command": command, "sent": true}))
}

const MAX_EXPORTED_PAIRING_BYTES: usize = 256 * 1024;
const COMPANION_PAIRING_REMOTE_PATH: &str = "/Documents/pairing.mobiledevicepairing";

fn is_reparse_or_symlink_meta(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn reject_reparse_path_and_ancestors(path: &Path) -> Result<(), Report> {
    if path.as_os_str().is_empty() {
        bail!("pairing export path cannot be empty");
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_reparse_or_symlink_meta(&meta) {
                    bail!("symlinks and reparse points are not allowed in pairing path");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).context("failed inspecting pairing export path")?,
        }
    }
    Ok(())
}

pub(crate) async fn export_pairing_record_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    out_path: &Path,
) -> Result<Value, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    if out_path.file_name().is_none()
        || !out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("mobiledevicepairing"))
    {
        bail!("pairing export path must end with .mobiledevicepairing");
    }
    reject_reparse_path_and_ancestors(out_path)?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| report!("pairing export path must include a directory"))?
        .to_owned();
    let parent_meta = std::fs::symlink_metadata(&parent)
        .context("pairing export directory does not exist")?;
    if !parent_meta.is_dir() || is_reparse_or_symlink_meta(&parent_meta) {
        bail!("pairing export parent must be a regular directory");
    }
    if let Ok(target_meta) = std::fs::symlink_metadata(out_path)
        && (!target_meta.is_file() || is_reparse_or_symlink_meta(&target_meta))
    {
        bail!("refusing to overwrite non-regular or symlinked pairing path");
    }

    // Require an active trusted USB connection to verify this phone before exporting its pairing record.
    let _session = open_trusted_session(addr, udid, Route::Usb, None).await?;
    let mut pair = timeout(IO_DEADLINE, read_pair_record_nodelay(addr, 0, udid))
        .await
        .context(DeviceActionError::NotPaired)?
        .context(DeviceActionError::NotPaired)?;
    if pair.host_id.is_empty() {
        bail!(DeviceActionError::InvalidHostId);
    }
    if pair.udid.as_deref().is_some_and(|id| id != udid) {
        bail!(DeviceActionError::NotPaired);
    }
    let host_id = pair.host_id.clone();
    pair.udid = Some(udid.to_owned());
    let serialized = Zeroizing::new(pair.serialize()?);
    if serialized.is_empty() || serialized.len() > MAX_EXPORTED_PAIRING_BYTES {
        bail!("serialized pairing record exceeds safe size bound");
    }

    let dest = out_path.to_owned();
    tokio::task::spawn_blocking(move || -> Result<(), Report> {
        let mut tmp = tempfile::NamedTempFile::new_in(&parent)
            .context("failed creating temporary pairing export file")?;
        tmp.write_all(&serialized)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&dest)
            .map_err(|e| report!("failed persisting pairing export file: {}", e.error))?;
        Ok(())
    })
    .await
    .context("pairing export worker failed")??;

    Ok(json!({
        "event": "pairing_exported",
        "udid": udid,
        "host_id": host_id,
        "path": out_path.to_string_lossy(),
    }))
}

fn select_companion_bundle_id(
    bundle_ids: &[String],
    preferred_prefix: Option<&str>,
) -> Option<String> {
    let candidates: Vec<&String> = bundle_ids
        .iter()
        .filter(|id| !id.to_ascii_lowercase().ends_with(".tunnel"))
        .collect();

    if let Some(pref) = preferred_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(exact) = candidates.iter().find(|id| id.as_str() == pref) {
            return Some((*exact).clone());
        }
        let dot_prefix = format!("{pref}.");
        if let Some(suffixed) = candidates.iter().find(|id| {
            let s = id.as_str();
            s.starts_with(&dot_prefix)
                && !(pref == "app.signflow.refresh"
                    && (s == "app.signflow.refresh.full"
                        || s.starts_with("app.signflow.refresh.full.")))
        }) {
            return Some((*suffixed).clone());
        }
        return None;
    }

    for fixed in ["app.signflow.refresh.full", "app.signflow.refresh"] {
        if let Some(exact) = candidates.iter().find(|id| id.as_str() == fixed) {
            return Some((*exact).clone());
        }
        let dot_prefix = format!("{fixed}.");
        if let Some(suffixed) = candidates.iter().find(|id| id.starts_with(&dot_prefix)) {
            return Some((*suffixed).clone());
        }
    }
    None
}

async fn discover_installed_companion_bundle_id(
    session: &mut TrustedSession,
    preferred_prefix: Option<&str>,
) -> Result<Option<String>, Report> {
    let mut stream = session
        .open_service(&InstallationProxyClient::service_name())
        .await?;
    let mut options = Dictionary::new();
    options.insert("ApplicationType".into(), "User".into());
    options.insert(
        "ReturnAttributes".into(),
        Plist::Array(vec!["CFBundleIdentifier".into()]),
    );
    let mut req = Dictionary::new();
    req.insert("Command".into(), "Lookup".into());
    req.insert("ClientOptions".into(), Plist::Dictionary(options));
    send_frame(&mut stream, &req, IO_DEADLINE).await?;
    let reply = read_frame_with_limit(&mut stream, IO_DEADLINE, 16 * 1024 * 1024).await?;
    if super::proxy_error(&reply) {
        bail!("installation proxy lookup failed");
    }
    let Some(raw_apps) = reply.get("LookupResult").and_then(Plist::as_dictionary) else {
        return Ok(None);
    };
    let mut ids: Vec<String> = raw_apps
        .iter()
        .filter_map(|(key, val)| {
            val.as_dictionary()
                .and_then(|d| d.get("CFBundleIdentifier"))
                .and_then(Plist::as_string)
                .map(str::to_owned)
                .or_else(|| Some(key.clone()))
        })
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    ids.sort();
    Ok(select_companion_bundle_id(&ids, preferred_prefix))
}

fn sanitize_companion_ipa_name(raw: &str) -> Result<String, Report> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 180
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || !trimmed.to_ascii_lowercase().ends_with(".ipa")
    {
        bail!("invalid companion IPA remote filename");
    }
    Ok(trimmed.to_owned())
}

fn validate_companion_ipa_source(
    ipa_path: &Path,
    remote_name: Option<&str>,
) -> Result<(String, u64), Report> {
    const MAX_COMPANION_IPA_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    if ipa_path.file_name().is_none()
        || !ipa_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ipa"))
    {
        bail!("companion sync source must end with .ipa");
    }
    reject_reparse_path_and_ancestors(ipa_path)?;
    let meta = std::fs::symlink_metadata(ipa_path)
        .context("companion sync IPA file does not exist")?;
    if !meta.is_file() || is_reparse_or_symlink_meta(&meta) {
        bail!("companion sync IPA path must be a regular non-symlink file");
    }
    let len = meta.len();
    if len == 0 || len > MAX_COMPANION_IPA_BYTES {
        bail!("companion sync IPA file is empty or exceeds size bound");
    }
    let fallback_name = ipa_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| report!("companion IPA filename must be valid UTF-8"))?;
    let chosen_name = remote_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name);
    let clean_name = sanitize_companion_ipa_name(chosen_name)?;
    Ok((clean_name, len))
}

async fn open_house_arrest_documents(
    session: &mut TrustedSession,
    bundle_id: &str,
) -> Result<AfcClient, Report> {
    let mut stream = session
        .open_service("com.apple.mobile.house_arrest")
        .await?;
    let mut vend = Dictionary::new();
    vend.insert("Command".into(), "VendDocuments".into());
    vend.insert("Identifier".into(), bundle_id.into());
    send_frame(&mut stream, &vend, IO_DEADLINE).await?;
    let reply = read_frame(&mut stream, IO_DEADLINE).await?;
    if super::proxy_error(&reply)
        || reply.get("Status").and_then(Plist::as_string) != Some("Complete")
    {
        bail!(DeviceActionError::ServiceUnavailable("house_arrest"));
    }
    Ok(AfcClient::new(stream))
}

async fn ensure_documents_dir(afc: &mut AfcClient) -> Result<(), Report> {
    match timeout(IO_DEADLINE, afc.mk_dir("/Documents")).await {
        Ok(Ok(())) | Ok(Err(IdeviceError::Afc(AfcError::ObjectExists))) => Ok(()),
        Ok(Err(err)) => Err(err.into()),
        Err(_) => bail!(super::DeviceError::Stalled),
    }
}

async fn write_pairing_via_afc(
    afc: &mut AfcClient,
    serialized: &[u8],
) -> Result<(), Report> {
    ensure_documents_dir(afc).await?;
    let upload_res: Result<(), Report> = async {
        let mut fd = timeout(
            IO_DEADLINE,
            afc.open(COMPANION_PAIRING_REMOTE_PATH, AfcFopenMode::WrOnly),
        )
        .await
        .context(super::DeviceError::Stalled)??;
        let write_res = timeout(IO_DEADLINE, fd.write_entire(serialized))
            .await
            .context(super::DeviceError::Stalled);
        let close_res = timeout(IO_DEADLINE, fd.close())
            .await
            .context(super::DeviceError::Stalled);
        write_res??;
        close_res??;
        Ok(())
    }
    .await;
    if let Err(err) = upload_res {
        super::afc_upload::remove_path_best_effort(afc, COMPANION_PAIRING_REMOTE_PATH).await;
        return Err(err);
    }
    Ok(())
}

async fn read_validated_pairing_bytes(
    addr: &UsbmuxdAddr,
    udid: &str,
) -> Result<Zeroizing<Vec<u8>>, Report> {
    let mut pair = timeout(IO_DEADLINE, read_pair_record_nodelay(addr, 0, udid))
        .await
        .context(DeviceActionError::NotPaired)?
        .context(DeviceActionError::NotPaired)?;
    if pair.host_id.is_empty() {
        bail!(DeviceActionError::InvalidHostId);
    }
    if pair.udid.as_deref().is_some_and(|id| id != udid) {
        bail!(DeviceActionError::NotPaired);
    }
    pair.udid = Some(udid.to_owned());
    let serialized = Zeroizing::new(pair.serialize()?);
    let byte_len = serialized.len();
    if byte_len == 0 || byte_len > MAX_EXPORTED_PAIRING_BYTES {
        bail!("pairing record exceeds maximum size for companion provisioning");
    }
    Ok(serialized)
}

pub(crate) async fn provision_companion_pairing_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    bundle_id: &str,
    expected_id: Option<u32>,
) -> Result<Value, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    validate_user_bundle_id(bundle_id)?;
    let mut session = open_trusted_session(addr, udid, Route::Usb, expected_id).await?;
    let serialized = read_validated_pairing_bytes(addr, udid).await?;
    let byte_len = serialized.len();

    let mut effective_bundle_id = bundle_id.to_owned();
    let mut afc = match open_house_arrest_documents(&mut session, &effective_bundle_id).await {
        Ok(client) => client,
        Err(first_err) => {
            if let Ok(Some(resolved)) =
                discover_installed_companion_bundle_id(&mut session, Some(bundle_id)).await
                && resolved != effective_bundle_id
            {
                effective_bundle_id = resolved;
                open_house_arrest_documents(&mut session, &effective_bundle_id).await?
            } else {
                return Err(first_err);
            }
        }
    };

    write_pairing_via_afc(&mut afc, &serialized).await?;

    Ok(json!({
        "event": "companion_provisioned",
        "udid": udid,
        "bundle_id": effective_bundle_id,
        "remote_path": COMPANION_PAIRING_REMOTE_PATH,
        "bytes": byte_len,
    }))
}

pub(crate) async fn sync_companion_ipa_on(
    addr: &UsbmuxdAddr,
    udid: &str,
    route: Route,
    expected_id: Option<u32>,
    ipa_path: Option<&Path>,
    remote_name: Option<&str>,
    provision_pairing: bool,
) -> Result<Value, Report> {
    if !valid_udid(udid) {
        bail!("invalid device identity");
    }
    let validated_ipa = match ipa_path {
        Some(path) => Some(validate_companion_ipa_source(path, remote_name)?),
        None => None,
    };
    if validated_ipa.is_none() && !provision_pairing {
        return Ok(json!({
            "event": "companion_sync_skipped",
            "udid": udid,
            "reason": "nothing_to_sync",
        }));
    }

    let mut session = open_trusted_session(addr, udid, route, expected_id).await?;
    let Some(resolved_bid) = discover_installed_companion_bundle_id(&mut session, None).await?
    else {
        return Ok(json!({
            "event": "companion_sync_skipped",
            "udid": udid,
            "reason": "not_installed",
        }));
    };

    let mut afc = open_house_arrest_documents(&mut session, &resolved_bid).await?;
    ensure_documents_dir(&mut afc).await?;

    let mut ipa_remote_path: Option<String> = None;
    let mut ipa_bytes: Option<u64> = None;
    if let (Some(src_path), Some((clean_name, file_len))) = (ipa_path, validated_ipa) {
        let std_file = std::fs::File::open(src_path)
            .context("failed to open IPA file for companion sync")?;
        let remote_path = format!("/Documents/{clean_name}");
        if let Err(err) =
            super::afc_upload::upload_file_handle(&mut afc, std_file, &remote_path, |_| {}).await
        {
            super::afc_upload::remove_path_best_effort(&mut afc, &remote_path).await;
            return Err(err);
        }
        ipa_remote_path = Some(remote_path);
        ipa_bytes = Some(file_len);
    }

    let mut pairing_provisioned = false;
    if provision_pairing
        && route == Route::Usb
        && let Ok(serialized) = read_validated_pairing_bytes(addr, udid).await
        && write_pairing_via_afc(&mut afc, &serialized).await.is_ok()
    {
        pairing_provisioned = true;
    }

    Ok(json!({
        "event": "companion_synced",
        "udid": udid,
        "bundle_id": resolved_bid,
        "ipa_remote_path": ipa_remote_path,
        "ipa_bytes": ipa_bytes,
        "pairing_provisioned": pairing_provisioned,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_phone::{apple_crypto, reason};
    use idevice::{
        pairing_file::PairingFile,
        usbmuxd::{RawPacket, UsbmuxdAddr},
    };
    use plist::{Dictionary, Value as Plist};
    use rsa::{
        RsaPrivateKey, RsaPublicKey,
        pkcs1::EncodeRsaPublicKey,
        pkcs8::{EncodePrivateKey, LineEnding},
    };
    use rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::TcpListener,
        sync::Mutex,
        time::timeout,
    };
    use tokio_rustls::TlsAcceptor;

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

    fn make_test_pair(udid: &str) -> (PairingFile, Vec<u8>, TlsAcceptor) {
        let _ = apple_crypto().install_default();
        let paired = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let host = rcgen::generate_simple_self_signed(vec!["test-host".into()]).unwrap();
        let pair = PairingFile {
            device_certificate: paired.cert.der().clone(),
            host_certificate: host.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            root_certificate: host.cert.der().clone(),
            root_private_key: host.signing_key.serialize_pem().into_bytes(),
            host_id: "HOST-TEST-0001".into(),
            system_buid: "BUID-TEST-0001".into(),
            escrow_bag: Some(b"escrow-bytes".to_vec()),
            wifi_mac_address: "aa:bb:cc:dd:ee:01".into(),
            udid: Some(udid.into()),
        };
        let bytes = pair.clone().serialize().unwrap();
        let server_cfg = ServerConfig::builder_with_provider(Arc::new(apple_crypto()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![paired.cert.der().clone()],
                PrivatePkcs8KeyDer::from(paired.signing_key.serialize_der()).into(),
            )
            .unwrap();
        (pair, bytes, TlsAcceptor::from(Arc::new(server_cfg)))
    }

    fn mux_usb_row(device_id: u64, serial: &str) -> Plist {
        let mut props = Dictionary::new();
        props.insert("SerialNumber".into(), serial.into());
        props.insert("ConnectionType".into(), "USB".into());
        let mut row = Dictionary::new();
        row.insert("DeviceID".into(), device_id.into());
        row.insert("Properties".into(), Plist::Dictionary(props));
        Plist::Dictionary(row)
    }

    #[tokio::test]
    async fn dm_r01_overview_includes_unpaired_usb_device_and_trusted_telemetry() {
        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-TRUSTED");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else {
                    break;
                };
                let pair_bytes = pair_bytes.clone();
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert(
                                    "DeviceList".into(),
                                    Plist::Array(vec![
                                        mux_usb_row(11, "PH-UNPAIRED"),
                                        mux_usb_row(12, "PH-TRUSTED"),
                                    ]),
                                );
                                let pkt = RawPacket::new(list, 1, 8, req.tag);
                                let _ = mux.write_all(&Vec::from(pkt)).await;
                            }
                            Some("ReadPairRecord") => {
                                let id = req
                                    .plist
                                    .get("PairRecordID")
                                    .and_then(Plist::as_string)
                                    .unwrap_or("");
                                if id == "PH-TRUSTED" {
                                    let mut resp = Dictionary::new();
                                    resp.insert("PairRecordData".into(), Plist::Data(pair_bytes.clone()));
                                    let pkt = RawPacket::new(resp, 1, 8, req.tag);
                                    let _ = mux.write_all(&Vec::from(pkt)).await;
                                } else {
                                    let mut err = Dictionary::new();
                                    err.insert("MessageType".into(), "Result".into());
                                    err.insert("Number".into(), 1u64.into());
                                    let pkt = RawPacket::new(err, 1, 1, req.tag);
                                    let _ = mux.write_all(&Vec::from(pkt)).await;
                                }
                            }
                            Some("Connect") => {
                                let dev_id = req.plist["DeviceID"].as_unsigned_integer().unwrap();
                                let port = u16::from_be(
                                    req.plist["PortNumber"].as_unsigned_integer().unwrap() as u16,
                                );
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let pkt = RawPacket::new(ok, 1, 1, req.tag);
                                let _ = mux.write_all(&Vec::from(pkt)).await;

                                if port == 62078 {
                                    enum Conn {
                                        Plain(tokio::net::TcpStream),
                                        Tls(Box<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>),
                                    }
                                    let mut conn = Some(Conn::Plain(mux));
                                    let mut tls_active = false;
                                    loop {
                                        let frame = match conn.as_mut() {
                                            Some(Conn::Plain(s)) => read_plist_frame(s).await,
                                            Some(Conn::Tls(s)) => read_plist_frame(s).await,
                                            None => break,
                                        };
                                        let Some(msg) = frame else { break };
                                        let mut reply = Dictionary::new();
                                        match msg.get("Request").and_then(Plist::as_string) {
                                            Some("GetValue") => {
                                                let domain = msg.get("Domain").and_then(Plist::as_string);
                                                let key = msg.get("Key").and_then(Plist::as_string);
                                                match (dev_id, tls_active, domain, key) {
                                                    (11, _, None, None) => {
                                                        let mut d = Dictionary::new();
                                                        d.insert("DeviceName".into(), "Unpaired Phone".into());
                                                        d.insert("ProductType".into(), "iPhone16,2".into());
                                                        d.insert("ProductVersion".into(), "18.3".into());
                                                        d.insert("BuildVersion".into(), "22D60".into());
                                                        reply.insert("Value".into(), Plist::Dictionary(d));
                                                    }
                                                    (12, _, None, None) => {
                                                        let mut d = Dictionary::new();
                                                        d.insert("DeviceName".into(), "Мишин iPhone".into());
                                                        d.insert("ProductType".into(), "iPhone15,2".into());
                                                        d.insert("ProductVersion".into(), "18.2".into());
                                                        d.insert("BuildVersion".into(), "22C152".into());
                                                        reply.insert("Value".into(), Plist::Dictionary(d));
                                                    }
                                                    (12, true, Some("com.apple.mobile.wireless_lockdown"), Some("EnableWifiConnections")) => {
                                                        reply.insert("Value".into(), true.into());
                                                    }
                                                    (12, true, Some("com.apple.mobile.battery"), None) => {
                                                        let mut b = Dictionary::new();
                                                        b.insert("BatteryCurrentCapacity".into(), 84u64.into());
                                                        b.insert("BatteryIsCharging".into(), true.into());
                                                        reply.insert("Value".into(), Plist::Dictionary(b));
                                                    }
                                                    (12, true, Some("com.apple.disk_usage"), None) => {
                                                        let mut du = Dictionary::new();
                                                        du.insert("TotalDataCapacity".into(), 256_000_000_000u64.into());
                                                        du.insert("TotalDataAvailable".into(), 48_000_000_000u64.into());
                                                        reply.insert("Value".into(), Plist::Dictionary(du));
                                                    }
                                                    _ => {
                                                        reply.insert("Error".into(), "GetProhibited".into());
                                                    }
                                                }
                                            }
                                            Some("StartSession") => {
                                                if dev_id != 12 {
                                                    reply.insert("Error".into(), "InvalidHostID".into());
                                                } else {
                                                    reply.insert("EnableSessionSSL".into(), true.into());
                                                    reply.insert("SessionID".into(), "sess-dm-1".into());
                                                    if let Some(Conn::Plain(mut plain)) = conn.take() {
                                                        let _ = send_plist_frame(&mut plain, &reply).await;
                                                        let accepted = tls_acceptor.accept(plain).await.unwrap();
                                                        conn = Some(Conn::Tls(Box::new(accepted)));
                                                        tls_active = true;
                                                    }
                                                    continue;
                                                }
                                            }
                                            Some("StartService") => {
                                                reply.insert("Port".into(), 50101u64.into());
                                                reply.insert("EnableServiceSSL".into(), true.into());
                                            }
                                            _ => {}
                                        }
                                        let sent = match conn.as_mut() {
                                            Some(Conn::Plain(s)) => send_plist_frame(s, &reply).await,
                                            Some(Conn::Tls(s)) => send_plist_frame(s, &reply).await,
                                            None => break,
                                        };
                                        if sent.is_err() {
                                            break;
                                        }
                                    }
                                } else if port == 50101 {
                                    let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                    while let Some(msg) = read_plist_frame(&mut tls).await {
                                        let mut reply = Dictionary::new();
                                        if msg.get("action").and_then(Plist::as_unsigned_integer) == Some(3) {
                                            reply.insert("success".into(), true.into());
                                            reply.insert("status".into(), true.into());
                                        }
                                        if send_plist_frame(&mut tls, &reply).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let overview = timeout(Duration::from_secs(5), devices_overview_on(&addr, false))
            .await
            .unwrap()
            .expect("devices_overview_on must succeed");
        server.abort();

        assert_eq!(overview["event"], "devices_overview");
        let list = overview["devices"].as_array().unwrap();
        assert_eq!(list.len(), 2);

        let unpaired = list.iter().find(|d| d["Udid"] == "PH-UNPAIRED").unwrap();
        assert_eq!(unpaired["Paired"], false);
        assert_eq!(unpaired["Trusted"], false);
        assert_eq!(unpaired["PairStatus"], "unpaired");
        assert_eq!(unpaired["ModelName"], "iPhone 15 Pro Max");

        let trusted = list.iter().find(|d| d["Udid"] == "PH-TRUSTED").unwrap();
        assert_eq!(trusted["Paired"], true);
        assert_eq!(trusted["Trusted"], true);
        assert_eq!(trusted["PairStatus"], "trusted");
        assert_eq!(trusted["ModelName"], "iPhone 14 Pro");
        assert_eq!(trusted["WifiSyncEnabled"], true);
        assert_eq!(trusted["BatteryLevel"], 84);
        assert_eq!(trusted["BatteryCharging"], true);
        assert_eq!(trusted["DiskTotalBytes"], 256_000_000_000u64);
        assert_eq!(trusted["DiskFreeBytes"], 48_000_000_000u64);
        assert_eq!(trusted["DeveloperModeEnabled"], true);
    }

    #[tokio::test]
    async fn dm_r02_pair_handles_pending_saves_record_and_rejects_malformed_key_without_panic() {
        let mut rng = rsa::rand_core::OsRng;
        let dev_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let dev_pub_pem = RsaPublicKey::from(&dev_priv)
            .to_pkcs1_pem(LineEnding::LF)
            .unwrap()
            .into_bytes();
        let dev_priv_der = dev_priv.to_pkcs8_der().unwrap();

        #[derive(Clone, Copy)]
        enum Mode {
            HappyPendingOnce,
            Locked,
            Denied,
            MalformedKey,
        }

        for mode in [
            Mode::HappyPendingOnce,
            Mode::Locked,
            Mode::Denied,
            Mode::MalformedKey,
        ] {
            type SavedPairSlot = Arc<Mutex<Option<(String, Vec<u8>)>>>;
            let saved_record: SavedPairSlot = Arc::new(Mutex::new(None));
            let pair_attempts = Arc::new(AtomicUsize::new(0));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

            let saved_clone = Arc::clone(&saved_record);
            let attempts_clone = Arc::clone(&pair_attempts);
            let dev_pub = if matches!(mode, Mode::MalformedKey) {
                b"not-a-pem-public-key".to_vec()
            } else {
                dev_pub_pem.clone()
            };
            let dev_der_bytes = dev_priv_der.as_bytes().to_vec();

            let server = tokio::spawn(async move {
                let issued_cert: Arc<Mutex<Option<CertificateDer<'static>>>> =
                    Arc::new(Mutex::new(None));
                loop {
                    let Ok((mut mux, _)) = listener.accept().await else {
                        break;
                    };
                    let saved_clone = Arc::clone(&saved_clone);
                    let attempts_clone = Arc::clone(&attempts_clone);
                    let dev_pub = dev_pub.clone();
                    let dev_der_bytes = dev_der_bytes.clone();
                    let issued_cert = Arc::clone(&issued_cert);
                    tokio::spawn(async move {
                        while let Some(req) = recv_mux(&mut mux).await {
                            match req.plist.get("MessageType").and_then(Plist::as_string) {
                                Some("ListDevices") => {
                                    let mut list = Dictionary::new();
                                    list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(21, "PH-PAIR")]));
                                    let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                                }
                                Some("ReadBUID") => {
                                    let mut resp = Dictionary::new();
                                    resp.insert("BUID".into(), "BUID-LOCAL-1".into());
                                    let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                                }
                                Some("SavePairRecord") => {
                                    let id = req.plist["PairRecordID"].as_string().unwrap_or("").to_owned();
                                    let data = req.plist["PairRecordData"].as_data().unwrap_or(&[]).to_vec();
                                    *saved_clone.lock().await = Some((id, data));
                                    let mut ok = Dictionary::new();
                                    ok.insert("MessageType".into(), "Result".into());
                                    ok.insert("Number".into(), 0u64.into());
                                    let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                }
                                Some("Connect") => {
                                    let mut ok = Dictionary::new();
                                    ok.insert("MessageType".into(), "Result".into());
                                    ok.insert("Number".into(), 0u64.into());
                                    let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;

                                    let mut plain_or_none = Some(mux);
                                    let mut tls_opt: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                    loop {
                                        let frame = if let Some(s) = plain_or_none.as_mut() {
                                            read_plist_frame(s).await
                                        } else if let Some(s) = tls_opt.as_mut() {
                                            read_plist_frame(s).await
                                        } else {
                                            break;
                                        };
                                        let Some(msg) = frame else { break };
                                        let mut reply = Dictionary::new();
                                        match msg.get("Request").and_then(Plist::as_string) {
                                            Some("GetValue") => match msg.get("Key").and_then(Plist::as_string) {
                                                Some("DevicePublicKey") => {
                                                    reply.insert("Value".into(), Plist::Data(dev_pub.clone()));
                                                }
                                                Some("WiFiAddress") => {
                                                    reply.insert("Value".into(), "aa:bb:cc:dd:ee:ff".into());
                                                }
                                                _ => {}
                                            },
                                            Some("Pair") => {
                                                let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
                                                match mode {
                                                    Mode::Locked => {
                                                        reply.insert("Error".into(), "PasswordProtected".into());
                                                    }
                                                    Mode::Denied => {
                                                        reply.insert("Error".into(), "UserDeniedPairing".into());
                                                    }
                                                    Mode::HappyPendingOnce if n == 0 => {
                                                        reply.insert("Error".into(), "PairingDialogResponsePending".into());
                                                    }
                                                    Mode::HappyPendingOnce | Mode::MalformedKey => {
                                                        let rec = msg["PairRecord"].as_dictionary().unwrap();
                                                        let dev_pem = rec["DeviceCertificate"].as_data().unwrap();
                                                        let dev_cert = CertificateDer::from_pem_slice(dev_pem).unwrap();
                                                        *issued_cert.lock().await = Some(dev_cert);
                                                        reply.insert("EscrowBag".into(), Plist::Data(b"escrow".to_vec()));
                                                    }
                                                }
                                            }
                                            Some("StartSession") => {
                                                let cert = issued_cert.lock().await.clone().unwrap();
                                                let cfg = ServerConfig::builder_with_provider(Arc::new(apple_crypto()))
                                                    .with_safe_default_protocol_versions()
                                                    .unwrap()
                                                    .with_no_client_auth()
                                                    .with_single_cert(
                                                        vec![cert],
                                                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(dev_der_bytes.clone())),
                                                    )
                                                    .unwrap();
                                                reply.insert("EnableSessionSSL".into(), true.into());
                                                reply.insert("SessionID".into(), "sess-pair".into());
                                                if let Some(mut plain) = plain_or_none.take() {
                                                    let _ = send_plist_frame(&mut plain, &reply).await;
                                                    let tls = TlsAcceptor::from(Arc::new(cfg)).accept(plain).await.unwrap();
                                                    tls_opt = Some(tls);
                                                }
                                                continue;
                                            }
                                            _ => {}
                                        }
                                        let sent = if let Some(s) = plain_or_none.as_mut() {
                                            send_plist_frame(s, &reply).await
                                        } else if let Some(s) = tls_opt.as_mut() {
                                            send_plist_frame(s, &reply).await
                                        } else {
                                            break;
                                        };
                                        if sent.is_err() {
                                            break;
                                        }
                                    }
                                    break;
                                }
                                _ => break,
                            }
                        }
                    });
                }
            });

            let res = timeout(
                Duration::from_secs(10),
                pair_device_on(&addr, "PH-PAIR", Some(21), 10, Duration::from_millis(25)),
            )
            .await
            .unwrap();
            server.abort();

            match mode {
                Mode::HappyPendingOnce => {
                    let ok = res.expect("pair must succeed after single pending retry");
                    assert_eq!(ok["event"], "paired");
                    assert_eq!(ok["trusted"], true);
                    assert_eq!(pair_attempts.load(Ordering::SeqCst), 2);
                    let saved = saved_record.lock().await.clone().expect("SavePairRecord must be called");
                    assert_eq!(saved.0, "PH-PAIR");
                    let parsed = PairingFile::from_bytes(&saved.1).expect("saved pair record must parse");
                    assert_eq!(parsed.udid.as_deref(), Some("PH-PAIR"));
                }
                Mode::Locked => {
                    let err = res.unwrap_err();
                    assert_eq!(reason(&err), "password_protected");
                }
                Mode::Denied => {
                    let err = res.unwrap_err();
                    assert_eq!(reason(&err), "user_denied");
                }
                Mode::MalformedKey => {
                    assert!(res.is_err(), "malformed DevicePublicKey must return Err cleanly without panic");
                }
            }
        }
    }

    #[tokio::test]
    async fn dm_r03_unpair_sends_lockdown_unpair_and_deletes_usbmuxd_record() {
        let (pair, pair_bytes, _) = make_test_pair("PH-UNPAIR");
        let unpair_host_seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let deleted_id_seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
        let unpair_clone = Arc::clone(&unpair_host_seen);
        let del_clone = Arc::clone(&deleted_id_seen);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let pair_bytes = pair_bytes.clone();
                let unpair_clone = Arc::clone(&unpair_clone);
                let del_clone = Arc::clone(&del_clone);
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(31, "PH-UNPAIR")]));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                            }
                            Some("ReadPairRecord") => {
                                let mut resp = Dictionary::new();
                                resp.insert("PairRecordData".into(), Plist::Data(pair_bytes.clone()));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                            }
                            Some("DeletePairRecord") => {
                                let id = req.plist["PairRecordID"].as_string().unwrap_or("").to_owned();
                                *del_clone.lock().await = Some(id);
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                            }
                            Some("Connect") => {
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                while let Some(msg) = read_plist_frame(&mut mux).await {
                                    let reply = Dictionary::new();
                                    if msg.get("Request").and_then(Plist::as_string) == Some("Unpair") {
                                        let host_id = msg
                                            .get("PairRecord")
                                            .and_then(Plist::as_dictionary)
                                            .and_then(|d| d.get("HostID"))
                                            .and_then(Plist::as_string)
                                            .unwrap_or("")
                                            .to_owned();
                                        *unpair_clone.lock().await = Some(host_id);
                                    }
                                    if send_plist_frame(&mut mux, &reply).await.is_err() {
                                        break;
                                    }
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let out = timeout(Duration::from_secs(5), unpair_device_on(&addr, "PH-UNPAIR"))
            .await
            .unwrap()
            .expect("unpair_device_on must succeed");
        server.abort();

        assert_eq!(out["event"], "unpaired");
        assert_eq!(out["udid"], "PH-UNPAIR");
        assert_eq!(unpair_host_seen.lock().await.as_deref(), Some(pair.host_id.as_str()));
        assert_eq!(deleted_id_seen.lock().await.as_deref(), Some("PH-UNPAIR"));
    }

    #[tokio::test]
    async fn dm_r04_wifi_sync_writes_wireless_lockdown_and_requires_paired_usb() {
        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-WIFI");
        let enabled_state = Arc::new(AtomicBool::new(false));

        for unpaired in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
            let pair_bytes = pair_bytes.clone();
            let tls_acceptor = tls_acceptor.clone();
            let enabled_clone = Arc::clone(&enabled_state);

            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut mux, _)) = listener.accept().await else { break };
                    let pair_bytes = pair_bytes.clone();
                    let tls_acceptor = tls_acceptor.clone();
                    let enabled_clone = Arc::clone(&enabled_clone);
                    tokio::spawn(async move {
                        while let Some(req) = recv_mux(&mut mux).await {
                            match req.plist.get("MessageType").and_then(Plist::as_string) {
                                Some("ListDevices") => {
                                    let mut list = Dictionary::new();
                                    list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(41, "PH-WIFI")]));
                                    let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                                }
                                Some("ReadPairRecord") => {
                                    if unpaired {
                                        let mut err = Dictionary::new();
                                        err.insert("MessageType".into(), "Result".into());
                                        err.insert("Number".into(), 1u64.into());
                                        let _ = mux.write_all(&Vec::from(RawPacket::new(err, 1, 1, req.tag))).await;
                                    } else {
                                        let mut resp = Dictionary::new();
                                        resp.insert("PairRecordData".into(), Plist::Data(pair_bytes.clone()));
                                        let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                                    }
                                }
                                Some("Connect") => {
                                    let mut ok = Dictionary::new();
                                    ok.insert("MessageType".into(), "Result".into());
                                    ok.insert("Number".into(), 0u64.into());
                                    let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;

                                    let mut plain = Some(mux);
                                    let mut tls: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                    loop {
                                        let frame = if let Some(s) = plain.as_mut() {
                                            read_plist_frame(s).await
                                        } else if let Some(s) = tls.as_mut() {
                                            read_plist_frame(s).await
                                        } else {
                                            break;
                                        };
                                        let Some(msg) = frame else { break };
                                        let mut reply = Dictionary::new();
                                        match msg.get("Request").and_then(Plist::as_string) {
                                            Some("StartSession") => {
                                                reply.insert("EnableSessionSSL".into(), true.into());
                                                reply.insert("SessionID".into(), "sess-wf".into());
                                                if let Some(mut p) = plain.take() {
                                                    let _ = send_plist_frame(&mut p, &reply).await;
                                                    tls = Some(tls_acceptor.accept(p).await.unwrap());
                                                }
                                                continue;
                                            }
                                            Some("SetValue") => {
                                                if msg.get("Domain").and_then(Plist::as_string)
                                                    == Some("com.apple.mobile.wireless_lockdown")
                                                    && msg.get("Key").and_then(Plist::as_string)
                                                        == Some("EnableWifiConnections")
                                                {
                                                    let val = msg.get("Value").and_then(Plist::as_boolean).unwrap_or(false);
                                                    enabled_clone.store(val, Ordering::SeqCst);
                                                }
                                            }
                                            Some("GetValue")
                                                if msg.get("Domain").and_then(Plist::as_string)
                                                    == Some("com.apple.mobile.wireless_lockdown")
                                                    && msg.get("Key").and_then(Plist::as_string)
                                                        == Some("EnableWifiConnections") =>
                                            {
                                                reply.insert(
                                                    "Value".into(),
                                                    enabled_clone.load(Ordering::SeqCst).into(),
                                                );
                                            }
                                            Some("GetValue")
                                                if msg.get("Domain").is_none()
                                                    && msg.get("Key").and_then(Plist::as_string)
                                                        == Some("UniqueDeviceID") =>
                                            {
                                                reply.insert("Value".into(), "PH-WIFI".into());
                                            }
                                            Some("GetValue") => {}
                                            _ => {}
                                        }
                                        let sent = if let Some(s) = plain.as_mut() {
                                            send_plist_frame(s, &reply).await
                                        } else if let Some(s) = tls.as_mut() {
                                            send_plist_frame(s, &reply).await
                                        } else {
                                            break;
                                        };
                                        if sent.is_err() {
                                            break;
                                        }
                                    }
                                    break;
                                }
                                _ => break,
                            }
                        }
                    });
                }
            });

            let res = timeout(Duration::from_secs(5), set_wifi_sync_on(&addr, "PH-WIFI", true))
                .await
                .unwrap();
            server.abort();
            if unpaired {
                let err = res.unwrap_err();
                assert_eq!(reason(&err), "not_paired");
            } else {
                let ok = res.expect("set_wifi_sync_on must succeed on paired USB device");
                assert_eq!(ok["event"], "wifi_sync");
                assert_eq!(ok["enabled"], true);
                assert!(enabled_state.load(Ordering::SeqCst));
            }
        }
    }

    #[tokio::test]
    async fn dm_r05_developer_mode_apps_uninstall_safety_and_power_controls() {
        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-OPS");
        let conn_count = Arc::new(AtomicUsize::new(0));
        let uninstalled = Arc::new(Mutex::new(None::<String>));
        let restarted = Arc::new(AtomicBool::new(false));
        let amfi_revealed = Arc::new(AtomicBool::new(false));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        for bad in ["", "com.apple.mobilesafari", "COM.APPLE.springboard", "bad/id", "a\nb", ".leading"] {
            let err = uninstall_app_on(&addr, "PH-OPS", Route::Usb, Some(51), bad)
                .await
                .unwrap_err();
            let code = reason(&err);
            assert!(
                code == "system_app_forbidden" || code == "invalid_bundle_id",
                "unexpected error reason {code} for {bad:?}"
            );
        }
        assert_eq!(
            conn_count.load(Ordering::SeqCst),
            0,
            "invalid bundle IDs must be rejected before touching usbmuxd"
        );
        let bad_cmd = device_power_on(&addr, "PH-OPS", Route::Usb, Some(51), "format")
            .await
            .unwrap_err();
        assert_eq!(reason(&bad_cmd), "unsupported_command");

        let conn_clone = Arc::clone(&conn_count);
        let uninst_clone = Arc::clone(&uninstalled);
        let restart_clone = Arc::clone(&restarted);
        let amfi_clone = Arc::clone(&amfi_revealed);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                conn_clone.fetch_add(1, Ordering::SeqCst);
                let pair_bytes = pair_bytes.clone();
                let tls_acceptor = tls_acceptor.clone();
                let uninst_clone = Arc::clone(&uninst_clone);
                let restart_clone = Arc::clone(&restart_clone);
                let amfi_clone = Arc::clone(&amfi_clone);
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(51, "PH-OPS")]));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                            }
                            Some("ReadPairRecord") => {
                                let mut resp = Dictionary::new();
                                resp.insert("PairRecordData".into(), Plist::Data(pair_bytes.clone()));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                            }
                            Some("Connect") => {
                                let port = u16::from_be(
                                    req.plist["PortNumber"].as_unsigned_integer().unwrap() as u16,
                                );
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                match port {
                                    62078 => {
                                        let mut plain = Some(mux);
                                        let mut tls: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                        loop {
                                            let frame = if let Some(s) = plain.as_mut() {
                                                read_plist_frame(s).await
                                            } else if let Some(s) = tls.as_mut() {
                                                read_plist_frame(s).await
                                            } else {
                                                break;
                                            };
                                            let Some(msg) = frame else { break };
                                            let mut reply = Dictionary::new();
                                            match msg.get("Request").and_then(Plist::as_string) {
                                                Some("StartSession") => {
                                                    reply.insert("EnableSessionSSL".into(), true.into());
                                                    reply.insert("SessionID".into(), "sess-ops".into());
                                                    if let Some(mut p) = plain.take() {
                                                        let _ = send_plist_frame(&mut p, &reply).await;
                                                        tls = Some(tls_acceptor.accept(p).await.unwrap());
                                                    }
                                                    continue;
                                                }
                                                Some("StartService") => {
                                                    let svc = msg["Service"].as_string().unwrap_or("");
                                                    let p = match svc {
                                                        "com.apple.amfi.lockdown" => 50201u64,
                                                        "com.apple.mobile.installation_proxy" => 50202u64,
                                                        "com.apple.mobile.diagnostics_relay" => 50203u64,
                                                        _ => 0u64,
                                                    };
                                                    reply.insert("Port".into(), p.into());
                                                    reply.insert("EnableServiceSSL".into(), true.into());
                                                }
                                                Some("GetValue")
                                                    if msg.get("Domain").is_none()
                                                        && msg.get("Key").and_then(Plist::as_string)
                                                            == Some("UniqueDeviceID") =>
                                                {
                                                    reply.insert("Value".into(), "PH-OPS".into());
                                                }
                                                _ => {}
                                            }
                                            let sent = if let Some(s) = plain.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else if let Some(s) = tls.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else {
                                                break;
                                            };
                                            if sent.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    50201 => {
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        while let Some(msg) = read_plist_frame(&mut tls).await {
                                            let mut reply = Dictionary::new();
                                            match msg.get("action").and_then(Plist::as_unsigned_integer) {
                                                Some(0) => {
                                                    amfi_clone.store(true, Ordering::SeqCst);
                                                    reply.insert("success".into(), true.into());
                                                }
                                                Some(3) => {
                                                    reply.insert("success".into(), true.into());
                                                    reply.insert("status".into(), false.into());
                                                }
                                                _ => {}
                                            }
                                            if send_plist_frame(&mut tls, &reply).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    50202 => {
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        while let Some(msg) = read_plist_frame(&mut tls).await {
                                            let mut reply = Dictionary::new();
                                            match msg.get("Command").and_then(Plist::as_string) {
                                                Some("Lookup") => {
                                                    let mut app1 = Dictionary::new();
                                                    app1.insert("CFBundleIdentifier".into(), "org.example.beta".into());
                                                    app1.insert("CFBundleName".into(), "BetaApp".into());
                                                    app1.insert("CFBundleShortVersionString".into(), "2.0".into());
                                                    app1.insert("CFBundleVersion".into(), "200".into());
                                                    let mut app2 = Dictionary::new();
                                                    app2.insert("CFBundleIdentifier".into(), "com.alpha.app".into());
                                                    app2.insert("CFBundleDisplayName".into(), "AlphaApp".into());
                                                    app2.insert("CFBundleShortVersionString".into(), "1.0".into());
                                                    app2.insert("CFBundleVersion".into(), "1".into());
                                                    let mut lr = Dictionary::new();
                                                    lr.insert("org.example.beta".into(), Plist::Dictionary(app1));
                                                    lr.insert("com.alpha.app".into(), Plist::Dictionary(app2));
                                                    reply.insert("LookupResult".into(), Plist::Dictionary(lr));
                                                }
                                                Some("Uninstall") => {
                                                    let id = msg["ApplicationIdentifier"].as_string().unwrap_or("").to_owned();
                                                    *uninst_clone.lock().await = Some(id);
                                                    reply.insert("Status".into(), "Complete".into());
                                                }
                                                _ => {}
                                            }
                                            if send_plist_frame(&mut tls, &reply).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    50203 => {
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        while let Some(msg) = read_plist_frame(&mut tls).await {
                                            let mut reply = Dictionary::new();
                                            match msg.get("Request").and_then(Plist::as_string) {
                                                Some("Restart") => {
                                                    restart_clone.store(true, Ordering::SeqCst);
                                                    reply.insert("Status".into(), "Success".into());
                                                }
                                                Some("Goodbye") => {
                                                    reply.insert("Status".into(), "Success".into());
                                                }
                                                _ => {}
                                            }
                                            if send_plist_frame(&mut tls, &reply).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    other => panic!("unexpected port {other}"),
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let dm = timeout(
            Duration::from_secs(5),
            reveal_developer_mode_on(&addr, "PH-OPS", Route::Usb, Some(51)),
        )
        .await
        .unwrap()
        .expect("reveal_developer_mode_on must succeed");
        assert_eq!(dm["event"], "developer_mode");
        assert_eq!(dm["revealed"], true);
        assert!(amfi_revealed.load(Ordering::SeqCst));

        let apps_res = timeout(
            Duration::from_secs(5),
            list_apps_on(&addr, "PH-OPS", Route::Usb, Some(51)),
        )
        .await
        .unwrap()
        .expect("list_apps_on must succeed");
        assert_eq!(apps_res["event"], "apps");
        let apps = apps_res["apps"].as_array().unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0]["name"], "AlphaApp");
        assert_eq!(apps[1]["name"], "BetaApp");

        let uninst_res = timeout(
            Duration::from_secs(5),
            uninstall_app_on(&addr, "PH-OPS", Route::Usb, Some(51), "org.example.beta"),
        )
        .await
        .unwrap()
        .expect("uninstall_app_on must succeed");
        assert_eq!(uninst_res["event"], "uninstalled");
        assert_eq!(uninstalled.lock().await.as_deref(), Some("org.example.beta"));

        let pwr_res = timeout(
            Duration::from_secs(5),
            device_power_on(&addr, "PH-OPS", Route::Usb, Some(51), "restart"),
        )
        .await
        .unwrap()
        .expect("device_power_on must succeed");
        assert_eq!(pwr_res["event"], "power");
        assert!(restarted.load(Ordering::SeqCst));

        server.abort();
    }

    #[tokio::test]
    async fn k1_pair_never_transmits_private_keys_on_wire_and_generates_valid_leaf_certs() {
        use x509_cert::der::DecodePem;

        let mut rng = rsa::rand_core::OsRng;
        let dev_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let dev_pub_pem = RsaPublicKey::from(&dev_priv)
            .to_pkcs1_pem(LineEnding::LF)
            .unwrap()
            .into_bytes();
        let weak_priv = RsaPrivateKey::new(&mut rng, 512).unwrap();
        let weak_pub_pem = RsaPublicKey::from(&weak_priv)
            .to_pkcs1_pem(LineEnding::LF)
            .unwrap()
            .into_bytes();
        assert!(
            generate_pair_certificates(weak_pub_pem).await.is_err(),
            "512-bit DevicePublicKey must be rejected"
        );

        let c1 = generate_pair_certificates(dev_pub_pem.clone()).await.unwrap();
        let c2 = generate_pair_certificates(dev_pub_pem.clone()).await.unwrap();
        let dev_cert = x509_cert::Certificate::from_pem(&c1.dev_cert).unwrap();
        let dev_cert2 = x509_cert::Certificate::from_pem(&c2.dev_cert).unwrap();
        let host_cert = x509_cert::Certificate::from_pem(&c1.host_cert).unwrap();
        assert_ne!(
            dev_cert.tbs_certificate.issuer, dev_cert.tbs_certificate.subject,
            "device leaf certificate issuer must point to CA subject, not CN=Device"
        );
        assert_ne!(
            dev_cert.tbs_certificate.serial_number, dev_cert2.tbs_certificate.serial_number,
            "device cert serial numbers must be randomly generated, not hardcoded"
        );
        assert_ne!(
            c1.host_cert, c1.dev_cert,
            "host cert must differ from root/device cert"
        );
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(
            dev_cert.tbs_certificate.validity.not_before.to_unix_duration().as_secs()
                <= now_secs.saturating_sub(3600),
            "notBefore must be backdated >= 1 hour for device clock skew"
        );
        let bc_oid = x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.29.19");
        let dev_bc = dev_cert
            .tbs_certificate
            .extensions
            .as_ref()
            .and_then(|exts| exts.iter().find(|e| e.extn_id == bc_oid))
            .expect("leaf cert must have BasicConstraints");
        // BasicConstraints { ca: false } DER-encodes as empty SEQUENCE (0x30, 0x00), whereas ca: true encodes 30 03 01 01 ff.
        assert_eq!(
            dev_bc.extn_value.as_bytes(),
            &[0x30, 0x00],
            "device certificate must have BasicConstraints CA=false"
        );
        let _ = host_cert;

        // Also test pair_device_on wire safety when usbmuxd closes ReadBUID connection immediately (one-shot)
        // and verifies StopSession + no private key transmitted in wire PairRecord.
        let saw_private_on_wire = Arc::new(AtomicBool::new(false));
        let saw_stop_session = Arc::new(AtomicBool::new(false));
        let saved_ok = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
        let dev_der_bytes = dev_priv.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let wire_leak = Arc::clone(&saw_private_on_wire);
        let stop_seen = Arc::clone(&saw_stop_session);
        let saved_flag = Arc::clone(&saved_ok);
        let server = tokio::spawn(async move {
            let issued: Arc<Mutex<Option<CertificateDer<'static>>>> = Arc::new(Mutex::new(None));
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let dev_pub_pem = dev_pub_pem.clone();
                let dev_der_bytes = dev_der_bytes.clone();
                let wire_leak = Arc::clone(&wire_leak);
                let stop_seen = Arc::clone(&stop_seen);
                let saved_flag = Arc::clone(&saved_flag);
                let issued = Arc::clone(&issued);
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(77, "PH-K1")]));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                            }
                            Some("ReadBUID") => {
                                let mut resp = Dictionary::new();
                                resp.insert("BUID".into(), "BUID-K1".into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                                // Close one-shot ReadBUID socket right away!
                                break;
                            }
                            Some("SavePairRecord") => {
                                saved_flag.store(true, Ordering::SeqCst);
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                            }
                            Some("Connect") => {
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                let mut plain = Some(mux);
                                let mut tls_opt: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                loop {
                                    let frame = if let Some(s) = plain.as_mut() {
                                        read_plist_frame(s).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        read_plist_frame(s).await
                                    } else {
                                        break;
                                    };
                                    let Some(msg) = frame else { break };
                                    let mut reply = Dictionary::new();
                                    match msg.get("Request").and_then(Plist::as_string) {
                                        Some("GetValue") => match msg.get("Key").and_then(Plist::as_string) {
                                            Some("DevicePublicKey") => {
                                                reply.insert("Value".into(), Plist::Data(dev_pub_pem.clone()));
                                            }
                                            Some("WiFiAddress") => {
                                                reply.insert("Value".into(), "aa:bb:cc:dd:ee:02".into());
                                            }
                                            Some("UniqueDeviceID") => {
                                                reply.insert("Value".into(), "PH-K1".into());
                                            }
                                            _ => {}
                                        },
                                        Some("Pair") => {
                                            let rec = msg["PairRecord"].as_dictionary().unwrap();
                                            if rec.contains_key("RootPrivateKey")
                                                || rec.contains_key("HostPrivateKey")
                                            {
                                                wire_leak.store(true, Ordering::SeqCst);
                                            }
                                            let dev_pem = rec["DeviceCertificate"].as_data().unwrap();
                                            *issued.lock().await = Some(CertificateDer::from_pem_slice(dev_pem).unwrap());
                                            reply.insert("EscrowBag".into(), Plist::Data(b"ok".to_vec()));
                                        }
                                        Some("StartSession") => {
                                            let cert = issued.lock().await.clone().unwrap();
                                            let cfg = ServerConfig::builder_with_provider(Arc::new(apple_crypto()))
                                                .with_safe_default_protocol_versions()
                                                .unwrap()
                                                .with_no_client_auth()
                                                .with_single_cert(
                                                    vec![cert],
                                                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(dev_der_bytes.clone())),
                                                )
                                                .unwrap();
                                            reply.insert("EnableSessionSSL".into(), true.into());
                                            reply.insert("SessionID".into(), "sess-k1".into());
                                            if let Some(mut p) = plain.take() {
                                                let _ = send_plist_frame(&mut p, &reply).await;
                                                tls_opt = Some(TlsAcceptor::from(Arc::new(cfg)).accept(p).await.unwrap());
                                            }
                                            continue;
                                        }
                                        Some("StopSession") => {
                                            stop_seen.store(true, Ordering::SeqCst);
                                        }
                                        _ => {}
                                    }
                                    let sent = if let Some(s) = plain.as_mut() {
                                        send_plist_frame(s, &reply).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        send_plist_frame(s, &reply).await
                                    } else {
                                        break;
                                    };
                                    if sent.is_err() {
                                        break;
                                    }
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let out = timeout(
            Duration::from_secs(10),
            pair_device_on(&addr, "PH-K1", Some(77), 10, Duration::from_millis(20)),
        )
        .await
        .unwrap()
        .expect("pair_device_on must open fresh SavePairRecord socket after ReadBUID closes");
        server.abort();
        assert_eq!(out["trusted"], true);
        assert!(!saw_private_on_wire.load(Ordering::SeqCst), "RootPrivateKey/HostPrivateKey MUST NOT be transmitted in cleartext Pair request");
        assert!(saved_ok.load(Ordering::SeqCst), "SavePairRecord must succeed on fresh mux socket");
        assert!(saw_stop_session.load(Ordering::SeqCst), "verified Lockdown session must send StopSession");
    }

    #[tokio::test]
    async fn k2_devices_overview_concurrent_and_preserves_degraded_slow_device() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert(
                                    "DeviceList".into(),
                                    Plist::Array(vec![
                                        mux_usb_row(1, "PH-SLOW-1"),
                                        mux_usb_row(2, "PH-SLOW-2"),
                                        mux_usb_row(3, "PH-FAST"),
                                    ]),
                                );
                                let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                            }
                            Some("ReadPairRecord") => {
                                let mut err = Dictionary::new();
                                err.insert("MessageType".into(), "Result".into());
                                err.insert("Number".into(), 1u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(err, 1, 1, req.tag))).await;
                            }
                            Some("Connect") => {
                                let dev_id = req.plist["DeviceID"].as_unsigned_integer().unwrap();
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                if dev_id != 3 {
                                    // Hang forever on slow devices.
                                    tokio::time::sleep(Duration::from_secs(60)).await;
                                    break;
                                }
                                while let Some(_msg) = read_plist_frame(&mut mux).await {
                                    let mut reply = Dictionary::new();
                                    let mut d = Dictionary::new();
                                    d.insert("DeviceName".into(), "Fast iPhone".into());
                                    d.insert("ProductType".into(), "iPhone16,1".into());
                                    d.insert("ProductVersion".into(), "18.3".into());
                                    d.insert("BuildVersion".into(), "22D60".into());
                                    reply.insert("Value".into(), Plist::Dictionary(d));
                                    if send_plist_frame(&mut mux, &reply).await.is_err() {
                                        break;
                                    }
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let started = Instant::now();
        let overview = timeout(Duration::from_secs(9), devices_overview_on(&addr, true))
            .await
            .expect("concurrent devices_overview_on must NOT multiply DEVICE_PROBE_TIMEOUT sequentially")
            .unwrap();
        let elapsed = started.elapsed();
        server.abort();

        let rows = overview["devices"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "slow/timed-out devices must remain visible in degraded form, got {rows:?}");
        assert!(rows.iter().any(|r| r["Udid"] == "PH-FAST" && r["DeviceName"] == "Fast iPhone"));
        assert!(rows.iter().any(|r| r["Udid"] == "PH-SLOW-1"));
        assert!(elapsed < Duration::from_secs(9), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn k3_open_trusted_session_preserves_password_protected_and_checks_udid() {
        let (mut pair_no_udid, _, tls_acceptor) = make_test_pair("PH-LOCKED");
        pair_no_udid.udid = None;
        let pair_bytes = pair_no_udid.serialize().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let locked_mode = Arc::new(AtomicBool::new(true));
        let locked_flag = Arc::clone(&locked_mode);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let pair_bytes = pair_bytes.clone();
                let tls_acceptor = tls_acceptor.clone();
                let locked_flag = Arc::clone(&locked_flag);
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(61, "PH-LOCKED")]));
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
                                let mut tls_opt: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                loop {
                                    let frame = if let Some(s) = plain.as_mut() {
                                        read_plist_frame(s).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        read_plist_frame(s).await
                                    } else {
                                        break;
                                    };
                                    let Some(msg) = frame else { break };
                                    let mut reply = Dictionary::new();
                                    match msg.get("Request").and_then(Plist::as_string) {
                                        Some("StartSession") => {
                                            if locked_flag.load(Ordering::SeqCst) {
                                                reply.insert("Error".into(), "PasswordProtected".into());
                                            } else {
                                                reply.insert("EnableSessionSSL".into(), true.into());
                                                reply.insert("SessionID".into(), "sess-k3".into());
                                                if let Some(mut p) = plain.take() {
                                                    let _ = send_plist_frame(&mut p, &reply).await;
                                                    tls_opt = Some(tls_acceptor.accept(p).await.unwrap());
                                                }
                                                continue;
                                            }
                                        }
                                        Some("GetValue") if msg.get("Key").and_then(Plist::as_string) == Some("UniqueDeviceID") => {
                                            reply.insert("Value".into(), "OTHER-PHONE".into());
                                        }
                                        _ => {}
                                    }
                                    let sent = if let Some(s) = plain.as_mut() {
                                        send_plist_frame(s, &reply).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        send_plist_frame(s, &reply).await
                                    } else {
                                        break;
                                    };
                                    if sent.is_err() {
                                        break;
                                    }
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let err_locked = list_apps_on(&addr, "PH-LOCKED", Route::Usb, Some(61)).await.unwrap_err();
        assert_eq!(reason(&err_locked), "password_protected");

        locked_mode.store(false, Ordering::SeqCst);
        let err_wrong_id = list_apps_on(&addr, "PH-LOCKED", Route::Usb, Some(61)).await.unwrap_err();
        assert_eq!(reason(&err_wrong_id), "disconnected", "mismatched UniqueDeviceID over TLS must fail closed");
        server.abort();
    }

    #[tokio::test]
    async fn k4_amfi_false_unpair_corrupt_delete_and_bounded_frames() {
        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-K4");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let corrupt_mode = Arc::new(AtomicBool::new(false));
        let corrupt_flag = Arc::clone(&corrupt_mode);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let pair_bytes = pair_bytes.clone();
                let tls_acceptor = tls_acceptor.clone();
                let corrupt_flag = Arc::clone(&corrupt_flag);
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(88, "PH-K4")]));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(list, 1, 8, req.tag))).await;
                            }
                            Some("ReadPairRecord") => {
                                let data = if corrupt_flag.load(Ordering::SeqCst) {
                                    b"not-a-valid-plist".to_vec()
                                } else {
                                    pair_bytes.clone()
                                };
                                let mut resp = Dictionary::new();
                                resp.insert("PairRecordData".into(), Plist::Data(data));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(resp, 1, 8, req.tag))).await;
                            }
                            Some("DeletePairRecord") => {
                                let mut err = Dictionary::new();
                                err.insert("MessageType".into(), "Result".into());
                                err.insert("Number".into(), 1u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(err, 1, 1, req.tag))).await;
                            }
                            Some("Connect") => {
                                let port = u16::from_be(req.plist["PortNumber"].as_unsigned_integer().unwrap() as u16);
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                match port {
                                    62078 => {
                                        let mut plain = Some(mux);
                                        let mut tls_opt: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                        loop {
                                            let frame = if let Some(s) = plain.as_mut() {
                                                read_plist_frame(s).await
                                            } else if let Some(s) = tls_opt.as_mut() {
                                                read_plist_frame(s).await
                                            } else {
                                                break;
                                            };
                                            let Some(msg) = frame else { break };
                                            let mut reply = Dictionary::new();
                                            match msg.get("Request").and_then(Plist::as_string) {
                                                Some("StartSession") => {
                                                    reply.insert("EnableSessionSSL".into(), true.into());
                                                    reply.insert("SessionID".into(), "sess-k4".into());
                                                    if let Some(mut p) = plain.take() {
                                                        let _ = send_plist_frame(&mut p, &reply).await;
                                                        tls_opt = Some(tls_acceptor.accept(p).await.unwrap());
                                                    }
                                                    continue;
                                                }
                                                Some("GetValue") if msg.get("Key").and_then(Plist::as_string) == Some("UniqueDeviceID") => {
                                                    reply.insert("Value".into(), "PH-K4".into());
                                                }
                                                Some("StartService") => {
                                                    let p = match msg["Service"].as_string().unwrap_or("") {
                                                        "com.apple.amfi.lockdown" => 50301u64,
                                                        "com.apple.mobile.installation_proxy" => 50302u64,
                                                        "com.apple.mobile.diagnostics_relay" => 50303u64,
                                                        _ => 0u64,
                                                    };
                                                    reply.insert("Port".into(), p.into());
                                                    reply.insert("EnableServiceSSL".into(), true.into());
                                                }
                                                _ => {}
                                            }
                                            let sent = if let Some(s) = plain.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else if let Some(s) = tls_opt.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else {
                                                break;
                                            };
                                            if sent.is_err() { break; }
                                        }
                                    }
                                    50301 => {
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        while let Some(_msg) = read_plist_frame(&mut tls).await {
                                            let mut reply = Dictionary::new();
                                            reply.insert("success".into(), false.into());
                                            if send_plist_frame(&mut tls, &reply).await.is_err() { break; }
                                        }
                                    }
                                    50302 | 50303 => {
                                        let mut tls = tls_acceptor.accept(mux).await.unwrap();
                                        if let Some(_msg) = read_plist_frame(&mut tls).await {
                                            // Send 0xFFFF_FFFF frame length header (must be rejected safely without 4 GiB OOM!).
                                            let _ = tls.write_all(&0xFFFF_FFFFu32.to_be_bytes()).await;
                                            let _ = tls.flush().await;
                                        }
                                    }
                                    _ => {}
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        assert!(
            reveal_developer_mode_on(&addr, "PH-K4", Route::Usb, Some(88)).await.is_err(),
            "AMFI success=false must return Err"
        );
        assert!(
            list_apps_on(&addr, "PH-K4", Route::Usb, Some(88)).await.is_err(),
            "4 GiB length header on Lookup must fail cleanly without OOM"
        );
        assert!(
            device_power_on(&addr, "PH-K4", Route::Usb, Some(88), "restart").await.is_err(),
            "4 GiB length header on Restart must fail cleanly without OOM"
        );
        corrupt_mode.store(true, Ordering::SeqCst);
        assert!(
            unpair_device_on(&addr, "PH-K4").await.is_err(),
            "DeletePairRecord failure on corrupt pair record must propagate Err"
        );
        server.abort();
    }

    #[tokio::test]
    async fn c5_p3_verify_lockdown_udid_rejects_omitted_value() {
        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-P3");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let pair_bytes = pair_bytes.clone();
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut list = Dictionary::new();
                                list.insert("DeviceList".into(), Plist::Array(vec![mux_usb_row(95, "PH-P3")]));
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
                                let mut tls_opt: Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> = None;
                                loop {
                                    let frame = if let Some(s) = plain.as_mut() {
                                        read_plist_frame(s).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        read_plist_frame(s).await
                                    } else {
                                        break;
                                    };
                                    let Some(msg) = frame else { break };
                                    let mut reply = Dictionary::new();
                                    match msg.get("Request").and_then(Plist::as_string) {
                                        Some("StartSession") => {
                                            reply.insert("EnableSessionSSL".into(), true.into());
                                            reply.insert("SessionID".into(), "sess-p3".into());
                                            if let Some(mut p) = plain.take() {
                                                let _ = send_plist_frame(&mut p, &reply).await;
                                                tls_opt = Some(tls_acceptor.accept(p).await.unwrap());
                                            }
                                            continue;
                                        }
                                        // Security bug test: OMIT "Value" key completely on UniqueDeviceID lookup!
                                        Some("GetValue") if msg.get("Key").and_then(Plist::as_string) == Some("UniqueDeviceID") => {
                                            reply.insert("Request".into(), "GetValue".into());
                                        }
                                        Some("StartService") => {
                                            reply.insert("Error".into(), "InvalidService".into());
                                        }
                                        _ => {}
                                    }
                                    let sent = if let Some(s) = plain.as_mut() {
                                        send_plist_frame(s, &reply).await
                                    } else if let Some(s) = tls_opt.as_mut() {
                                        send_plist_frame(s, &reply).await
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

        let err = list_apps_on(&addr, "PH-P3", Route::Usb, Some(95))
            .await
            .expect_err("Missing Value on UniqueDeviceID must NOT pass verify_lockdown_udid");
        server.abort();
        assert_eq!(reason(&err), "disconnected");
    }

    #[tokio::test]
    async fn q5_house_arrest_companion_pairing_provisioning_and_export() {
        let dir = tempfile::TempDir::new().unwrap();
        let bad_ext = dir.path().join("bad.txt");
        let addr_unused = UsbmuxdAddr::TcpSocket("127.0.0.1:1".parse().unwrap());
        assert!(export_pairing_record_on(&addr_unused, "PH-Q5", &bad_ext).await.is_err());

        for bad_bid in ["", "com.apple.mobilesafari", "bad/id", "no_dots"] {
            let err = provision_companion_pairing_on(&addr_unused, "PH-Q5", bad_bid, None)
                .await
                .unwrap_err();
            let code = reason(&err);
            assert!(code == "invalid_bundle_id" || code == "system_app_forbidden");
        }

        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-Q5");
        let uploaded_pairing = Arc::new(Mutex::new(Vec::<u8>::new()));
        let saw_vend_bundle = Arc::new(Mutex::new(None::<String>));
        let uploaded_clone = Arc::clone(&uploaded_pairing);
        let vend_clone = Arc::clone(&saw_vend_bundle);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else {
                    break;
                };
                let pair_b = pair_bytes.clone();
                let acc = tls_acceptor.clone();
                let up_c = Arc::clone(&uploaded_clone);
                let vd_c = Arc::clone(&vend_clone);
                tokio::spawn(async move {
                    while let Some(req) = recv_mux(&mut mux).await {
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut props = Dictionary::new();
                                props.insert("ConnectionType".into(), "USB".into());
                                props.insert("DeviceID".into(), 61u64.into());
                                props.insert("SerialNumber".into(), "PH-Q5".into());
                                let mut dev = Dictionary::new();
                                dev.insert("DeviceID".into(), 61u64.into());
                                dev.insert("MessageType".into(), "Attached".into());
                                dev.insert("Properties".into(), Plist::Dictionary(props));
                                let mut root = Dictionary::new();
                                root.insert("DeviceList".into(), Plist::Array(vec![Plist::Dictionary(dev)]));
                                let _ = mux
                                    .write_all(&Vec::from(RawPacket::new(root, 1, 8, req.tag)))
                                    .await;
                            }
                            Some("ReadPairRecord") => {
                                let mut root = Dictionary::new();
                                root.insert("PairRecordData".into(), Plist::Data(pair_b.clone()));
                                let _ = mux
                                    .write_all(&Vec::from(RawPacket::new(root, 1, 8, req.tag)))
                                    .await;
                            }
                            Some("Connect") => {
                                let port = u16::from_be(
                                    req.plist["PortNumber"].as_unsigned_integer().unwrap_or(0) as u16,
                                );
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux
                                    .write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag)))
                                    .await;
                                match port {
                                    62078 => {
                                        let mut plain = Some(mux);
                                        let mut tls_opt = None;
                                        loop {
                                            let frame = if let Some(s) = plain.as_mut() {
                                                read_plist_frame(s).await
                                            } else if let Some(s) = tls_opt.as_mut() {
                                                read_plist_frame(s).await
                                            } else {
                                                break;
                                            };
                                            let Some(msg) = frame else { break };
                                            let mut reply = Dictionary::new();
                                            match msg.get("Request").and_then(Plist::as_string) {
                                                Some("StartSession") => {
                                                    reply.insert("EnableSessionSSL".into(), true.into());
                                                    reply.insert("SessionID".into(), "sess-q5".into());
                                                    if let Some(mut p) = plain.take() {
                                                        let _ = send_plist_frame(&mut p, &reply).await;
                                                        tls_opt = Some(acc.accept(p).await.unwrap());
                                                    }
                                                    continue;
                                                }
                                                Some("GetValue")
                                                    if msg.get("Key").and_then(Plist::as_string)
                                                        == Some("UniqueDeviceID") =>
                                                {
                                                    reply.insert("Value".into(), "PH-Q5".into());
                                                }
                                                Some("StartService") => {
                                                    let svc = msg["Service"].as_string().unwrap_or("");
                                                    let p = if svc == "com.apple.mobile.house_arrest" {
                                                        50601u64
                                                    } else {
                                                        0u64
                                                    };
                                                    reply.insert("Port".into(), p.into());
                                                    reply.insert("EnableServiceSSL".into(), true.into());
                                                }
                                                _ => {}
                                            }
                                            let sent = if let Some(s) = plain.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else if let Some(s) = tls_opt.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else {
                                                break;
                                            };
                                            if sent.is_err() {
                                                break;
                                            }
                                        }
                                        break;
                                    }
                                    50601 => {
                                        let mut tls = acc.accept(mux).await.unwrap();
                                        let Some(vend) = read_plist_frame(&mut tls).await else {
                                            break;
                                        };
                                        if vend.get("Command").and_then(Plist::as_string)
                                            == Some("VendDocuments")
                                        {
                                            *vd_c.lock().await = vend
                                                .get("Identifier")
                                                .and_then(Plist::as_string)
                                                .map(str::to_owned);
                                            let mut ok_vend = Dictionary::new();
                                            ok_vend.insert("Status".into(), "Complete".into());
                                            let _ = send_plist_frame(&mut tls, &ok_vend).await;
                                        } else {
                                            break;
                                        }
                                        // Now serve raw AFC packets directly on the same TLS stream.
                                        use idevice::afc::{MAGIC, opcode::AfcOpcode};
                                        loop {
                                            let mut hdr = [0u8; 40];
                                            if tls.read_exact(&mut hdr).await.is_err() {
                                                break;
                                            }
                                            let entire = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                                            let hdr_len = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
                                            let pkt_num = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
                                            let op = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
                                            let extra_len = usize::try_from(hdr_len.saturating_sub(40)).unwrap();
                                            let mut extra = vec![0u8; extra_len];
                                            if extra_len > 0 && tls.read_exact(&mut extra).await.is_err() {
                                                break;
                                            }
                                            let data_len = usize::try_from(entire.saturating_sub(hdr_len)).unwrap();
                                            let mut data = vec![0u8; data_len];
                                            if data_len > 0 && tls.read_exact(&mut data).await.is_err() {
                                                break;
                                            }
                                            let mut resp = [0u8; 48];
                                            resp[..8].copy_from_slice(&MAGIC.to_le_bytes());
                                            resp[8..16].copy_from_slice(&48u64.to_le_bytes());
                                            resp[16..24].copy_from_slice(&48u64.to_le_bytes());
                                            resp[24..32].copy_from_slice(&pkt_num.to_le_bytes());
                                            if op == AfcOpcode::FileOpen as u64 {
                                                resp[32..40].copy_from_slice(&(AfcOpcode::FileOpenRes as u64).to_le_bytes());
                                                resp[40..48].copy_from_slice(&7u64.to_le_bytes());
                                            } else {
                                                if op == AfcOpcode::Write as u64 {
                                                    up_c.lock().await.extend_from_slice(&data);
                                                }
                                                resp[32..40].copy_from_slice(&(AfcOpcode::Status as u64).to_le_bytes());
                                                resp[40..48].copy_from_slice(&0u64.to_le_bytes());
                                            }
                                            if tls.write_all(&resp).await.is_err() || tls.flush().await.is_err() {
                                                break;
                                            }
                                        }
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let out_file = dir.path().join("iphone.mobiledevicepairing");
        let exp = timeout(
            Duration::from_secs(5),
            export_pairing_record_on(&addr, "PH-Q5", &out_file),
        )
        .await
        .unwrap()
        .expect("export_pairing_record_on must succeed");
        assert_eq!(exp["event"], "pairing_exported");
        assert_eq!(exp["udid"], "PH-Q5");
        assert!(out_file.is_file());
        let reparsed_exp = PairingFile::read_from_file(&out_file).unwrap();
        assert_eq!(reparsed_exp.udid.as_deref(), Some("PH-Q5"));
        let exp_str = exp.to_string();
        assert!(!exp_str.contains("PRIVATE KEY"));

        let prov = timeout(
            Duration::from_secs(5),
            provision_companion_pairing_on(&addr, "PH-Q5", "app.signflow.refresh", Some(61)),
        )
        .await
        .unwrap()
        .expect("provision_companion_pairing_on must succeed");
        server.abort();

        assert_eq!(prov["event"], "companion_provisioned");
        assert_eq!(prov["bundle_id"], "app.signflow.refresh");
        assert_eq!(prov["remote_path"], COMPANION_PAIRING_REMOTE_PATH);
        assert_eq!(
            saw_vend_bundle.lock().await.as_deref(),
            Some("app.signflow.refresh")
        );
        let received_bytes = uploaded_pairing.lock().await.clone();
        assert_eq!(prov["bytes"], received_bytes.len());
        let parsed_remote = PairingFile::from_bytes(&received_bytes).unwrap();
        assert_eq!(parsed_remote.udid.as_deref(), Some("PH-Q5"));
    }

    #[tokio::test]
    async fn dm_q6_sync_companion_ipa_and_team_suffix_resolution() {
        let dir = tempfile::TempDir::new().unwrap();
        let ipa_file = dir.path().join("Demo.ipa");
        let ipa_payload = b"PK\x03\x04companion-sync-payload-0123456789";
        std::fs::write(&ipa_file, ipa_payload).unwrap();

        assert!(
            select_companion_bundle_id(
                &[
                    "app.signflow.refresh.full.TEAM9.tunnel".into(),
                    "app.signflow.refresh.TEAM9".into(),
                ],
                Some("app.signflow.refresh"),
            )
            .as_deref()
                == Some("app.signflow.refresh.TEAM9")
        );
        assert!(
            select_companion_bundle_id(
                &[
                    "app.signflow.refresh.full.TEAM9.tunnel".into(),
                    "app.signflow.refresh.TEAM9".into(),
                    "app.signflow.refresh.full.TEAM9".into(),
                ],
                None,
            )
            .as_deref()
                == Some("app.signflow.refresh.full.TEAM9")
        );

        let unused_addr = UsbmuxdAddr::TcpSocket("127.0.0.1:1".parse().unwrap());
        assert!(
            sync_companion_ipa_on(
                &unused_addr,
                "PH-Q6",
                Route::Usb,
                Some(1),
                Some(&ipa_file),
                Some("../bad.ipa"),
                false,
            )
            .await
            .is_err()
        );
        assert!(
            sync_companion_ipa_on(
                &unused_addr,
                "PH-Q6",
                Route::Usb,
                Some(1),
                Some(&dir.path().join("missing.ipa")),
                None,
                false,
            )
            .await
            .is_err()
        );

        let (_, pair_bytes, tls_acceptor) = make_test_pair("PH-Q6");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());

        let installed_flag = Arc::new(AtomicBool::new(true));
        let uploaded_files = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
        let saw_vend_bundle: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let inst_c = Arc::clone(&installed_flag);
        let up_c = Arc::clone(&uploaded_files);
        let vd_c = Arc::clone(&saw_vend_bundle);
        let acc = Arc::new(tls_acceptor);
        let pair_b = pair_bytes;

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut mux, _)) = listener.accept().await else { break };
                let inst_c = Arc::clone(&inst_c);
                let up_c = Arc::clone(&up_c);
                let vd_c = Arc::clone(&vd_c);
                let acc = Arc::clone(&acc);
                let pair_b = pair_b.clone();
                tokio::spawn(async move {
                    loop {
                        let Some(req) = recv_mux(&mut mux).await else { break };
                        match req.plist.get("MessageType").and_then(Plist::as_string) {
                            Some("ListDevices") => {
                                let mut props = Dictionary::new();
                                props.insert("ConnectionType".into(), "USB".into());
                                props.insert("DeviceID".into(), 66u64.into());
                                props.insert("SerialNumber".into(), "PH-Q6".into());
                                let mut dev = Dictionary::new();
                                dev.insert("DeviceID".into(), 66u64.into());
                                dev.insert("MessageType".into(), "Attached".into());
                                dev.insert("Properties".into(), Plist::Dictionary(props));
                                let mut root = Dictionary::new();
                                root.insert("DeviceList".into(), Plist::Array(vec![Plist::Dictionary(dev)]));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(root, 1, 8, req.tag))).await;
                            }
                            Some("ReadPairRecord") => {
                                let mut root = Dictionary::new();
                                root.insert("PairRecordData".into(), Plist::Data(pair_b.clone()));
                                let _ = mux.write_all(&Vec::from(RawPacket::new(root, 1, 8, req.tag))).await;
                            }
                            Some("Connect") => {
                                let port = u16::from_be(req.plist["PortNumber"].as_unsigned_integer().unwrap_or(0) as u16);
                                let mut ok = Dictionary::new();
                                ok.insert("MessageType".into(), "Result".into());
                                ok.insert("Number".into(), 0u64.into());
                                let _ = mux.write_all(&Vec::from(RawPacket::new(ok, 1, 1, req.tag))).await;
                                match port {
                                    62078 => {
                                        let mut plain = Some(mux);
                                        let mut tls_opt = None;
                                        loop {
                                            let frame = if let Some(s) = plain.as_mut() {
                                                read_plist_frame(s).await
                                            } else if let Some(s) = tls_opt.as_mut() {
                                                read_plist_frame(s).await
                                            } else {
                                                break;
                                            };
                                            let Some(msg) = frame else { break };
                                            let mut reply = Dictionary::new();
                                            match msg.get("Request").and_then(Plist::as_string) {
                                                Some("StartSession") => {
                                                    reply.insert("EnableSessionSSL".into(), true.into());
                                                    reply.insert("SessionID".into(), "sess-q6".into());
                                                    if let Some(mut p) = plain.take() {
                                                        let _ = send_plist_frame(&mut p, &reply).await;
                                                        tls_opt = Some(acc.accept(p).await.unwrap());
                                                    }
                                                    continue;
                                                }
                                                Some("GetValue") if msg.get("Key").and_then(Plist::as_string) == Some("UniqueDeviceID") => {
                                                    reply.insert("Value".into(), "PH-Q6".into());
                                                }
                                                Some("StartService") => {
                                                    let svc = msg["Service"].as_string().unwrap_or("");
                                                    let p = match svc {
                                                        "com.apple.mobile.installation_proxy" => 50701u64,
                                                        "com.apple.mobile.house_arrest" => 50702u64,
                                                        _ => 0u64,
                                                    };
                                                    reply.insert("Port".into(), p.into());
                                                    reply.insert("EnableServiceSSL".into(), true.into());
                                                }
                                                _ => {}
                                            }
                                            let sent = if let Some(s) = plain.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else if let Some(s) = tls_opt.as_mut() {
                                                send_plist_frame(s, &reply).await
                                            } else {
                                                break;
                                            };
                                            if sent.is_err() { break; }
                                        }
                                        break;
                                    }
                                    50701 => {
                                        let mut tls = acc.accept(mux).await.unwrap();
                                        let Some(_) = read_plist_frame(&mut tls).await else { break };
                                        let mut lookup = Dictionary::new();
                                        if inst_c.load(Ordering::SeqCst) {
                                            let mut entry = Dictionary::new();
                                            entry.insert("CFBundleIdentifier".into(), "app.signflow.refresh.TEAM123".into());
                                            lookup.insert("app.signflow.refresh.TEAM123".into(), Plist::Dictionary(entry));
                                        }
                                        let mut reply = Dictionary::new();
                                        reply.insert("Status".into(), "Complete".into());
                                        reply.insert("LookupResult".into(), Plist::Dictionary(lookup));
                                        let _ = send_plist_frame(&mut tls, &reply).await;
                                        break;
                                    }
                                    50702 => {
                                        let mut tls = acc.accept(mux).await.unwrap();
                                        let Some(vend) = read_plist_frame(&mut tls).await else { break };
                                        if vend.get("Command").and_then(Plist::as_string) == Some("VendDocuments") {
                                            *vd_c.lock().await = vend.get("Identifier").and_then(Plist::as_string).map(str::to_owned);
                                            let mut ok_vend = Dictionary::new();
                                            ok_vend.insert("Status".into(), "Complete".into());
                                            let _ = send_plist_frame(&mut tls, &ok_vend).await;
                                        } else {
                                            break;
                                        }
                                        use idevice::afc::{MAGIC, opcode::AfcOpcode};
                                        let mut next_fd = 10u64;
                                        let mut open_paths: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
                                        let mut open_bufs: std::collections::HashMap<u64, Vec<u8>> = std::collections::HashMap::new();
                                        loop {
                                            let mut hdr = [0u8; 40];
                                            if tls.read_exact(&mut hdr).await.is_err() { break; }
                                            let entire = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                                            let hdr_len = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
                                            let pkt_num = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
                                            let op = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
                                            let extra_len = usize::try_from(hdr_len.saturating_sub(40)).unwrap();
                                            let mut extra = vec![0u8; extra_len];
                                            if extra_len > 0 && tls.read_exact(&mut extra).await.is_err() { break; }
                                            let data_len = usize::try_from(entire.saturating_sub(hdr_len)).unwrap();
                                            let mut data = vec![0u8; data_len];
                                            if data_len > 0 && tls.read_exact(&mut data).await.is_err() { break; }

                                            let mut resp = [0u8; 48];
                                            resp[..8].copy_from_slice(&MAGIC.to_le_bytes());
                                            resp[8..16].copy_from_slice(&48u64.to_le_bytes());
                                            resp[16..24].copy_from_slice(&48u64.to_le_bytes());
                                            resp[24..32].copy_from_slice(&pkt_num.to_le_bytes());
                                            if op == AfcOpcode::FileOpen as u64 && extra.len() >= 8 {
                                                let path = String::from_utf8_lossy(&extra[8..])
                                                    .trim_end_matches('\0')
                                                    .to_owned();
                                                let fd = next_fd;
                                                next_fd += 1;
                                                open_paths.insert(fd, path);
                                                open_bufs.insert(fd, Vec::new());
                                                resp[32..40].copy_from_slice(&(AfcOpcode::FileOpenRes as u64).to_le_bytes());
                                                resp[40..48].copy_from_slice(&fd.to_le_bytes());
                                            } else if op == AfcOpcode::Write as u64 && extra.len() >= 8 {
                                                let fd = u64::from_le_bytes(extra[..8].try_into().unwrap());
                                                if let Some(buf) = open_bufs.get_mut(&fd) {
                                                    buf.extend_from_slice(&data);
                                                }
                                                resp[32..40].copy_from_slice(&(AfcOpcode::Status as u64).to_le_bytes());
                                                resp[40..48].copy_from_slice(&0u64.to_le_bytes());
                                            } else if op == AfcOpcode::FileClose as u64 && extra.len() >= 8 {
                                                let fd = u64::from_le_bytes(extra[..8].try_into().unwrap());
                                                if let (Some(path), Some(buf)) = (open_paths.remove(&fd), open_bufs.remove(&fd)) {
                                                    up_c.lock().await.push((path, buf));
                                                }
                                                resp[32..40].copy_from_slice(&(AfcOpcode::Status as u64).to_le_bytes());
                                                resp[40..48].copy_from_slice(&0u64.to_le_bytes());
                                            } else {
                                                resp[32..40].copy_from_slice(&(AfcOpcode::Status as u64).to_le_bytes());
                                                resp[40..48].copy_from_slice(&0u64.to_le_bytes());
                                            }
                                            if tls.write_all(&resp).await.is_err() || tls.flush().await.is_err() { break; }
                                        }
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let synced = timeout(
            Duration::from_secs(5),
            sync_companion_ipa_on(
                &addr,
                "PH-Q6",
                Route::Usb,
                Some(66),
                Some(&ipa_file),
                Some("FriendlyName.ipa"),
                true,
            ),
        )
        .await
        .unwrap()
        .expect("sync_companion_ipa_on must succeed");

        assert_eq!(synced["event"], "companion_synced");
        assert_eq!(synced["bundle_id"], "app.signflow.refresh.TEAM123");
        assert_eq!(synced["ipa_remote_path"], "/Documents/FriendlyName.ipa");
        assert_eq!(synced["ipa_bytes"], ipa_payload.len());
        assert_eq!(synced["pairing_provisioned"], true);
        assert_eq!(
            saw_vend_bundle.lock().await.as_deref(),
            Some("app.signflow.refresh.TEAM123")
        );
        let files = uploaded_files.lock().await.clone();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].0, "/Documents/FriendlyName.ipa");
        assert_eq!(files[0].1, ipa_payload);
        assert_eq!(files[1].0, COMPANION_PAIRING_REMOTE_PATH);

        installed_flag.store(false, Ordering::SeqCst);
        let skipped = timeout(
            Duration::from_secs(5),
            sync_companion_ipa_on(&addr, "PH-Q6", Route::Usb, Some(66), Some(&ipa_file), None, false),
        )
        .await
        .unwrap()
        .expect("missing companion must return clean skip event");
        server.abort();
        assert_eq!(skipped["event"], "companion_sync_skipped");
        assert_eq!(skipped["reason"], "not_installed");
    }
}
