use idevice::pairing_file::PairingFile;
use rootcause::prelude::*;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

pub const MAX_PAIRING_BYTES: usize = 256 * 1024;
const LABEL: &str = "SignflowRefresh";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSummary {
    pub udid: String,
    pub host_id: String,
    pub system_buid: String,
    pub has_escrow_bag: bool,
}

#[derive(Clone)]
pub struct ParsedPairing {
    file: PairingFile,
    udid: String,
}

impl std::fmt::Debug for ParsedPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedPairing")
            .field("udid", &self.udid)
            .field("host_id", &self.file.host_id)
            .finish_non_exhaustive()
    }
}

pub(crate) fn valid_udid(udid: &str) -> bool {
    let len = udid.len();
    if !(1..=64).contains(&len) {
        return false;
    }
    udid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_ascii_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'\\' | b'/'))
}

pub(crate) fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_darwin_system_root_symlink(cur: &Path) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let Some(expected_tail) = (match cur.to_str() {
            Some("/var") => Some("private/var"),
            Some("/tmp") => Some("private/tmp"),
            Some("/etc") => Some("private/etc"),
            _ => None,
        }) else {
            return false;
        };
        let Ok(target) = std::fs::read_link(cur) else {
            return false;
        };
        let target_str = target.to_string_lossy();
        target_str == expected_tail || target_str.trim_start_matches('/') == expected_tail
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = cur;
        false
    }
}

pub(crate) fn reject_symlinks_along_path(path: &Path) -> Result<(), Report> {
    if path.as_os_str().is_empty() {
        bail!("empty path");
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) && !is_darwin_system_root_symlink(&cur) {
                    bail!("symlinks and reparse points are not allowed");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).context("failed to inspect path metadata")?,
        }
    }
    Ok(())
}

pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, Report> {
    reject_symlinks_along_path(path)?;
    let meta = std::fs::symlink_metadata(path).context("pairing path does not exist")?;
    if !meta.is_file() || is_reparse_or_symlink(&meta) {
        bail!("expected a regular non-symlink file");
    }
    if meta.len() > max_bytes as u64 {
        bail!("file exceeds maximum allowed size ({max_bytes} bytes)");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .context("failed to open file")?;
    let fd_meta = file.metadata().context("failed to stat opened file")?;
    if !fd_meta.is_file() || is_reparse_or_symlink(&fd_meta) {
        bail!("opened descriptor is not a regular file");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(
        usize::try_from(fd_meta.len()).unwrap_or(0).min(max_bytes),
    ));
    let mut limited = (&mut file).take((max_bytes + 1) as u64);
    limited.read_to_end(&mut buf)?;
    if buf.is_empty() || buf.len() > max_bytes {
        bail!("file size is invalid or exceeds {max_bytes} bytes");
    }
    Ok(buf)
}

impl ParsedPairing {
    pub fn from_file(path: &Path) -> Result<Self, Report> {
        let bytes = read_bounded_regular_file(path, MAX_PAIRING_BYTES)?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Report> {
        if bytes.is_empty() || bytes.len() > MAX_PAIRING_BYTES {
            bail!("pairing record size must be between 1 and {MAX_PAIRING_BYTES} bytes");
        }
        let file = PairingFile::from_bytes(bytes).context("invalid pairing record plist")?;
        let udid = file
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|s| valid_udid(s))
            .ok_or_else(|| report!("pairing record is missing a valid UDID"))?
            .to_owned();
        if !valid_ascii_id(&file.host_id, 128) {
            bail!("pairing record has invalid HostID");
        }
        if !valid_ascii_id(&file.system_buid, 128) {
            bail!("pairing record has invalid SystemBUID");
        }
        if file.device_certificate.as_ref().is_empty() {
            bail!("pairing record is missing DeviceCertificate");
        }
        if file.host_certificate.as_ref().is_empty() {
            bail!("pairing record is missing HostCertificate");
        }
        if file.host_private_key.is_empty() {
            bail!("pairing record is missing HostPrivateKey");
        }
        let _ = PrivateKeyDer::from_pem_slice(&file.host_private_key)
            .context("invalid HostPrivateKey PEM in pairing record")?;
        Ok(Self { file, udid })
    }

    pub fn udid(&self) -> &str {
        &self.udid
    }

    pub fn host_id(&self) -> &str {
        &self.file.host_id
    }

    pub fn system_buid(&self) -> &str {
        &self.file.system_buid
    }

    pub fn summary(&self) -> PairingSummary {
        PairingSummary {
            udid: self.udid.clone(),
            host_id: self.file.host_id.clone(),
            system_buid: self.file.system_buid.clone(),
            has_escrow_bag: self.file.escrow_bag.as_ref().is_some_and(|b| !b.is_empty()),
        }
    }

    pub fn label() -> &'static str {
        LABEL
    }

    pub fn build_pinned_tls_config(&self) -> Result<Arc<ClientConfig>, Report> {
        #[allow(deprecated)]
        let provider = crypto::ring::default_provider();
        let algs = provider.signature_verification_algorithms;
        let verifier = PairedLeafVerifier {
            expected_leaf: self.file.device_certificate.clone(),
            algs,
        };
        let key = PrivateKeyDer::from_pem_slice(&self.file.host_private_key)
            .context("invalid pairing HostPrivateKey")?;
        let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .context("failed to configure TLS protocol versions")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(vec![self.file.host_certificate.clone()], key)
            .context("failed to load pairing client certificate identity")?;
        Ok(Arc::new(cfg))
    }
}

#[derive(Debug)]
struct PairedLeafVerifier {
    expected_leaf: CertificateDer<'static>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PairedLeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = end_entity.as_ref();
        let expected = self.expected_leaf.as_ref();
        if actual.len() != expected.len() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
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
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
