use apple_codesign_quick::ProvisioningProfile;
use hex::ToHex;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256};
use rootcause::{option_ext::OptionExt, prelude::*};
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPublicKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
};

use sha1::Sha1;
use sha2::{Digest, Sha256};
use tracing::error;
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};

use crate::{
    SideloadError,
    dev::{
        certificates::{CertificatesApi, DevelopmentCertificate},
        teams::DeveloperTeam,
    },
    sideload::builder::MaxCertsBehavior,
    util::{callbacks::MaxCertsCallback, storage::SideloadingStorage},
};

pub const APPLE_ROOT: &[u8] = include_bytes!("../assets/apple_root.cer");
pub const APPLE_WWDR_G3_CERTIFICATE_DER: &[u8] = include_bytes!("../assets/AppleWWDRCAG3.cer");

pub struct CertificateIdentity {
    pub machine_id: String,
    pub machine_name: String,
    pub private_key: RsaPrivateKey,
    pub certificate: Certificate,
}

impl CertificateIdentity {
    // This implementation was mostly borrowed from Impactor (https://github.com/khcrysalis/Impactor/blob/main/crates/plume_core/src/utils/certificate.rs)
    /// Exports the certificate and private key as a PKCS#12 archive
    /// If you plan to import into SideStore/AltStore, use the machine id as the password
    pub async fn as_p12(&self, password: &str) -> Result<Vec<u8>, Report> {
        let cert_der = self.certificate.to_der()?;
        let cert_der_len = cert_der.len();
        let key_der = self.private_key.to_pkcs8_der()?.as_bytes().to_vec();
        let key_der_len = key_der.len();

        let cert = p12_keystore::Certificate::from_der(&cert_der)
            .map_err(|e| report!("Failed to parse certificate: {:?}", e))?;
        let cert_subject = cert.subject().to_string();
        let cert_issuer = cert.issuer().to_string();

        let local_key_id = {
            let mut hasher = Sha1::new();
            hasher.update(&key_der);
            let hash = hasher.finalize();
            hash[..8].to_vec()
        };

        let key_chain = p12_keystore::PrivateKeyChain::new(
            local_key_id,
            p12_keystore::PrivateKey::from_der(&key_der)?,
            vec![cert],
        );

        let mut keystore = p12_keystore::KeyStore::new();
        keystore.add_entry(
            "isideload",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(key_chain),
        );

        let writer = keystore.writer(password);
        match writer.write() {
            Ok(p12) => Ok(p12),
            Err(e) => {
                let subject_codepoints = cert_subject
                    .chars()
                    .map(|c| format!("U+{:04X}", c as u32))
                    .collect::<Vec<_>>()
                    .join(" ");
                let has_non_bmp_subject_chars = cert_subject.chars().any(|c| (c as u32) > 0xFFFF);

                error!(
                    cert_subject = %cert_subject,
                    cert_issuer = %cert_issuer,
                    cert_subject_codepoints = %subject_codepoints,
                    has_non_bmp_subject_chars,
                    cert_der_len,
                    key_der_len,
                    password_char_len = password.chars().count(),
                    "Failed to write PKCS#12 archive"
                );

                let err = format!("Failed to write PKCS#12 archive: {:?}", e);
                Err(e).context(err)?
            }
        }
    }

    pub fn get_serial_number(&self) -> String {
        let serial: String = self
            .certificate
            .tbs_certificate
            .serial_number
            .as_bytes()
            .encode_hex::<String>();
        serial.trim_start_matches('0').to_string().to_uppercase()
    }

    pub async fn retrieve<C: MaxCertsCallback>(
        machine_name: &str,
        apple_email: &str,
        developer_session: &mut (impl CertificatesApi + Send),
        team: &DeveloperTeam,
        storage: &dyn SideloadingStorage,
        _max_certs_behavior: &MaxCertsBehavior<C>,
    ) -> Result<Self, Report> {
        let certs = developer_session
            .list_ios_certs(team)
            .await
            .context("Certificate lookup")?;
        let key = Self::local_key(apple_email, storage)?;
        let pending = Self::pending_key(apple_email, team);
        if let Some(identity) = Self::matching(key.as_ref(), &certs)? {
            if storage.retrieve(&pending)?.is_some() {
                storage.delete(&pending)?;
            }
            return Ok(identity);
        }
        if storage.retrieve(&pending)?.is_some() {
            bail!("Certificate request pending");
        }
        let private_key = match key {
            Some(key) => key,
            None => {
                let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048)?;
                storage.store_data(
                    &Self::key_id(&apple_email.trim().to_lowercase()),
                    key.to_pkcs8_der()?.as_bytes(),
                )?;
                key
            }
        };
        let csr = Self::build_csr(&private_key)?;
        // Persist before sending. A lost response must not trigger another issuance.
        storage.store(&pending, &uuid::Uuid::new_v4().to_string())?;
        if let Err(err) = developer_session
            .submit_development_csr(team, csr, machine_name.into(), None)
            .await
        {
            if err.iter_reports().any(|r| matches!(r.downcast_current_context::<SideloadError>(), Some(SideloadError::DeveloperError(code, _)) if *code != 0)) {
                storage.delete(&pending)?;
            }
            return Err(err).context("Certificate submission")?;
        }
        let certs = developer_session
            .list_ios_certs(team)
            .await
            .context("Certificate lookup after submission")?;
        let identity =
            Self::matching(Some(&private_key), &certs)?.context("Certificate request pending")?;
        storage.delete(&pending)?;
        Ok(identity)
    }

    pub fn pending_key(email: &str, team: &DeveloperTeam) -> String {
        format!(
            "csr/{}/{}",
            team.team_id,
            Self::key_id(&email.trim().to_lowercase())
        )
    }

    pub fn dates(cert: &DevelopmentCertificate) -> Result<(u64, u64), Report> {
        let data = cert
            .cert_content
            .as_ref()
            .context("Certificate lookup incomplete")?;
        let validity = Certificate::from_der(data.as_ref())?
            .tbs_certificate
            .validity;
        Ok((
            validity.not_before.to_unix_duration().as_secs(),
            validity.not_after.to_unix_duration().as_secs(),
        ))
    }

    fn key_id(email: &str) -> String {
        format!("{}/key", hex::encode(Sha256::digest(email.as_bytes())))
    }

    fn local_key(
        email: &str,
        storage: &dyn SideloadingStorage,
    ) -> Result<Option<RsaPrivateKey>, Report> {
        let canonical = email.trim().to_lowercase();
        let mut bytes = storage.retrieve_data(&Self::key_id(&canonical))?;
        if bytes.is_none() && canonical != email {
            bytes = storage.retrieve_data(&Self::key_id(email))?;
        }
        Ok(bytes
            .map(|raw| RsaPrivateKey::from_pkcs8_der(&raw))
            .transpose()?)
    }

    pub fn inventory(
        email: &str,
        storage: &dyn SideloadingStorage,
        certs: &[DevelopmentCertificate],
    ) -> Result<(bool, bool), Report> {
        let key = Self::local_key(email, storage)?;
        Ok((
            key.is_some(),
            Self::matching(key.as_ref(), certs)?.is_some(),
        ))
    }

    fn matching(
        key: Option<&RsaPrivateKey>,
        certs: &[DevelopmentCertificate],
    ) -> Result<Option<Self>, Report> {
        let public = key.map(|k| k.to_public_key().to_pkcs1_der()).transpose()?;
        let mut incomplete = false;
        for cert in certs {
            let Some(data) = &cert.cert_content else {
                incomplete = true;
                continue;
            };
            let Ok(certificate) = Certificate::from_der(data.as_ref()) else {
                incomplete = true;
                continue;
            };
            let tbs = &certificate.tbs_certificate;
            let now = std::time::SystemTime::now();
            if tbs.validity.not_after.to_system_time() <= now {
                continue;
            }
            if let (Some(key), Some(public)) = (key, &public)
                && tbs.subject_public_key_info.subject_public_key.as_bytes()
                    == Some(public.as_bytes())
            {
                if tbs.validity.not_before.to_system_time() > now {
                    bail!("Certificate not yet valid");
                }
                return Ok(Some(Self {
                    machine_id: cert.machine_id.clone().unwrap_or_default(),
                    machine_name: cert.machine_name.clone().unwrap_or_default(),
                    certificate,
                    private_key: key.clone(),
                }));
            }
        }
        if incomplete {
            bail!("Certificate lookup incomplete");
        }
        Ok(None)
    }

    pub fn profile_to_certificate_chain(
        &self,
        profile: &ProvisioningProfile,
    ) -> Result<Vec<Certificate>, Report> {
        let mut certificate_chain_der = Vec::with_capacity(profile.certificate_chain_der().len());

        certificate_chain_der.extend(profile.certificate_chain_der().iter().cloned());

        let mut certificate_candidates = Vec::new();

        for certificate_der in certificate_chain_der {
            let certificate = Certificate::from_der(certificate_der.as_ref())
                .context("failed to decode chain certificate".to_string())?;
            if !certificate_candidates.contains(&certificate) {
                certificate_candidates.push(certificate);
            }
        }

        for (name, certificate_der) in [
            ("Apple WWDR G3", APPLE_WWDR_G3_CERTIFICATE_DER),
            ("Apple Root CA", APPLE_ROOT),
        ] {
            let certificate = Certificate::from_der(certificate_der)
                .context(format!("failed to decode bundled {name} certificate"))?;
            if !certificate_candidates.contains(&certificate) {
                certificate_candidates.push(certificate);
            }
        }

        let certificate_chain = self.certificate_chain_for_signer(&certificate_candidates)?;
        Ok(certificate_chain)
    }

    fn certificate_chain_for_signer(
        &self,
        certificate_candidates: &[Certificate],
    ) -> Result<Vec<Certificate>, Report> {
        if self.certificate.tbs_certificate.subject == self.certificate.tbs_certificate.issuer {
            return Ok(Vec::new());
        }

        let mut issuer = self.certificate.tbs_certificate.issuer.clone();
        let mut certificate_chain = Vec::new();

        loop {
            let certificate = certificate_candidates
                .iter()
                .find(|candidate| candidate.tbs_certificate.subject == issuer)
                .ok_or_else(|| {
                    report!(
                        "missing issuer certificate {issuer} for the code-signing certificate chain"
                    )
                })?
                .clone();

            if certificate_chain.contains(&certificate) {
                bail!("certificate chain contains a cycle");
            }

            let is_root = certificate.tbs_certificate.subject == certificate.tbs_certificate.issuer;
            issuer = certificate.tbs_certificate.issuer.clone();
            certificate_chain.push(certificate);

            if is_root {
                return Ok(certificate_chain);
            }
        }
    }

    fn build_csr(private_key: &RsaPrivateKey) -> Result<String, Report> {
        let mut params = CertificateParams::new(vec![])?;
        let mut dn = DistinguishedName::new();

        dn.push(DnType::CountryName, "US");
        dn.push(DnType::StateOrProvinceName, "STATE");
        dn.push(DnType::LocalityName, "LOCAL");
        dn.push(DnType::OrganizationName, "ORGNIZATION");
        dn.push(DnType::CommonName, "CN");
        params.distinguished_name = dn;

        let subject_key = KeyPair::from_pkcs8_pem_and_sign_algo(
            &private_key.to_pkcs8_pem(LineEnding::LF)?,
            &PKCS_RSA_SHA256,
        )?;

        Ok(params.serialize_request(&subject_key)?.pem()?)
    }
}
