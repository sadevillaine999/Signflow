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
use tracing::{error, warn};
use x509_cert::{
    Certificate,
    der::{Decode, Encode, oid::AssociatedOid},
    ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier},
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
                let _ = storage.delete(&pending);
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

    fn local_key_bytes(
        email: &str,
        storage: &dyn SideloadingStorage,
    ) -> Result<Option<Vec<u8>>, Report> {
        let canonical = email.trim().to_lowercase();
        let mut bytes = storage.retrieve_data(&Self::key_id(&canonical))?;
        if bytes.is_none() && canonical != email {
            bytes = storage.retrieve_data(&Self::key_id(email))?;
        }
        Ok(bytes)
    }

    fn local_key(
        email: &str,
        storage: &dyn SideloadingStorage,
    ) -> Result<Option<RsaPrivateKey>, Report> {
        let bytes = Self::local_key_bytes(email, storage)?;
        Ok(bytes
            .map(|raw| RsaPrivateKey::from_pkcs8_der(&raw))
            .transpose()?)
    }

    pub fn inventory(
        email: &str,
        storage: &dyn SideloadingStorage,
        certs: &[DevelopmentCertificate],
    ) -> Result<(bool, bool), Report> {
        let key = match Self::local_key_bytes(email, storage)? {
            Some(raw) => match RsaPrivateKey::from_pkcs8_der(&raw) {
                Ok(key) => Some(key),
                Err(err) => {
                    warn!("Ignoring corrupted local signing key during inventory check: {err}");
                    None
                }
            },
            None => None,
        };
        Ok((
            key.is_some(),
            Self::matching(key.as_ref(), certs)?.is_some(),
        ))
    }

    fn is_cert_active(cert: &DevelopmentCertificate) -> bool {
        if cert.status_code.is_some_and(|code| code != 0) {
            return false;
        }
        if let Some(status) = cert.status.as_deref()
            && !status.eq_ignore_ascii_case("Issued")
        {
            return false;
        }
        true
    }

    fn matching(
        key: Option<&RsaPrivateKey>,
        certs: &[DevelopmentCertificate],
    ) -> Result<Option<Self>, Report> {
        const CLOCK_SKEW: std::time::Duration = std::time::Duration::from_secs(300);
        let public = key.map(|k| k.to_public_key().to_pkcs1_der()).transpose()?;
        let now = std::time::SystemTime::now();
        let mut best: Option<(std::time::SystemTime, Self)> = None;

        for cert in certs {
            if !Self::is_cert_active(cert) {
                continue;
            }
            let Some(data) = &cert.cert_content else {
                warn!("Skipping certificate entry without cert_content DER");
                continue;
            };
            let Ok(certificate) = Certificate::from_der(data.as_ref()) else {
                warn!("Skipping certificate entry with malformed DER");
                continue;
            };
            let tbs = &certificate.tbs_certificate;
            let not_after = tbs.validity.not_after.to_system_time();
            if not_after <= now {
                continue;
            }
            if let (Some(key), Some(public)) = (key, &public)
                && tbs.subject_public_key_info.subject_public_key.as_bytes()
                    == Some(public.as_bytes())
            {
                let not_before = tbs.validity.not_before.to_system_time();
                if not_before > now + CLOCK_SKEW {
                    warn!("Skipping not-yet-valid matching certificate");
                    continue;
                }
                let replace = best
                    .as_ref()
                    .is_none_or(|(best_after, _)| not_after > *best_after);
                if replace {
                    best = Some((
                        not_after,
                        Self {
                            machine_id: cert.machine_id.clone().unwrap_or_default(),
                            machine_name: cert.machine_name.clone().unwrap_or_default(),
                            certificate,
                            private_key: key.clone(),
                        },
                    ));
                }
            }
        }
        Ok(best.map(|(_, identity)| identity))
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

    fn cert_ski(cert: &Certificate) -> Option<Vec<u8>> {
        cert.tbs_certificate.extensions.as_ref()?.iter().find_map(|ext| {
            (ext.extn_id == SubjectKeyIdentifier::OID)
                .then(|| SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok())
                .flatten()
                .map(|ski| ski.0.as_bytes().to_vec())
        })
    }

    fn cert_aki(cert: &Certificate) -> Option<Vec<u8>> {
        cert.tbs_certificate.extensions.as_ref()?.iter().find_map(|ext| {
            (ext.extn_id == AuthorityKeyIdentifier::OID)
                .then(|| AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok())
                .flatten()
                .and_then(|aki| aki.key_identifier)
                .map(|id| id.as_bytes().to_vec())
        })
    }

    fn certificate_chain_for_signer(
        &self,
        certificate_candidates: &[Certificate],
    ) -> Result<Vec<Certificate>, Report> {
        if self.certificate.tbs_certificate.subject == self.certificate.tbs_certificate.issuer {
            return Ok(Vec::new());
        }

        let mut current = self.certificate.clone();
        let mut certificate_chain = Vec::new();

        loop {
            let issuer = &current.tbs_certificate.issuer;
            let expected_aki = Self::cert_aki(&current);
            let certificate = expected_aki
                .as_deref()
                .and_then(|aki| {
                    certificate_candidates.iter().find(|candidate| {
                        candidate.tbs_certificate.subject == *issuer
                            && Self::cert_ski(candidate).as_deref() == Some(aki)
                    })
                })
                .or_else(|| {
                    certificate_candidates.iter().find(|candidate| {
                        candidate.tbs_certificate.subject == *issuer
                            && match (expected_aki.as_deref(), Self::cert_ski(candidate).as_deref()) {
                                (Some(aki), Some(ski)) => aki == ski,
                                _ => true,
                            }
                    })
                })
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
            current = certificate.clone();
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

#[cfg(test)]
mod audit_tests {
    use super::*;
    use x509_cert::{
        builder::{Builder, CertificateBuilder, Profile},
        der::{asn1::GeneralizedTime, oid::ObjectIdentifier},
        ext::pkix::SubjectKeyIdentifier,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
    };
    use std::{str::FromStr, time::{Duration, SystemTime, UNIX_EPOCH}};

    fn build_dev_cert(
        priv_key: &RsaPrivateKey,
        not_before_offset_secs: i64,
        not_after_offset_secs: i64,
        status: Option<&str>,
        status_code: Option<i64>,
    ) -> DevelopmentCertificate {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nb = if not_before_offset_secs >= 0 {
            now + not_before_offset_secs as u64
        } else {
            now.saturating_sub((-not_before_offset_secs) as u64)
        };
        let na = now + not_after_offset_secs as u64;
        let validity = Validity {
            not_before: Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(nb)).unwrap()),
            not_after: Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(na)).unwrap()),
        };
        let signing = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(priv_key.clone());
        let spki = rsa::pkcs8::SubjectPublicKeyInfo::from_key(rsa::RsaPublicKey::from(priv_key)).unwrap();
        let cert = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::new(&[1]).unwrap(),
            validity,
            Name::from_str("CN=Test").unwrap(),
            spki,
            &signing,
        )
        .unwrap()
        .build()
        .unwrap();
        let der = cert.to_der().unwrap();
        DevelopmentCertificate {
            name: Some("Apple Development".into()),
            certificate_id: Some("CID".into()),
            serial_number: Some("AA".into()),
            machine_id: None,
            machine_name: Some("Signflow".into()),
            cert_content: Some(plist::Data::new(der)),
            certificate_platform: None,
            certificate_type: None,
            status: status.map(str::to_owned),
            status_code,
            expiration_date: None,
        }
    }

    #[test]
    fn k12_cert_identity_matching_skips_revoked_future_and_picks_latest_and_aki_chain() {
        let mut rng = rsa::rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let revoked = build_dev_cert(&priv_key, -3600, 86_400 * 300, Some("Revoked"), Some(1));
        let future = build_dev_cert(&priv_key, 86_400, 86_400 * 365, Some("Issued"), Some(0));
        let expiring = build_dev_cert(&priv_key, -3600, 60, Some("Issued"), Some(0));
        let valid_1yr = build_dev_cert(&priv_key, -3600, 86_400 * 365, Some("Issued"), Some(0));
        let valid_der = valid_1yr.cert_content.as_ref().unwrap().as_ref().to_vec();

        let chosen = CertificateIdentity::matching(Some(&priv_key), &[revoked, future, expiring, valid_1yr])
            .expect("future cert before valid cert must not abort search")
            .expect("must select valid long-lived cert");
        assert_eq!(chosen.certificate.to_der().unwrap(), valid_der);

        // Also test SubjectKeyIdentifier/AuthorityKeyIdentifier disambiguation with duplicate CA Subject DN.
        let ca1_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let ca2_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let ca_subject = Name::from_str("CN=Apple Worldwide Developer Relations Certification Authority").unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let validity = Validity {
            not_before: Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(now - 3600)).unwrap()),
            not_after: Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(now + 86400)).unwrap()),
        };
        let ca1_spki = rsa::pkcs8::SubjectPublicKeyInfo::from_key(rsa::RsaPublicKey::from(&ca1_key)).unwrap();
        let ca2_spki = rsa::pkcs8::SubjectPublicKeyInfo::from_key(rsa::RsaPublicKey::from(&ca2_key)).unwrap();
        let ca1_signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(ca1_key.clone());
        let mut ca1_b = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::new(&[10]).unwrap(),
            validity,
            ca_subject.clone(),
            ca1_spki,
            &ca1_signer,
        ).unwrap();
        let ski1 = SubjectKeyIdentifier::from(
            x509_cert::der::asn1::OctetString::new(vec![0x11; 20]).unwrap(),
        );
        ca1_b.add_extension(&ski1).unwrap();
        let ca1_cert = ca1_b.build().unwrap();

        let ca2_signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(ca2_key.clone());
        let mut ca2_b = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::new(&[20]).unwrap(),
            validity,
            ca_subject.clone(),
            ca2_spki,
            &ca2_signer,
        ).unwrap();
        let ski2 = SubjectKeyIdentifier::from(
            x509_cert::der::asn1::OctetString::new(vec![0x22; 20]).unwrap(),
        );
        ca2_b.add_extension(&ski2).unwrap();
        let ca2_cert = ca2_b.build().unwrap();

        let leaf_spki = rsa::pkcs8::SubjectPublicKeyInfo::from_key(rsa::RsaPublicKey::from(&priv_key)).unwrap();
        let leaf_signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(ca2_key.clone());
        let mut leaf_b = CertificateBuilder::new(
            Profile::Leaf { issuer: ca_subject, enable_key_agreement: false, enable_key_encipherment: true },
            SerialNumber::new(&[30]).unwrap(),
            validity,
            Name::from_str("CN=Leaf").unwrap(),
            leaf_spki,
            &leaf_signer,
        ).unwrap();
        let aki = x509_cert::ext::pkix::AuthorityKeyIdentifier {
            key_identifier: Some(x509_cert::der::asn1::OctetString::new(vec![0x22; 20]).unwrap()),
            ..Default::default()
        };
        leaf_b.add_extension(&aki).unwrap();
        let leaf_cert = leaf_b.build().unwrap();
        let _ = ObjectIdentifier::new_unwrap("2.5.29.35");

        let ident = CertificateIdentity {
            machine_id: String::new(),
            machine_name: String::new(),
            private_key: priv_key,
            certificate: leaf_cert,
        };
        let chain = ident.certificate_chain_for_signer(&[ca1_cert, ca2_cert.clone()]).unwrap();
        assert_eq!(chain[0].to_der().unwrap(), ca2_cert.to_der().unwrap(), "must prefer CA matching AKI==SKI over identical Subject DN");
    }
}
