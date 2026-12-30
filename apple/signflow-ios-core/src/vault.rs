use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_VERSION: u8 = 1;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const MAX_VAULT_PLAINTEXT_BYTES: usize = 512 * 1024;
pub const MAX_AAD_BYTES: usize = 4096;

#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredAccountSession {
    pub email: String,
    pub token: String,
    pub duration: u64,
    pub expiry: u64,
    pub adsid: String,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub anisette_url: Option<String>,
}

impl std::fmt::Debug for StoredAccountSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredAccountSession")
            .field("email", &self.email)
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

pub fn decode_key_b64(key_b64: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, Report> {
    if key_b64.len() > 128 {
        bail!("invalid vault key length");
    }
    let decoded = Zeroizing::new(
        STANDARD
            .decode(key_b64.trim())
            .context("vault key is not valid base64")?,
    );
    if decoded.len() != KEY_LEN {
        bail!("vault key must be exactly 32 bytes");
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

pub fn seal_bytes(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<String, Report> {
    if aad.is_empty() || aad.len() > MAX_AAD_BYTES {
        bail!("vault AAD must be between 1 and {MAX_AAD_BYTES} bytes");
    }
    if plaintext.is_empty() || plaintext.len() > MAX_VAULT_PLAINTEXT_BYTES {
        bail!("vault plaintext must be between 1 and {MAX_VAULT_PLAINTEXT_BYTES} bytes");
    }
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| report!("failed to draw random vault nonce"))?;

    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| report!("failed to initialize AES-256-GCM key"))?;
    let aead = LessSafeKey::new(unbound);

    let mut work = Zeroizing::new(Vec::with_capacity(
        plaintext.len() + AES_256_GCM.tag_len(),
    ));
    work.extend_from_slice(plaintext);
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        &mut *work,
    )
    .map_err(|_| report!("failed to seal vault payload"))?;

    let mut frame = Zeroizing::new(Vec::with_capacity(1 + NONCE_LEN + work.len()));
    frame.push(VAULT_VERSION);
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&work);
    Ok(STANDARD.encode(frame.as_slice()))
}

pub fn open_bytes(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    envelope_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, Report> {
    if aad.is_empty() || aad.len() > MAX_AAD_BYTES {
        bail!("vault AAD must be between 1 and {MAX_AAD_BYTES} bytes");
    }
    let max_b64 = ((1 + NONCE_LEN + MAX_VAULT_PLAINTEXT_BYTES + AES_256_GCM.tag_len()) * 4)
        .div_ceil(3)
        + 16;
    if envelope_b64.is_empty() || envelope_b64.len() > max_b64 {
        bail!("vault envelope size is invalid");
    }
    let raw = Zeroizing::new(
        STANDARD
            .decode(envelope_b64.trim())
            .context("vault envelope is not valid base64")?,
    );
    let min_len = 1 + NONCE_LEN + AES_256_GCM.tag_len() + 1;
    if raw.len() < min_len {
        bail!("vault envelope is truncated");
    }
    if raw[0] != VAULT_VERSION {
        bail!("unsupported vault envelope version");
    }
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&raw[1..1 + NONCE_LEN]);
    let mut ct = Zeroizing::new(raw[1 + NONCE_LEN..].to_vec());

    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| report!("failed to initialize AES-256-GCM key"))?;
    let aead = LessSafeKey::new(unbound);
    let plain = aead
        .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad), &mut ct)
        .map_err(|_| report!("vault decryption or integrity verification failed"))?;
    if plain.is_empty() || plain.len() > MAX_VAULT_PLAINTEXT_BYTES {
        bail!("decrypted vault payload size out of bounds");
    }
    let mut out = Zeroizing::new(Vec::with_capacity(plain.len()));
    out.extend_from_slice(plain);
    Ok(out)
}
