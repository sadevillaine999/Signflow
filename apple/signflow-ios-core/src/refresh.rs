use crate::{
    lockdown::{LOCKDOWND_PORT, LoopbackLockdown, parse_loopback_ip},
    pairing::{ParsedPairing, reject_symlinks_along_path},
    vault::{StoredAccountSession, decode_key_b64, open_bytes},
};
use isideload::{
    anisette::remote_v3::{DEFAULT_ANISETTE_V3_URL, RemoteV3AnisetteProvider},
    auth::apple_account::{AppToken, AppleAccount},
    dev::developer_session::DeveloperSession,
    sideload::{SideloaderBuilder, TeamSelection, builder::MaxCertsBehavior},
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        fs_storage::FsStorage,
    },
};
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Once,
};
use zeroize::Zeroizing;

static INIT_ISIDELOAD: Once = Once::new();
static INIT_RUSTLS: Once = Once::new();
const MAX_REFRESH_IPAS: usize = 32;

fn default_lockdown_port() -> u16 {
    LOCKDOWND_PORT
}

#[derive(Clone, Deserialize)]
pub struct RefreshConfig {
    pub loopback_host: String,
    #[serde(default = "default_lockdown_port")]
    pub lockdown_port: u16,
    pub pairing_path: String,
    pub vault_key_b64: String,
    pub vault_aad: String,
    pub sealed_account_envelope: String,
    pub storage_dir: String,
    pub ipa_paths: Vec<String>,
    #[serde(default)]
    pub anisette_url: Option<String>,
}

impl std::fmt::Debug for RefreshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshConfig")
            .field("loopback_host", &self.loopback_host)
            .field("lockdown_port", &self.lockdown_port)
            .field("ipa_count", &self.ipa_paths.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshedItem {
    pub ipa_path: String,
    pub status: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshOutcome {
    pub udid: String,
    pub installed_before: usize,
    pub refreshed: Vec<RefreshedItem>,
    pub failed: Vec<RefreshedItem>,
}

fn ensure_global_providers() {
    INIT_RUSTLS.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    INIT_ISIDELOAD.call_once(|| {
        let _ = isideload::init();
    });
}

fn validate_anisette_url(raw: Option<&str>) -> Result<&str, Report> {
    let url = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ANISETTE_V3_URL);
    if !url.starts_with("https://")
        || url.len() > 256
        || url.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid anisette HTTPS URL");
    }
    Ok(url)
}

fn validate_ipa_path(raw: &str) -> Result<PathBuf, Report> {
    let p = PathBuf::from(raw);
    if p.file_name().is_none()
        || !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ipa"))
    {
        bail!("configured path is not an .ipa file");
    }
    reject_symlinks_along_path(&p)?;
    let meta = std::fs::symlink_metadata(&p).context("configured IPA does not exist")?;
    if !meta.is_file() {
        bail!("configured IPA path is not a regular file");
    }
    Ok(p)
}

pub async fn refresh_configured_apps(config: &RefreshConfig) -> Result<RefreshOutcome, Report> {
    ensure_global_providers();
    let _ = parse_loopback_ip(&config.loopback_host)?;
    if config.ipa_paths.is_empty() || config.ipa_paths.len() > MAX_REFRESH_IPAS {
        bail!("ipa_paths must contain between 1 and {MAX_REFRESH_IPAS} entries");
    }

    let ipa_paths: Vec<PathBuf> = config
        .ipa_paths
        .iter()
        .map(|s| validate_ipa_path(s))
        .collect::<Result<Vec<_>, _>>()?;

    let storage_root = Path::new(&config.storage_dir);
    reject_symlinks_along_path(storage_root)?;
    std::fs::create_dir_all(storage_root).context("failed to prepare storage_dir")?;

    let pairing = ParsedPairing::from_file(Path::new(&config.pairing_path))?;
    let key = decode_key_b64(&config.vault_key_b64)?;
    let plain_bytes: Zeroizing<Vec<u8>> =
        open_bytes(&key, config.vault_aad.as_bytes(), &config.sealed_account_envelope)?;
    let session: StoredAccountSession =
        serde_json::from_slice(&plain_bytes).context("corrupt sealed account payload")?;
    if session.email.trim().is_empty()
        || session.token.trim().is_empty()
        || session.adsid.trim().is_empty()
    {
        bail!("sealed account session is missing required credentials");
    }
    let anisette_url = validate_anisette_url(
        config
            .anisette_url
            .as_deref()
            .or(session.anisette_url.as_deref()),
    )?;

    let mut lockdown =
        LoopbackLockdown::connect_loopback(&config.loopback_host, config.lockdown_port, &pairing)
            .await?;
    let installed_apps = lockdown.list_installed_user_apps().await?;
    let installed_before = installed_apps.len();

    let anisette_dir = storage_root.join("anisette");
    let signing_dir = storage_root.join("signing");
    std::fs::create_dir_all(&anisette_dir).context("failed to create anisette storage dir")?;
    std::fs::create_dir_all(&signing_dir).context("failed to create signing storage dir")?;

    let provider = RemoteV3AnisetteProvider::new(
        anisette_url,
        Box::new(FsStorage::new(anisette_dir)),
        "0".into(),
    )?;
    let account = AppleAccount::builder(&session.email)
        .anisette_provider(provider)
        .build()
        .await?;
    let dev = DeveloperSession::new(
        AppToken {
            token: session.token.clone(),
            duration: session.duration,
            expiry: session.expiry,
        },
        session.adsid.clone(),
        account.grandslam_client.clone(),
        account.anisette_generator.clone(),
    );
    drop(account);

    let mut loader = SideloaderBuilder::<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>::new(
        dev,
        session.email.clone(),
    )
    .storage(Box::new(FsStorage::new(signing_dir)))
    .machine_name("SignflowRefresh".into())
    .delete_app_after_install(false)
    .team_selection(TeamSelection::First)
    .max_certs_behavior(MaxCertsBehavior::Error)
    .build();

    let team = loader.get_team().await?;
    if let Some(expected_team) = session.team_id.as_deref()
        && !expected_team.is_empty()
        && team.team_id != expected_team
    {
        bail!("signed-in Apple Developer team does not match saved session");
    }

    let mut refreshed = Vec::new();
    let mut failed = Vec::new();
    for ipa_path in ipa_paths {
        let label = ipa_path.to_string_lossy().into_owned();
        let signed = match loader
            .sign_app(ipa_path.clone(), Some(team.clone()), false, Some(|_: f32| async {}))
            .await
        {
            Ok(signed) => signed,
            Err(err) => {
                failed.push(RefreshedItem {
                    ipa_path: label,
                    status: "sign_failed".into(),
                    detail: format!("{err:#}"),
                });
                continue;
            }
        };
        match lockdown.stage_and_install_app(signed.path()).await {
            Ok(()) => {
                refreshed.push(RefreshedItem {
                    ipa_path: label,
                    status: "installed".into(),
                    detail: "re-signed and installed over loopback".into(),
                });
            }
            Err(err) => {
                failed.push(RefreshedItem {
                    ipa_path: label,
                    status: "install_failed".into(),
                    detail: format!("{err:#}"),
                });
            }
        }
    }
    lockdown.close().await;

    Ok(RefreshOutcome {
        udid: pairing.udid().to_owned(),
        installed_before,
        refreshed,
        failed,
    })
}
