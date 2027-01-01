use crate::{
    auth::{ensure_global_providers, validate_anisette_url},
    lockdown::{LOCKDOWND_PORT, LoopbackLockdown, parse_loopback_ip},
    pairing::{ParsedPairing, is_reparse_or_symlink, reject_symlinks_along_path},
    vault::{StoredAccountSession, decode_key_b64, open_bytes},
};
use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{AppToken, AppleAccount},
    dev::{
        developer_session::DeveloperSession, devices::DevicesApi, teams::{DeveloperTeam, TeamsApi},
    },
    sideload::{
        SideloaderBuilder, TeamSelection, builder::MaxCertsBehavior, sideloader::Sideloader,
    },
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        fs_storage::FsStorage,
    },
};
use plist::Value as Plist;
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAX_REFRESH_IPAS: usize = 32;
const MAX_SELF_APP_DEPTH: usize = 16;
const MAX_SELF_APP_ENTRIES: usize = 16_384;
const MAX_SELF_APP_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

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
    #[serde(default)]
    pub ipa_paths: Vec<String>,
    #[serde(default)]
    pub self_app_bundle_path: Option<String>,
    #[serde(default)]
    pub anisette_url: Option<String>,
}

impl std::fmt::Debug for RefreshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshConfig")
            .field("loopback_host", &self.loopback_host)
            .field("lockdown_port", &self.lockdown_port)
            .field("ipa_count", &self.ipa_paths.len())
            .field("has_self_bundle", &self.self_app_bundle_path.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshedItem {
    pub ipa_path: String,
    #[serde(default)]
    pub bundle_id: String,
    pub status: String,
    pub detail: String,
    #[serde(default)]
    pub refreshed_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshOutcome {
    pub udid: String,
    pub installed_before: usize,
    pub refreshed: Vec<RefreshedItem>,
    pub failed: Vec<RefreshedItem>,
}

pub(crate) struct TempDirGuard(Option<PathBuf>);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_signed_bundle_id(signed_app_dir: &Path) -> String {
    let info_path = signed_app_dir.join("Info.plist");
    if let Ok(Plist::Dictionary(dict)) = plist::from_file(&info_path)
        && let Some(id) = dict.get("CFBundleIdentifier").and_then(Plist::as_string)
    {
        return id.to_owned();
    }
    String::new()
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

pub(crate) fn validate_self_app_path(raw: &str) -> Result<PathBuf, Report> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("self_app_bundle_path must not be empty");
    }
    let p = PathBuf::from(trimmed);
    if p.file_name().is_none()
        || !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        bail!("self_app_bundle_path must point to a .app directory");
    }
    reject_symlinks_along_path(&p)?;
    let meta = std::fs::symlink_metadata(&p).context("self_app_bundle_path does not exist")?;
    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
        bail!("self_app_bundle_path must be a real directory");
    }
    let info_path = p.join("Info.plist");
    let info_meta = std::fs::symlink_metadata(&info_path)
        .context("self_app_bundle_path is missing Info.plist")?;
    if is_reparse_or_symlink(&info_meta) || !info_meta.is_file() {
        bail!("self_app_bundle_path Info.plist is invalid");
    }
    Ok(p)
}

fn ensure_writable_copied_file(dst: &Path) -> Result<(), Report> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(dst).context("failed to inspect copied bundle file")?;
        let cur = meta.permissions().mode();
        let next = cur | 0o600;
        if next != cur {
            std::fs::set_permissions(dst, std::fs::Permissions::from_mode(next))
                .context("failed to make copied bundle file writable")?;
        }
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = std::fs::metadata(dst)
                .context("failed to inspect copied bundle file")?
                .permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                std::fs::set_permissions(dst, perms)
                    .context("failed to make copied bundle file writable")?;
            }
        }
    }
    Ok(())
}

fn copy_app_dir_recursive(
    src: &Path,
    dst: &Path,
    depth: usize,
    entries: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), Report> {
    if depth > MAX_SELF_APP_DEPTH {
        bail!("app bundle exceeds maximum nesting depth");
    }
    std::fs::create_dir_all(dst).context("failed to create staged app directory")?;

    let read_dir = std::fs::read_dir(src).context("failed to read source app directory")?;
    for entry_res in read_dir {
        let entry = entry_res.context("failed to inspect app directory entry")?;
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let src_child = entry.path();
        let meta =
            std::fs::symlink_metadata(&src_child).context("failed to stat app entry")?;
        if is_reparse_or_symlink(&meta) {
            bail!("symlinks inside app bundle are not allowed");
        }
        *entries = entries
            .checked_add(1)
            .ok_or_else(|| report!("app bundle entry count overflow"))?;
        if *entries > MAX_SELF_APP_ENTRIES {
            bail!("app bundle exceeds maximum entry count");
        }

        if meta.is_dir() {
            if name_str.eq_ignore_ascii_case("_CodeSignature") {
                continue;
            }
            let dst_child = dst.join(&file_name);
            copy_app_dir_recursive(&src_child, &dst_child, depth + 1, entries, total_bytes)?;
        } else if meta.is_file() {
            if name_str.eq_ignore_ascii_case("embedded.mobileprovision") {
                continue;
            }
            *total_bytes = total_bytes
                .checked_add(meta.len())
                .ok_or_else(|| report!("app bundle total size overflow"))?;
            if *total_bytes > MAX_SELF_APP_TOTAL_BYTES {
                bail!("app bundle exceeds maximum size limit");
            }
            let dst_child = dst.join(&file_name);
            std::fs::copy(&src_child, &dst_child).context("failed to copy app bundle file")?;
            ensure_writable_copied_file(&dst_child)?;
        } else {
            bail!("unsupported special file inside app bundle");
        }
    }
    Ok(())
}

pub(crate) fn prepare_writable_app_copy(
    src_app_dir: &Path,
    staging_parent: &Path,
) -> Result<(PathBuf, TempDirGuard), Report> {
    let app_name = src_app_dir
        .file_name()
        .ok_or_else(|| report!("missing .app bundle directory name"))?;
    reject_symlinks_along_path(staging_parent)?;
    std::fs::create_dir_all(staging_parent).context("failed to create self staging dir")?;

    let tmp_root = staging_parent.join(format!("self-copy-{}", uuid::Uuid::new_v4()));
    let guard = TempDirGuard(Some(tmp_root.clone()));
    let dst_app_dir = tmp_root.join(app_name);
    let mut entries = 0usize;
    let mut total_bytes = 0u64;
    copy_app_dir_recursive(src_app_dir, &dst_app_dir, 0, &mut entries, &mut total_bytes)?;
    Ok((dst_app_dir, guard))
}

#[allow(clippy::too_many_arguments)]
async fn sign_and_install_entry(
    loader: &mut Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>,
    team: &DeveloperTeam,
    lockdown: &mut LoopbackLockdown,
    config: &RefreshConfig,
    pairing: &ParsedPairing,
    source_path: PathBuf,
    label: String,
    success_detail: &str,
    refreshed: &mut Vec<RefreshedItem>,
    failed: &mut Vec<RefreshedItem>,
) {
    let signed = match loader
        .sign_app(source_path, Some(team.clone()), false, Some(|_: f32| async {}))
        .await
    {
        Ok(signed) => signed,
        Err(err) => {
            failed.push(RefreshedItem {
                ipa_path: label,
                bundle_id: String::new(),
                status: "sign_failed".into(),
                detail: format!("{err:#}"),
                refreshed_at_unix: unix_now_secs(),
            });
            return;
        }
    };
    let bundle_id = read_signed_bundle_id(signed.path());
    let first_try = lockdown.stage_and_install_app(signed.path()).await;
    let final_try = match first_try {
        Ok(()) => Ok(()),
        Err(first_err) => {
            // Reconnect once if loopback lockdown socket reset mid-batch; do not mask explicit device rejection.
            let msg = format!("{first_err:#}");
            if msg.contains("device rejected installation:") {
                Err(first_err)
            } else if let Ok(reconnected) = LoopbackLockdown::connect_loopback(
                &config.loopback_host,
                config.lockdown_port,
                pairing,
            )
            .await
            {
                *lockdown = reconnected;
                lockdown.stage_and_install_app(signed.path()).await
            } else {
                Err(first_err)
            }
        }
    };
    match final_try {
        Ok(()) => {
            refreshed.push(RefreshedItem {
                ipa_path: label,
                bundle_id,
                status: "installed".into(),
                detail: success_detail.into(),
                refreshed_at_unix: unix_now_secs(),
            });
        }
        Err(err) => {
            failed.push(RefreshedItem {
                ipa_path: label,
                bundle_id,
                status: "install_failed".into(),
                detail: format!("{err:#}"),
                refreshed_at_unix: unix_now_secs(),
            });
        }
    }
}

pub async fn refresh_configured_apps(config: &RefreshConfig) -> Result<RefreshOutcome, Report> {
    ensure_global_providers();
    let _ = parse_loopback_ip(&config.loopback_host)?;
    let self_app_dir = config
        .self_app_bundle_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_self_app_path)
        .transpose()?;

    if (config.ipa_paths.is_empty() && self_app_dir.is_none())
        || config.ipa_paths.len() > MAX_REFRESH_IPAS
    {
        bail!("ipa_paths or self_app_bundle_path must provide 1..={MAX_REFRESH_IPAS} apps");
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
    let probe = lockdown.probe_device_info().await?;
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
    let mut dev = DeveloperSession::new(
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

    let teams = dev.list_teams().await?;
    let team = if let Some(expected_team) = session.team_id.as_deref().filter(|s| !s.is_empty()) {
        teams
            .into_iter()
            .find(|t| t.team_id == expected_team)
            .ok_or_else(|| report!("signed-in Apple Developer team does not match saved session"))?
    } else {
        teams
            .into_iter()
            .next()
            .ok_or_else(|| report!("Apple ID account has no developer teams"))?
    };

    let device_name = if probe.device_name.trim().is_empty() {
        "iPhone"
    } else {
        probe.device_name.as_str()
    };
    dev.ensure_device_registered(&team, device_name, pairing.udid(), None)
        .await?;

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

    let mut refreshed = Vec::new();
    let mut failed = Vec::new();

    for ipa_path in ipa_paths {
        let label = ipa_path.to_string_lossy().into_owned();
        sign_and_install_entry(
            &mut loader,
            &team,
            &mut lockdown,
            config,
            &pairing,
            ipa_path,
            label,
            "Переподписано и установлено через локальный туннель",
            &mut refreshed,
            &mut failed,
        )
        .await;
    }

    if let Some(self_src) = self_app_dir {
        let label = self_src.to_string_lossy().into_owned();
        let tmp_parent = storage_root.join("tmp-self");
        match prepare_writable_app_copy(&self_src, &tmp_parent) {
            Ok((copy_dir, _guard)) => {
                sign_and_install_entry(
                    &mut loader,
                    &team,
                    &mut lockdown,
                    config,
                    &pairing,
                    copy_dir,
                    label,
                    "Signflow переподписал сам себя",
                    &mut refreshed,
                    &mut failed,
                )
                .await;
            }
            Err(err) => {
                failed.push(RefreshedItem {
                    ipa_path: label,
                    bundle_id: String::new(),
                    status: "sign_failed".into(),
                    detail: format!("{err:#}"),
                    refreshed_at_unix: unix_now_secs(),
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
