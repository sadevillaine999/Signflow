// This file was made using https://github.com/Dadoum/Sideloader as a reference.
// I'm planning on redoing this later to better handle entitlements, extensions, etc, but it will do for now

use crate::SideloadError;
use crate::dev::app_ids::{AppId, AppIdsApi};
use crate::dev::developer_session::DeveloperSession;
use crate::dev::teams::DeveloperTeam;
use crate::sideload::builder::ExtensionsBehavior;
use crate::sideload::bundle::Bundle;
use isideload_vfs::fs::File;
use rootcause::option_ext::OptionExt;
use rootcause::prelude::*;
use std::path::PathBuf;
use tracing::{info, warn};
use zip::ZipArchive;

pub struct Application {
    pub bundle: Bundle,
    extracted_dir: Option<PathBuf>,
}

struct TempDirCleanup(Option<PathBuf>);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = isideload_vfs::fs::remove_dir_all(dir);
        }
    }
}

impl Drop for Application {
    fn drop(&mut self) {
        if let Some(dir) = self.extracted_dir.take() {
            let _ = isideload_vfs::fs::remove_dir_all(dir);
        }
    }
}

impl Application {
    pub(crate) fn take_extracted_dir(&mut self) -> Option<PathBuf> {
        self.extracted_dir.take()
    }

    pub fn new(path: PathBuf) -> Result<Self, Report> {
        const MAX_IPA_ENTRIES: usize = 16_384;
        const MAX_IPA_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

        if !isideload_vfs::fs::metadata(&path).is_ok() {
            bail!(SideloadError::InvalidBundle(
                "Application path does not exist".to_string(),
            ));
        }

        let mut bundle_path = path.clone();
        let mut extracted_guard = TempDirCleanup(None);

        if isideload_vfs::fs::metadata(&bundle_path)?.is_file() {
            let temp_dir = isideload_vfs::fs::temp_dir();
            let temp_path = temp_dir.join(format!("isideload-{}", uuid::Uuid::new_v4()));
            isideload_vfs::fs::create_dir_all(&temp_path)
                .context("Failed to create temporary directory")?;
            extracted_guard = TempDirCleanup(Some(temp_path.clone()));

            let file = File::open(&path).context("Failed to open application archive")?;
            let mut archive =
                ZipArchive::new(file).context("Failed to open application archive")?;
            if archive.len() > MAX_IPA_ENTRIES {
                bail!(SideloadError::InvalidBundle(
                    "Application archive contains too many entries".to_string(),
                ));
            }

            let mut total_bytes: u64 = 0;
            let mut buf = [0u8; 64 * 1024];
            for idx in 0..archive.len() {
                use std::io::{Read, Write};
                let mut entry = archive
                    .by_index(idx)
                    .context("Failed to read application archive entry")?;
                if entry.is_symlink() {
                    bail!(SideloadError::InvalidBundle(
                        "Symlinks inside IPA archive are not supported".to_string(),
                    ));
                }
                let Some(rel_path) = entry.enclosed_name() else {
                    bail!(SideloadError::InvalidBundle(
                        "Archive entry escapes temporary extraction directory".to_string(),
                    ));
                };
                let out_path = temp_path.join(rel_path);
                if entry.is_dir() {
                    isideload_vfs::fs::create_dir_all(&out_path)
                        .context("Failed to create extracted directory")?;
                    continue;
                }
                if let Some(parent) = out_path.parent() {
                    isideload_vfs::fs::create_dir_all(parent)
                        .context("Failed to create extracted parent directory")?;
                }
                let mut out_file = File::create(&out_path)
                    .context("Failed to create extracted archive file")?;
                loop {
                    let n = entry
                        .read(&mut buf)
                        .context("Failed to decompress application archive entry")?;
                    if n == 0 {
                        break;
                    }
                    total_bytes = total_bytes
                        .checked_add(n as u64)
                        .ok_or_else(|| report!(SideloadError::InvalidBundle("Archive size overflow".into())))?;
                    if total_bytes > MAX_IPA_TOTAL_BYTES {
                        bail!(SideloadError::InvalidBundle(
                            "Application archive exceeds maximum uncompressed size limit".to_string(),
                        ));
                    }
                    out_file
                        .write_all(&buf[..n])
                        .context("Failed to write extracted archive file")?;
                }
            }

            let payload_folder = temp_path.join("Payload");
            if isideload_vfs::fs::metadata(&payload_folder).is_ok() && payload_folder.is_dir() {
                let app_dirs: Vec<_> = isideload_vfs::fs::read_dir(&payload_folder)
                    .context("Failed to read Payload directory")?
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
                    .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "app"))
                    .collect();
                if app_dirs.len() == 1 {
                    bundle_path = app_dirs[0].path();
                } else if app_dirs.is_empty() {
                    bail!(SideloadError::InvalidBundle(
                        "No .app directory found in Payload".to_string(),
                    ));
                } else {
                    bail!(SideloadError::InvalidBundle(
                        "Multiple .app directories found in Payload".to_string(),
                    ));
                }
            } else {
                // gather the directory contents as a string for debugging
                let mut contents = String::new();
                if isideload_vfs::fs::metadata(&temp_path).is_ok() && temp_path.is_dir() {
                    let entries = isideload_vfs::fs::read_dir(&temp_path)
                        .context("Failed to read temporary directory for error reporting")?;
                    for entry in entries.flatten() {
                        contents.push_str(&format!("{}\n", entry.file_name().to_string_lossy()));
                    }
                }
                bail!(SideloadError::InvalidBundle(format!(
                    "No Payload directory found in the application archive, instead: {}",
                    contents
                ),));
            }
        }
        let bundle = Bundle::new(bundle_path)?;

        Ok(Application {
            bundle,
            extracted_dir: extracted_guard.0.take(),
        })
    }

    pub fn main_bundle_id(&self) -> Result<String, Report> {
        let str = self
            .bundle
            .bundle_identifier()
            .ok_or_report()
            .context("Failed to get main bundle identifier")?
            .to_string();

        Ok(str)
    }

    pub fn main_app_name(&self) -> Result<String, Report> {
        let str = self
            .bundle
            .bundle_name()
            .ok_or_report()
            .context("Failed to get main app name")?
            .to_string();

        Ok(str)
    }

    pub fn update_bundle_id(
        &mut self,
        main_app_bundle_id: &str,
        main_app_id_str: &str,
    ) -> Result<(), Report> {
        let extensions = self.bundle.app_extensions_mut();
        for ext in extensions.iter_mut() {
            if let Some(id) = ext.bundle_identifier() {
                let Some(suffix) = id
                    .strip_prefix(main_app_bundle_id)
                    .filter(|s| s.starts_with('.'))
                else {
                    bail!(SideloadError::InvalidBundle(format!(
                        "Extension {} is not part of the main app bundle identifier: {}",
                        ext.bundle_name().unwrap_or("Unknown"),
                        id
                    )));
                };
                if main_app_id_str == main_app_bundle_id {
                    continue;
                }
                if let Some(team_suffix) = main_app_id_str.strip_prefix(main_app_bundle_id)
                    && suffix.starts_with(team_suffix)
                    && suffix[team_suffix.len()..].starts_with('.')
                {
                    continue;
                }
                ext.set_bundle_identifier(&format!("{main_app_id_str}{suffix}"));
            }
        }
        self.bundle.set_bundle_identifier(main_app_id_str);

        Ok(())
    }

    pub async fn register_app_ids(
        &self,
        mode: &ExtensionsBehavior,
        dev_session: &mut DeveloperSession,
        team: &DeveloperTeam,
    ) -> Result<Vec<AppId>, Report> {
        let mut bundles_with_app_id = vec![&self.bundle];

        match mode {
            ExtensionsBehavior::ReuseMain => {
                // nothing to do
            }
            ExtensionsBehavior::RegisterAll => {
                let extension_refs: Vec<_> = self.bundle.app_extensions().iter().collect();
                bundles_with_app_id.extend(extension_refs);
            }
        }

        let list_app_ids_response = dev_session
            .list_app_ids(team, None)
            .await
            .context("Failed to list app IDs for the developer team")?;
        let app_ids_to_register = bundles_with_app_id
            .iter()
            .filter(|bundle| {
                let bundle_id = bundle.bundle_identifier().unwrap_or("");
                !list_app_ids_response
                    .app_ids
                    .iter()
                    .any(|app_id| app_id.identifier == bundle_id)
            })
            .collect::<Vec<_>>();

        if let Some(available) = list_app_ids_response.available_quantity {
            if available < 0 {
                warn!(
                    "Apple reports a negative number of available app IDs ({}), which shouldn't be possible.",
                    available
                );
                // Since the App IDs should never be negative in the first place, it might still be worth trying to register them anyways. Who knows.
            } else {
                // We only do the conversion if available is positive, else we get an integral conversion error
                if app_ids_to_register.len() > available.try_into()? {
                    bail!(
                        "Not enough available app IDs. {} {} required, but only {} {} available.",
                        app_ids_to_register.len(),
                        if app_ids_to_register.len() == 1 {
                            "is"
                        } else {
                            "are"
                        },
                        available,
                        if available == 1 { "is" } else { "are" }
                    );
                }
            }
        }

        let final_app_ids_response = if app_ids_to_register.is_empty() {
            list_app_ids_response
        } else {
            for bundle in app_ids_to_register {
                let id = bundle.bundle_identifier().unwrap_or("");
                let name = bundle.bundle_name().unwrap_or("");
                dev_session.add_app_id(team, name, id, None).await?;
            }
            dev_session.list_app_ids(team, None).await?
        };
        let app_ids: Vec<_> = final_app_ids_response
            .app_ids
            .into_iter()
            .filter(|app_id| {
                bundles_with_app_id
                    .iter()
                    .any(|bundle| app_id.identifier == bundle.bundle_identifier().unwrap_or(""))
            })
            .collect();

        info!("Registered app IDs");
        Ok(app_ids)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use std::io::Write;
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn k14_application_extraction_uses_isolated_tempdirs_and_cleans_up_on_drop() {
        let root = std::env::temp_dir().join(format!("sf-app-k14-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("d1")).unwrap();
        std::fs::create_dir_all(root.join("d2")).unwrap();
        let _guard = TempDirGuard(root.clone());

        let make_ipa = |dest: &PathBuf, id: &str| {
            let f = std::fs::File::create(dest).unwrap();
            let mut z = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            z.start_file("Payload/App.app/Info.plist", opts).unwrap();
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{id}</string><key>CFBundleName</key><string>App</string></dict></plist>"#
            );
            z.write_all(plist.as_bytes()).unwrap();
            z.finish().unwrap();
        };

        // Two IPAs sharing identical filename `App.ipa` must extract to distinct isolated temp dirs (no collision!).
        let ipa1 = root.join("d1/App.ipa");
        let ipa2 = root.join("d2/App.ipa");
        make_ipa(&ipa1, "com.test.one");
        make_ipa(&ipa2, "com.test.two");

        let app1 = Application::new(ipa1).unwrap();
        let app2 = Application::new(ipa2).unwrap();
        assert_ne!(
            app1.bundle.bundle_dir, app2.bundle.bundle_dir,
            "identical filenames must not extract to the same shared %TEMP%/App.ipa_extracted path"
        );
        let dir1 = app1.bundle.bundle_dir.clone();
        drop(app1);
        assert!(!dir1.exists(), "dropping Application must clean up extracted temp dir");
        drop(app2);
    }
}
