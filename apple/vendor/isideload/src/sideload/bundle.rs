// This file was made using https://github.com/Dadoum/Sideloader as a reference.
// I'm planning on redoing this later to better handle entitlements, extensions, etc, but it will do for now

use isideload_vfs::fs::File;
use plist::{Dictionary, Value, to_writer_binary};
use rootcause::prelude::*;
use std::{io::BufWriter, path::PathBuf};

use crate::SideloadError;

#[derive(Debug, Clone)]
pub struct Bundle {
    pub app_info: Dictionary,
    pub bundle_dir: PathBuf,

    app_extensions: Vec<Bundle>,
    frameworks: Vec<Bundle>,
}

const MAX_BUNDLE_DEPTH: usize = 6;

fn is_symlink_or_reparse(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

impl Bundle {
    pub fn new(bundle_dir: PathBuf) -> Result<Self, Report> {
        Self::new_with_depth(bundle_dir, 0)
    }

    fn new_with_depth(bundle_dir: PathBuf, depth: usize) -> Result<Self, Report> {
        if depth > MAX_BUNDLE_DEPTH {
            bail!(SideloadError::InvalidBundle(
                "Bundle sub-hierarchy exceeds maximum nesting depth".to_string(),
            ));
        }
        let mut bundle_path = bundle_dir;
        // Remove trailing slash/backslash
        if let Some(path_str) = bundle_path.to_str()
            && (path_str.ends_with('/') || path_str.ends_with('\\'))
        {
            bundle_path = PathBuf::from(&path_str[..path_str.len() - 1]);
        }

        if is_symlink_or_reparse(&bundle_path) {
            bail!(SideloadError::InvalidBundle(
                "Symlinks and reparse points are not allowed in bundle paths".to_string(),
            ));
        }

        let info_plist_path = bundle_path.join("Info.plist");
        if is_symlink_or_reparse(&info_plist_path) {
            bail!(SideloadError::InvalidBundle(
                "Info.plist cannot be a symlink".to_string(),
            ));
        }
        assert_bundle(
            isideload_vfs::fs::metadata(&info_plist_path).is_ok(),
            &format!("No Info.plist here: {}", info_plist_path.display()),
        )?;

        let plist_data = isideload_vfs::fs::read(&info_plist_path).context(
            SideloadError::InvalidBundle("Failed to read Info.plist".to_string()),
        )?;

        let app_info = plist::from_bytes(&plist_data).context(SideloadError::InvalidBundle(
            "Failed to parse Info.plist".to_string(),
        ))?;

        // Load app extensions. NSExtension-style extensions live in PlugIns, while
        // ExtensionKit extensions (EXAppExtensionAttributes) live in Extensions.
        let mut app_extensions = Vec::new();
        for dir_name in ["PlugIns", "Extensions"] {
            let extensions_dir = bundle_path.join(dir_name);
            if is_symlink_or_reparse(&extensions_dir) {
                bail!(SideloadError::InvalidBundle(format!(
                    "Symlink detected in {dir_name} directory"
                )));
            }
            if isideload_vfs::fs::metadata(&extensions_dir).is_err() {
                continue;
            }
            let entries = isideload_vfs::fs::read_dir(&extensions_dir).context(
                SideloadError::InvalidBundle(format!("Failed to read {dir_name} directory")),
            )?;
            for entry in entries {
                let entry = entry?;
                let child = entry.path();
                if is_symlink_or_reparse(&child) {
                    bail!(SideloadError::InvalidBundle(
                        "Symlinked app extension is not allowed".to_string(),
                    ));
                }
                if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false)
                    && isideload_vfs::fs::metadata(child.join("Info.plist")).is_ok()
                {
                    app_extensions.push(Bundle::new_with_depth(child, depth + 1)?);
                }
            }
        }

        // Load frameworks from Frameworks directory
        let frameworks_dir = bundle_path.join("Frameworks");
        if is_symlink_or_reparse(&frameworks_dir) {
            bail!(SideloadError::InvalidBundle(
                "Symlink detected in Frameworks directory".to_string(),
            ));
        }
        let mut frameworks = Vec::new();
        if isideload_vfs::fs::metadata(&frameworks_dir).is_ok() {
            let entries = isideload_vfs::fs::read_dir(&frameworks_dir).context(
                SideloadError::InvalidBundle("Failed to read Frameworks directory".to_string()),
            )?;
            for entry in entries {
                let entry = entry?;
                let child = entry.path();
                if is_symlink_or_reparse(&child) {
                    bail!(SideloadError::InvalidBundle(
                        "Symlinked framework is not allowed".to_string(),
                    ));
                }
                if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false)
                    && isideload_vfs::fs::metadata(child.join("Info.plist")).is_ok()
                {
                    frameworks.push(Bundle::new_with_depth(child, depth + 1)?);
                }
            }
        }

        Ok(Bundle {
            app_info,
            bundle_dir: bundle_path,
            app_extensions,
            frameworks,
        })
    }

    pub fn set_bundle_identifier(&mut self, id: &str) {
        let old_id = self.bundle_identifier().map(|s| s.to_string());
        if let Some(Value::Array(bg_tasks)) =
            self.app_info.get_mut("BGTaskSchedulerPermittedIdentifiers")
        {
            for task in bg_tasks.iter_mut() {
                if let Value::String(task_id) = task
                    && let Some(old_bundle_id) = &old_id
                {
                    if task_id == old_bundle_id {
                        *task_id = id.to_string();
                    } else if let Some(suffix) = task_id
                        .strip_prefix(old_bundle_id.as_str())
                        .filter(|s| s.starts_with('.'))
                    {
                        *task_id = format!("{id}{suffix}");
                    }
                }
            }
        }

        self.app_info.insert(
            "CFBundleIdentifier".to_string(),
            Value::String(id.to_string()),
        );
    }

    pub fn bundle_identifier(&self) -> Option<&str> {
        self.app_info
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string())
    }

    pub fn bundle_name(&self) -> Option<&str> {
        self.app_info
            .get("CFBundleName")
            .and_then(|v| v.as_string())
    }

    pub fn app_extensions(&self) -> &[Bundle] {
        &self.app_extensions
    }

    pub fn app_extensions_mut(&mut self) -> &mut [Bundle] {
        &mut self.app_extensions
    }

    pub fn frameworks(&self) -> &[Bundle] {
        &self.frameworks
    }

    pub fn frameworks_mut(&mut self) -> &mut [Bundle] {
        &mut self.frameworks
    }

    pub fn write_info(&self) -> Result<(), Report> {
        let info_plist_path = self.bundle_dir.join("Info.plist");
        let mut file = File::create(&info_plist_path).context(SideloadError::InvalidBundle(
            "Failed to write Info.plist".to_string(),
        ))?;
        to_writer_binary(BufWriter::new(&mut file), &self.app_info).context(
            SideloadError::InvalidBundle("Failed to create Info.plist writer".to_string()),
        )?;
        Ok(())
    }

    fn collect_nested_bundles_into(&self, bundles: &mut Vec<Bundle>) {
        for bundle in &self.app_extensions {
            bundles.push(bundle.clone());
            bundle.collect_nested_bundles_into(bundles);
        }

        for bundle in &self.frameworks {
            bundles.push(bundle.clone());
            bundle.collect_nested_bundles_into(bundles);
        }
    }

    pub fn collect_nested_bundles(&self) -> Vec<Bundle> {
        let mut bundles = Vec::new();
        self.collect_nested_bundles_into(&mut bundles);
        bundles
    }

    pub fn collect_bundles_sorted(&self) -> Vec<Bundle> {
        let mut bundles = self.collect_nested_bundles();
        bundles.push(self.clone());
        bundles.sort_by_key(|b| b.bundle_dir.components().count());
        bundles.reverse();
        bundles
    }
}

fn assert_bundle(condition: bool, msg: &str) -> Result<(), Report> {
    if !condition {
        bail!(SideloadError::InvalidBundle(msg.to_string()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn k11_bundle_bgtask_rewrite_is_prefix_anchored_and_not_substring_corrupted() {
        let mut info = Dictionary::new();
        info.insert("CFBundleIdentifier".into(), Value::String("com.app".into()));
        info.insert(
            "BGTaskSchedulerPermittedIdentifiers".into(),
            Value::Array(vec![
                Value::String("com.apple.background".into()),
                Value::String("com.app.sync".into()),
                Value::String("com.app".into()),
            ]),
        );
        let mut b = Bundle {
            app_info: info,
            bundle_dir: PathBuf::from("App.app"),
            app_extensions: Vec::new(),
            frameworks: Vec::new(),
        };
        b.set_bundle_identifier("com.app.TEAM1");
        let tasks = b
            .app_info
            .get("BGTaskSchedulerPermittedIdentifiers")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(tasks[0].as_string(), Some("com.apple.background"));
        assert_eq!(tasks[1].as_string(), Some("com.app.TEAM1.sync"));
        assert_eq!(tasks[2].as_string(), Some("com.app.TEAM1"));
    }

    #[test]
    fn c5_p8_bundle_rejects_excessive_nesting() {
        let root = std::env::temp_dir().join(format!("sf-bundle-p8-{}", uuid::Uuid::new_v4()));
        let mut cur = root.clone();
        let info_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.example.deep</string><key>CFBundleExecutable</key><string>App</string></dict></plist>";
        for level in 0..12 {
            std::fs::create_dir_all(&cur).unwrap();
            std::fs::write(cur.join("Info.plist"), info_xml).unwrap();
            cur = cur.join("Frameworks").join(format!("Nested{level}.framework"));
        }
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(cur.join("Info.plist"), info_xml).unwrap();

        let res = Bundle::new(root.clone());
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            res.is_err(),
            "Bundle::new must reject excessively nested sub-bundles"
        );
    }
}
