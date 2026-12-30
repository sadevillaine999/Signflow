use std::path::{Component, Path, PathBuf};

use rootcause::prelude::*;

use crate::util::storage::SideloadingStorage;

pub struct FsStorage {
    path: PathBuf,
}

const MAX_STORAGE_READ_BYTES: u64 = 16 * 1024 * 1024;

fn is_windows_reserved_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

impl FsStorage {
    pub fn new(path: PathBuf) -> Self {
        FsStorage { path }
    }

    fn resolve_key(&self, key: &str, check_existing_symlinks: bool) -> Result<PathBuf, Report> {
        if key.is_empty()
            || key.contains(['\\', '\0', ':'])
            || key.starts_with('/')
        {
            bail!("Invalid storage key");
        }
        let rel = Path::new(key);
        if rel.is_absolute() {
            bail!("Absolute paths are not allowed as storage keys");
        }
        let mut clean = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg
                        .to_str()
                        .ok_or_else(|| report!("Invalid UTF-8 in storage key"))?;
                    if s.is_empty()
                        || s == "."
                        || s == ".."
                        || s.ends_with([' ', '.'])
                        || s.chars().any(|c| c.is_control())
                        || is_windows_reserved_segment(s)
                    {
                        bail!("Invalid segment in storage key");
                    }
                    clean.push(seg);
                }
                Component::CurDir => bail!("Invalid '.' segment in storage key"),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    bail!("Path traversal or root/prefix component not allowed in storage key");
                }
            }
        }
        if clean.as_os_str().is_empty() {
            bail!("Empty storage key");
        }
        let mut cursor = self.path.clone();
        if check_existing_symlinks {
            if let Ok(meta) = std::fs::symlink_metadata(&cursor)
                && meta.file_type().is_symlink()
            {
                bail!("Storage root cannot be a symlink");
            }
            for seg in clean.iter() {
                cursor.push(seg);
                match std::fs::symlink_metadata(&cursor) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        bail!("Symlinks are not allowed inside storage tree");
                    }
                    Ok(_) | Err(_) => {}
                }
            }
            Ok(cursor)
        } else {
            Ok(self.path.join(clean))
        }
    }
}

impl Default for FsStorage {
    fn default() -> Self {
        Self::new(PathBuf::from("."))
    }
}

impl SideloadingStorage for FsStorage {
    fn store_data(&self, key: &str, data: &[u8]) -> Result<(), Report> {
        let path = self.resolve_key(key, true)?;
        let parent = path.parent().unwrap_or(Path::new("."));
        isideload_vfs::fs::create_dir_all(parent).context("Failed to create storage directory")?;
        isideload_vfs::fs::write(&path, data).context("Failed to write data to file")?;

        Ok(())
    }

    fn retrieve_data(&self, key: &str) -> Result<Option<Vec<u8>>, Report> {
        use std::io::Read;
        let path = self.resolve_key(key, true)?;
        let file = match isideload_vfs::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(report!(e).context("Failed to open storage file").into()),
        };
        let meta = file
            .metadata()
            .context("Failed to stat storage file")?;
        if meta.len() > MAX_STORAGE_READ_BYTES {
            bail!("Storage object exceeds maximum allowed size");
        }
        let mut buf = Vec::new();
        file.take(MAX_STORAGE_READ_BYTES + 1)
            .read_to_end(&mut buf)
            .context("Failed to read data from file")?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_STORAGE_READ_BYTES {
            bail!("Storage object exceeds maximum allowed size");
        }
        Ok(Some(buf))
    }

    fn store(&self, key: &str, value: &str) -> Result<(), Report> {
        self.store_data(key, value.as_bytes())
    }

    fn retrieve(&self, key: &str) -> Result<Option<String>, Report> {
        match self.retrieve_data(key) {
            Ok(Some(data)) => Ok(Some(String::from_utf8_lossy(&data).into_owned())),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn delete(&self, key: &str) -> Result<bool, Report> {
        let path = self.resolve_key(key, true)?;
        if isideload_vfs::fs::metadata(&path).is_ok() {
            isideload_vfs::fs::remove_file(&path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn k10_fs_storage_blocks_path_traversal_and_absolute_paths() {
        let root = std::env::temp_dir().join(format!("sf-fs-k10-{}", uuid::Uuid::new_v4()));
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let _guard = TempDirGuard(root.clone());
        let outside = root.join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();

        let storage = FsStorage::new(sub);
        for bad in ["../outside.txt", "..\\outside.txt", "/abs/path", "C:\\abs\\path", ""] {
            assert!(storage.store(bad, "x").is_err(), "store({bad:?}) must error");
            assert!(storage.retrieve_data(bad).is_err(), "retrieve({bad:?}) must error");
            assert!(storage.delete(bad).is_err(), "delete({bad:?}) must error");
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"secret");
    }

    #[test]
    fn c5_p10_fs_storage_blocks_dos_reserved_names_ads_and_oversized_reads() {
        let root = std::env::temp_dir().join(format!("sf-fs-p10-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let _guard = TempDirGuard(root.clone());
        let storage = FsStorage::new(root.clone());

        for bad in ["CON", "nul.txt", "COM1", "lpt9.plist", "sub/PRN.dat", "foo:ads"] {
            assert!(storage.store(bad, "x").is_err(), "store({bad:?}) must error");
            assert!(storage.retrieve_data(bad).is_err(), "retrieve({bad:?}) must error");
            assert!(storage.delete(bad).is_err(), "delete({bad:?}) must error");
        }

        // Write an 18 MiB file (> MAX_STORAGE_READ_BYTES 16 MiB) and assert bounded rejection.
        let big = root.join("oversized.bin");
        std::fs::write(&big, vec![0xAAu8; 18 * 1024 * 1024]).unwrap();
        assert!(
            storage.retrieve_data("oversized.bin").is_err(),
            "retrieve_data must reject oversized >16 MiB files"
        );
    }
}
