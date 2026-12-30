use plist::{Dictionary, Value as Plist};
use rootcause::prelude::*;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use tempfile::NamedTempFile;
use uuid::Uuid;

const MAX_RECORD_BYTES: u64 = 1_048_576;
static BUID_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct LockdownStore {
    primary: PathBuf,
    fallback: Option<PathBuf>,
}

fn read_bounded_file(path: &Path) -> Result<Option<Vec<u8>>, Report> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
        bail!("invalid pair record file");
    }
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let mut buf = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        bail!("pair record file exceeds maximum size");
    }
    Ok(Some(buf))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), Report> {
    let Some(parent) = path.parent() else {
        bail!("invalid lockdown target path");
    };
    std::fs::create_dir_all(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    for attempt in 0..6u64 {
        match temp.persist(path) {
            Ok(_) => return Ok(()),
            Err(err)
                if attempt < 5 && err.error.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                temp = err.file;
                std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
            }
            Err(err) => return Err(err.error.into()),
        }
    }
    bail!("failed to persist lockdown file")
}

fn atomic_write_noclobber(path: &Path, bytes: &[u8]) -> Result<bool, Report> {
    let Some(parent) = path.parent() else {
        bail!("invalid lockdown target path");
    };
    std::fs::create_dir_all(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    for attempt in 0..6u64 {
        match temp.persist_noclobber(path) {
            Ok(_) => return Ok(true),
            Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(err)
                if attempt < 5 && err.error.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                temp = err.file;
                std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
            }
            Err(err) => return Err(err.error.into()),
        }
    }
    Ok(false)
}

fn extract_buid(bytes: &[u8]) -> Option<String> {
    let parsed: Plist = plist::from_bytes(bytes).ok()?;
    let dict = parsed.as_dictionary()?;
    let buid = dict.get("SystemBUID")?.as_string()?.trim();
    if buid.is_empty() || buid.len() > 128 {
        return None;
    }
    Some(buid.to_owned())
}

impl LockdownStore {
    pub fn new(primary: PathBuf, fallback: Option<PathBuf>) -> Self {
        Self { primary, fallback }
    }

    pub fn default_windows() -> Result<Self, Report> {
        if let Some(override_dir) = std::env::var_os("SIGNFLOW_LOCKDOWN_DIR")
            && !override_dir.is_empty()
        {
            let dir = PathBuf::from(override_dir);
            std::fs::create_dir_all(&dir)?;
            return Ok(Self::new(dir, None));
        }

        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("ProgramData"))
            .map(PathBuf::from)
            .ok_or_else(|| report!("missing LOCALAPPDATA directory"))?;
        let primary = base.join("IPA Desk").join("Lockdown");
        std::fs::create_dir_all(&primary)?;
        let fallback = std::env::var_os("ProgramData")
            .map(|p| PathBuf::from(p).join("Apple").join("Lockdown"));
        Ok(Self::new(primary, fallback))
    }

    pub fn validate_record_id(id: &str) -> Result<(), Report> {
        if id.is_empty()
            || id.len() > 64
            || id.eq_ignore_ascii_case("SystemConfiguration")
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            bail!("invalid pair record identifier");
        }
        let upper = id.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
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
        ) {
            bail!("invalid reserved device record identifier");
        }
        Ok(())
    }

    pub fn read_buid(&self) -> Result<String, Report> {
        let _guard = BUID_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let primary_cfg = self.primary.join("SystemConfiguration.plist");
        if let Ok(Some(bytes)) = read_bounded_file(&primary_cfg)
            && let Some(buid) = extract_buid(&bytes)
        {
            return Ok(buid);
        }

        if let Some(fb_dir) = &self.fallback {
            let fb_cfg = fb_dir.join("SystemConfiguration.plist");
            if let Ok(Some(bytes)) = read_bounded_file(&fb_cfg)
                && let Some(buid) = extract_buid(&bytes)
            {
                if matches!(atomic_write_noclobber(&primary_cfg, &bytes), Ok(false))
                    && let Ok(Some(existing)) = read_bounded_file(&primary_cfg)
                    && let Some(existing_buid) = extract_buid(&existing)
                {
                    return Ok(existing_buid);
                }
                return Ok(buid);
            }
        }

        let generated = Uuid::new_v4().to_string().to_uppercase();
        let mut dict = Dictionary::new();
        dict.insert("SystemBUID".into(), Plist::String(generated.clone()));
        let mut encoded = Vec::new();
        plist::to_writer_xml(&mut encoded, &dict)?;
        if !atomic_write_noclobber(&primary_cfg, &encoded)? {
            for attempt in 0..5u64 {
                if let Ok(Some(existing)) = read_bounded_file(&primary_cfg)
                    && let Some(existing_buid) = extract_buid(&existing)
                {
                    return Ok(existing_buid);
                }
                std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
            }
            atomic_write(&primary_cfg, &encoded)?;
        }
        Ok(generated)
    }

    fn tombstone_path(&self, udid: &str) -> std::path::PathBuf {
        self.primary.join(format!("{udid}.deleted"))
    }

    pub fn read_pair_record(&self, udid: &str) -> Result<Option<Vec<u8>>, Report> {
        Self::validate_record_id(udid)?;
        let file_name = format!("{udid}.plist");
        if let Some(bytes) = read_bounded_file(&self.primary.join(&file_name))? {
            return Ok(Some(bytes));
        }
        if !self.tombstone_path(udid).exists()
            && let Some(fb_dir) = &self.fallback
            && let Ok(Some(bytes)) = read_bounded_file(&fb_dir.join(&file_name))
        {
            return Ok(Some(bytes));
        }
        Ok(None)
    }

    pub fn save_pair_record(&self, udid: &str, data: &[u8]) -> Result<(), Report> {
        Self::validate_record_id(udid)?;
        if data.is_empty() || u64::try_from(data.len())? > MAX_RECORD_BYTES {
            bail!("invalid pair record payload size");
        }
        let _ = std::fs::remove_file(self.tombstone_path(udid));
        let file_name = format!("{udid}.plist");
        atomic_write(&self.primary.join(&file_name), data)?;
        if let Some(fb_dir) = &self.fallback
            && fb_dir.is_dir()
        {
            // Best-effort sync to legacy Apple directory only when already writable (no UAC needed).
            let _ = atomic_write(&fb_dir.join(&file_name), data);
        }
        Ok(())
    }

    pub fn delete_pair_record(&self, udid: &str) -> Result<bool, Report> {
        Self::validate_record_id(udid)?;
        let file_name = format!("{udid}.plist");
        let mut removed = false;
        match std::fs::remove_file(self.primary.join(&file_name)) {
            Ok(()) => removed = true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        let mut fallback_remains = false;
        if let Some(fb_dir) = &self.fallback {
            let fb_path = fb_dir.join(&file_name);
            match std::fs::remove_file(&fb_path) {
                Ok(()) => removed = true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    if fb_path.exists() {
                        fallback_remains = true;
                        removed = true;
                    }
                }
            }
        }
        if fallback_remains {
            atomic_write(&self.tombstone_path(udid), b"unpaired")?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::{Dictionary, Value as Plist};
    use tempfile::tempdir;

    #[test]
    fn h3_lockdown_store_persists_buid_reads_fallback_and_blocks_traversal() {
        let tmp = tempdir().unwrap();
        let primary = tmp.path().join("signflow-lockdown");
        let fallback = tmp.path().join("apple-lockdown");
        std::fs::create_dir_all(&fallback).unwrap();

        let mut fb_buid = Dictionary::new();
        fb_buid.insert("SystemBUID".into(), Plist::String("FALLBACK-BUID-99".into()));
        plist::to_file_xml(fallback.join("SystemConfiguration.plist"), &fb_buid).unwrap();
        std::fs::write(fallback.join("OLD-PHONE.plist"), b"<plist><dict/></plist>").unwrap();

        let store = LockdownStore::new(primary.clone(), Some(fallback.clone()));
        assert_eq!(store.read_buid().unwrap(), "FALLBACK-BUID-99");
        assert!(primary.join("SystemConfiguration.plist").is_file());
        assert_eq!(
            store.read_pair_record("OLD-PHONE").unwrap().as_deref(),
            Some(b"<plist><dict/></plist>".as_slice())
        );

        store
            .save_pair_record("00008030-0018091636D8802E", b"PAIR-BYTES")
            .unwrap();
        assert_eq!(
            std::fs::read(primary.join("00008030-0018091636D8802E.plist")).unwrap(),
            b"PAIR-BYTES"
        );
        assert_eq!(
            store
                .read_pair_record("00008030-0018091636D8802E")
                .unwrap()
                .as_deref(),
            Some(b"PAIR-BYTES".as_slice())
        );
        assert!(store.delete_pair_record("00008030-0018091636D8802E").unwrap());
        assert_eq!(
            store.read_pair_record("00008030-0018091636D8802E").unwrap(),
            None
        );

        let fresh_dir = tmp.path().join("fresh");
        let fresh = LockdownStore::new(fresh_dir, None);
        let generated = fresh.read_buid().unwrap();
        assert!(generated.len() >= 32);
        assert_eq!(fresh.read_buid().unwrap(), generated);

        for bad in [
            "",
            "../secret",
            "a\\b",
            "SystemConfiguration",
            "bad.plist",
            "nul\0byte",
        ] {
            assert!(store.read_pair_record(bad).is_err(), "{bad:?}");
            assert!(store.save_pair_record(bad, b"x").is_err(), "{bad:?}");
            assert!(store.delete_pair_record(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn j1_lockdown_store_blocks_case_insensitive_systemconfig_and_win_reserved_names() {
        let tmp = tempdir().unwrap();
        let store = LockdownStore::new(tmp.path().join("lockdown"), None);
        for reserved in [
            "systemconfiguration",
            "SYSTEMCONFIGURATION",
            "CON",
            "nul",
            "prn",
            "aux",
            "COM1",
            "LPT9",
        ] {
            assert!(
                store.read_pair_record(reserved).is_err(),
                "{reserved:?} read must be blocked"
            );
            assert!(
                store.save_pair_record(reserved, b"x").is_err(),
                "{reserved:?} save must be blocked"
            );
            assert!(
                store.delete_pair_record(reserved).is_err(),
                "{reserved:?} delete must be blocked"
            );
        }
    }

    #[test]
    fn j2_lockdown_store_concurrent_read_buid_returns_single_consistent_buid() {
        let tmp = tempdir().unwrap();
        let store = LockdownStore::new(tmp.path().join("lockdown"), None);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let s = store.clone();
            let b = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.read_buid().unwrap()
            }));
        }
        let buids: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let first = &buids[0];
        assert!(buids.iter().all(|b| b == first), "concurrent read_buid diverged: {buids:?}");
    }

    #[cfg(windows)]
    #[test]
    fn c5_p11b_store_unpair_prevents_ghost_fallback_resurrection_on_permission_denied() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp = tempdir().unwrap();
        let primary = tmp.path().join("primary");
        let fallback = tmp.path().join("fallback");
        std::fs::create_dir_all(&primary).unwrap();
        std::fs::create_dir_all(&fallback).unwrap();
        let payload = b"pair-record-xml";
        std::fs::write(primary.join("PH-GHOST.plist"), payload).unwrap();
        std::fs::write(fallback.join("PH-GHOST.plist"), payload).unwrap();

        // Hold a shared-read (no delete) handle on fallback file so remove_file hits sharing violation while read succeeds.
        let _lock_holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(fallback.join("PH-GHOST.plist"))
            .unwrap();

        let store = LockdownStore::new(primary, Some(fallback));
        let _ = store.delete_pair_record("PH-GHOST");
        assert!(
            store.read_pair_record("PH-GHOST").unwrap().is_none(),
            "Unpaired record must NOT resurrect from locked fallback directory"
        );
    }
}
