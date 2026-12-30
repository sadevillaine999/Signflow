use rootcause::{option_ext::OptionExt, prelude::*};
use std::collections::HashSet;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use tempfile::NamedTempFile;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const STORED_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "heic", "mp4", "mov", "m4a", "m4v", "mp3", "aac", "ogg", "flac",
    "opus", "zip", "gz", "bz2", "xz", "zst", "7z", "woff2", "car", "pak", "unity3d", "pdf", "gif",
    "avif", "webm",
];

const SAMPLE_LEN: usize = 8192;

fn read_prefix(file: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn is_dense(sample: &[u8]) -> bool {
    let len = sample.len() as u64;
    if len == 0 {
        return false;
    }
    let mut counts = [0u64; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let sum_sq: u64 = counts.iter().map(|&v| v * v).sum();
    sum_sq.saturating_mul(200) < len.saturating_mul(len)
}

fn has_stored_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            STORED_EXTENSIONS
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

fn is_macho_magic(head: &[u8]) -> bool {
    matches!(
        head.get(..4),
        Some(
            [0xcf, 0xfa, 0xed, 0xfe]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xca, 0xfe, 0xba, 0xbf]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xfe, 0xed, 0xfa, 0xce]
                | [0xbe, 0xba, 0xfe, 0xca]
                | [0xbf, 0xba, 0xfe, 0xca]
        )
    )
}

fn collect_bundle_executable(dir: &Path, executables: &mut HashSet<PathBuf>) {
    let info_path = dir.join("Info.plist");
    if let Ok(plist::Value::Dictionary(dict)) = plist::from_file(&info_path)
        && let Some(exe) = dict.get("CFBundleExecutable").and_then(|v| v.as_string())
        && !exe.is_empty()
        && !exe.contains(['\\', '\0'])
    {
        let rel = Path::new(exe);
        if !rel.is_absolute()
            && !rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            let mut clean = PathBuf::new();
            for comp in rel.components() {
                if let Component::Normal(seg) = comp {
                    clean.push(seg);
                }
            }
            if !clean.as_os_str().is_empty() {
                executables.insert(dir.join(clean));
            }
        }
    }
}

fn validate_chained_symlink(root: &Path, rel_dir: &[String], target: &Path) -> Result<String, Report> {
    use std::collections::VecDeque;
    const MAX_SYMLINK_HOPS: usize = 16;

    let lexical = sanitize_relative_symlink(target, rel_dir.len())?;
    let mut cur: Vec<String> = rel_dir.to_vec();
    let mut queue: VecDeque<String> = lexical.split('/').map(str::to_owned).collect();
    let mut hops = 0usize;

    while let Some(part) = queue.pop_front() {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if cur.pop().is_none() {
                bail!("symlink target escapes bundle root");
            }
            continue;
        }
        cur.push(part);
        let mut candidate = root.to_path_buf();
        for seg in &cur {
            candidate.push(seg);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
        {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                bail!("symlink resolution loop inside bundle");
            }
            cur.pop();
            let sub_target = std::fs::read_link(&candidate)?;
            let sub_clean = sanitize_relative_symlink(&sub_target, cur.len())?;
            for seg in sub_clean.split('/').rev() {
                queue.push_front(seg.to_owned());
            }
        }
    }
    Ok(lexical)
}

fn sanitize_relative_symlink(target: &Path, dir_depth: usize) -> Result<String, Report> {
    if target.is_absolute() {
        bail!("absolute symlink not allowed inside bundle");
    }
    let mut depth = isize::try_from(dir_depth).unwrap_or(isize::MAX);
    let mut parts = Vec::new();
    for comp in target.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| report!("invalid symlink target encoding"))?;
                if s.contains(['\\', '\0']) {
                    bail!("invalid symlink target character");
                }
                depth += 1;
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    bail!("symlink target escapes bundle root");
                }
                parts.push("..");
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("non-relative symlink not allowed inside bundle");
            }
        }
    }
    if parts.is_empty() {
        bail!("empty symlink target");
    }
    Ok(parts.join("/"))
}

// Package the signed tree once. AFC then needs only one remote file handle.
#[allow(dead_code)]
pub fn pack(root: &Path) -> Result<NamedTempFile, Report> {
    pack_with_options(root, false)
}

pub fn pack_with_options(root: &Path, store_only: bool) -> Result<NamedTempFile, Report> {
    let root_meta = std::fs::symlink_metadata(root).context("invalid signed app")?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!("signed app root must be a real directory");
    }
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| {
            s.strip_suffix(".app")
                .is_some_and(|stem| !stem.is_empty() && stem != "." && stem != "..")
        })
        .context("invalid signed app")?;
    let mut temp = NamedTempFile::new_in(root.parent().context("missing staging directory")?)?;
    let writer = BufWriter::with_capacity(2 * 1024 * 1024, temp.as_file_mut());
    let mut zip = ZipWriter::new(writer);
    let mut dirs = vec![(root.to_owned(), format!("Payload/{name}"), Vec::<String>::new())];
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut mid_probe = [0u8; SAMPLE_LEN];
    let mut executables = HashSet::new();
    let mut cumulative_bytes: u64 = 0;

    while let Some((dir, prefix, rel_parts)) = dirs.pop() {
        collect_bundle_executable(&dir, &mut executables);
        zip.add_directory(
            format!("{prefix}/"),
            SimpleFileOptions::default()
                .system(zip::System::Unix)
                .unix_permissions(0o755),
        )?;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let entry_path = entry.path();
            let kind = std::fs::symlink_metadata(&entry_path)?.file_type();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| report!("invalid bundle filename"))?;
            if name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
                bail!("invalid bundle filename");
            }
            let member = format!("{prefix}/{name}");
            if kind.is_symlink() {
                let target = std::fs::read_link(&entry_path)?;
                let safe_target = validate_chained_symlink(root, &rel_parts, &target)?;
                zip.add_symlink(
                    member,
                    safe_target,
                    SimpleFileOptions::default()
                        .system(zip::System::Unix)
                        .unix_permissions(0o777),
                )?;
                continue;
            }
            if kind.is_dir() {
                let mut child_parts = rel_parts.clone();
                child_parts.push(name);
                dirs.push((entry_path, member, child_parts));
                continue;
            }
            if !kind.is_file() {
                bail!("unsupported bundle entry");
            }
            let mut file = std::fs::File::open(&entry_path)?;
            let size = file.metadata()?.len();
            let n = read_prefix(&mut file, &mut buffer)?;
            let executable = executables.contains(&entry_path) || is_macho_magic(&buffer[..n]);
            let large_file =
                size >= u32::MAX as u64 || cumulative_bytes.saturating_add(size) >= 0xFFFF_0000;
            cumulative_bytes = cumulative_bytes.saturating_add(size);

            let mut options = SimpleFileOptions::default()
                .system(zip::System::Unix)
                .unix_permissions(if executable { 0o755 } else { 0o644 })
                .large_file(large_file);

            let use_stored = if store_only || size < 256 || has_stored_extension(&entry_path) {
                true
            } else {
                let mut dense = is_dense(&buffer[..n.min(SAMPLE_LEN)]);
                if !dense && size > (SAMPLE_LEN as u64) * 2 {
                    if (n as u64) == size {
                        let start = n / 2;
                        let end = (start + SAMPLE_LEN).min(n);
                        dense = is_dense(&buffer[start..end]);
                    } else {
                        file.seek(SeekFrom::Start(size / 2))?;
                        let m = read_prefix(&mut file, &mut mid_probe)?;
                        dense = is_dense(&mid_probe[..m]);
                        file.seek(SeekFrom::Start(n as u64))?;
                    }
                }
                dense
            };

            options = if use_stored {
                options.compression_method(CompressionMethod::Stored)
            } else {
                options
                    .compression_method(CompressionMethod::Deflated)
                    .compression_level(Some(1))
            };
            zip.start_file(member, options)?;
            zip.write_all(&buffer[..n])?;
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                zip.write_all(&buffer[..read])?;
            }
        }
    }
    zip.finish()?.flush()?;
    Ok(temp)
}

#[test]
fn signed_contents_round_trip_and_temporary_file_is_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Sample.app");
    std::fs::create_dir_all(app.join("_CodeSignature")).unwrap();
    std::fs::write(app.join("Sample"), [0xcf, 0xfa, 0xed, 0xfe]).unwrap();
    let bytes = vec![42u8; 1024 * 1024 + 1];
    std::fs::write(app.join("_CodeSignature/CodeResources"), &bytes).unwrap();
    let ipa = pack(&app).unwrap();
    let path = ipa.path().to_owned();
    let mut zip = zip::ZipArchive::new(ipa.reopen().unwrap()).unwrap();
    assert_eq!(
        zip.by_name("Payload/Sample.app/Sample")
            .unwrap()
            .unix_mode()
            .unwrap()
            & 0o777,
        0o755
    );
    let mut actual = vec![];
    zip.by_name("Payload/Sample.app/_CodeSignature/CodeResources")
        .unwrap()
        .read_to_end(&mut actual)
        .unwrap();
    assert_eq!(actual, bytes);
    drop(zip);
    drop(ipa);
    assert!(!path.exists());
}

#[test]
#[ignore = "local packaging benchmark, no device required"]
fn benchmark_pack() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Bench.app");
    std::fs::create_dir(&app).unwrap();
    for index in 0..2000 {
        std::fs::write(app.join(index.to_string()), [42u8; 4096]).unwrap();
    }
    let mut blob = std::fs::File::create(app.join("media")).unwrap();
    let mut state = 1234567u32;
    let mut block = vec![0u8; 1024 * 1024];
    for b in &mut block {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *b = state as u8;
    }
    for _ in 0..128 {
        blob.write_all(&block).unwrap();
    }
    drop(blob);
    let start = std::time::Instant::now();
    let archive = pack(&app).unwrap();
    eprintln!(
        "2001 files, {} bytes packed in {:?}",
        archive.as_file().metadata().unwrap().len(),
        start.elapsed()
    );
    assert_eq!(
        zip::ZipArchive::new(archive.reopen().unwrap())
            .unwrap()
            .len(),
        2002
    );
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use std::io::Read;
    use std::time::{Duration, Instant};

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut state = 0x1234_5678u32;
        for b in &mut out {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *b = ((state >> 16) ^ state) as u8;
        }
        out
    }

    #[test]
    fn dense_media_with_zero_padded_header_is_stored_not_deflated() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("App.app");
        std::fs::create_dir_all(&app).unwrap();
        let mut data = vec![0u8; 8192];
        data.extend_from_slice(&pseudo_random_bytes(256 * 1024));
        std::fs::write(app.join("movie.mp4"), &data).unwrap();

        let ipa = pack(&app).unwrap();
        let mut zip = zip::ZipArchive::new(ipa.reopen().unwrap()).unwrap();
        let mut entry = zip.by_name("Payload/App.app/movie.mp4").unwrap();
        assert_eq!(
            entry.compression(),
            CompressionMethod::Stored,
            "zero-padded incompressible media must be Stored, not Deflated"
        );
        let mut roundtrip = Vec::with_capacity(data.len());
        entry.read_to_end(&mut roundtrip).unwrap();
        assert_eq!(roundtrip, data);
    }

    #[test]
    fn cfbundleexecutable_script_and_all_four_macho_magics_keep_0o755() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("App.app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(
            app.join("Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>ScriptExe</string>
</dict>
</plist>"#,
        )
        .unwrap();
        std::fs::write(app.join("ScriptExe"), b"#!/bin/sh\necho ok\n").unwrap();
        std::fs::write(app.join("Thin64"), [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap();
        std::fs::write(app.join("Thin32"), [0xce, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap();
        std::fs::write(app.join("Fat32"), [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]).unwrap();
        std::fs::write(app.join("Fat64"), [0xca, 0xfe, 0xba, 0xbf, 0, 0, 0, 2]).unwrap();
        std::fs::write(app.join("Plain.txt"), b"just text").unwrap();

        let ipa = pack(&app).unwrap();
        let mut zip = zip::ZipArchive::new(ipa.reopen().unwrap()).unwrap();
        for exe in ["ScriptExe", "Thin64", "Thin32", "Fat32", "Fat64"] {
            let member = format!("Payload/App.app/{exe}");
            let mode = zip.by_name(&member).unwrap().unix_mode().unwrap() & 0o777;
            assert_eq!(mode, 0o755, "{member} must have 0o755 unix permissions");
        }
        let plain_mode = zip
            .by_name("Payload/App.app/Plain.txt")
            .unwrap()
            .unix_mode()
            .unwrap()
            & 0o777;
        assert_eq!(plain_mode, 0o644);
    }

    #[test]
    fn zero_padded_32mib_incompressible_payload_packs_fast_without_deflate() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Big.app");
        std::fs::create_dir_all(&app).unwrap();
        let mut file = std::fs::File::create(app.join("big_asset.bin")).unwrap();
        file.write_all(&[0u8; 8192]).unwrap();
        let chunk = pseudo_random_bytes(1024 * 1024);
        for _ in 0..32 {
            file.write_all(&chunk).unwrap();
        }
        drop(file);

        let started = Instant::now();
        let ipa = pack(&app).unwrap();
        let elapsed = started.elapsed();

        let mut zip = zip::ZipArchive::new(ipa.reopen().unwrap()).unwrap();
        let entry = zip.by_name("Payload/Big.app/big_asset.bin").unwrap();
        assert_eq!(
            entry.compression(),
            CompressionMethod::Stored,
            "32 MiB zero-padded incompressible payload must be Stored, not Deflated"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "32 MiB Stored pack should complete fast without deflate CPU, took {elapsed:?}"
        );
    }

    #[test]
    fn k8_transfer_ipa_blocks_dot_app_root_and_preserves_dotslash_executable() {
        let tmp = tempfile::tempdir().unwrap();
        let dot_app = tmp.path().join(".app");
        std::fs::create_dir_all(&dot_app).unwrap();
        assert!(
            pack(&dot_app).is_err(),
            "root directory named '.app' must be rejected"
        );

        let app = tmp.path().join("DotSlash.app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(
            app.join("Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>./Runner</string>
</dict>
</plist>"#,
        )
        .unwrap();
        std::fs::write(app.join("Runner"), b"#!/bin/sh\necho ok\n").unwrap();

        let ipa = pack(&app).unwrap();
        let mut zip = zip::ZipArchive::new(ipa.reopen().unwrap()).unwrap();
        let mode = zip
            .by_name("Payload/DotSlash.app/Runner")
            .unwrap()
            .unix_mode()
            .unwrap()
            & 0o777;
        assert_eq!(mode, 0o755, "./Runner in CFBundleExecutable must get 0o755");
    }

    #[cfg(unix)]
    #[test]
    fn k8_transfer_ipa_blocks_chained_relative_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Escape.app");
        std::fs::create_dir_all(app.join("sub")).unwrap();
        std::os::unix::fs::symlink("..", app.join("sub/a")).unwrap();
        std::os::unix::fs::symlink("a/../../outside", app.join("sub/b")).unwrap();
        assert!(
            pack(&app).is_err(),
            "chained relative symlinks escaping bundle root must be rejected"
        );
    }
}
