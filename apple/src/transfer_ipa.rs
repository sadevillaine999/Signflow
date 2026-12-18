use rootcause::{option_ext::OptionExt, prelude::*};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

// Package the signed tree once. AFC then needs only one remote file handle.
pub fn pack(root: &Path) -> Result<NamedTempFile, Report> {
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| s.ends_with(".app"))
        .context("invalid signed app")?;
    let mut temp = NamedTempFile::new_in(root.parent().context("missing staging directory")?)?;
    let writer = BufWriter::with_capacity(1024 * 1024, temp.as_file_mut());
    let mut zip = ZipWriter::new(writer);
    let mut dirs = vec![(root.to_owned(), format!("Payload/{name}"))];
    let mut buffer = vec![0u8; 256 * 1024];
    while let Some((dir, prefix)) = dirs.pop() {
        zip.add_directory(
            format!("{prefix}/"),
            SimpleFileOptions::default()
                .system(zip::System::Unix)
                .unix_permissions(0o755),
        )?;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| report!("invalid bundle filename"))?;
            if name.contains(['/', '\\', '\0']) {
                bail!("invalid bundle filename");
            }
            let member = format!("{prefix}/{name}");
            if kind.is_dir() {
                dirs.push((entry.path(), member));
                continue;
            }
            if !kind.is_file() {
                bail!("unsupported bundle entry");
            }
            let mut file = std::fs::File::open(entry.path())?;
            let size = file.metadata()?.len();
            let n = file.read(&mut buffer)?;
            let executable = matches!(
                buffer.get(..n.min(4)),
                Some(
                    [0xcf, 0xfa, 0xed, 0xfe]
                        | [0xce, 0xfa, 0xed, 0xfe]
                        | [0xca, 0xfe, 0xba, 0xbe]
                        | [0xca, 0xfe, 0xba, 0xbf]
                )
            );
            let mut options = SimpleFileOptions::default()
                .system(zip::System::Unix)
                .unix_permissions(if executable { 0o755 } else { 0o644 })
                .large_file(size >= u32::MAX as u64);
            // Skip recompression of media and other already dense resources.
            let mut counts = [0usize; 256];
            for &b in &buffer[..n.min(8192)] {
                counts[b as usize] += 1;
            }
            let dense = counts.iter().map(|&v| v * v).sum::<usize>() * 200 < n.min(8192).pow(2);
            options = if dense || size < 256 {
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
