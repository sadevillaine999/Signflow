use super::*;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use tokio::process::Command;

const SERVICE: &str = "_apple-mobdev2._tcp";

pub(super) struct Target {
    pub id: String,
    pub pair: PairingFile,
    pub ip: Ipv4Addr,
    pub interface: u32,
}

fn local(ip: Ipv4Addr, interface: u32) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestRoute, MIB_IPFORWARDROW, MIB_IPROUTE_TYPE_DIRECT,
    };
    if !ip.is_private() || interface == 0 {
        return false;
    }
    let mut row = MIB_IPFORWARDROW::default();
    // SAFETY: `row` is a zero-initialized `MIB_IPFORWARDROW` stack buffer passed to `GetBestRoute`,
    // and `Anonymous1.dwForwardType` is a plain integer field of the C union.
    let (status, forward_type) = unsafe {
        let s = GetBestRoute(u32::from_ne_bytes(ip.octets()), 0, &mut row);
        (s, row.Anonymous1.dwForwardType)
    };
    status == 0
        && row.dwForwardIfIndex == interface
        && forward_type == MIB_IPROUTE_TYPE_DIRECT as u32
}

impl Target {
    pub async fn connect(&self, port: u16) -> Result<Idevice, Report> {
        if !local(self.ip, self.interface) {
            bail!(DeviceError::RouteDisconnected(
                "selected device route changed"
            ));
        }
        let socket = tokio::net::TcpStream::connect((self.ip, port)).await?;
        let _ = socket.set_nodelay(true);
        Ok(Idevice::new(Box::new(socket), LABEL))
    }
}

async fn kill_and_reap(child: &mut tokio::process::Child) {
    let _ = child.kill().await;
    let _ = timeout(Duration::from_millis(500), child.wait()).await;
}

// Bonjour's CLI streams indefinitely. Limit each snapshot and reap the child on cancellation.
async fn snapshot(args: &[&str]) -> Option<String> {
    use std::process::Stdio;
    let tool =
        std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/dns-sd.exe");
    let mut child = Command::new(tool)
        .args(args)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let Some(stdout) = child.stdout.take() else {
        kill_and_reap(&mut child).await;
        return None;
    };
    let mut data = Vec::new();
    let mut pipe = stdout.take(65536);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let ready =
            data.windows(5).any(|w| w == b" Add ") || data.windows(10).any(|w| w == b"(interface");
        let until = if ready {
            deadline.min(tokio::time::Instant::now() + Duration::from_millis(180))
        } else {
            deadline
        };
        match tokio::time::timeout_at(until, pipe.read_buf(&mut data)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(_)) => {
                kill_and_reap(&mut child).await;
                return None;
            }
            _ => {}
        }
    }
    kill_and_reap(&mut child).await;
    if data.len() == 65536 {
        return None;
    }
    Some(String::from_utf8_lossy(&data).into_owned())
}

fn rows(text: &str) -> impl Iterator<Item = (u32, &str)> {
    let mut active: Vec<(u32, &str)> = Vec::new();
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let Some(action) = cols.nth(1) else {
            continue;
        };
        if action != "Add" && action != "Rmv" {
            continue;
        }
        let Some(iface) = cols.nth(1).and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        let Some(value) = cols.nth(1).and_then(|v| {
            if v.starts_with("_apple-") {
                cols.next()
            } else {
                Some(v)
            }
        }) else {
            continue;
        };
        if action == "Rmv" {
            active.retain(|&(i, v)| !(i == iface && v == value));
        } else if !active.iter().any(|&(i, v)| i == iface && v == value) {
            active.push((iface, value));
        }
    }
    active.into_iter()
}

fn host_name(text: &str, interface: u32) -> Option<&str> {
    let line = text
        .lines()
        .find(|l| l.trim_end().ends_with(&format!("(interface {interface})")))?;
    let host = line.split_once("can be reached at ")?.1.split_once(':')?.0;
    (host.ends_with(".local.")
        && host.len() < 255
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')))
    .then_some(host)
}

const MAX_PAIR_FILE_BYTES: u64 = 1_048_576;

async fn load_candidate_pair(path: &Path, id: &str) -> Option<PairingFile> {
    if !valid_udid(id)
        || id.eq_ignore_ascii_case("SystemConfiguration")
        || crate::usbmux::store::LockdownStore::validate_record_id(id).is_err()
    {
        return None;
    }
    let meta = fs::symlink_metadata(path).await.ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PAIR_FILE_BYTES {
        return None;
    }
    let file = fs::File::open(path).await.ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PAIR_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PAIR_FILE_BYTES {
        return None;
    }
    let pair = PairingFile::from_bytes(&bytes).ok()?;
    if pair.udid.as_deref().is_some_and(|s| s != id) || pair.wifi_mac_address.len() != 17 {
        return None;
    }
    Some(pair)
}

#[allow(dead_code)]
pub async fn discover() -> Option<Target> {
    discover_target(None).await
}

fn lockdown_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Some(override_dir) = std::env::var_os("SIGNFLOW_LOCKDOWN_DIR")
        && !override_dir.is_empty()
    {
        dirs.push(std::path::PathBuf::from(override_dir));
        return dirs;
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(
            std::path::PathBuf::from(local)
                .join("IPA Desk")
                .join("Lockdown"),
        );
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        dirs.push(std::path::PathBuf::from(pd).join("Apple").join("Lockdown"));
    }
    dirs
}

fn select_udid_candidate<'a, I>(
    udid: &str,
    pairs: I,
    by_mac: &HashMap<String, Vec<(u32, &'a str)>>,
) -> Option<(String, PairingFile, u32, &'a str)>
where
    I: IntoIterator<Item = PairingFile>,
{
    for pair in pairs {
        if let Some(matches) = by_mac.get(&pair.wifi_mac_address.to_ascii_lowercase()) {
            if matches.len() != 1 {
                return None;
            }
            let (interface, name) = matches[0];
            return Some((udid.to_owned(), pair, interface, name));
        }
    }
    None
}

pub async fn discover_target(target_udid: Option<&str>) -> Option<Target> {
    if let Some(udid) = target_udid
        && (!valid_udid(udid)
            || udid.eq_ignore_ascii_case("SystemConfiguration")
            || crate::usbmux::store::LockdownStore::validate_record_id(udid).is_err())
    {
        return None;
    }

    let browse = snapshot(&["-B", SERVICE, "local."]).await?;
    let mut by_mac: HashMap<String, Vec<(u32, &str)>> = HashMap::new();
    for (iface, name) in rows(&browse) {
        if let Some((mac, _)) = name.split_once('@') {
            by_mac
                .entry(mac.to_ascii_lowercase())
                .or_default()
                .push((iface, name));
        }
    }
    if by_mac.is_empty() {
        return None;
    }

    let search_dirs = lockdown_dirs();
    if search_dirs.is_empty() {
        return None;
    }
    let mut candidates = Vec::new();
    let mut seen_udids = std::collections::HashSet::new();

    if let Some(udid) = target_udid {
        let mut pairs = Vec::new();
        for lockdown_dir in &search_dirs {
            let path = lockdown_dir.join(format!("{udid}.plist"));
            if let Some(pair) = load_candidate_pair(&path, udid).await {
                pairs.push(pair);
            }
        }
        if let Some(chosen) = select_udid_candidate(udid, pairs, &by_mac) {
            candidates.push(chosen);
        }
    } else {
        for lockdown_dir in &search_dirs {
            let Ok(mut files) = fs::read_dir(lockdown_dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = files.next_entry().await {
                let path = entry.path();
                if path.extension().and_then(|v| v.to_str()) != Some("plist") {
                    continue;
                }
                let Some(id) = path.file_stem().and_then(|v| v.to_str()) else {
                    continue;
                };
                if seen_udids.contains(id) {
                    continue;
                }
                let Some(pair) = load_candidate_pair(&path, id).await else {
                    continue;
                };
                seen_udids.insert(id.to_owned());
                if let Some(matches) = by_mac.get(&pair.wifi_mac_address.to_ascii_lowercase()) {
                    if matches.len() != 1 || !candidates.is_empty() {
                        return None;
                    }
                    let (interface, name) = matches[0];
                    candidates.push((id.to_owned(), pair, interface, name));
                }
            }
        }
    }

    let (id, pair, interface, name) = candidates.pop()?;
    let resolved = snapshot(&["-L", name, SERVICE, "local."]).await?;
    let host = host_name(&resolved, interface)?;
    let addresses = snapshot(&["-G", "v4", host]).await?;
    let mut ips = rows(&addresses)
        .filter(|(i, _)| *i == interface)
        .filter_map(|(_, s)| s.parse::<Ipv4Addr>().ok())
        .filter(|ip| local(*ip, interface));
    let ip = ips.next()?;
    if ips.next().is_some() {
        return None;
    }
    Some(Target {
        id,
        pair,
        ip,
        interface,
    })
}

#[test]
fn discovery_checks_scope_and_local_names() {
    let text = "10:00 Add 2 3 local. _apple-mobdev2._tcp. device\n10:01 Rmv 2 4 local. other";
    assert_eq!(rows(text).collect::<Vec<_>>(), vec![(3, "device")]);
    let line = "service can be reached at phone.local.:32498 (interface 3)";
    assert_eq!(host_name(line, 3), Some("phone.local."));
    assert_eq!(host_name(line, 4), None);
    assert_eq!(host_name(&line.replace(".local.", ".com."), 3), None);
    assert!(!local(Ipv4Addr::LOCALHOST, 3));
}

#[test]
fn c5_p12_bonjour_falls_back_to_second_lockdown_dir_on_stale_mac() {
    let cert = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = cert.signing_key.serialize_pem().into_bytes();

    let stale = PairingFile {
        device_certificate: der.clone(),
        host_certificate: der.clone(),
        host_private_key: key.clone(),
        root_certificate: der.clone(),
        root_private_key: key.clone(),
        host_id: "H1".into(),
        system_buid: "B1".into(),
        escrow_bag: None,
        wifi_mac_address: "00:00:00:00:00:00".into(),
        udid: Some("PH-P12".into()),
    };
    let live = PairingFile {
        wifi_mac_address: "aa:bb:cc:dd:ee:12".into(),
        ..stale.clone()
    };

    let mut by_mac = HashMap::new();
    by_mac.insert("aa:bb:cc:dd:ee:12".to_owned(), vec![(7u32, "aa:bb:cc:dd:ee:12@_apple-mobdev2._tcp")]);
    let picked = select_udid_candidate("PH-P12", [stale, live], &by_mac);
    assert!(
        picked.is_some(),
        "discover_target(Some(udid)) must fall through to second lockdown directory when first has stale MAC"
    );
}

#[tokio::test]
#[ignore = "requires an unlocked, previously paired iPhone on the local network"]
async fn live_bonjour_identity() {
    let _ = apple_crypto().install_default();
    let t = discover().await.expect("no trusted Bonjour candidate");
    let raw = timeout(IO_DEADLINE, t.connect(LockdownClient::LOCKDOWND_PORT))
        .await
        .unwrap()
        .unwrap();
    let mut client = begin_pinned_session(raw, &t.pair).await.unwrap();
    assert!(lock_value(&mut client, "UniqueDeviceID").await.unwrap() == t.id);
    assert!(
        lock_value(&mut client, "ProductType")
            .await
            .unwrap()
            .starts_with("iPhone")
    );
}
