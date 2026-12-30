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

fn ipv4_in_interface_subnet(ip: Ipv4Addr, iface_addr: Ipv4Addr, iface_mask: Ipv4Addr) -> bool {
    if !ip.is_private() || !iface_addr.is_private() {
        return false;
    }
    let mask = u32::from(iface_mask);
    if mask == 0 || mask == u32::MAX || !(!mask).wrapping_add(1).is_power_of_two() {
        return false;
    }
    let ip_u32 = u32::from(ip);
    let iface_u32 = u32::from(iface_addr);
    if (ip_u32 & mask) != (iface_u32 & mask) {
        return false;
    }
    if ip == iface_addr {
        return false;
    }
    // Reject network and directed broadcast addresses on this subnet.
    (ip_u32 & !mask) != 0 && (ip_u32 | mask) != u32::MAX
}

fn interface_local_ipv4(ip: Ipv4Addr, interface: u32) -> Option<Ipv4Addr> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpAddrTable, MIB_IPADDRROW_XP, MIB_IPADDRTABLE,
    };
    if !ip.is_private() || interface == 0 {
        return None;
    }
    let mut size: u32 = 4096;
    for _ in 0..3 {
        let words = (size as usize).div_ceil(4).max(1);
        let mut buf = vec![0u32; words];
        // SAFETY: `buf` is 4-byte aligned (matching `MIB_IPADDRTABLE`), and `size` equals its byte capacity.
        let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr().cast::<MIB_IPADDRTABLE>(), &mut size, 0) };
        if rc == ERROR_INSUFFICIENT_BUFFER {
            if size == 0 || size > 1_048_576 {
                return None;
            }
            continue;
        }
        if rc != NO_ERROR {
            return None;
        }
        let table_ptr = buf.as_ptr().cast::<MIB_IPADDRTABLE>();
        // SAFETY: `GetIpAddrTable` initialized `dwNumEntries` and contiguous `MIB_IPADDRROW_XP` elements within `size` bytes.
        let count = usize::try_from(unsafe { (*table_ptr).dwNumEntries }).ok()?;
        let row_size = std::mem::size_of::<MIB_IPADDRROW_XP>();
        let header_bytes = std::mem::size_of::<u32>();
        let total_bytes = (buf.len() * 4).min(size as usize);
        let max_rows = total_bytes.saturating_sub(header_bytes) / row_size;
        if count > max_rows {
            return None;
        }
        // SAFETY: Base pointer of `MIB_IPADDRTABLE::table` is 4-byte aligned and bounds-checked against `max_rows`.
        let rows_slice = unsafe {
            let first = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_IPADDRROW_XP>();
            std::slice::from_raw_parts(first, count)
        };
        for row in rows_slice {
            if row.dwIndex != interface {
                continue;
            }
            let iface_addr = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
            let iface_mask = Ipv4Addr::from(row.dwMask.to_ne_bytes());
            if ipv4_in_interface_subnet(ip, iface_addr, iface_mask) {
                return Some(iface_addr);
            }
        }
        return None;
    }
    None
}

fn local(ip: Ipv4Addr, interface: u32) -> bool {
    interface_local_ipv4(ip, interface).is_some()
}

impl Target {
    pub async fn connect(&self, port: u16) -> Result<Idevice, Report> {
        let Some(local_ip) = interface_local_ipv4(self.ip, self.interface) else {
            bail!(DeviceError::RouteDisconnected(
                "selected device route changed"
            ));
        };
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(SocketAddr::from((local_ip, 0)))?;
        let stream = socket.connect(SocketAddr::from((self.ip, port))).await?;
        let _ = stream.set_nodelay(true);
        Ok(Idevice::new(Box::new(stream), LABEL))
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

#[cfg(test)]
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
            let mut sorted = matches.clone();
            sorted.sort_by_key(|(iface, _)| *iface);
            if let Some(&(interface, name)) = sorted.first() {
                return Some((udid.to_owned(), pair, interface, name));
            }
        }
    }
    None
}

fn collect_udid_endpoints<'a, I>(
    udid: &str,
    pairs: I,
    by_mac: &HashMap<String, Vec<(u32, &'a str)>>,
) -> Vec<(String, PairingFile, u32, &'a str)>
where
    I: IntoIterator<Item = PairingFile>,
{
    let mut out = Vec::new();
    for pair in pairs {
        if let Some(matches) = by_mac.get(&pair.wifi_mac_address.to_ascii_lowercase()) {
            let mut sorted = matches.clone();
            sorted.sort_by_key(|(iface, _)| *iface);
            for (interface, name) in sorted {
                out.push((udid.to_owned(), pair.clone(), interface, name));
            }
            break;
        }
    }
    out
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
    let mut endpoints: Vec<(String, PairingFile, u32, &str)> = Vec::new();
    let mut seen_udids = std::collections::HashSet::new();

    if let Some(udid) = target_udid {
        let mut pairs = Vec::new();
        for lockdown_dir in &search_dirs {
            let path = lockdown_dir.join(format!("{udid}.plist"));
            if let Some(pair) = load_candidate_pair(&path, udid).await {
                pairs.push(pair);
            }
        }
        endpoints = collect_udid_endpoints(udid, pairs, &by_mac);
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
                if !seen_udids.insert(id.to_owned()) {
                    continue;
                }
                let Some(pair) = load_candidate_pair(&path, id).await else {
                    continue;
                };
                if let Some(matches) = by_mac.get(&pair.wifi_mac_address.to_ascii_lowercase()) {
                    if !endpoints.is_empty() {
                        // More than one distinct paired iPhone is visible over Bonjour.
                        return None;
                    }
                    let mut sorted = matches.clone();
                    sorted.sort_by_key(|(iface, _)| *iface);
                    for (interface, name) in sorted {
                        endpoints.push((id.to_owned(), pair.clone(), interface, name));
                    }
                }
            }
        }
    }

    for (id, pair, interface, name) in endpoints {
        let Some(resolved) = snapshot(&["-L", name, SERVICE, "local."]).await else {
            continue;
        };
        let Some(host) = host_name(&resolved, interface) else {
            continue;
        };
        let Some(addresses) = snapshot(&["-G", "v4", host]).await else {
            continue;
        };
        let mut ips = rows(&addresses)
            .filter(|(i, _)| *i == interface)
            .filter_map(|(_, s)| s.parse::<Ipv4Addr>().ok())
            .filter(|ip| local(*ip, interface));
        let Some(ip) = ips.next() else {
            continue;
        };
        if ips.next().is_some() {
            return None;
        }
        return Some(Target {
            id,
            pair,
            ip,
            interface,
        });
    }
    None
}

#[test]
fn ipv4_in_interface_subnet_accepts_private_hosts_and_rejects_self_bcast_public() {
    let iface = Ipv4Addr::new(192, 168, 1, 53);
    let mask24 = Ipv4Addr::new(255, 255, 255, 0);
    assert!(ipv4_in_interface_subnet(
        Ipv4Addr::new(192, 168, 1, 99),
        iface,
        mask24
    ));
    assert!(!ipv4_in_interface_subnet(iface, iface, mask24));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::new(192, 168, 1, 0),
        iface,
        mask24
    ));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::new(192, 168, 1, 255),
        iface,
        mask24
    ));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::new(192, 168, 2, 10),
        iface,
        mask24
    ));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(127, 0, 0, 2),
        Ipv4Addr::new(255, 0, 0, 0)
    ));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(8, 8, 8, 1),
        mask24
    ));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::new(192, 168, 1, 99),
        iface,
        Ipv4Addr::new(255, 0, 255, 0)
    ));
    assert!(!ipv4_in_interface_subnet(
        Ipv4Addr::new(192, 168, 1, 99),
        iface,
        Ipv4Addr::new(255, 255, 255, 255)
    ));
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
