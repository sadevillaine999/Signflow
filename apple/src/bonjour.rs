use super::*;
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
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};
    if !ip.is_private() || interface == 0 {
        return false;
    }
    let mut row = MIB_IPFORWARDROW::default();
    // The OS writes one row to the supplied buffer. Never use a gateway or another NIC.
    let status = unsafe { GetBestRoute(u32::from_ne_bytes(ip.octets()), 0, &mut row) };
    status == 0 && row.dwForwardIfIndex == interface && row.dwForwardNextHop == 0
}

impl Target {
    pub async fn connect(&self, port: u16) -> Result<Idevice, Report> {
        if !local(self.ip, self.interface) {
            bail!("selected device route changed");
        }
        let socket = tokio::net::TcpStream::connect((self.ip, port)).await?;
        Ok(Idevice::new(Box::new(socket), LABEL))
    }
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
    let mut data = Vec::new();
    let mut pipe = child.stdout.take()?.take(65536);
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
            Ok(Err(_)) => return None,
            _ => {}
        }
    }
    let _ = child.kill().await;
    if data.len() == 65536 {
        return None;
    }
    Some(String::from_utf8_lossy(&data).into_owned())
}

fn rows(text: &str) -> impl Iterator<Item = (u32, &str)> {
    text.lines().filter_map(|line| {
        let mut cols = line.split_whitespace();
        if cols.nth(1)? != "Add" {
            return None;
        }
        Some((
            cols.nth(1)?.parse().ok()?,
            cols.nth(1).and_then(|v| {
                if v.starts_with("_apple-") {
                    cols.next()
                } else {
                    Some(v)
                }
            })?,
        ))
    })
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

pub async fn discover() -> Option<Target> {
    let browse = snapshot(&["-B", SERVICE, "local."]).await?;
    let mut candidates = Vec::new();
    let mut files =
        fs::read_dir(Path::new(&std::env::var_os("ProgramData")?).join("Apple/Lockdown"))
            .await
            .ok()?;
    while let Some(entry) = files.next_entry().await.ok()? {
        let path = entry.path();
        if path.extension().and_then(|v| v.to_str()) != Some("plist") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|v| v.to_str()) else {
            continue;
        };
        if !valid_udid(id) || id == "SystemConfiguration" {
            continue;
        }
        let Ok(bytes) = fs::read(&path).await else {
            continue;
        };
        let Ok(pair) = PairingFile::from_bytes(&bytes) else {
            continue;
        };
        if pair.udid.as_deref().is_some_and(|s| s != id) || pair.wifi_mac_address.len() != 17 {
            continue;
        }
        let mut matches = rows(&browse).filter(|(_, name)| {
            name.split_once('@')
                .is_some_and(|(mac, _)| mac.eq_ignore_ascii_case(&pair.wifi_mac_address))
        });
        if let Some((interface, name)) = matches.next() {
            if matches.next().is_some() || !candidates.is_empty() {
                return None;
            }
            candidates.push((id.to_owned(), pair, interface, name));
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
