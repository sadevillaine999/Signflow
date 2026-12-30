use crate::usbmux::device::{UsbMuxDevice, bridge_tcp_stream};
use crate::usbmux::store::LockdownStore;
use idevice::usbmuxd::{
    RawPacket, UsbmuxdConnection,
    server::{UsbmuxdServerRequest, UsbmuxdServerResponse},
};
use plist::{Dictionary, Value as Plist};
use rootcause::prelude::*;
use std::collections::{HashMap, HashSet};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, broadcast};

const MAX_USBMUX_FRAME: usize = 1_048_576;

#[derive(Clone, Debug)]
pub enum MuxEvent {
    Attached(Dictionary),
    Detached(u32),
}

pub struct MuxRegistry {
    devices: RwLock<HashMap<u32, Arc<UsbMuxDevice>>>,
    next_id: AtomicU32,
    events: broadcast::Sender<MuxEvent>,
    pub store: Arc<LockdownStore>,
}

impl MuxRegistry {
    pub fn new(store: Arc<LockdownStore>) -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            devices: RwLock::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            events,
            store,
        }
    }

    pub fn next_id(&self) -> u32 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    pub async fn attach_device(&self, device: Arc<UsbMuxDevice>) {
        let id = device.device_id();
        let attached = device.attached_plist();
        self.devices.write().await.insert(id, device);
        let _ = self.events.send(MuxEvent::Attached(attached));
    }

    pub async fn detach_device(&self, device_id: u32) {
        let removed = self.devices.write().await.remove(&device_id);
        if let Some(dev) = removed {
            let _ = self.events.send(MuxEvent::Detached(device_id));
            tokio::spawn(async move {
                dev.shutdown().await;
            });
        }
    }

    pub async fn list_attached(&self) -> Vec<(u32, Dictionary)> {
        let mut rows: Vec<(u32, Dictionary)> = self
            .devices
            .read()
            .await
            .iter()
            .map(|(id, dev)| (*id, dev.attached_plist()))
            .collect();
        rows.sort_by_key(|(id, _)| *id);
        rows
    }

    pub async fn get_device(&self, device_id: u64) -> Option<Arc<UsbMuxDevice>> {
        let key = u32::try_from(device_id).ok()?;
        self.devices.read().await.get(&key).cloned()
    }

    pub async fn udid_for_device(&self, device_id: u64) -> Option<String> {
        self.get_device(device_id).await.map(|d| d.udid().to_owned())
    }

    pub async fn shutdown_all(&self) {
        let all: Vec<Arc<UsbMuxDevice>> = {
            let mut guard = self.devices.write().await;
            guard.drain().map(|(_, d)| d).collect()
        };
        for dev in all {
            dev.shutdown().await;
        }
    }
}

async fn read_mux_packet(stream: &mut TcpStream) -> Result<Option<RawPacket>, Report> {
    let mut hdr = [0u8; 16];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    }
    let size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if !(16..=MAX_USBMUX_FRAME).contains(&size) {
        bail!("invalid usbmuxd packet size {size}");
    }
    let mut full = Vec::with_capacity(size);
    full.extend_from_slice(&hdr);
    full.resize(size, 0);
    stream.read_exact(&mut full[16..]).await?;
    let packet = RawPacket::try_from(full.as_slice())
        .map_err(|e| report!("invalid usbmuxd packet payload: {e:?}"))?;
    Ok(Some(packet))
}

async fn write_response(
    stream: &mut TcpStream,
    response: UsbmuxdServerResponse,
    tag: u32,
) -> Result<(), Report> {
    let is_result = matches!(response, UsbmuxdServerResponse::Result(_));
    let mut packet = response.into_packet(tag);
    if is_result {
        packet.message = UsbmuxdConnection::RESULT_MESSAGE_TYPE;
    }
    let raw: Vec<u8> = packet.into();
    stream.write_all(&raw).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_listen(
    stream: &mut TcpStream,
    registry: Arc<MuxRegistry>,
    tag: u32,
) -> Result<(), Report> {
    let mut rx = registry.events.subscribe();
    write_response(stream, UsbmuxdServerResponse::Result(0), tag).await?;

    let mut sent_ids = HashSet::new();
    for (id, payload) in registry.list_attached().await {
        sent_ids.insert(id);
        write_response(stream, UsbmuxdServerResponse::Attached(payload), tag).await?;
    }

    let mut disconnect_probe = [0u8; 1];
    loop {
        let recv_res = tokio::select! {
            res = rx.recv() => res,
            read_res = stream.read(&mut disconnect_probe) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => break,
                }
            }
        };
        match recv_res {
            Ok(MuxEvent::Attached(payload)) => {
                let dev_id = payload
                    .get("DeviceID")
                    .and_then(Plist::as_unsigned_integer)
                    .and_then(|v| u32::try_from(v).ok());
                if let Some(id) = dev_id
                    && !sent_ids.insert(id)
                {
                    continue;
                }
                write_response(stream, UsbmuxdServerResponse::Attached(payload), tag).await?;
            }
            Ok(MuxEvent::Detached(id)) => {
                sent_ids.remove(&id);
                write_response(stream, UsbmuxdServerResponse::Detached(u64::from(id)), tag)
                    .await?;
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                let current = registry.list_attached().await;
                let live_ids: HashSet<u32> = current.iter().map(|(id, _)| *id).collect();
                let gone_ids: Vec<u32> = sent_ids
                    .iter()
                    .copied()
                    .filter(|id| !live_ids.contains(id))
                    .collect();
                for id in gone_ids {
                    sent_ids.remove(&id);
                    write_response(stream, UsbmuxdServerResponse::Detached(u64::from(id)), tag)
                        .await?;
                }
                for (id, payload) in current {
                    if sent_ids.insert(id) {
                        write_response(stream, UsbmuxdServerResponse::Attached(payload), tag)
                            .await?;
                    }
                }
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
    Ok(())
}

pub async fn handle_client(mut stream: TcpStream, registry: Arc<MuxRegistry>) {
    let _ = stream.set_nodelay(true);
    while let Ok(Some(packet)) = read_mux_packet(&mut stream).await {
        let tag = packet.tag;

        // `idevice 0.1.68` returns `UnknownMessageType` for `DeletePairRecord`; handle directly first.
        if packet.plist.get("MessageType").and_then(Plist::as_string) == Some("DeletePairRecord") {
            let code = match packet.plist.get("PairRecordID").and_then(Plist::as_string) {
                Some(id) => {
                    let store = Arc::clone(&registry.store);
                    let id_owned = id.to_owned();
                    match tokio::task::spawn_blocking(move || store.delete_pair_record(&id_owned)).await {
                        Ok(Ok(true)) => 0,
                        Ok(Ok(false)) => 2,
                        Ok(Err(_)) | Err(_) => 1,
                    }
                }
                None => 1,
            };
            if write_response(&mut stream, UsbmuxdServerResponse::Result(code), tag)
                .await
                .is_err()
            {
                break;
            }
            continue;
        }

        let req = match UsbmuxdServerRequest::decode(&packet) {
            Ok(req) => req,
            Err(_) => {
                let _ = write_response(&mut stream, UsbmuxdServerResponse::Result(1), tag).await;
                continue;
            }
        };

        match req {
            UsbmuxdServerRequest::ListDevices => {
                let rows = registry
                    .list_attached()
                    .await
                    .into_iter()
                    .map(|(_, dict)| Plist::Dictionary(dict))
                    .collect();
                if write_response(&mut stream, UsbmuxdServerResponse::DeviceList(rows), tag)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            UsbmuxdServerRequest::Listen => {
                let _ = handle_listen(&mut stream, Arc::clone(&registry), tag).await;
                break;
            }
            UsbmuxdServerRequest::ReadBuid => {
                let store = Arc::clone(&registry.store);
                let resp = match tokio::task::spawn_blocking(move || store.read_buid()).await {
                    Ok(Ok(buid)) => UsbmuxdServerResponse::Buid(buid),
                    Ok(Err(_)) | Err(_) => UsbmuxdServerResponse::Result(1),
                };
                if write_response(&mut stream, resp, tag).await.is_err() {
                    break;
                }
            }
            UsbmuxdServerRequest::ReadPairRecord { pair_record_id } => {
                let store = Arc::clone(&registry.store);
                let id_owned = pair_record_id.clone();
                let resp = match tokio::task::spawn_blocking(move || store.read_pair_record(&id_owned)).await {
                    Ok(Ok(Some(bytes))) => UsbmuxdServerResponse::PairRecord(bytes),
                    Ok(Ok(None)) => UsbmuxdServerResponse::Result(2),
                    Ok(Err(_)) | Err(_) => UsbmuxdServerResponse::Result(1),
                };
                if write_response(&mut stream, resp, tag).await.is_err() {
                    break;
                }
            }
            UsbmuxdServerRequest::SavePairRecord {
                pair_record_id,
                device_id,
                pair_record_data,
            } => {
                let resolved_id = match pair_record_id {
                    Some(id) if !id.is_empty() => Some(id),
                    _ => match device_id {
                        Some(did) => registry.udid_for_device(did).await,
                        None => None,
                    },
                };
                let code = match resolved_id {
                    Some(id) => {
                        let store = Arc::clone(&registry.store);
                        let data = pair_record_data;
                        match tokio::task::spawn_blocking(move || store.save_pair_record(&id, &data)).await {
                            Ok(Ok(())) => 0,
                            Ok(Err(_)) | Err(_) => 1,
                        }
                    }
                    None => 1,
                };
                if write_response(&mut stream, UsbmuxdServerResponse::Result(code), tag)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            UsbmuxdServerRequest::Connect { device_id, port } => {
                let Some(dev) = registry.get_device(device_id).await else {
                    let _ =
                        write_response(&mut stream, UsbmuxdServerResponse::Result(2), tag).await;
                    continue;
                };
                match dev.connect(port).await {
                    Ok(conn) => {
                        if write_response(&mut stream, UsbmuxdServerResponse::Result(0), tag)
                            .await
                            .is_err()
                        {
                            conn.close_clean().await;
                            break;
                        }
                        let _ = bridge_tcp_stream(stream, conn).await;
                        break;
                    }
                    Err(_) => {
                        if write_response(&mut stream, UsbmuxdServerResponse::Result(3), tag)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usbmux::device::{UsbDeviceMeta, UsbPipeTransport};
    use crate::usbmux::proto::{
        CONN_RX_WINDOW, MuxDecoder, MuxPacket, TH_ACK, TH_FIN, TH_RST, TH_SYN, TcpHeader,
    };
    use idevice::usbmuxd::{Connection, RawPacket, UsbmuxdAddr, UsbmuxdConnection};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn h4_virtual_usb_mux_and_server_e2e_supports_idevice_pair_listen_and_1mib_stream() {
        let tmp = tempdir().unwrap();
        let store = Arc::new(LockdownStore::new(tmp.path().join("lockdown"), None));
        let registry = Arc::new(MuxRegistry::new(store));

        // Channel pair simulating USB bulk OUT (host -> device) and bulk IN (device -> host).
        let (to_dev_tx, mut to_dev_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let (from_dev_tx, from_dev_rx) =
            tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(128);
        let seen_rst = Arc::new(AtomicBool::new(false));
        let seen_rst_clone = Arc::clone(&seen_rst);

        let device_sim = tokio::spawn(async move {
            let mut decoder = MuxDecoder::default();
            let mut dev_tx_seq: u16 = 0;
            struct SimConn {
                host_ack: u32,
                dev_seq: u32,
            }
            let mut conns: HashMap<(u16, u16), SimConn> = HashMap::new();

            while let Some(raw) = to_dev_rx.recv().await {
                let Ok(pkts) = decoder.push(&raw) else { break };
                for pkt in pkts {
                    match pkt {
                        MuxPacket::Version { major, minor, .. } => {
                            let reply = MuxPacket::Version {
                                major,
                                minor,
                                padding: 0,
                            };
                            let _ = from_dev_tx.send(Ok(reply.encode())).await;
                        }
                        MuxPacket::Setup { .. } => {}
                        MuxPacket::Tcp {
                            tx_seq,
                            header,
                            payload,
                            ..
                        } => {
                            let dev_rx_seq = tx_seq.wrapping_add(1);
                            let key = (header.sport, header.dport);
                            if (header.flags & TH_RST) != 0 || (header.flags & TH_FIN) != 0 {
                                seen_rst_clone.store(true, Ordering::SeqCst);
                                conns.remove(&key);
                                continue;
                            }
                            if (header.flags & TH_SYN) != 0 && !conns.contains_key(&key) {
                                let dev_iss = 5_000u32;
                                let next_ack = header.seq.wrapping_add(1);
                                conns.insert(
                                    key,
                                    SimConn {
                                        host_ack: next_ack,
                                        dev_seq: dev_iss.wrapping_add(1),
                                    },
                                );
                                dev_tx_seq = dev_tx_seq.wrapping_add(1);
                                let syn_ack = MuxPacket::Tcp {
                                    tx_seq: dev_tx_seq,
                                    rx_seq: dev_rx_seq,
                                    header: TcpHeader {
                                        sport: header.dport,
                                        dport: header.sport,
                                        seq: dev_iss,
                                        ack: next_ack,
                                        data_offset: 0x50,
                                        flags: TH_SYN | TH_ACK,
                                        window: (CONN_RX_WINDOW >> 8) as u16,
                                        checksum: 0,
                                        urgent_ptr: 0,
                                    },
                                    payload: Vec::new(),
                                };
                                let _ = from_dev_tx.send(Ok(syn_ack.encode())).await;
                                continue;
                            }
                            if !payload.is_empty()
                                && let Some(st) = conns.get_mut(&key)
                            {
                                st.host_ack = header.seq.wrapping_add(payload.len() as u32);
                                for chunk in payload.chunks(32 * 1024) {
                                    dev_tx_seq = dev_tx_seq.wrapping_add(1);
                                    let echo = MuxPacket::Tcp {
                                        tx_seq: dev_tx_seq,
                                        rx_seq: dev_rx_seq,
                                        header: TcpHeader {
                                            sport: header.dport,
                                            dport: header.sport,
                                            seq: st.dev_seq,
                                            ack: st.host_ack,
                                            data_offset: 0x50,
                                            flags: TH_ACK,
                                            window: (CONN_RX_WINDOW >> 8) as u16,
                                            checksum: 0,
                                            urgent_ptr: 0,
                                        },
                                        payload: chunk.to_vec(),
                                    };
                                    st.dev_seq = st.dev_seq.wrapping_add(chunk.len() as u32);
                                    let _ = from_dev_tx.send(Ok(echo.encode())).await;
                                }
                            }
                        }
                        MuxPacket::Control { .. } => {}
                    }
                }
            }
        });

        let dev_id = registry.next_id();
        let dev = timeout(
            Duration::from_secs(3),
            UsbMuxDevice::start(
                dev_id,
                UsbDeviceMeta {
                    udid: "00008030-0018091636D8802E".into(),
                    product_id: 0x12A8,
                    location_id: 1,
                    connection_speed: 480_000_000,
                },
                UsbPipeTransport {
                    rx: from_dev_rx,
                    tx: to_dev_tx,
                    cancel: Arc::new(|| {}),
                },
            ),
        )
        .await
        .unwrap()
        .expect("UsbMuxDevice::start must complete USB mux v2 handshake");

        registry.attach_device(Arc::clone(&dev)).await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = UsbmuxdAddr::TcpSocket(listener.local_addr().unwrap());
        let reg_srv = Arc::clone(&registry);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let r = Arc::clone(&reg_srv);
                tokio::spawn(handle_client(stream, r));
            }
        });

        // 1. ReadBUID + SavePairRecord + ReadPairRecord + DeletePairRecord + ListDevices
        let mut mux = UsbmuxdConnection::new(addr.to_socket().await.unwrap(), 1);
        let buid = mux.get_buid().await.unwrap();
        assert!(!buid.is_empty());

        let devs = mux.get_devices().await.unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].udid, "00008030-0018091636D8802E");
        assert_eq!(devs[0].device_id, dev_id);
        assert_eq!(devs[0].connection_type, Connection::Usb);

        let paired = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let host = rcgen::generate_simple_self_signed(vec!["test-host".into()]).unwrap();
        let dummy_pair = idevice::pairing_file::PairingFile {
            device_certificate: paired.cert.der().clone(),
            host_certificate: host.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            root_certificate: host.cert.der().clone(),
            root_private_key: host.signing_key.serialize_pem().into_bytes(),
            host_id: "HOST-H4".into(),
            system_buid: buid.clone(),
            escrow_bag: None,
            wifi_mac_address: "aa:bb:cc:dd:ee:01".into(),
            udid: Some("00008030-0018091636D8802E".into()),
        }
        .serialize()
        .unwrap();
        mux.save_pair_record("00008030-0018091636D8802E", dummy_pair)
            .await
            .unwrap();
        let loaded = mux
            .get_pair_record("00008030-0018091636D8802E")
            .await
            .unwrap();
        assert_eq!(loaded.udid.as_deref(), Some("00008030-0018091636D8802E"));
        mux.delete_pair_record("00008030-0018091636D8802E")
            .await
            .unwrap();
        assert!(
            mux.get_pair_record("00008030-0018091636D8802E")
                .await
                .is_err()
        );

        // 2. Listen stream receives initial attach (and later detach)
        let mut listen_sock = match addr {
            UsbmuxdAddr::TcpSocket(sa) => TcpStream::connect(sa).await.unwrap(),
            #[cfg(unix)]
            UsbmuxdAddr::UnixSocket(_) => unreachable!(),
        };
        let mut listen_req = plist::Dictionary::new();
        listen_req.insert("MessageType".into(), "Listen".into());
        listen_sock
            .write_all(&Vec::from(RawPacket::new(listen_req, 1, 8, 99)))
            .await
            .unwrap();
        async fn read_raw_mux(sock: &mut TcpStream) -> RawPacket {
            let mut hdr = [0u8; 16];
            sock.read_exact(&mut hdr).await.unwrap();
            let size = u32::from_le_bytes(hdr[..4].try_into().unwrap()) as usize;
            let mut full = Vec::with_capacity(size);
            full.extend_from_slice(&hdr);
            full.resize(size, 0);
            sock.read_exact(&mut full[16..]).await.unwrap();
            RawPacket::try_from(full.as_slice()).unwrap()
        }
        let listen_ack = timeout(Duration::from_secs(2), read_raw_mux(&mut listen_sock))
            .await
            .unwrap();
        assert_eq!(
            listen_ack
                .plist
                .get("Number")
                .and_then(plist::Value::as_unsigned_integer),
            Some(0)
        );
        let first_ev = timeout(Duration::from_secs(2), read_raw_mux(&mut listen_sock))
            .await
            .unwrap();
        assert_eq!(
            first_ev
                .plist
                .get("MessageType")
                .and_then(plist::Value::as_string),
            Some("Attached")
        );
        assert_eq!(
            first_ev
                .plist
                .get("DeviceID")
                .and_then(plist::Value::as_unsigned_integer),
            Some(u64::from(dev_id))
        );

        // 3. Connect + full 1 MiB sliding-window round-trip over virtual USB bulk pipes
        let connect_mux = UsbmuxdConnection::new(addr.to_socket().await.unwrap(), 3);
        let idev = connect_mux
            .connect_to_device(dev_id, 62078, "H4")
            .await
            .unwrap();
        let mut payload = vec![0u8; 1024 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31) ^ (i >> 8)) as u8;
        }
        let expected = payload.clone();
        let sock = idev.get_socket().unwrap();
        let (mut rd, mut wr) = tokio::io::split(sock);
        let writer = tokio::spawn(async move {
            wr.write_all(&payload).await.unwrap();
            wr.flush().await.unwrap();
            wr
        });
        let mut received = vec![0u8; expected.len()];
        timeout(Duration::from_secs(10), rd.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, expected, "1 MiB USB mux stream data mismatch");
        let wr = writer.await.unwrap();
        drop(rd);
        drop(wr);

        // Wait briefly for RST propagation to device.
        timeout(Duration::from_secs(2), async {
            while !seen_rst.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Closing client socket must propagate RST over USB mux");

        // 4. Detach event propagates to Listen subscribers
        registry.detach_device(dev_id).await;
        let detach_ev = timeout(Duration::from_secs(2), read_raw_mux(&mut listen_sock))
            .await
            .unwrap();
        assert_eq!(
            detach_ev
                .plist
                .get("MessageType")
                .and_then(plist::Value::as_string),
            Some("Detached")
        );
        assert_eq!(
            detach_ev
                .plist
                .get("DeviceID")
                .and_then(plist::Value::as_unsigned_integer),
            Some(u64::from(dev_id))
        );

        drop(listen_sock);
        registry.shutdown_all().await;
        srv.abort();
        device_sim.abort();
    }

    #[tokio::test]
    async fn j5_usbmux_listen_lagged_resyncs_attached_devices() {
        let tmp = tempdir().unwrap();
        let store = Arc::new(LockdownStore::new(tmp.path().join("lockdown"), None));
        let registry = Arc::new(MuxRegistry::new(store));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reg_srv = Arc::clone(&registry);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_client(stream, Arc::clone(&reg_srv)));
            }
        });

        let mut listen_sock = TcpStream::connect(addr).await.unwrap();
        let mut req = plist::Dictionary::new();
        req.insert("MessageType".into(), "Listen".into());
        listen_sock
            .write_all(&Vec::from(RawPacket::new(req, 1, 8, 1)))
            .await
            .unwrap();

        async fn read_raw(sock: &mut TcpStream) -> RawPacket {
            let mut hdr = [0u8; 16];
            sock.read_exact(&mut hdr).await.unwrap();
            let size = u32::from_le_bytes(hdr[..4].try_into().unwrap()) as usize;
            let mut full = Vec::with_capacity(size);
            full.extend_from_slice(&hdr);
            full.resize(size, 0);
            sock.read_exact(&mut full[16..]).await.unwrap();
            RawPacket::try_from(full.as_slice()).unwrap()
        }

        let ack = timeout(Duration::from_secs(2), read_raw(&mut listen_sock)).await.unwrap();
        assert_eq!(ack.plist.get("Number").and_then(plist::Value::as_unsigned_integer), Some(0));

        // Pre-create devices so the burst itself cannot yield long enough to miss lagging.
        async fn make_dummy_dev(registry: &MuxRegistry, udid: String, loc: u32) -> Arc<UsbMuxDevice> {
            let (to_dev_tx, mut to_dev_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
            let (from_dev_tx, from_dev_rx) =
                tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(8);
            tokio::spawn(async move {
                let _ = to_dev_rx.recv().await;
                let _ = from_dev_tx
                    .send(Ok(MuxPacket::Version { major: 2, minor: 0, padding: 0 }.encode()))
                    .await;
                while to_dev_rx.recv().await.is_some() {}
            });
            let id = registry.next_id();
            UsbMuxDevice::start(
                id,
                UsbDeviceMeta {
                    udid,
                    product_id: 0x12A8,
                    location_id: loc,
                    connection_speed: 480_000_000,
                },
                UsbPipeTransport {
                    rx: from_dev_rx,
                    tx: to_dev_tx,
                    cancel: Arc::new(|| {}),
                },
            )
            .await
            .unwrap()
        }

        let persistent_dev = make_dummy_dev(&registry, "PH-LAG-PERSIST".into(), 999).await;
        let final_id = persistent_dev.device_id();
        let mut burst_devs = Vec::with_capacity(45);
        for i in 0..45u32 {
            burst_devs.push(make_dummy_dev(&registry, format!("PH-LAG-{i:03}"), i + 1).await);
        }

        // Attach persistent device FIRST, then overflow broadcast(64) before listener drains,
        // evicting its initial Attached event from the ring buffer.
        registry.attach_device(persistent_dev).await;
        for dev in burst_devs {
            let id = dev.device_id();
            registry.attach_device(dev).await;
            registry.detach_device(id).await;
        }

        // Drain until final_id Attached is seen; if lagged was silently skipped without resync this times out!
        timeout(Duration::from_secs(3), async {
            loop {
                let pkt = read_raw(&mut listen_sock).await;
                if pkt.plist.get("MessageType").and_then(plist::Value::as_string) == Some("Attached")
                    && pkt.plist.get("DeviceID").and_then(plist::Value::as_unsigned_integer)
                        == Some(u64::from(final_id))
                {
                    break;
                }
            }
        })
        .await
        .expect("Listen broadcast lag must resync current attached device state");

        drop(listen_sock);
        registry.shutdown_all().await;
        srv.abort();
    }

    #[tokio::test]
    async fn c5_p11a_listen_socket_disconnect_exits_handler_promptly() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(LockdownStore::new(tmp.path().join("lockdown"), None));
        let registry = Arc::new(MuxRegistry::new(store));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reg_srv = Arc::clone(&registry);
        let srv_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client(stream, reg_srv).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut req = Dictionary::new();
        req.insert("MessageType".into(), "Listen".into());
        client
            .write_all(&Vec::from(RawPacket::new(req, 1, 8, 42)))
            .await
            .unwrap();
        let mut ack_hdr = [0u8; 16];
        timeout(Duration::from_secs(2), client.read_exact(&mut ack_hdr))
            .await
            .unwrap()
            .unwrap();
        let ack_len = u32::from_le_bytes(ack_hdr[..4].try_into().unwrap()) as usize;
        let mut rest = vec![0u8; ack_len - 16];
        client.read_exact(&mut rest).await.unwrap();

        // Client closes TCP connection while no MuxEvents occur.
        drop(client);
        let exited = timeout(Duration::from_millis(500), srv_task).await;
        registry.shutdown_all().await;
        assert!(
            exited.is_ok(),
            "handle_listen leaked idle disconnected client socket and task"
        );
    }
}
