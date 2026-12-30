use crate::usbmux::proto::{
    CONN_RX_WINDOW, MAX_TCP_PAYLOAD, MuxDecoder, MuxPacket, TH_ACK, TH_FIN, TH_RST, TH_SYN,
    TcpHeader,
};
use plist::{Dictionary, Value as Plist};
use rootcause::prelude::*;
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

#[derive(Clone, Debug)]
pub struct UsbDeviceMeta {
    pub udid: String,
    pub product_id: u16,
    pub location_id: u32,
    pub connection_speed: u64,
}

pub struct UsbPipeTransport {
    pub rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub cancel: Arc<dyn Fn() + Send + Sync>,
}

enum OutgoingFrame {
    Tcp { header: TcpHeader, payload: Vec<u8> },
}

#[derive(Debug)]
struct TcpSegment {
    header: TcpHeader,
    payload: Vec<u8>,
}

const MAX_CONN_QUEUED_BYTES: usize = CONN_RX_WINDOW as usize * 4;
const MAX_CONN_QUEUED_SEGS: usize = 8192;
type AllocatedPort = (u16, mpsc::UnboundedReceiver<TcpSegment>, Arc<AtomicUsize>, Arc<AtomicUsize>);

struct ConnEntry {
    dport: u16,
    tx: mpsc::UnboundedSender<TcpSegment>,
    queued_bytes: Arc<AtomicUsize>,
    queued_segs: Arc<AtomicUsize>,
}

type ConnTable = Arc<Mutex<HashMap<u16, ConnEntry>>>;

pub struct UsbMuxDevice {
    device_id: u32,
    meta: UsbDeviceMeta,
    conns: ConnTable,
    next_sport: AtomicU16,
    writer_tx: mpsc::Sender<OutgoingFrame>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    cancel: Arc<dyn Fn() + Send + Sync>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
    closed: AtomicBool,
}

pub struct UsbMuxConn {
    device: Arc<UsbMuxDevice>,
    sport: u16,
    dport: u16,
    tx_seq: u32,
    tx_ack: u32,
    remote_acked: u32,
    remote_win: u32,
    seg_rx: mpsc::UnboundedReceiver<TcpSegment>,
    queued_bytes: Arc<AtomicUsize>,
    queued_segs: Arc<AtomicUsize>,
    shutdown_rx: watch::Receiver<bool>,
    finished: bool,
}

impl UsbMuxConn {
    fn unregister(&self) {
        if let Ok(mut table) = self.device.conns.lock() {
            table.remove(&self.sport);
        }
    }

    fn tcp_hdr(&self, flags: u8) -> TcpHeader {
        TcpHeader {
            sport: self.sport,
            dport: self.dport,
            seq: self.tx_seq,
            ack: self.tx_ack,
            data_offset: 0x50,
            flags,
            window: (CONN_RX_WINDOW >> 8) as u16,
            checksum: 0,
            urgent_ptr: 0,
        }
    }

    async fn send_segment(&self, flags: u8, payload: Vec<u8>) -> Result<(), Report> {
        self.device
            .writer_tx
            .send(OutgoingFrame::Tcp {
                header: self.tcp_hdr(flags),
                payload,
            })
            .await
            .map_err(|_| report!("usb mux writer stopped"))
    }

    fn send_rst_best_effort(&self) {
        let _ = self.device.writer_tx.try_send(OutgoingFrame::Tcp {
            header: self.tcp_hdr(TH_RST),
            payload: Vec::new(),
        });
    }

    pub async fn close_clean(mut self) {
        if !self.finished {
            self.finished = true;
            self.send_rst_best_effort();
            self.unregister();
        }
    }
}

impl Drop for UsbMuxConn {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            self.send_rst_best_effort();
            self.unregister();
        }
    }
}

struct CancelOnDrop(Option<Arc<dyn Fn() + Send + Sync>>);

impl CancelOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel();
        }
    }
}

impl UsbMuxDevice {
    pub async fn start(
        device_id: u32,
        meta: UsbDeviceMeta,
        mut transport: UsbPipeTransport,
    ) -> Result<Arc<Self>, Report> {
        let mut cancel_guard = CancelOnDrop(Some(Arc::clone(&transport.cancel)));
        let version_bytes = MuxPacket::Version {
            major: 2,
            minor: 0,
            padding: 0,
        }
        .encode();
        transport
            .tx
            .send(version_bytes)
            .await
            .map_err(|_| report!("failed to write USB mux version packet"))?;

        let mut decoder = MuxDecoder::default();
        let mut initial_trailing: Vec<MuxPacket> = Vec::new();
        let mut version_major = 0u32;

        timeout(Duration::from_secs(3), async {
            while let Some(chunk_res) = transport.rx.recv().await {
                let chunk = chunk_res?;
                let pkts = decoder.push(&chunk)?;
                let mut found = false;
                for pkt in pkts {
                    if !found {
                        if let MuxPacket::Version { major, .. } = pkt {
                            version_major = major;
                            found = true;
                        }
                    } else {
                        initial_trailing.push(pkt);
                    }
                }
                if found {
                    return Ok::<(), Report>(());
                }
            }
            bail!("USB device disconnected during mux handshake")
        })
        .await??;

        if version_major != 1 && version_major != 2 {
            bail!("unsupported USB mux version {version_major}");
        }

        if version_major >= 2 {
            let setup_bytes = MuxPacket::Setup {
                tx_seq: 0,
                rx_seq: 0xFFFF,
                payload: vec![0x07],
            }
            .encode();
            transport
                .tx
                .send(setup_bytes)
                .await
                .map_err(|_| report!("failed to write USB mux setup packet"))?;
        }

        let conns: ConnTable = Arc::new(Mutex::new(HashMap::new()));
        let mut init_rx_seq: u16 = 0xFFFF;
        for pkt in &initial_trailing {
            if let MuxPacket::Setup { tx_seq, .. }
            | MuxPacket::Control { tx_seq, .. }
            | MuxPacket::Tcp { tx_seq, .. } = pkt
            {
                init_rx_seq = *tx_seq;
            }
        }
        let recv_seq = Arc::new(AtomicU16::new(init_rx_seq));
        let (writer_tx, mut writer_rx) = mpsc::channel::<OutgoingFrame>(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let reader_conns = Arc::clone(&conns);
        let reader_recv_seq = Arc::clone(&recv_seq);
        let reader_writer_tx = writer_tx.clone();
        let reader_shutdown_tx = shutdown_tx.clone();
        let mut reader_shutdown_rx = shutdown_rx.clone();
        let reader_cancel = Arc::clone(&transport.cancel);

        let reader_task = tokio::spawn(async move {
            let mut rx = transport.rx;
            let dispatch = |pkt: MuxPacket| {
                match &pkt {
                    MuxPacket::Setup { tx_seq, .. }
                    | MuxPacket::Control { tx_seq, .. }
                    | MuxPacket::Tcp { tx_seq, .. } => {
                        reader_recv_seq.store(*tx_seq, Ordering::Release);
                    }
                    MuxPacket::Version { .. } => {}
                }
                if let MuxPacket::Tcp {
                    header, payload, ..
                } = pkt
                {
                    let host_sport = header.dport;
                    let host_dport = header.sport;
                    let mut remove = false;
                    if let Ok(table) = reader_conns.lock()
                        && let Some(entry) = table.get(&host_sport)
                        && entry.dport == host_dport
                    {
                        let next_segs = entry.queued_segs.load(Ordering::Relaxed).saturating_add(1);
                        let next_bytes = entry
                            .queued_bytes
                            .load(Ordering::Relaxed)
                            .saturating_add(payload.len());
                        if next_segs > MAX_CONN_QUEUED_SEGS || next_bytes > MAX_CONN_QUEUED_BYTES {
                            remove = true;
                        } else {
                            entry.queued_segs.fetch_add(1, Ordering::Relaxed);
                            entry.queued_bytes.fetch_add(payload.len(), Ordering::Relaxed);
                            if entry.tx.send(TcpSegment { header, payload }).is_err() {
                                remove = true;
                            }
                        }
                    } else if (header.flags & TH_RST) == 0 {
                        let _ = reader_writer_tx.try_send(OutgoingFrame::Tcp {
                            header: TcpHeader {
                                sport: host_sport,
                                dport: host_dport,
                                seq: 0,
                                ack: header.seq,
                                data_offset: 0x50,
                                flags: TH_RST,
                                window: 0,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            payload: Vec::new(),
                        });
                    }
                    if remove && let Ok(mut table) = reader_conns.lock() {
                        table.remove(&host_sport);
                    }
                }
            };

            for pkt in initial_trailing {
                dispatch(pkt);
            }

            loop {
                if *reader_shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = reader_shutdown_rx.changed() => {
                        if *reader_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_chunk = rx.recv() => {
                        match maybe_chunk {
                            Some(Ok(chunk)) => {
                                match decoder.push(&chunk) {
                                    Ok(pkts) => {
                                        for pkt in pkts {
                                            dispatch(pkt);
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            Some(Err(_)) | None => break,
                        }
                    }
                }
            }

            let _ = reader_shutdown_tx.send(true);
            (reader_cancel)();
            if let Ok(mut table) = reader_conns.lock() {
                table.clear();
            }
        });

        let usb_tx = transport.tx;
        let writer_recv_seq = Arc::clone(&recv_seq);
        let mut writer_shutdown_rx = shutdown_rx.clone();
        let writer_shutdown_tx = shutdown_tx.clone();
        let writer_cancel = Arc::clone(&transport.cancel);
        let writer_task = tokio::spawn(async move {
            let mut next_tx_seq: u16 = 1;
            loop {
                if *writer_shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = writer_shutdown_rx.changed() => {
                        if *writer_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_msg = writer_rx.recv() => {
                        let Some(msg) = maybe_msg else { break; };
                        let rx_seq = writer_recv_seq.load(Ordering::Acquire);
                        let encoded = match msg {
                            OutgoingFrame::Tcp { header, payload } => MuxPacket::Tcp {
                                tx_seq: next_tx_seq,
                                rx_seq,
                                header,
                                payload,
                            }
                            .encode(),
                        };
                        next_tx_seq = next_tx_seq.wrapping_add(1);
                        if usb_tx.send(encoded).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer_shutdown_tx.send(true);
            (writer_cancel)();
        });

        cancel_guard.disarm();
        Ok(Arc::new(Self {
            device_id,
            meta,
            conns,
            next_sport: AtomicU16::new(1),
            writer_tx,
            shutdown_tx,
            shutdown_rx,
            cancel: transport.cancel,
            reader_task: Mutex::new(Some(reader_task)),
            writer_task: Mutex::new(Some(writer_task)),
            closed: AtomicBool::new(false),
        }))
    }

    pub fn device_id(&self) -> u32 {
        self.device_id
    }

    pub fn udid(&self) -> &str {
        &self.meta.udid
    }

    pub fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !*self.shutdown_rx.borrow()
    }

    pub fn attached_plist(&self) -> Dictionary {
        let mut props = Dictionary::new();
        props.insert(
            "ConnectionSpeed".into(),
            Plist::Integer(self.meta.connection_speed.into()),
        );
        props.insert("ConnectionType".into(), Plist::String("USB".into()));
        props.insert(
            "DeviceID".into(),
            Plist::Integer(u64::from(self.device_id).into()),
        );
        props.insert(
            "LocationID".into(),
            Plist::Integer(u64::from(self.meta.location_id).into()),
        );
        props.insert(
            "ProductID".into(),
            Plist::Integer(u64::from(self.meta.product_id).into()),
        );
        props.insert(
            "SerialNumber".into(),
            Plist::String(self.meta.udid.clone()),
        );

        let mut root = Dictionary::new();
        root.insert(
            "DeviceID".into(),
            Plist::Integer(u64::from(self.device_id).into()),
        );
        root.insert("MessageType".into(), Plist::String("Attached".into()));
        root.insert("Properties".into(), Plist::Dictionary(props));
        root
    }

    fn allocate_port(&self, dport: u16) -> Result<AllocatedPort, Report> {
        let mut table = self
            .conns
            .lock()
            .map_err(|_| report!("connection table poisoned"))?;
        for _ in 0..65_535 {
            let mut sport = self.next_sport.fetch_add(1, Ordering::Relaxed);
            if sport == 0 {
                sport = self.next_sport.fetch_add(1, Ordering::Relaxed);
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = table.entry(sport) {
                let (tx, rx) = mpsc::unbounded_channel();
                let queued_bytes = Arc::new(AtomicUsize::new(0));
                let queued_segs = Arc::new(AtomicUsize::new(0));
                slot.insert(ConnEntry {
                    dport,
                    tx,
                    queued_bytes: Arc::clone(&queued_bytes),
                    queued_segs: Arc::clone(&queued_segs),
                });
                return Ok((sport, rx, queued_bytes, queued_segs));
            }
        }
        bail!("no available ephemeral USB mux ports")
    }

    pub async fn connect(self: &Arc<Self>, dport: u16) -> Result<UsbMuxConn, Report> {
        if !self.is_alive() {
            bail!("device disconnected");
        }
        let (sport, mut seg_rx, queued_bytes, queued_segs) = self.allocate_port(dport)?;
        let mut shutdown_rx = self.shutdown_rx.clone();

        let syn_hdr = TcpHeader {
            sport,
            dport,
            seq: 0,
            ack: 0,
            data_offset: 0x50,
            flags: TH_SYN,
            window: (CONN_RX_WINDOW >> 8) as u16,
            checksum: 0,
            urgent_ptr: 0,
        };
        if self
            .writer_tx
            .send(OutgoingFrame::Tcp {
                header: syn_hdr,
                payload: Vec::new(),
            })
            .await
            .is_err()
        {
            if let Ok(mut table) = self.conns.lock() {
                table.remove(&sport);
            }
            bail!("usb mux writer unavailable");
        }

        let syn_ack = timeout(Duration::from_secs(5), async {
            loop {
                if *shutdown_rx.borrow() {
                    bail!("device disconnected")
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            bail!("device disconnected")
                        }
                    }
                    maybe_seg = seg_rx.recv() => {
                        return maybe_seg.ok_or_else(|| report!("connection closed before SYN-ACK"));
                    }
                }
            }
        })
        .await;

        let seg = match syn_ack {
            Ok(Ok(seg)) => {
                queued_segs.fetch_sub(1, Ordering::Relaxed);
                queued_bytes.fetch_sub(seg.payload.len(), Ordering::Relaxed);
                seg
            }
            Ok(Err(err)) => {
                if let Ok(mut table) = self.conns.lock() {
                    table.remove(&sport);
                }
                return Err(err);
            }
            Err(_) => {
                if let Ok(mut table) = self.conns.lock() {
                    table.remove(&sport);
                }
                bail!("USB mux connect timed out");
            }
        };

        if (seg.header.flags & (TH_SYN | TH_ACK)) != (TH_SYN | TH_ACK)
            || (seg.header.flags & TH_RST) != 0
        {
            if let Ok(mut table) = self.conns.lock() {
                table.remove(&sport);
            }
            bail!("connection refused by iOS service on port {dport}");
        }

        let conn = UsbMuxConn {
            device: Arc::clone(self),
            sport,
            dport,
            tx_seq: seg.header.ack,
            tx_ack: seg.header.seq.wrapping_add(1),
            remote_acked: seg.header.ack,
            remote_win: seg.header.window_bytes(),
            seg_rx,
            queued_bytes,
            queued_segs,
            shutdown_rx,
            finished: false,
        };
        conn.send_segment(TH_ACK, Vec::new()).await?;
        Ok(conn)
    }

    fn shutdown_sync(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut table) = self.conns.lock() {
            for (sport, entry) in table.drain() {
                let _ = self.writer_tx.try_send(OutgoingFrame::Tcp {
                    header: TcpHeader {
                        sport,
                        dport: entry.dport,
                        seq: 0,
                        ack: 0,
                        data_offset: 0x50,
                        flags: TH_RST,
                        window: 0,
                        checksum: 0,
                        urgent_ptr: 0,
                    },
                    payload: Vec::new(),
                });
            }
        }
        let _ = self.shutdown_tx.send(true);
        (self.cancel)();
        if let Ok(mut slot) = self.reader_task.lock()
            && let Some(handle) = slot.take()
        {
            handle.abort();
        }
        if let Ok(mut slot) = self.writer_task.lock()
            && let Some(handle) = slot.take()
        {
            handle.abort();
        }
    }

    pub async fn shutdown(&self) {
        self.shutdown_sync();
    }
}

impl Drop for UsbMuxDevice {
    fn drop(&mut self) {
        self.shutdown_sync();
    }
}

pub async fn bridge_tcp_stream(stream: TcpStream, mut conn: UsbMuxConn) -> Result<(), Report> {
    let _ = stream.set_nodelay(true);
    let (mut client_rd, mut client_wr) = stream.into_split();
    let mut read_buf = vec![0u8; MAX_TCP_PAYLOAD];

    loop {
        if *conn.shutdown_rx.borrow() {
            conn.finished = true;
            conn.unregister();
            break;
        }

        let unacked = conn.tx_seq.wrapping_sub(conn.remote_acked);
        let avail = if conn.remote_win > unacked {
            ((conn.remote_win - unacked) as usize).min(MAX_TCP_PAYLOAD)
        } else {
            0
        };

        tokio::select! {
            _ = conn.shutdown_rx.changed() => {
                if *conn.shutdown_rx.borrow() {
                    conn.finished = true;
                    conn.unregister();
                    break;
                }
            }
            maybe_seg = conn.seg_rx.recv() => {
                let Some(seg) = maybe_seg else {
                    conn.finished = true;
                    conn.unregister();
                    break;
                };
                conn.queued_segs.fetch_sub(1, Ordering::Relaxed);
                conn.queued_bytes.fetch_sub(seg.payload.len(), Ordering::Relaxed);
                conn.remote_acked = seg.header.ack;
                conn.remote_win = seg.header.window_bytes();
                let is_closing = (seg.header.flags & (TH_RST | TH_FIN)) != 0;
                if !seg.payload.is_empty() {
                    conn.tx_ack = seg.header.seq.wrapping_add(seg.payload.len() as u32);
                    if client_wr.write_all(&seg.payload).await.is_err() {
                        break;
                    }
                    if is_closing {
                        conn.finished = true;
                        conn.unregister();
                        break;
                    }
                    if conn.send_segment(TH_ACK, Vec::new()).await.is_err() {
                        break;
                    }
                } else if is_closing {
                    conn.finished = true;
                    conn.unregister();
                    break;
                }
            }
            read_res = client_rd.read(&mut read_buf[..avail]), if avail > 0 => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if conn.send_segment(TH_ACK, read_buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                        conn.tx_seq = conn.tx_seq.wrapping_add(n as u32);
                    }
                }
            }
        }
    }

    let _ = client_wr.flush().await;
    let _ = client_wr.shutdown().await;
    conn.close_clean().await;
    Ok(())
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn j3_usbmux_device_handshake_failure_invokes_transport_cancel() {
        let (to_dev_tx, _to_dev_rx) = mpsc::channel::<Vec<u8>>(8);
        let (from_dev_tx, from_dev_rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(8);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_flag = Arc::clone(&cancelled);
        drop(from_dev_tx);

        let res = UsbMuxDevice::start(
            1,
            UsbDeviceMeta {
                udid: "PH-J3".into(),
                product_id: 0x12A8,
                location_id: 1,
                connection_speed: 480_000_000,
            },
            UsbPipeTransport {
                rx: from_dev_rx,
                tx: to_dev_tx,
                cancel: Arc::new(move || cancelled_flag.store(true, Ordering::SeqCst)),
            },
        )
        .await;
        assert!(res.is_err());
        assert!(
            cancelled.load(Ordering::SeqCst),
            "UsbMuxDevice::start error must invoke transport.cancel()"
        );
    }

    #[tokio::test]
    async fn j4_usbmux_device_corrupt_rx_frame_closes_device_instead_of_swallowing() {
        let (to_dev_tx, mut to_dev_rx) = mpsc::channel::<Vec<u8>>(16);
        let (from_dev_tx, from_dev_rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(16);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_flag = Arc::clone(&cancelled);

        tokio::spawn(async move {
            let _ = to_dev_rx.recv().await;
            let _ = from_dev_tx
                .send(Ok(MuxPacket::Version {
                    major: 2,
                    minor: 0,
                    padding: 0,
                }
                .encode()))
                .await;
            let _ = to_dev_rx.recv().await;
            let _ = from_dev_tx.send(Ok(b"NOT_A_MUX_FRAME_AT_ALL_0000".to_vec())).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let dev = UsbMuxDevice::start(
            2,
            UsbDeviceMeta {
                udid: "PH-J4".into(),
                product_id: 0x12A8,
                location_id: 2,
                connection_speed: 480_000_000,
            },
            UsbPipeTransport {
                rx: from_dev_rx,
                tx: to_dev_tx,
                cancel: Arc::new(move || cancelled_flag.store(true, Ordering::SeqCst)),
            },
        )
        .await
        .unwrap();

        timeout(Duration::from_secs(2), async {
            while dev.is_alive() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("corrupt RX frame must close UsbMuxDevice instead of swallowing error");
        assert!(cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn c5_p2_usb_mux_device_drop_without_shutdown_cancels_transport() {
        let (to_dev_tx, mut to_dev_rx) = mpsc::channel::<Vec<u8>>(16);
        let (from_dev_tx, from_dev_rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(16);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_flag = Arc::clone(&cancelled);

        tokio::spawn(async move {
            let _ = to_dev_rx.recv().await;
            let _ = from_dev_tx
                .send(Ok(MuxPacket::Version {
                    major: 2,
                    minor: 0,
                    padding: 0,
                }
                .encode()))
                .await;
            while to_dev_rx.recv().await.is_some() {}
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let dev = UsbMuxDevice::start(
            901,
            UsbDeviceMeta {
                udid: "PH-P2".into(),
                product_id: 0x12A8,
                location_id: 9,
                connection_speed: 480_000_000,
            },
            UsbPipeTransport {
                rx: from_dev_rx,
                tx: to_dev_tx,
                cancel: Arc::new(move || cancelled_flag.store(true, Ordering::SeqCst)),
            },
        )
        .await
        .unwrap();

        drop(dev);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            cancelled.load(Ordering::SeqCst),
            "Dropping UsbMuxDevice without explicit shutdown() must cancel USB pipe transport"
        );
    }

    #[tokio::test]
    async fn c5_p11d_bridge_tcp_stream_does_not_truncate_on_rx_backpressure() {
        let (to_dev_tx, mut to_dev_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (from_dev_tx, from_dev_rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(2048);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_flag = Arc::clone(&cancelled);

        // Device responder that sends 600 small 64-byte TCP segments (38.4 KiB < 128 KiB window) in one burst.
        let flood_count: u32 = 600;
        let seg_size: usize = 64;
        tokio::spawn(async move {
            let mut dec = MuxDecoder::default();
            // 1. Version
            while let Some(raw) = to_dev_rx.recv().await {
                if let Ok(pkts) = dec.push(&raw)
                    && pkts.iter().any(|p| matches!(p, MuxPacket::Version { .. }))
                {
                    let _ = from_dev_tx
                        .send(Ok(MuxPacket::Version {
                            major: 2,
                            minor: 0,
                            padding: 0,
                        }
                        .encode()))
                        .await;
                    break;
                }
            }
            // 2. Expect TCP SYN from host, reply SYN+ACK then 600 data segments + FIN.
            while let Some(raw) = to_dev_rx.recv().await {
                let Ok(pkts) = dec.push(&raw) else { break };
                for pkt in pkts {
                    if let MuxPacket::Tcp { header, .. } = pkt
                        && (header.flags & TH_SYN) != 0
                    {
                        let syn_ack = MuxPacket::Tcp {
                            rx_seq: 1,
                            tx_seq: 1,
                            header: TcpHeader {
                                sport: header.dport,
                                dport: header.sport,
                                seq: 100,
                                ack: header.seq.wrapping_add(1),
                                data_offset: 0x50,
                                flags: TH_SYN | TH_ACK,
                                window: 256,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            payload: Vec::new(),
                        };
                        let _ = from_dev_tx.send(Ok(syn_ack.encode())).await;

                        let mut dev_seq = 101u32;
                        for idx in 0..flood_count {
                            let data_seg = MuxPacket::Tcp {
                                rx_seq: 2,
                                tx_seq: 2 + idx as u16,
                                header: TcpHeader {
                                    sport: header.dport,
                                    dport: header.sport,
                                    seq: dev_seq,
                                    ack: header.seq.wrapping_add(1),
                                    data_offset: 0x50,
                                    flags: TH_ACK,
                                    window: 256,
                                    checksum: 0,
                                    urgent_ptr: 0,
                                },
                                payload: vec![0x42u8; seg_size],
                            };
                            dev_seq = dev_seq.wrapping_add(seg_size as u32);
                            let _ = from_dev_tx.send(Ok(data_seg.encode())).await;
                        }
                        let fin_seg = MuxPacket::Tcp {
                            rx_seq: 2,
                            tx_seq: 610,
                            header: TcpHeader {
                                sport: header.dport,
                                dport: header.sport,
                                seq: dev_seq,
                                ack: header.seq.wrapping_add(1),
                                data_offset: 0x50,
                                flags: TH_FIN | TH_ACK,
                                window: 256,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            payload: Vec::new(),
                        };
                        let _ = from_dev_tx.send(Ok(fin_seg.encode())).await;
                        break;
                    }
                }
            }
        });

        let dev = UsbMuxDevice::start(
            902,
            UsbDeviceMeta {
                udid: "PH-P11D".into(),
                product_id: 0x12A8,
                location_id: 10,
                connection_speed: 480_000_000,
            },
            UsbPipeTransport {
                rx: from_dev_rx,
                tx: to_dev_tx,
                cancel: Arc::new(move || cancelled_flag.store(true, Ordering::SeqCst)),
            },
        )
        .await
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conn = dev.connect(62078).await.unwrap();

        use tokio::io::AsyncReadExt;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Wait briefly so all 600 tiny segments enqueue into conn.seg_rx BEFORE bridge_tcp_stream drains it!
        tokio::time::sleep(Duration::from_millis(120)).await;
        let bridge_handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = bridge_tcp_stream(stream, conn).await;
        });
        let mut received = Vec::new();
        let read_res = timeout(Duration::from_secs(2), client.read_to_end(&mut received)).await;
        dev.shutdown().await;
        let _ = bridge_handle.await;

        assert!(read_res.is_ok(), "TCP read timed out under small-segment burst");
        assert_eq!(
            received.len(),
            flood_count as usize * seg_size,
            "Mux connection truncated small-segment burst within 128 KiB window (got {} of {})",
            received.len(),
            flood_count as usize * seg_size
        );
    }

    #[tokio::test]
    async fn rx_seq_tracks_0xffff_then_device_tx_seq_without_off_by_one() {
        let (to_dev_tx, mut to_dev_rx) = mpsc::channel::<Vec<u8>>(16);
        let (from_dev_tx, from_dev_rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(16);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_flag = Arc::clone(&cancelled);
        let (observed_tx, mut observed_rx) = mpsc::unbounded_channel::<(u16, u16, u8)>();

        tokio::spawn(async move {
            let mut dec = MuxDecoder::default();
            // 1. Wait for Version, reply with Version(2, 0, 0).
            while let Some(raw) = to_dev_rx.recv().await {
                if let Ok(pkts) = dec.push(&raw)
                    && pkts.iter().any(|p| matches!(p, MuxPacket::Version { .. }))
                {
                    let _ = from_dev_tx
                        .send(Ok(MuxPacket::Version {
                            major: 2,
                            minor: 0,
                            padding: 0,
                        }
                        .encode()))
                        .await;
                    break;
                }
            }
            // 2. Expect Setup packet, then read TCP packets and verify exact tx_seq/rx_seq.
            while let Some(raw) = to_dev_rx.recv().await {
                let Ok(pkts) = dec.push(&raw) else { break };
                for pkt in pkts {
                    if let MuxPacket::Tcp {
                        tx_seq,
                        rx_seq,
                        header,
                        ..
                    } = pkt
                    {
                        let _ = observed_tx.send((tx_seq, rx_seq, header.flags));
                        if (header.flags & TH_SYN) != 0 {
                            // Send a Control packet (tx_seq=0) and then SYN-ACK (tx_seq=1).
                            let ctrl = MuxPacket::Control {
                                tx_seq: 0,
                                rx_seq: 1,
                                payload: b"\x03".to_vec(),
                            };
                            let _ = from_dev_tx.send(Ok(ctrl.encode())).await;
                            let syn_ack = MuxPacket::Tcp {
                                tx_seq: 1,
                                rx_seq: 1,
                                header: TcpHeader {
                                    sport: header.dport,
                                    dport: header.sport,
                                    seq: 500,
                                    ack: header.seq.wrapping_add(1),
                                    data_offset: 0x50,
                                    flags: TH_SYN | TH_ACK,
                                    window: 256,
                                    checksum: 0,
                                    urgent_ptr: 0,
                                },
                                payload: Vec::new(),
                            };
                            let _ = from_dev_tx.send(Ok(syn_ack.encode())).await;
                        }
                    }
                }
            }
        });

        let dev = UsbMuxDevice::start(
            903,
            UsbDeviceMeta {
                udid: "PH-RXSEQ".into(),
                product_id: 0x12A8,
                location_id: 11,
                connection_speed: 480_000_000,
            },
            UsbPipeTransport {
                rx: from_dev_rx,
                tx: to_dev_tx,
                cancel: Arc::new(move || cancelled_flag.store(true, Ordering::SeqCst)),
            },
        )
        .await
        .unwrap();

        let _conn = dev.connect(62078).await.unwrap();
        let syn = timeout(Duration::from_secs(2), observed_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(syn, (1, 0xFFFF, TH_SYN));

        let ack = timeout(Duration::from_secs(2), observed_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack, (2, 1, TH_ACK));
        dev.shutdown().await;
    }
}
