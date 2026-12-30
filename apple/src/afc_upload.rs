use idevice::{
    Idevice, IdeviceError,
    afc::{
        AfcClient, MAGIC,
        errors::AfcError,
        opcode::{AfcFopenMode, AfcOpcode},
    },
};
use rootcause::prelude::*;
use std::{
    collections::HashMap,
    future::Future,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    time::timeout,
};

pub(crate) const PIPELINE_WINDOW: usize = 6;
pub(crate) const CHUNK_SIZE: usize = 1024 * 1024;
pub(crate) const AFC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const POOL_SIZE: usize = PIPELINE_WINDOW + 2;
const MAX_REPLY_LEN: u64 = 16 * 1024 * 1024;

async fn afc_timeout<T, E>(fut: impl Future<Output = Result<T, E>>) -> Result<T, Report>
where
    Report: From<E>,
{
    Ok(timeout(AFC_IDLE_TIMEOUT, fut)
        .await
        .context(super::DeviceError::Stalled)??)
}

struct AfcReply {
    packet_num: u64,
    operation: u64,
    header_payload: Vec<u8>,
}

fn write_afc_header(
    buf: &mut [u8],
    entire_len: u64,
    header_payload_len: u64,
    packet_num: u64,
    operation: u64,
    fd: Option<u64>,
) {
    buf[0..8].copy_from_slice(&MAGIC.to_le_bytes());
    buf[8..16].copy_from_slice(&entire_len.to_le_bytes());
    buf[16..24].copy_from_slice(&header_payload_len.to_le_bytes());
    buf[24..32].copy_from_slice(&packet_num.to_le_bytes());
    buf[32..40].copy_from_slice(&operation.to_le_bytes());
    if let Some(fd) = fd {
        buf[40..48].copy_from_slice(&fd.to_le_bytes());
    }
}

async fn read_afc_reply<R: AsyncRead + Unpin>(reader: &mut R) -> Result<AfcReply, Report> {
    let mut hdr = [0u8; 40];
    reader.read_exact(&mut hdr).await?;
    let magic = u64::from_le_bytes(hdr[0..8].try_into()?);
    if magic != MAGIC {
        return Err(IdeviceError::Afc(AfcError::InvalidMagic).into());
    }
    let entire_len = u64::from_le_bytes(hdr[8..16].try_into()?);
    let header_payload_len = u64::from_le_bytes(hdr[16..24].try_into()?);
    let packet_num = u64::from_le_bytes(hdr[24..32].try_into()?);
    let operation = u64::from_le_bytes(hdr[32..40].try_into()?);
    if header_payload_len < 40 || entire_len < header_payload_len {
        return Err(IdeviceError::Afc(AfcError::OpHeaderInvalid).into());
    }
    if entire_len > MAX_REPLY_LEN {
        return Err(IdeviceError::Afc(AfcError::TooMuchData).into());
    }
    let hdr_payload_size = usize::try_from(header_payload_len - 40)?;
    let payload_size = usize::try_from(entire_len - header_payload_len)?;
    let mut header_payload = vec![0u8; hdr_payload_size];
    if hdr_payload_size > 0 {
        reader.read_exact(&mut header_payload).await?;
    }
    if payload_size > 0 {
        let mut sink = vec![0u8; payload_size];
        reader.read_exact(&mut sink).await?;
    }
    Ok(AfcReply {
        packet_num,
        operation,
        header_payload,
    })
}

fn check_status(reply: &AfcReply) -> Result<(), Report> {
    if reply.operation != AfcOpcode::Status as u64 {
        bail!(IdeviceError::UnexpectedResponse(format!(
            "unexpected AFC response opcode {:#x}",
            reply.operation
        )));
    }
    if reply.header_payload.len() < 8 {
        bail!(IdeviceError::UnexpectedResponse(
            "AFC status response too short".into()
        ));
    }
    let code = u64::from_le_bytes(reply.header_payload[..8].try_into()?);
    let status = AfcError::from(code);
    if status != AfcError::Success {
        return Err(IdeviceError::Afc(status).into());
    }
    Ok(())
}

async fn afc_simple_op(
    afc: &mut AfcClient,
    op: AfcOpcode,
    path: &str,
    limit: Duration,
) -> Result<(), Report> {
    let dummy = Idevice::new(
        Box::new(tokio::io::join(tokio::io::empty(), tokio::io::sink())),
        "",
    );
    let owned_idevice = std::mem::replace(&mut afc.idevice, dummy);
    let Some(mut stream) = owned_idevice.get_socket() else {
        bail!("AFC socket unavailable");
    };
    let pkt_num = step_afc_counter(afc, 1).await.unwrap_or(0);
    let path_bytes = path.as_bytes();
    let total_len = 40u64 + path_bytes.len() as u64 + 1;
    let mut pkt = vec![0u8; usize::try_from(total_len)?];
    write_afc_header(&mut pkt[..40], total_len, total_len, pkt_num, op as u64, None);
    pkt[40..40 + path_bytes.len()].copy_from_slice(path_bytes);
    pkt[40 + path_bytes.len()] = 0;

    let res = timeout(limit, async {
        stream.write_all(&pkt).await?;
        stream.flush().await?;
        let reply = read_afc_reply(&mut stream).await?;
        if reply.packet_num != pkt_num {
            bail!(IdeviceError::UnexpectedResponse(
                "AFC simple op packet number mismatch".into()
            ));
        }
        Ok::<AfcReply, Report>(reply)
    })
    .await;

    match res {
        Ok(Ok(reply)) => {
            afc.idevice = Idevice::new(stream, "Signflow");
            check_status(&reply)
        }
        Ok(Err(err)) => {
            drop(stream);
            Err(err)
        }
        Err(_) => {
            drop(stream);
            Err(report!(super::DeviceError::Stalled).into())
        }
    }
}

pub(crate) async fn make_dir_best_effort(afc: &mut AfcClient, path: &str) {
    match afc_simple_op(afc, AfcOpcode::MakeDir, path, Duration::from_secs(8)).await {
        Ok(()) => {}
        Err(err) if err.iter_reports().any(|n| matches!(n.downcast_current_context::<IdeviceError>(), Some(IdeviceError::Afc(AfcError::ObjectExists)))) => {}
        Err(_) => {}
    }
}

pub(crate) async fn remove_path_best_effort(afc: &mut AfcClient, path: &str) {
    let _ = afc_simple_op(afc, AfcOpcode::RemovePath, path, Duration::from_secs(2)).await;
}

pub(crate) async fn upload_path<F>(
    afc: &mut AfcClient,
    path: &Path,
    remote: &str,
    on_ack: F,
) -> Result<(), Report>
where
    F: FnMut(u64) + Send,
{
    let owned = path.to_owned();
    let file = tokio::task::spawn_blocking(move || std::fs::File::open(&owned))
        .await
        .context("AFC file open worker failed")??;
    upload_file_handle(afc, file, remote, on_ack).await
}

async fn read_dummy_req<R: AsyncRead + Unpin>(r: &mut R) -> Option<u64> {
    let mut hdr = [0u8; 40];
    r.read_exact(&mut hdr).await.ok()?;
    let entire = u64::from_le_bytes(hdr[8..16].try_into().ok()?);
    let hdr_len = u64::from_le_bytes(hdr[16..24].try_into().ok()?);
    let pkt_num = u64::from_le_bytes(hdr[24..32].try_into().ok()?);
    if entire < hdr_len || hdr_len < 40 || entire > MAX_REPLY_LEN {
        return None;
    }
    let rem = usize::try_from(entire - 40).ok()?;
    if rem > 0 {
        let mut discard = vec![0u8; rem];
        r.read_exact(&mut discard).await.ok()?;
    }
    Some(pkt_num)
}

async fn send_dummy_ok<W: AsyncWrite + Unpin>(w: &mut W, pkt_num: u64) {
    let mut buf = [0u8; 48];
    write_afc_header(&mut buf, 48, 48, pkt_num, AfcOpcode::Status as u64, Some(0));
    let _ = w.write_all(&buf).await;
    let _ = w.flush().await;
}

/// Drives `count` memory-only `AfcClient::remove` round-trips so `AfcClient`'s
/// private `package_number` advances cleanly without touching any real socket.
async fn step_afc_counter(afc: &mut AfcClient, count: usize) -> Option<u64> {
    if count == 0 {
        return None;
    }
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    afc.idevice = Idevice::new(Box::new(client_io), "");
    let client_fut = async {
        for _ in 0..count {
            let _ = afc.remove("").await;
        }
    };
    let server_fut = async {
        let mut first_pkt = None;
        for _ in 0..count {
            let Some(pkt_num) = read_dummy_req(&mut server_io).await else {
                break;
            };
            if first_pkt.is_none() {
                first_pkt = Some(pkt_num);
            }
            send_dummy_ok(&mut server_io, pkt_num).await;
        }
        first_pkt
    };
    let (_, first_pkt) = tokio::join!(client_fut, server_fut);
    first_pkt
}

pub(crate) async fn upload_file_handle<F>(
    afc: &mut AfcClient,
    std_file: std::fs::File,
    remote: &str,
    mut on_ack: F,
) -> Result<(), Report>
where
    F: FnMut(u64) + Send,
{
    let dummy = Idevice::new(
        Box::new(tokio::io::join(tokio::io::empty(), tokio::io::sink())),
        "",
    );
    let owned_idevice = std::mem::replace(&mut afc.idevice, dummy);
    let stream = owned_idevice
        .get_socket()
        .ok_or_else(|| report!("AFC socket unavailable"))?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    // Inspect and reserve the next private packet number on `AfcClient` (becomes `start_pkt + 1`).
    let start_pkt = step_afc_counter(afc, 1).await.unwrap_or(0);
    let next_packet_num = AtomicU64::new(start_pkt);

    let upload_res: Result<(), Report> = async {
        // 1. Open remote file via single-write FileOpen.
        let open_pkt_num = next_packet_num.fetch_add(1, Ordering::Relaxed);
        let open_hdr_len = 48u64 + remote.len() as u64;
        let mut open_pkt = vec![0u8; usize::try_from(open_hdr_len)?];
        write_afc_header(
            &mut open_pkt[..48],
            open_hdr_len,
            open_hdr_len,
            open_pkt_num,
            AfcOpcode::FileOpen as u64,
            Some(AfcFopenMode::WrOnly as u64),
        );
        open_pkt[48..].copy_from_slice(remote.as_bytes());
        afc_timeout(writer.write_all(&open_pkt)).await?;
        afc_timeout(writer.flush()).await?;

        let open_reply = afc_timeout(read_afc_reply(&mut reader)).await?;
        if open_reply.packet_num != open_pkt_num {
            bail!(IdeviceError::UnexpectedResponse(
                "AFC FileOpen packet number mismatch".into()
            ));
        }
        if open_reply.operation == AfcOpcode::Status as u64 {
            check_status(&open_reply)?;
            bail!(IdeviceError::UnexpectedResponse(
                "AFC FileOpen returned Status without fd".into()
            ));
        }
        if open_reply.operation != AfcOpcode::FileOpenRes as u64
            || open_reply.header_payload.len() < 8
        {
            bail!(IdeviceError::UnexpectedResponse(
                "invalid AFC FileOpen response".into()
            ));
        }
        let fd = u64::from_le_bytes(open_reply.header_payload[..8].try_into()?);

        // 2. Pipelined zero-copy write + concurrent ACK verification.
        let file_len = std_file
            .metadata()
            .map(|m| m.len())
            .unwrap_or(CHUNK_SIZE as u64);
        let buf_payload_cap = usize::try_from(file_len)
            .unwrap_or(CHUNK_SIZE)
            .clamp(1, CHUNK_SIZE);
        let buf_count = if file_len == 0 {
            1
        } else {
            usize::try_from(file_len.div_ceil(CHUNK_SIZE as u64))
                .unwrap_or(POOL_SIZE)
                .clamp(1, POOL_SIZE)
        };

        let (free_tx, mut free_rx) = mpsc::channel::<Vec<u8>>(buf_count);
        let (filled_tx, mut filled_rx) = mpsc::channel::<(Vec<u8>, usize)>(PIPELINE_WINDOW);
        let (pending_tx, mut pending_rx) = mpsc::channel::<(u64, u64)>(PIPELINE_WINDOW + 2);
        for _ in 0..buf_count {
            if free_tx.try_send(vec![0u8; 48 + buf_payload_cap]).is_err() {
                bail!("failed to pre-allocate AFC pipeline buffer pool");
            }
        }

        let disk_handle = tokio::task::spawn_blocking(move || -> Result<(), Report> {
            let mut file = std_file;
            while let Some(mut buf) = free_rx.blocking_recv() {
                let max_chunk = buf.len() - 48;
                let mut filled = 0usize;
                while filled < max_chunk {
                    let n = file.read(&mut buf[48 + filled..48 + max_chunk])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                if filled_tx.blocking_send((buf, filled)).is_err() {
                    break;
                }
            }
            Ok(())
        });

        let inflight_sem = Semaphore::new(PIPELINE_WINDOW);
        let sem_w = &inflight_sem;
        let next_pkt_ref = &next_packet_num;
        let stop_writing = AtomicBool::new(false);
        let stop_w = &stop_writing;
        let written_pkts = AtomicUsize::new(0);
        let written_ref = &written_pkts;
        let writer_fut = async {
            while !stop_w.load(Ordering::Acquire) {
                let Some((mut buf, n)) = filled_rx.recv().await else {
                    break;
                };
                if stop_w.load(Ordering::Acquire) {
                    break;
                }
                let Ok(permit) = sem_w.acquire().await else {
                    break;
                };
                if stop_w.load(Ordering::Acquire) {
                    break;
                }
                permit.forget();

                let pkt_num = next_pkt_ref.fetch_add(1, Ordering::Relaxed);
                write_afc_header(
                    &mut buf[..48],
                    48 + n as u64,
                    48,
                    pkt_num,
                    AfcOpcode::Write as u64,
                    Some(fd),
                );
                if pending_tx.send((pkt_num, n as u64)).await.is_err() {
                    break;
                }
                written_ref.fetch_add(1, Ordering::Release);
                afc_timeout(writer.write_all(&buf[..48 + n])).await?;
                let _ = free_tx.send(buf).await;
            }
            if !stop_w.load(Ordering::Acquire) {
                afc_timeout(writer.flush()).await?;
            }
            drop(pending_tx);
            drop(filled_rx);
            drop(free_tx);
            Ok::<_, Report>(())
        };

        let sem_r = &inflight_sem;
        let stop_r = &stop_writing;
        let acked_pkts = AtomicUsize::new(0);
        let acked_ref = &acked_pkts;
        let reader_fut = async {
            let mut pending: HashMap<u64, u64> = HashMap::with_capacity(PIPELINE_WINDOW + 2);
            loop {
                while let Ok((pkt_num, chunk_bytes)) = pending_rx.try_recv() {
                    pending.insert(pkt_num, chunk_bytes);
                }
                if pending.is_empty() {
                    match pending_rx.recv().await {
                        Some((pkt_num, chunk_bytes)) => {
                            pending.insert(pkt_num, chunk_bytes);
                            while let Ok((pkt_num, chunk_bytes)) = pending_rx.try_recv() {
                                pending.insert(pkt_num, chunk_bytes);
                            }
                        }
                        None => break,
                    }
                }

                let reply = match afc_timeout(read_afc_reply(&mut reader)).await {
                    Ok(r) => {
                        acked_ref.fetch_add(1, Ordering::Release);
                        r
                    }
                    Err(err) => {
                        stop_r.store(true, Ordering::Release);
                        sem_r.close();
                        return Err(err);
                    }
                };

                while let Ok((pkt_num, chunk_bytes)) = pending_rx.try_recv() {
                    pending.insert(pkt_num, chunk_bytes);
                }

                if let Err(err) = check_status(&reply) {
                    stop_r.store(true, Ordering::Release);
                    sem_r.close();
                    return Err(err);
                }
                let Some(acked_bytes) = pending.remove(&reply.packet_num) else {
                    stop_r.store(true, Ordering::Release);
                    sem_r.close();
                    bail!(IdeviceError::UnexpectedResponse(format!(
                        "unexpected AFC ACK packet number {}",
                        reply.packet_num
                    )));
                };
                sem_r.add_permits(1);
                on_ack(acked_bytes);
            }
            Ok::<_, Report>(())
        };

        let (writer_res, reader_res) = tokio::join!(writer_fut, reader_fut);
        let disk_res = disk_handle.await.context("AFC disk reader task failed")?;
        if writer_res.is_err() {
            // Socket writer failed mid-stream: do NOT reunite a potentially torn frame into `afc.idevice`.
            writer_res?;
        }
        reader_res?;
        disk_res?;

        // 3. Close remote fd cleanly and verify ACK.
        let close_pkt_num = next_packet_num.fetch_add(1, Ordering::Relaxed);
        let mut close_pkt = [0u8; 48];
        write_afc_header(
            &mut close_pkt,
            48,
            48,
            close_pkt_num,
            AfcOpcode::FileClose as u64,
            Some(fd),
        );
        afc_timeout(writer.write_all(&close_pkt)).await?;
        afc_timeout(writer.flush()).await?;

        let close_reply = afc_timeout(read_afc_reply(&mut reader)).await?;
        if close_reply.packet_num != close_pkt_num {
            bail!(IdeviceError::UnexpectedResponse(
                "AFC FileClose packet number mismatch".into()
            ));
        }
        check_status(&close_reply)?;
        Ok(())
    }
    .await;

    // 4. Advance `AfcClient` private counter past every sent packet even on mid-upload errors,
    // drain any remaining in-flight replies on clean frames, and reunite if stream is not poisoned.
    let final_next = next_packet_num.load(Ordering::Relaxed);
    let advance = usize::try_from(final_next.saturating_sub(start_pkt + 1)).unwrap_or(0);
    if advance > 0 {
        let _ = step_afc_counter(afc, advance).await;
    }
    // Note: if an AFC write completed without transport poison inside `upload_res`, wait/drain is handled below;
    // reattach socket unless writer aborted mid-frame.
    if upload_res
        .as_ref()
        .is_err_and(|e| e.to_string().contains("write aborted") || e.iter_reports().any(|n| matches!(n.downcast_current_context::<super::DeviceError>(), Some(super::DeviceError::Stalled))))
    {
        drop(reader);
        drop(writer);
    } else {
        // Drain up to PIPELINE_WINDOW leftover replies triggered while writer finished its last whole packet.
        while matches!(
            timeout(Duration::from_millis(50), read_afc_reply(&mut reader)).await,
            Ok(Ok(_))
        ) {}
        let stream = reader.unsplit(writer);
        afc.idevice = Idevice::new(stream, "Signflow");
    }
    upload_res
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    async fn read_afc_req<R: AsyncRead + Unpin>(r: &mut R) -> Option<(u64, u64, u64, Vec<u8>)> {
        let mut hdr = [0u8; 40];
        if r.read_exact(&mut hdr).await.is_err() {
            return None;
        }
        let entire = u64::from_le_bytes(hdr[8..16].try_into().ok()?);
        let hdr_len = u64::from_le_bytes(hdr[16..24].try_into().ok()?);
        let pkt_num = u64::from_le_bytes(hdr[24..32].try_into().ok()?);
        let op = u64::from_le_bytes(hdr[32..40].try_into().ok()?);
        let extra = usize::try_from(hdr_len - 40).ok()?;
        let mut ext = vec![0u8; extra];
        if extra > 0 {
            r.read_exact(&mut ext).await.ok()?;
        }
        let payload_len = usize::try_from(entire - hdr_len).ok()?;
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            r.read_exact(&mut payload).await.ok()?;
        }
        Some((pkt_num, op, entire, [ext, payload].concat()))
    }

    async fn send_afc_status<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, pkt_num: u64, status: u64) {
        let mut buf = [0u8; 48];
        write_afc_header(&mut buf, 48, 48, pkt_num, AfcOpcode::Status as u64, Some(status));
        let _ = w.write_all(&buf).await;
        let _ = w.flush().await;
    }

    async fn send_afc_fd<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, pkt_num: u64, fd: u64) {
        let mut buf = [0u8; 48];
        write_afc_header(&mut buf, 48, 48, pkt_num, AfcOpcode::FileOpenRes as u64, Some(fd));
        let _ = w.write_all(&buf).await;
        let _ = w.flush().await;
    }

    #[tokio::test]
    async fn k7_afc_session_monotonic_packet_numbers_and_zero_byte_and_error_cleanup() {
        // 1. After make_dir_best_effort + upload_path + afc.remove, ALL packet_nums must be strictly increasing.
        let (client_io, mut server_io) = duplex(1024 * 1024);
        let seen_pkts = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
        let seen_clone = Arc::clone(&seen_pkts);
        let srv = tokio::spawn(async move {
            while let Some((pkt_num, op, _, _)) = read_afc_req(&mut server_io).await {
                seen_clone.lock().unwrap().push((pkt_num, op));
                if op == AfcOpcode::FileOpen as u64 {
                    send_afc_fd(&mut server_io, pkt_num, 7).await;
                } else {
                    send_afc_status(&mut server_io, pkt_num, 0).await;
                }
            }
        });

        let mut afc = AfcClient::new(Idevice::new(Box::new(client_io), "Signflow"));
        let empty = tempfile::NamedTempFile::new().unwrap();
        make_dir_best_effort(&mut afc, "PublicStaging").await;
        upload_path(&mut afc, empty.path(), "PublicStaging/zero.ipa", |_| {})
            .await
            .expect("0-byte file upload must succeed");
        afc.remove("PublicStaging/zero.ipa")
            .await
            .expect("remove after upload must use monotonic packet numbers without collision");
        drop(afc);
        let _ = srv.await;

        let pkts = seen_pkts.lock().unwrap().clone();
        assert!(pkts.len() >= 4, "expected MakeDir, FileOpen, FileClose, RemovePath: {pkts:?}");
        for pair in pkts.windows(2) {
            assert!(
                pair[1].0 > pair[0].0,
                "AFC packet_num must be strictly increasing, saw {pair:?} in {pkts:?}"
            );
        }

        // 2. When remote FileOpen returns NoSpace, upload fails cleanly WITHOUT trashing afc.idevice (subsequent remove succeeds!).
        let (client_io2, mut server_io2) = duplex(128 * 1024);
        let saw_remove = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_remove_c = Arc::clone(&saw_remove);
        let srv2 = tokio::spawn(async move {
            while let Some((pkt_num, op, _, _)) = read_afc_req(&mut server_io2).await {
                if op == AfcOpcode::Write as u64 {
                    send_afc_status(&mut server_io2, pkt_num, AfcError::NoSpaceLeft as u64).await;
                } else if op == AfcOpcode::FileOpen as u64 {
                    send_afc_fd(&mut server_io2, pkt_num, 9).await;
                } else if op == AfcOpcode::RemovePath as u64 {
                    saw_remove_c.store(true, std::sync::atomic::Ordering::SeqCst);
                    send_afc_status(&mut server_io2, pkt_num, 0).await;
                } else {
                    send_afc_status(&mut server_io2, pkt_num, 0).await;
                }
            }
        });
        let big = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(big.path(), vec![0x41u8; 64 * 1024]).unwrap();
        let mut afc2 = AfcClient::new(Idevice::new(Box::new(client_io2), "Signflow"));
        assert!(upload_path(&mut afc2, big.path(), "PublicStaging/fail.ipa", |_| {}).await.is_err());
        let _ = afc2.remove("PublicStaging/fail.ipa").await;
        drop(afc2);
        let _ = srv2.await;
        assert!(
            saw_remove.load(std::sync::atomic::Ordering::SeqCst),
            "cleanup afc.remove after mid-upload error must reach real server socket"
        );
    }

    #[tokio::test]
    async fn c5_p6_afc_upload_error_under_backpressure_keeps_socket_intact() {
        // Under tight socket backpressure (duplex 512B), canceling writer must NOT tear an in-flight frame!
        let (client_io3, mut server_io3) = duplex(512);
        let torn_or_missing_remove = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let torn_flag = Arc::clone(&torn_or_missing_remove);
        let srv3 = tokio::spawn(async move {
            let mut saw_rm = false;
            let mut clean_stream = true;
            while let Some((pkt_num, op, _, _)) = read_afc_req(&mut server_io3).await {
                if op == AfcOpcode::FileOpen as u64 {
                    send_afc_fd(&mut server_io3, pkt_num, 11).await;
                } else if op == AfcOpcode::Write as u64 {
                    send_afc_status(&mut server_io3, pkt_num, AfcError::NoSpaceLeft as u64).await;
                } else if op == AfcOpcode::RemovePath as u64 {
                    saw_rm = true;
                    send_afc_status(&mut server_io3, pkt_num, 0).await;
                } else {
                    send_afc_status(&mut server_io3, pkt_num, 0).await;
                }
            }
            if !saw_rm {
                clean_stream = false;
            }
            torn_flag.store(!clean_stream, std::sync::atomic::Ordering::SeqCst);
        });
        let multi_chunk = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(multi_chunk.path(), vec![0x5Au8; CHUNK_SIZE + 65_536]).unwrap();
        let mut afc3 = AfcClient::new(Idevice::new(Box::new(client_io3), "Signflow"));
        let up_res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            upload_path(&mut afc3, multi_chunk.path(), "PublicStaging/bp.ipa", |_| {}),
        )
        .await;
        assert!(matches!(up_res, Ok(Err(_))), "upload must fail with server NoSpace error");
        let rm_res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            afc3.remove("PublicStaging/bp.ipa"),
        )
        .await;
        drop(afc3);
        let _ = srv3.await;
        assert!(
            matches!(rm_res, Ok(Ok(_))) && !torn_or_missing_remove.load(std::sync::atomic::Ordering::SeqCst),
            "AFC writer cancellation under backpressure corrupted stream before cleanup remove(): {rm_res:?}"
        );
    }
}
