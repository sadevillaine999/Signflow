pub mod device;
pub mod proto;
pub mod server;
pub mod store;
#[cfg(windows)]
pub mod winusb;

use crate::emit;
use rootcause::prelude::*;
use serde_json::json;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

async fn bind_loopback_listener() -> Result<TcpListener, Report> {
    if let Ok(explicit) = std::env::var("SIGNFLOW_USBMUX_BIND")
        && let Ok(sa) = explicit.trim().parse::<SocketAddr>()
    {
        if !sa.ip().is_loopback() {
            bail!("SIGNFLOW_USBMUX_BIND must be loopback");
        }
        return Ok(TcpListener::bind(sa).await?);
    }

    let primary = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 27015));
    match TcpListener::bind(primary).await {
        Ok(listener) => Ok(listener),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::AddrInUse
                    | std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::AddrNotAvailable
            ) =>
        {
            let fallback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            Ok(TcpListener::bind(fallback).await?)
        }
        Err(err) => Err(err.into()),
    }
}

pub async fn run_daemon() -> Result<(), Report> {
    let store = Arc::new(store::LockdownStore::default_windows()?);
    let registry = Arc::new(server::MuxRegistry::new(store));
    let listener = bind_loopback_listener().await?;
    let local_addr = listener.local_addr()?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let no_usb = std::env::var("SIGNFLOW_USBMUX_NO_USB")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    #[cfg(windows)]
    let _mux_ready_guard = if !no_usb {
        winusb::acquire_mux_ready_signal()
    } else {
        None
    };

    let watcher_handle = if !no_usb {
        #[cfg(windows)]
        {
            let mut watcher = winusb::WinUsbWatcher::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(1500),
                watcher.scan_once(&registry),
            )
            .await;
            let reg_w = Arc::clone(&registry);
            let rx_w = shutdown_rx.clone();
            Some(tokio::spawn(watcher.run(reg_w, rx_w)))
        }
        #[cfg(not(windows))]
        {
            let _ = no_usb;
            None::<tokio::task::JoinHandle<()>>
        }
    } else {
        None
    };

    // Watch stdin EOF so daemon exits cleanly when parent desktop process terminates.
    let eof_tx = shutdown_tx.clone();
    std::thread::Builder::new()
        .name("signflow-usbmux-stdin".into())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = eof_tx.send(true);
        })?;

    emit(json!({"event": "ready", "addr": local_addr.to_string()}));

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                let _ = shutdown_tx.send(true);
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let reg = Arc::clone(&registry);
                        tokio::spawn(server::handle_client(stream, reg));
                    }
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    if let Some(handle) = watcher_handle {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }
    registry.shutdown_all().await;
    Ok(())
}
