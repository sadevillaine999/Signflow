use crate::usbmux::device::{UsbDeviceMeta, UsbMuxDevice, UsbPipeTransport};
use crate::usbmux::proto::normalize_usb_serial_to_udid;
use crate::usbmux::server::MuxRegistry;
use std::cell::UnsafeCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
    SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Devices::Usb::{
    AUTO_CLEAR_STALL, PIPE_TRANSFER_TIMEOUT, RAW_IO, SHORT_PACKET_TERMINATE, USB_DEVICE_DESCRIPTOR,
    USB_DEVICE_DESCRIPTOR_TYPE, USB_INTERFACE_DESCRIPTOR, USB_STRING_DESCRIPTOR_TYPE,
    UsbdPipeTypeBulk, WINUSB_INTERFACE_HANDLE, WINUSB_PIPE_INFORMATION, WinUsb_AbortPipe,
    WinUsb_Free, WinUsb_GetDescriptor, WinUsb_GetOverlappedResult, WinUsb_Initialize,
    WinUsb_QueryInterfaceSettings, WinUsb_QueryPipe, WinUsb_ReadPipe, WinUsb_ResetPipe,
    WinUsb_SetPipePolicy, WinUsb_WritePipe,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_MORE_ITEMS,
    ERROR_NOT_SUPPORTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent};
use windows_sys::core::GUID;

const APPLE_VID: u16 = 0x05AC;
const APPLE_PID_LOW: u16 = 0x1290;
const APPLE_PID_HIGH: u16 = 0x12BF;
const APPLE_USBMUX_CLASS: u8 = 0xFF;
const APPLE_USBMUX_SUBCLASS: u8 = 0xFE;
const APPLE_USBMUX_PROTOCOL: u8 = 0x02;
const WINUSB_READ_BUF_SIZE: usize = 65_536;

const IOCTL_USBAAPL_GET_SERIAL: u32 = 0x0022_00AC;
const IOCTL_USBAAPL_GET_INFO: u32 = 0x0022_00D8;
const IOCTL_USBAAPL_QUERY_PIPE: u32 = 0x0022_00DC;

const fn ioctl_read_pipe(idx: u8) -> u32 {
    0x0022_0192 + ((idx as u32) << 2)
}

const fn ioctl_write_pipe(idx: u8) -> u32 {
    0x0022_01B1 + ((idx as u32) << 2)
}

const fn ioctl_reset_pipe(idx: u8) -> u32 {
    0x0022_01F0 + ((idx as u32) << 2)
}

// DeviceInterfaceGUID exposed by AppleUsbFilter.dll / usbaapl64.sys ({f0b32be3-6678-4879-9230-e43845d805ee}).
const GUID_APPLE_MUX1: GUID = GUID {
    data1: 0xf0b3_2be3,
    data2: 0x6678,
    data3: 0x4879,
    data4: [0x92, 0x30, 0xe4, 0x38, 0x45, 0xd8, 0x05, 0xee],
};

// DeviceInterfaceGUID registered by Windows AppleUsb.inf ({664be590-54bd-4964-8a8c-6cd1314f6dc2}).
const GUID_APPLE_WINUSB: GUID = GUID {
    data1: 0x664b_e590,
    data2: 0x54bd,
    data3: 0x4964,
    data4: [0x8a, 0x8c, 0x6c, 0xd1, 0x31, 0x4f, 0x6d, 0xc2],
};

/// Signals `AppleLowerFilter.sys` that a user-mode Apple USB mux listener is active
/// so Windows switches composite iOS devices into MUX configuration automatically.
pub struct MuxReadyGuard(HANDLE);

// SAFETY: Kernel event handle kept alive solely for its existence while daemon runs and closed once in Drop.
unsafe impl Send for MuxReadyGuard {}
// SAFETY: Handle value is immutable and only closed on final Drop.
unsafe impl Sync for MuxReadyGuard {}

impl Drop for MuxReadyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` was created by `CreateEventW` and is closed once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub fn acquire_mux_ready_signal() -> Option<MuxReadyGuard> {
    let name = wide_z("Global\\com.apple.MobileDeviceProcess.QueryMuxReady");
    // SAFETY: Creates or opens the non-privileged global manual-reset notification event checked by `AppleLowerFilter.sys`.
    let handle = unsafe { CreateEventW(null(), 1, 0, name.as_ptr()) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    Some(MuxReadyGuard(handle))
}

struct DevInfoGuard(HDEVINFO);

impl Drop for DevInfoGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE as isize {
            // SAFETY: `self.0` was returned by `SetupDiGetClassDevsW` and is valid until freed once here.
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
}

struct SyncEvent(HANDLE);

// SAFETY: Manual-reset Win32 event handle used strictly on its owning OS I/O thread and closed once in Drop.
unsafe impl Send for SyncEvent {}

impl SyncEvent {
    fn new() -> std::io::Result<Self> {
        // SAFETY: Valid arguments for creating an unnamed manual-reset Win32 event.
        let h = unsafe { CreateEventW(null(), 1, 0, null()) };
        if h.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self(h))
    }

    fn reset(&self) {
        // SAFETY: `self.0` is an open Win32 event handle.
        unsafe {
            let _ = ResetEvent(self.0);
        }
    }
}

impl Drop for SyncEvent {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is owned by this `SyncEvent` and closed once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct WinUsbInner {
    file: HANDLE,
    winusb: WINUSB_INTERFACE_HANDLE,
    pipe_in: u8,
    pipe_out: u8,
    aborted: AtomicBool,
}

// SAFETY: WinUSB interface and file handles are kernel-backed handles wrapped in `Arc`;
// all I/O threads hold an `Arc` clone so `WinUsb_Free` and `CloseHandle` execute only after all threads exit.
unsafe impl Send for WinUsbInner {}
// SAFETY: Concurrent bulk IN / bulk OUT overlapped transfers on separate pipes are thread-safe in WinUSB.
unsafe impl Sync for WinUsbInner {}

impl WinUsbInner {
    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        // SAFETY: Handles remain valid while `Arc<WinUsbInner>` is alive.
        unsafe {
            if self.pipe_in != 0 {
                let _ = WinUsb_AbortPipe(self.winusb, self.pipe_in);
            }
            if self.pipe_out != 0 {
                let _ = WinUsb_AbortPipe(self.winusb, self.pipe_out);
            }
            let _ = CancelIoEx(self.file, null());
        }
    }
}

fn run_write_pump<F, A>(
    rx: &mut mpsc::Receiver<Vec<u8>>,
    aborted: &AtomicBool,
    auto_zlp: bool,
    out_max_pkt: usize,
    mut write_one: F,
    mut on_abort: A,
) where
    F: FnMut(&[u8]) -> std::io::Result<()>,
    A: FnMut(),
{
    while let Some(pkt) = rx.blocking_recv() {
        if aborted.load(Ordering::Acquire) {
            break;
        }
        if write_one(&pkt).is_err() {
            on_abort();
            break;
        }
        if !auto_zlp
            && !pkt.is_empty()
            && out_max_pkt > 0
            && pkt.len().is_multiple_of(out_max_pkt)
        {
            if aborted.load(Ordering::Acquire) {
                break;
            }
            if write_one(&[]).is_err() {
                on_abort();
                break;
            }
        }
    }
}

impl Drop for WinUsbInner {
    fn drop(&mut self) {
        // SAFETY: Runs only when the last `Arc<WinUsbInner>` drops after reader/writer threads exit.
        unsafe {
            if !self.winusb.is_null() {
                let _ = WinUsb_Free(self.winusb);
            }
            if !self.file.is_null() && self.file != INVALID_HANDLE_VALUE {
                let _ = CloseHandle(self.file);
            }
        }
    }
}

struct InitWinUsbGuard {
    file: HANDLE,
    winusb: WINUSB_INTERFACE_HANDLE,
}

impl Drop for InitWinUsbGuard {
    fn drop(&mut self) {
        // SAFETY: Releases pre-Arc handles on early validation exit or error.
        unsafe {
            if !self.winusb.is_null() {
                let _ = WinUsb_Free(self.winusb);
            }
            if !self.file.is_null() && self.file != INVALID_HANDLE_VALUE {
                let _ = CloseHandle(self.file);
            }
        }
    }
}

fn wide_z(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UsbBackend {
    AppleMux1,
    RawWinUsb,
}

fn device_instance_key(path: &str) -> String {
    match path.split_once("#{") {
        Some((prefix, _)) => prefix.to_ascii_lowercase(),
        None => path.to_ascii_lowercase(),
    }
}

fn enumerate_interface_paths(guid: &GUID) -> Vec<String> {
    let mut paths = Vec::new();
    // SAFETY: Standard SetupAPI enumeration for the requested device interface GUID.
    let set = unsafe {
        SetupDiGetClassDevsW(
            guid,
            null(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if set == 0 || set == INVALID_HANDLE_VALUE as isize {
        return paths;
    }
    let _guard = DevInfoGuard(set);

    let mut index = 0u32;
    loop {
        let iface_size =
            u32::try_from(std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>()).unwrap_or(u32::MAX);
        let mut iface_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: iface_size,
            ..Default::default()
        };
        // SAFETY: `set` is a valid device information set and `iface_data.cbSize` matches its C size.
        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                set,
                null(),
                guid,
                index,
                &mut iface_data,
            )
        };
        if ok == 0 {
            // SAFETY: Thread-local Win32 error check immediately after SetupAPI call.
            if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                break;
            }
            break;
        }
        index = index.saturating_add(1);

        let mut required_bytes = 0u32;
        // SAFETY: Size probe call with null detail buffer.
        let _ = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                set,
                &iface_data,
                null_mut(),
                0,
                &mut required_bytes,
                null_mut(),
            )
        };
        // SAFETY: Checks expected insufficient buffer size error.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER || !(8..=32_768).contains(&required_bytes) {
            continue;
        }

        // On 64-bit Windows `sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)` in C is 8 (not packed(1) 6).
        let cb_size: u32 = if cfg!(target_pointer_width = "64") {
            8
        } else {
            6
        };
        let mut buf = vec![0u32; (required_bytes as usize).div_ceil(4)];
        buf[0] = cb_size;

        // SAFETY: `buf` is at least `required_bytes` long, 4-byte aligned, with `cbSize` set cleanly.
        let ok_detail = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                set,
                &iface_data,
                buf.as_mut_ptr().cast(),
                required_bytes,
                &mut required_bytes,
                null_mut(),
            )
        };
        if ok_detail == 0 {
            continue;
        }

        let byte_slice: &[u8] = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<u8>(),
                (required_bytes as usize).min(buf.len() * 4),
            )
        };
        if byte_slice.len() <= 4 {
            continue;
        }
        let (chunks, _) = byte_slice[4..].as_chunks::<2>();
        let mut wide_chars = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let code = u16::from_le_bytes(*chunk);
            if code == 0 {
                break;
            }
            wide_chars.push(code);
        }
        if !wide_chars.is_empty() {
            paths.push(String::from_utf16_lossy(&wide_chars));
        }
    }

    paths
}

#[cfg(test)]
pub fn enumerate_apple_winusb_paths() -> Vec<String> {
    enumerate_interface_paths(&GUID_APPLE_WINUSB)
}

fn select_usb_candidates(mux1_paths: Vec<String>, winusb_paths: Vec<String>) -> Vec<(String, UsbBackend)> {
    let mut candidates = Vec::new();
    let mut seen_instances = HashSet::new();
    for path in mux1_paths {
        seen_instances.insert(device_instance_key(&path));
        candidates.push((path, UsbBackend::AppleMux1));
    }
    for path in winusb_paths {
        let key = device_instance_key(&path);
        if seen_instances.insert(key) {
            candidates.push((path, UsbBackend::RawWinUsb));
        }
    }
    candidates
}

fn enumerate_apple_usb_candidates() -> Vec<(String, UsbBackend)> {
    select_usb_candidates(
        enumerate_interface_paths(&GUID_APPLE_MUX1),
        enumerate_interface_paths(&GUID_APPLE_WINUSB),
    )
}

fn read_serial_udid(winusb: WINUSB_INTERFACE_HANDLE, index: u8) -> Option<String> {
    if index == 0 {
        return None;
    }
    for lang_id in [0x0409u16, 0u16] {
        let mut buf = [0u8; 256];
        let buf_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut transferred = 0u32;
        // SAFETY: Valid WinUSB handle and stack descriptor buffer.
        let ok = unsafe {
            WinUsb_GetDescriptor(
                winusb,
                USB_STRING_DESCRIPTOR_TYPE as u8,
                index,
                lang_id,
                buf.as_mut_ptr(),
                buf_len,
                &mut transferred,
            )
        };
        if ok == 0 || transferred < 4 {
            continue;
        }
        let total = usize::from(buf[0]).min(transferred as usize);
        if total < 4 {
            continue;
        }
        let (chunks, _) = buf[2..total].as_chunks::<2>();
        let mut units = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            units.push(u16::from_le_bytes(*chunk));
        }
        let raw = String::from_utf16_lossy(&units);
        if let Some(udid) = normalize_usb_serial_to_udid(&raw) {
            return Some(udid);
        }
    }
    None
}

fn hash_location_id(path: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in path.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    h
}

fn set_pipe_bool(winusb: WINUSB_INTERFACE_HANDLE, pipe: u8, policy: u32, val: u8) -> bool {
    // SAFETY: `val` points to a valid 1-byte policy value matching `WINUSB_PIPE_POLICY`.
    unsafe { WinUsb_SetPipePolicy(winusb, pipe, policy, 1, (&raw const val).cast()) != 0 }
}

fn set_pipe_u32(winusb: WINUSB_INTERFACE_HANDLE, pipe: u8, policy: u32, val: u32) -> bool {
    let val_len = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `val` points to a valid 4-byte policy value matching `WINUSB_PIPE_POLICY`.
    unsafe {
        WinUsb_SetPipePolicy(
            winusb,
            pipe,
            policy,
            val_len,
            (&raw const val).cast(),
        ) != 0
    }
}

fn open_apple_winusb(device_path: &str) -> std::io::Result<Option<(UsbDeviceMeta, UsbPipeTransport)>> {
    let wide = wide_z(device_path);
    // SAFETY: Opening overlapped WinUSB device interface path returned by SetupAPI.
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }

    let mut guard = InitWinUsbGuard {
        file,
        winusb: null_mut(),
    };
    let mut winusb: WINUSB_INTERFACE_HANDLE = null_mut();
    // SAFETY: `file` is a valid WinUSB device handle.
    if unsafe { WinUsb_Initialize(guard.file, &mut winusb) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    guard.winusb = winusb;

    let mut dev_desc = USB_DEVICE_DESCRIPTOR::default();
    let dev_desc_len = u32::try_from(std::mem::size_of::<USB_DEVICE_DESCRIPTOR>()).unwrap_or(18);
    let mut dev_len = 0u32;
    // SAFETY: Reading standard 18-byte USB device descriptor into aligned struct.
    let ok_dev = unsafe {
        WinUsb_GetDescriptor(
            winusb,
            USB_DEVICE_DESCRIPTOR_TYPE as u8,
            0,
            0,
            (&raw mut dev_desc).cast(),
            dev_desc_len,
            &mut dev_len,
        )
    };
    if ok_dev == 0 || dev_desc.idVendor != APPLE_VID {
        return Ok(None);
    }
    let pid = dev_desc.idProduct;
    if !(APPLE_PID_LOW..=APPLE_PID_HIGH).contains(&pid) {
        return Ok(None);
    }

    let mut iface_desc = USB_INTERFACE_DESCRIPTOR::default();
    // SAFETY: Querying active alternate setting 0 on the WinUSB mux interface.
    if unsafe { WinUsb_QueryInterfaceSettings(winusb, 0, &mut iface_desc) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if iface_desc.bInterfaceClass != APPLE_USBMUX_CLASS
        || iface_desc.bInterfaceSubClass != APPLE_USBMUX_SUBCLASS
        || iface_desc.bInterfaceProtocol != APPLE_USBMUX_PROTOCOL
    {
        return Ok(None);
    }

    let mut pipe_in = 0u8;
    let mut pipe_out = 0u8;
    let mut out_max_pkt = 512usize;
    for ep in 0..iface_desc.bNumEndpoints {
        let mut pipe_info = WINUSB_PIPE_INFORMATION::default();
        // SAFETY: Valid WinUSB handle and pipe index `< bNumEndpoints`.
        if unsafe { WinUsb_QueryPipe(winusb, 0, ep, &mut pipe_info) } != 0
            && pipe_info.PipeType == UsbdPipeTypeBulk
        {
            if (pipe_info.PipeId & 0x80) != 0 {
                if pipe_in == 0 {
                    pipe_in = pipe_info.PipeId;
                }
            } else if pipe_out == 0 {
                pipe_out = pipe_info.PipeId;
                out_max_pkt = usize::from(pipe_info.MaximumPacketSize).max(64);
            }
        }
    }
    if pipe_in == 0 || pipe_out == 0 {
        return Ok(None);
    }

    let Some(udid) = read_serial_udid(winusb, dev_desc.iSerialNumber) else {
        return Ok(None);
    };

    let auto_zlp = set_pipe_bool(winusb, pipe_out, SHORT_PACKET_TERMINATE, 1);
    let _ = set_pipe_bool(winusb, pipe_out, AUTO_CLEAR_STALL, 1);
    let _ = set_pipe_u32(winusb, pipe_out, PIPE_TRANSFER_TIMEOUT, 10_000);
    let _ = set_pipe_bool(winusb, pipe_in, AUTO_CLEAR_STALL, 1);
    let _ = set_pipe_bool(winusb, pipe_in, RAW_IO, 0);
    let _ = set_pipe_u32(winusb, pipe_in, PIPE_TRANSFER_TIMEOUT, 0);
    // SAFETY: `winusb` is initialized and valid bulk pipes were discovered above.
    unsafe {
        let _ = WinUsb_ResetPipe(winusb, pipe_in);
        let _ = WinUsb_ResetPipe(winusb, pipe_out);
    }

    let speed: u64 = if dev_desc.bcdUSB >= 0x0300 {
        5_000_000_000
    } else {
        480_000_000
    };

    // Ownership transfers cleanly from `guard` to `Arc<WinUsbInner>`.
    let inner = Arc::new(WinUsbInner {
        file: guard.file,
        winusb: guard.winusb,
        pipe_in,
        pipe_out,
        aborted: AtomicBool::new(false),
    });
    guard.file = INVALID_HANDLE_VALUE;
    guard.winusb = null_mut();

    let (rx_tx, rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(128);
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(128);

    let read_inner = Arc::clone(&inner);
    if let Err(err) = std::thread::Builder::new()
        .name("signflow-winusb-in".into())
        .spawn(move || {
            let Ok(ev) = SyncEvent::new() else {
                read_inner.abort();
                return;
            };
            let mut buf = vec![0u8; WINUSB_READ_BUF_SIZE];
            let buf_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            while !read_inner.aborted.load(Ordering::Acquire) {
                ev.reset();
                let ov = UnsafeCell::new(OVERLAPPED {
                    hEvent: ev.0,
                    ..Default::default()
                });
                // SAFETY: `read_inner` owns open WinUSB handle; `ov` is inside `UnsafeCell`
                // and stays pinned on stack until `WinUsb_GetOverlappedResult` completes;
                // passing `null_mut()` for `LengthTransferred` avoids overlapped stack aliasing.
                let ok = unsafe {
                    WinUsb_ReadPipe(
                        read_inner.winusb,
                        read_inner.pipe_in,
                        buf.as_mut_ptr(),
                        buf_len,
                        null_mut(),
                        ov.get().cast_const(),
                    )
                };
                let b_wait = if ok != 0 {
                    0
                } else {
                    // SAFETY: Immediate Win32 error check after `WinUsb_ReadPipe`.
                    let err = unsafe { GetLastError() };
                    if err == 121 {
                        // ERROR_SEM_TIMEOUT on pipe_in wakes loop cleanly to re-check `aborted`.
                        continue;
                    }
                    if err != ERROR_IO_PENDING {
                        let _ = rx_tx.blocking_send(Err(std::io::Error::from_raw_os_error(
                            i32::try_from(err).unwrap_or(i32::MAX),
                        )));
                        break;
                    }
                    1
                };
                let mut transferred = 0u32;
                // SAFETY: Retrieves byte count once the overlapped read completes or blocks until completion.
                if unsafe {
                    WinUsb_GetOverlappedResult(
                        read_inner.winusb,
                        ov.get().cast_const(),
                        &mut transferred,
                        b_wait,
                    )
                } == 0
                {
                    let os_err = std::io::Error::last_os_error();
                    if os_err.raw_os_error() == Some(121) {
                        continue;
                    }
                    let _ = rx_tx.blocking_send(Err(os_err));
                    break;
                }
                if transferred > 0
                    && rx_tx
                        .blocking_send(Ok(buf[..transferred as usize].to_vec()))
                        .is_err()
                {
                    break;
                }
            }
        })
    {
        inner.abort();
        return Err(err);
    }

    let write_inner = Arc::clone(&inner);
    if let Err(err) = std::thread::Builder::new()
        .name("signflow-winusb-out".into())
        .spawn(move || {
            let Ok(ev) = SyncEvent::new() else {
                write_inner.abort();
                return;
            };
            let write_chunk = |chunk: &[u8]| -> std::io::Result<usize> {
                if write_inner.aborted.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "winusb write aborted",
                    ));
                }
                ev.reset();
                let ov = UnsafeCell::new(OVERLAPPED {
                    hEvent: ev.0,
                    ..Default::default()
                });
                let ptr = if chunk.is_empty() {
                    null()
                } else {
                    chunk.as_ptr()
                };
                let chunk_len = u32::try_from(chunk.len())
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "pipe chunk too large"))?;
                // SAFETY: `write_inner` owns open WinUSB handle; `ov` is inside `UnsafeCell`
                // and `chunk` stays valid until `WinUsb_GetOverlappedResult` completes;
                // passing `null_mut()` for `LengthTransferred` avoids overlapped stack aliasing.
                let ok = unsafe {
                    WinUsb_WritePipe(
                        write_inner.winusb,
                        write_inner.pipe_out,
                        ptr,
                        chunk_len,
                        null_mut(),
                        ov.get().cast_const(),
                    )
                };
                let b_wait = if ok != 0 {
                    0
                } else {
                    // SAFETY: Immediate Win32 error check after `WinUsb_WritePipe`.
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING {
                        return Err(std::io::Error::from_raw_os_error(
                            i32::try_from(err).unwrap_or(i32::MAX),
                        ));
                    }
                    1
                };
                let mut transferred = 0u32;
                // SAFETY: Retrieves byte count once the overlapped write finishes.
                if unsafe {
                    WinUsb_GetOverlappedResult(
                        write_inner.winusb,
                        ov.get().cast_const(),
                        &mut transferred,
                        b_wait,
                    )
                } == 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok((transferred as usize).min(chunk.len()))
            };
            let write_one = |data: &[u8]| -> std::io::Result<()> {
                write_all_chunks(&write_inner.aborted, data, write_chunk)
            };

            run_write_pump(
                &mut tx_rx,
                &write_inner.aborted,
                auto_zlp,
                out_max_pkt,
                write_one,
                || write_inner.abort(),
            );
        })
    {
        inner.abort();
        return Err(err);
    }

    let meta = UsbDeviceMeta {
        udid,
        product_id: pid,
        location_id: hash_location_id(device_path),
        connection_speed: speed,
    };
    let cancel_inner = Arc::clone(&inner);
    let cancel = Arc::new(move || cancel_inner.abort());

    Ok(Some((meta, UsbPipeTransport { rx, tx, cancel })))
}

fn write_all_chunks<F>(
    aborted: &AtomicBool,
    data: &[u8],
    mut write_chunk: F,
) -> std::io::Result<()>
where
    F: FnMut(&[u8]) -> std::io::Result<usize>,
{
    if data.is_empty() {
        let _ = write_chunk(data)?;
        return Ok(());
    }
    let mut offset = 0usize;
    while offset < data.len() {
        if aborted.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "usb pipe write aborted",
            ));
        }
        let max_end = offset.saturating_add(u32::MAX as usize).min(data.len());
        let written = write_chunk(&data[offset..max_end])?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "USB pipe write transferred 0 bytes",
            ));
        }
        offset += written;
    }
    Ok(())
}

struct AppleMuxInner {
    file: HANDLE,
    aborted: AtomicBool,
}

// SAFETY: File handle is wrapped in `Arc` and closed only once after all reader/writer threads exit.
unsafe impl Send for AppleMuxInner {}
// SAFETY: Concurrent overlapped DeviceIoControl operations on separate pipe handles are thread-safe.
unsafe impl Sync for AppleMuxInner {}

impl AppleMuxInner {
    fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        // SAFETY: `self.file` remains open while any `Arc<AppleMuxInner>` is alive.
        unsafe {
            let _ = CancelIoEx(self.file, null());
        }
    }
}

impl Drop for AppleMuxInner {
    fn drop(&mut self) {
        if !self.file.is_null() && self.file != INVALID_HANDLE_VALUE {
            // SAFETY: Final owner of `self.file` closes it once here.
            unsafe {
                let _ = CloseHandle(self.file);
            }
        }
    }
}

fn ioctl_overlapped(
    file: HANDLE,
    ev: &SyncEvent,
    code: u32,
    in_buf: Option<&[u8]>,
    out_buf: Option<&mut [u8]>,
) -> std::io::Result<usize> {
    ev.reset();
    let ov = UnsafeCell::new(OVERLAPPED {
        hEvent: ev.0,
        ..Default::default()
    });
    let (in_ptr, in_len) = match in_buf {
        Some(slice) if !slice.is_empty() => (
            slice.as_ptr().cast::<std::ffi::c_void>(),
            u32::try_from(slice.len()).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "ioctl input too large")
            })?,
        ),
        _ => (null(), 0),
    };
    let (out_ptr, out_len) = match out_buf {
        Some(slice) if !slice.is_empty() => (
            slice.as_mut_ptr().cast::<std::ffi::c_void>(),
            u32::try_from(slice.len()).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "ioctl output too large")
            })?,
        ),
        _ => (null_mut(), 0),
    };

    // SAFETY: `file` owns open overlapped handle, `ov` stays pinned in stack frame until
    // `GetOverlappedResult` completes, and input/output slices outlive this call.
    let ok = unsafe {
        DeviceIoControl(
            file,
            code,
            in_ptr,
            in_len,
            out_ptr,
            out_len,
            null_mut(),
            ov.get(),
        )
    };
    let b_wait = if ok != 0 {
        0
    } else {
        // SAFETY: Immediate Win32 error check after `DeviceIoControl`.
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(std::io::Error::from_raw_os_error(
                i32::try_from(err).unwrap_or(i32::MAX),
            ));
        }
        1
    };
    let mut transferred = 0u32;
    // SAFETY: Waits for completion and retrieves transferred byte count from kernel.
    if unsafe { GetOverlappedResult(file, ov.get().cast_const(), &mut transferred, b_wait) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(transferred as usize)
}

fn open_overlapped_handle(path: &str) -> std::io::Result<HANDLE> {
    let wide = wide_z(path);
    // SAFETY: Opens Win32 overlapped device interface handle.
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if file.is_null() || file == INVALID_HANDLE_VALUE {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(file)
    }
}

fn open_apple_mux1(device_path: &str) -> std::io::Result<Option<(UsbDeviceMeta, UsbPipeTransport)>> {
    let file = match open_overlapped_handle(device_path) {
        Ok(handle) => handle,
        Err(err)
            if err.raw_os_error() == Some(ERROR_NOT_SUPPORTED as i32)
                && !device_path.to_ascii_uppercase().contains("MUX1") =>
        {
            let suffixed = format!("{device_path}\\MUX1");
            open_overlapped_handle(&suffixed)?
        }
        Err(err) => return Err(err),
    };
    let mut guard = InitWinUsbGuard {
        file,
        winusb: null_mut(),
    };

    let ev = SyncEvent::new()?;
    let mut info_buf = [0u8; 36];
    let info_len = ioctl_overlapped(guard.file, &ev, IOCTL_USBAAPL_GET_INFO, None, Some(&mut info_buf))?;
    if info_len < 35 {
        return Ok(None);
    }
    let bcd_usb = u16::from_le_bytes([info_buf[10], info_buf[11]]);
    let vid = u16::from_le_bytes([info_buf[16], info_buf[17]]);
    let pid = u16::from_le_bytes([info_buf[18], info_buf[19]]);
    if vid != APPLE_VID || !(APPLE_PID_LOW..=APPLE_PID_HIGH).contains(&pid) {
        return Ok(None);
    }
    let num_endpoints = info_buf[30];
    let iface_class = info_buf[31];
    let iface_subclass = info_buf[32];
    let iface_protocol = info_buf[33];
    if iface_class != APPLE_USBMUX_CLASS
        || iface_subclass != APPLE_USBMUX_SUBCLASS
        || iface_protocol != APPLE_USBMUX_PROTOCOL
    {
        return Ok(None);
    }

    let mut pipe_in_idx = 0u8;
    let mut pipe_out_idx = 0u8;
    let mut out_max_pkt = 512usize;
    let max_pipes = num_endpoints.min(7);
    for pipe_idx in 1..=max_pipes {
        let mut in_p = [0u8; 24];
        in_p[0..4].copy_from_slice(&u32::from(pipe_idx).to_le_bytes());
        let mut out_p = [0u8; 24];
        let Ok(n) = ioctl_overlapped(
            guard.file,
            &ev,
            IOCTL_USBAAPL_QUERY_PIPE,
            Some(&in_p),
            Some(&mut out_p),
        ) else {
            continue;
        };
        if n < 12 {
            continue;
        }
        let max_pkt = u16::from_le_bytes([out_p[4], out_p[5]]);
        let pipe_id = out_p[6];
        let pipe_type = u32::from_le_bytes([out_p[8], out_p[9], out_p[10], out_p[11]]);
        if pipe_type == u32::try_from(UsbdPipeTypeBulk).unwrap_or(2) {
            if (pipe_id & 0x80) != 0 {
                if pipe_in_idx == 0 {
                    pipe_in_idx = pipe_idx;
                }
            } else if pipe_out_idx == 0 {
                pipe_out_idx = pipe_idx;
                out_max_pkt = usize::from(max_pkt).max(64);
            }
        }
    }
    if pipe_in_idx == 0 || pipe_out_idx == 0 {
        return Ok(None);
    }

    let mut ser_buf = [0u8; 256];
    let ser_len = ioctl_overlapped(
        guard.file,
        &ev,
        IOCTL_USBAAPL_GET_SERIAL,
        None,
        Some(&mut ser_buf),
    )?;
    let nul_pos = ser_buf[..ser_len]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ser_len);
    let raw_serial = String::from_utf8_lossy(&ser_buf[..nul_pos]);
    let Some(udid) = normalize_usb_serial_to_udid(&raw_serial) else {
        return Ok(None);
    };

    let _ = ioctl_overlapped(guard.file, &ev, ioctl_reset_pipe(pipe_in_idx), None, None);
    let _ = ioctl_overlapped(guard.file, &ev, ioctl_reset_pipe(pipe_out_idx), None, None);

    let speed: u64 = if bcd_usb >= 0x0300 {
        5_000_000_000
    } else {
        480_000_000
    };

    // Ownership transfers cleanly from `guard` to `Arc<AppleMuxInner>`.
    let inner = Arc::new(AppleMuxInner {
        file: guard.file,
        aborted: AtomicBool::new(false),
    });
    guard.file = INVALID_HANDLE_VALUE;

    let (rx_tx, rx) = mpsc::channel::<std::io::Result<Vec<u8>>>(128);
    let (tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let read_code = ioctl_read_pipe(pipe_in_idx);
    let write_code = ioctl_write_pipe(pipe_out_idx);

    let read_inner = Arc::clone(&inner);
    if let Err(err) = std::thread::Builder::new()
        .name("signflow-mux1-in".into())
        .spawn(move || {
            let Ok(ev) = SyncEvent::new() else {
                read_inner.abort();
                return;
            };
            let mut buf = vec![0u8; WINUSB_READ_BUF_SIZE];
            while !read_inner.aborted.load(Ordering::Acquire) {
                match ioctl_overlapped(read_inner.file, &ev, read_code, None, Some(&mut buf)) {
                    Ok(0) => {}
                    Ok(n) => {
                        if rx_tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = rx_tx.blocking_send(Err(err));
                        break;
                    }
                }
            }
        })
    {
        inner.abort();
        return Err(err);
    }

    let write_inner = Arc::clone(&inner);
    if let Err(err) = std::thread::Builder::new()
        .name("signflow-mux1-out".into())
        .spawn(move || {
            let Ok(ev) = SyncEvent::new() else {
                write_inner.abort();
                return;
            };
            let write_one = |data: &[u8]| -> std::io::Result<()> {
                write_all_chunks(&write_inner.aborted, data, |chunk| {
                    let in_opt = if chunk.is_empty() { None } else { Some(chunk) };
                    ioctl_overlapped(write_inner.file, &ev, write_code, in_opt, None)
                })
            };
            run_write_pump(
                &mut tx_rx,
                &write_inner.aborted,
                false,
                out_max_pkt,
                write_one,
                || write_inner.abort(),
            );
        })
    {
        inner.abort();
        return Err(err);
    }

    let meta = UsbDeviceMeta {
        udid,
        product_id: pid,
        location_id: hash_location_id(&device_instance_key(device_path)),
        connection_speed: speed,
    };
    let cancel_inner = Arc::clone(&inner);
    let cancel = Arc::new(move || cancel_inner.abort());

    Ok(Some((meta, UsbPipeTransport { rx, tx, cancel })))
}

struct TrackedUsb {
    device: Arc<UsbMuxDevice>,
    id: u32,
}

async fn sync_paths(
    registry: &Arc<MuxRegistry>,
    active: &mut HashMap<String, TrackedUsb>,
    retry_after: &mut HashMap<String, Instant>,
) {
    let candidates = match tokio::task::spawn_blocking(enumerate_apple_usb_candidates).await {
        Ok(list) => list,
        Err(_) => return,
    };
    let present: HashSet<String> = candidates.iter().map(|(p, _)| p.clone()).collect();

    // Detach unplugged or failed USB mux sessions.
    let stale: Vec<String> = active
        .iter()
        .filter_map(|(path, tracked)| {
            if !present.contains(path) || !tracked.device.is_alive() {
                Some(path.clone())
            } else {
                None
            }
        })
        .collect();
    for path in stale {
        if let Some(tracked) = active.remove(&path) {
            registry.detach_device(tracked.id).await;
        }
        retry_after.remove(&path);
    }

    retry_after.retain(|path, _| present.contains(path));

    // Attach newly visible Apple USB mux interfaces.
    let now = Instant::now();
    for (path, backend) in candidates {
        if active.contains_key(&path) {
            continue;
        }
        if retry_after.get(&path).is_some_and(|until| *until > now) {
            continue;
        }
        let open_path = path.clone();
        let still_wanted = Arc::new(AtomicBool::new(true));
        struct AbandonGuard(Arc<AtomicBool>);
        impl Drop for AbandonGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _abandon_guard = AbandonGuard(Arc::clone(&still_wanted));
        let opened = tokio::task::spawn_blocking(move || {
            let res = match backend {
                UsbBackend::AppleMux1 => open_apple_mux1(&open_path),
                UsbBackend::RawWinUsb => open_apple_winusb(&open_path),
            };
            if !still_wanted.load(Ordering::Acquire)
                && let Ok(Some((_, ref tr))) = res
            {
                (tr.cancel)();
            }
            res
        })
        .await;
        drop(_abandon_guard);
        match opened {
            Ok(Ok(Some((meta, transport)))) => {
                let id = registry.next_id();
                match UsbMuxDevice::start(id, meta, transport).await {
                    Ok(device) => {
                        registry.attach_device(Arc::clone(&device)).await;
                        active.insert(path.clone(), TrackedUsb { device, id });
                        retry_after.remove(&path);
                    }
                    Err(_) => {
                        retry_after.insert(path, now + Duration::from_secs(2));
                    }
                }
            }
            Ok(Ok(None)) => {
                // Non-mux Apple interface (e.g., DFU/Recovery); avoid tight re-open loop.
                retry_after.insert(path, now + Duration::from_secs(3));
            }
            _ => {
                retry_after.insert(path, now + Duration::from_secs(2));
            }
        }
    }
}

pub struct WinUsbWatcher {
    active: HashMap<String, TrackedUsb>,
    retry_after: HashMap<String, Instant>,
}

impl WinUsbWatcher {
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            retry_after: HashMap::new(),
        }
    }

    pub async fn scan_once(&mut self, registry: &Arc<MuxRegistry>) {
        sync_paths(registry, &mut self.active, &mut self.retry_after).await;
    }

    pub async fn run(mut self, registry: Arc<MuxRegistry>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(Duration::from_millis(500));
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
                _ = interval.tick() => {
                    self.scan_once(&registry).await;
                }
            }
        }

        for (_, tracked) in self.active.drain() {
            registry.detach_device(tracked.id).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h6_winusb_enumeration_smoke_test_never_panics() {
        let paths = enumerate_apple_winusb_paths();
        for p in &paths {
            assert!(!p.is_empty());
        }
    }

    #[test]
    fn c5_p1_p7_winusb_write_pump_aborts_on_error_and_skips_zlp_when_aborted() {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        tx.blocking_send(vec![0xABu8; 512]).unwrap();
        drop(tx);

        // 1. If write fails, abort hook MUST be invoked before exiting and ZLP is skipped.
        let aborted_flag = AtomicBool::new(false);
        let mut abort_called = false;
        let mut writes = 0usize;
        run_write_pump(
            &mut rx,
            &aborted_flag,
            false,
            512,
            |_pkt| {
                writes += 1;
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe failed"))
            },
            || {
                abort_called = true;
                aborted_flag.store(true, Ordering::Release);
            },
        );
        assert!(abort_called, "write error must invoke write_inner.abort()");
        assert_eq!(writes, 1);

        // 2. If abort triggers during chunk write before ZLP, ZLP write MUST be skipped.
        let (tx2, mut rx2) = mpsc::channel::<Vec<u8>>(8);
        tx2.blocking_send(vec![0xCDu8; 512]).unwrap();
        drop(tx2);
        let aborted2 = AtomicBool::new(false);
        let mut saw_empty_zlp = false;
        run_write_pump(
            &mut rx2,
            &aborted2,
            false,
            512,
            |pkt| {
                if pkt.is_empty() {
                    saw_empty_zlp = true;
                } else {
                    aborted2.store(true, Ordering::Release);
                }
                Ok(())
            },
            || {},
        );
        assert!(!saw_empty_zlp, "ZLP write must be skipped once aborted is set");
    }

    #[test]
    fn apple_mux1_ioctls_and_instance_dedup_match_apple_usb_filter_contract() {
        assert_eq!(ioctl_read_pipe(1), 0x0022_0196);
        assert_eq!(ioctl_read_pipe(2), 0x0022_019A);
        assert_eq!(ioctl_write_pipe(1), 0x0022_01B5);
        assert_eq!(ioctl_write_pipe(2), 0x0022_01B9);
        assert_eq!(ioctl_reset_pipe(1), 0x0022_01F4);
        assert_eq!(ioctl_reset_pipe(2), 0x0022_01F8);

        let mux1 = r"\\?\USB#VID_05AC&PID_12A8&MI_01#7&23998282&0&0001#{f0b32be3-6678-4879-9230-e43845d805ee}\MUX1".to_owned();
        let winusb_same = r"\\?\usb#vid_05ac&pid_12a8&mi_01#7&23998282&0&0001#{664be590-54bd-4964-8a8c-6cd1314f6dc2}".to_owned();
        let winusb_other = r"\\?\usb#vid_05ac&pid_1227#6&111111&0&1#{664be590-54bd-4964-8a8c-6cd1314f6dc2}".to_owned();

        let selected = select_usb_candidates(
            vec![mux1.clone()],
            vec![winusb_same, winusb_other.clone()],
        );
        assert_eq!(
            selected,
            vec![
                (mux1, UsbBackend::AppleMux1),
                (winusb_other, UsbBackend::RawWinUsb),
            ]
        );
    }
}
