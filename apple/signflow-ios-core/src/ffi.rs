use crate::{
    auth::{AuthRespondRequest, AuthStartRequest, auth_cancel, auth_respond, auth_start, runtime as auth_runtime},
    lockdown::LoopbackLockdown,
    pairing::ParsedPairing,
    refresh::{RefreshConfig, refresh_configured_apps},
    vault::{decode_key_b64, open_bytes, seal_bytes},
};
use rootcause::prelude::*;
use serde_json::json;
use std::{
    ffi::{CStr, CString},
    os::raw::c_char,
    panic::{UnwindSafe, catch_unwind},
    path::Path,
    ptr,
};

#[repr(C)]
pub struct SignflowFfiResult {
    pub ok: i32,
    pub json_utf8: *mut c_char,
    pub error_utf8: *mut c_char,
}

fn to_c_string(text: &str) -> *mut c_char {
    let cleaned = if text.as_bytes().contains(&0) {
        text.replace('\0', " ")
    } else {
        text.to_owned()
    };
    match CString::new(cleaned) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

unsafe fn read_cstr<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, Report> {
    if ptr.is_null() {
        bail!("missing required parameter: {name}");
    }
    // SAFETY: Caller guarantees non-null `ptr` points to a NUL-terminated C string valid for the call.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let text = cstr.to_str().context("parameter is not valid UTF-8")?;
    Ok(text)
}

fn run_ffi<F>(f: F) -> SignflowFfiResult
where
    F: FnOnce() -> Result<String, Report> + UnwindSafe,
{
    match catch_unwind(f) {
        Ok(Ok(json_str)) => SignflowFfiResult {
            ok: 1,
            json_utf8: to_c_string(&json_str),
            error_utf8: ptr::null_mut(),
        },
        Ok(Err(err)) => SignflowFfiResult {
            ok: 0,
            json_utf8: ptr::null_mut(),
            error_utf8: to_c_string(&format!("{err:#}")),
        },
        Err(_) => SignflowFfiResult {
            ok: 0,
            json_utf8: ptr::null_mut(),
            error_utf8: to_c_string("internal panic in signflow_ios_core"),
        },
    }
}

/// Validates a `.mobiledevicepairing` file and returns a redacted JSON summary.
///
/// # Safety
/// `pairing_path_utf8` must be a valid non-null NUL-terminated UTF-8 C string, and the
/// returned `SignflowFfiResult` must be freed via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_validate_pairing_json(
    pairing_path_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let path_str = unsafe { read_cstr(pairing_path_utf8, "pairing_path_utf8")? };
        let parsed = ParsedPairing::from_file(Path::new(path_str))?;
        serde_json::to_string(&parsed.summary()).map_err(|e| report!("JSON encode failed: {e}").into_dynamic())
    })
}

/// Seals a JSON payload using AES-256-GCM bound to AAD and a base64 32-byte key.
///
/// # Safety
/// All pointer arguments must be valid NUL-terminated UTF-8 C strings; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_vault_seal(
    key_b64_utf8: *const c_char,
    aad_utf8: *const c_char,
    plaintext_json_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let key_b64 = unsafe { read_cstr(key_b64_utf8, "key_b64_utf8")? };
        let aad = unsafe { read_cstr(aad_utf8, "aad_utf8")? };
        let plain = unsafe { read_cstr(plaintext_json_utf8, "plaintext_json_utf8")? };
        let key = decode_key_b64(key_b64)?;
        let envelope = seal_bytes(&key, aad.as_bytes(), plain.as_bytes())?;
        Ok(json!({ "version": crate::vault::VAULT_VERSION, "envelope": envelope }).to_string())
    })
}

/// Opens and authenticates an AES-256-GCM vault envelope.
///
/// # Safety
/// All pointer arguments must be valid NUL-terminated UTF-8 C strings; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_vault_open(
    key_b64_utf8: *const c_char,
    aad_utf8: *const c_char,
    envelope_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let key_b64 = unsafe { read_cstr(key_b64_utf8, "key_b64_utf8")? };
        let aad = unsafe { read_cstr(aad_utf8, "aad_utf8")? };
        let envelope = unsafe { read_cstr(envelope_utf8, "envelope_utf8")? };
        let key = decode_key_b64(key_b64)?;
        let plain = open_bytes(&key, aad.as_bytes(), envelope)?;
        let plain_str = std::str::from_utf8(&plain).context("decrypted payload is not UTF-8")?;
        Ok(json!({ "plaintext_json": plain_str }).to_string())
    })
}

/// Connects to loopback `lockdownd` using pinned pairing TLS and returns verified device telemetry.
///
/// # Safety
/// String pointers must be valid NUL-terminated UTF-8 C strings; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_probe_loopback(
    host_utf8: *const c_char,
    port: u16,
    pairing_path_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let host = unsafe { read_cstr(host_utf8, "host_utf8")? };
        let pairing_path = unsafe { read_cstr(pairing_path_utf8, "pairing_path_utf8")? };
        let pairing = ParsedPairing::from_file(Path::new(pairing_path))?;
        let rt = auth_runtime()?;
        let info = rt.block_on(async {
            let mut client = LoopbackLockdown::connect_loopback(host, port, &pairing).await?;
            let probe = client.probe_device_info().await?;
            client.close().await;
            Ok::<_, Report>(probe)
        })?;
        serde_json::to_string(&info).map_err(|e| report!("JSON encode failed: {e}").into_dynamic())
    })
}

/// Lists user-installed applications over loopback `installation_proxy`.
///
/// # Safety
/// String pointers must be valid NUL-terminated UTF-8 C strings; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_list_installed_apps(
    host_utf8: *const c_char,
    port: u16,
    pairing_path_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let host = unsafe { read_cstr(host_utf8, "host_utf8")? };
        let pairing_path = unsafe { read_cstr(pairing_path_utf8, "pairing_path_utf8")? };
        let pairing = ParsedPairing::from_file(Path::new(pairing_path))?;
        let rt = auth_runtime()?;
        let apps = rt.block_on(async {
            let mut client = LoopbackLockdown::connect_loopback(host, port, &pairing).await?;
            let list = client.list_installed_user_apps().await?;
            client.close().await;
            Ok::<_, Report>(list)
        })?;
        serde_json::to_string(&apps).map_err(|e| report!("JSON encode failed: {e}").into_dynamic())
    })
}

/// Re-signs and installs configured IPA files over the local loopback tunnel.
///
/// # Safety
/// `config_json_utf8` must be a valid NUL-terminated UTF-8 C string; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_refresh_apps(
    config_json_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let cfg_str = unsafe { read_cstr(config_json_utf8, "config_json_utf8")? };
        let cfg: RefreshConfig =
            serde_json::from_str(cfg_str).context("invalid refresh config JSON")?;
        let rt = auth_runtime()?;
        let outcome = rt.block_on(refresh_configured_apps(&cfg))?;
        serde_json::to_string(&outcome)
            .map_err(|e| report!("JSON encode failed: {e}").into_dynamic())
    })
}

/// Begins interactive Apple ID login, returning either a 2FA challenge handle or ready credentials + teams.
///
/// # Safety
/// `request_json_utf8` must be a valid NUL-terminated UTF-8 C string; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_auth_start(request_json_utf8: *const c_char) -> SignflowFfiResult {
    run_ffi(|| {
        let req_str = unsafe { read_cstr(request_json_utf8, "request_json_utf8")? };
        let req: AuthStartRequest =
            serde_json::from_str(req_str).context("invalid auth start JSON")?;
        let step = auth_start(req)?;
        serde_json::to_string(&step).map_err(|e| report!("JSON encode failed: {e}").into_dynamic())
    })
}

/// Advances an in-flight Apple ID 2FA login handle (code submission, SMS dispatch, resend, or abort).
///
/// # Safety
/// `request_json_utf8` must be a valid NUL-terminated UTF-8 C string; caller frees the result via `signflow_free_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_auth_respond(
    request_json_utf8: *const c_char,
) -> SignflowFfiResult {
    run_ffi(|| {
        let req_str = unsafe { read_cstr(request_json_utf8, "request_json_utf8")? };
        let req: AuthRespondRequest =
            serde_json::from_str(req_str).context("invalid auth respond JSON")?;
        let step = auth_respond(req)?;
        serde_json::to_string(&step).map_err(|e| report!("JSON encode failed: {e}").into_dynamic())
    })
}

/// Cancels an active Apple ID 2FA session handle, returning 1 if removed or 0 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn signflow_auth_cancel(handle: u64) -> i32 {
    if catch_unwind(|| i32::from(auth_cancel(handle))).unwrap_or(0) != 0 {
        1
    } else {
        0
    }
}

/// Frees buffers allocated in a `SignflowFfiResult`.
///
/// # Safety
/// `result` must originate from one of this library's `signflow_*` functions and must only be freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signflow_free_result(result: SignflowFfiResult) {
    if !result.json_utf8.is_null() {
        // SAFETY: Pointer was allocated by `CString::into_raw` inside this crate.
        unsafe { drop(CString::from_raw(result.json_utf8)) };
    }
    if !result.error_utf8.is_null() {
        // SAFETY: Pointer was allocated by `CString::into_raw` inside this crate.
        unsafe { drop(CString::from_raw(result.error_utf8)) };
    }
}
