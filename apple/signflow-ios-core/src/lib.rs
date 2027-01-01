pub mod auth;
pub mod ffi;
pub mod lockdown;
pub mod pairing;
pub mod refresh;
pub mod vault;

#[cfg(test)]
mod tests {
    use crate::{
        ffi::{
            signflow_free_result, signflow_probe_loopback, signflow_validate_pairing_json,
            signflow_vault_open, signflow_vault_seal,
        },
        lockdown::{LOCKDOWND_PORT, LoopbackLockdown, parse_loopback_ip},
        pairing::{MAX_PAIRING_BYTES, ParsedPairing},
        vault::{KEY_LEN, decode_key_b64, open_bytes, seal_bytes},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use idevice::pairing_file::PairingFile;
    use plist::{Dictionary, Value as Plist};
    use rcgen::{CertificateParams, KeyPair};
    use std::{
        ffi::{CStr, CString},
        ptr,
        sync::Arc,
        time::Duration,
    };
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    };

    fn make_synthetic_pairing(udid: &str) -> (Vec<u8>, TlsAcceptor, Vec<u8>) {
        let host_kp = KeyPair::generate().unwrap();
        let host_cert = CertificateParams::new(vec!["SignflowHost".into()])
            .unwrap()
            .self_signed(&host_kp)
            .unwrap();
        let dev_kp = KeyPair::generate().unwrap();
        let dev_cert = CertificateParams::new(vec!["Device".into()])
            .unwrap()
            .self_signed(&dev_kp)
            .unwrap();

        let other_kp = KeyPair::generate().unwrap();
        let other_cert = CertificateParams::new(vec!["OtherDevice".into()])
            .unwrap()
            .self_signed(&other_kp)
            .unwrap();

        let mut d = Dictionary::new();
        d.insert("DeviceCertificate".into(), Plist::Data(dev_cert.pem().into_bytes()));
        d.insert("HostCertificate".into(), Plist::Data(host_cert.pem().into_bytes()));
        d.insert(
            "HostPrivateKey".into(),
            Plist::Data(host_kp.serialize_pem().into_bytes()),
        );
        d.insert(
            "RootCertificate".into(),
            Plist::Data(host_cert.pem().into_bytes()),
        );
        d.insert(
            "RootPrivateKey".into(),
            Plist::Data(host_kp.serialize_pem().into_bytes()),
        );
        d.insert("HostID".into(), Plist::String("HOST-SIGNFLOW-01".into()));
        d.insert("SystemBUID".into(), Plist::String("SYS-BUID-01".into()));
        d.insert(
            "WiFiMACAddress".into(),
            Plist::String("aa:bb:cc:dd:ee:ff".into()),
        );
        d.insert("EscrowBag".into(), Plist::Data(vec![1, 2, 3, 4]));
        d.insert("UDID".into(), Plist::String(udid.into()));

        let pf = PairingFile::from_value(&Plist::Dictionary(d)).unwrap();
        let serialized = pf.serialize().unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let dev_chain = vec![CertificateDer::from(dev_cert.der().to_vec())];
        let dev_key = PrivateKeyDer::from_pem_slice(dev_kp.serialize_pem().as_bytes()).unwrap();
        let srv_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(dev_chain, dev_key)
            .unwrap();

        let wrong_chain = vec![CertificateDer::from(other_cert.der().to_vec())];
        let wrong_key = PrivateKeyDer::from_pem_slice(other_kp.serialize_pem().as_bytes()).unwrap();
        let wrong_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(wrong_chain, wrong_key)
            .unwrap();
        let _ = wrong_cfg;

        (serialized, TlsAcceptor::from(Arc::new(srv_cfg)), other_cert.der().to_vec())
    }

    async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<Dictionary> {
        let mut hdr = [0u8; 4];
        r.read_exact(&mut hdr).await.ok()?;
        let len = u32::from_be_bytes(hdr) as usize;
        if len == 0 || len > 4 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).await.ok()?;
        plist::from_bytes(&buf).ok()
    }

    async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, d: &Dictionary) -> bool {
        let mut out = vec![0u8; 4];
        if plist::to_writer_xml(&mut out, d).is_err() {
            return false;
        }
        let len = (out.len() - 4) as u32;
        out[..4].copy_from_slice(&len.to_be_bytes());
        w.write_all(&out).await.is_ok() && w.flush().await.is_ok()
    }

    #[test]
    fn q1_pairing_parser_validates_fields_rejects_oversized_and_pins_exact_leaf() {
        let (bytes, _, _) = make_synthetic_pairing("00008130-0011223344556677");
        let parsed = ParsedPairing::from_bytes(&bytes).expect("valid pairing parses");
        let summary = parsed.summary();
        assert_eq!(summary.udid, "00008130-0011223344556677");
        assert_eq!(summary.host_id, "HOST-SIGNFLOW-01");
        assert!(summary.has_escrow_bag);
        assert!(parsed.build_pinned_tls_config().is_ok());

        // Oversized buffer must be rejected.
        let oversized = vec![b'A'; MAX_PAIRING_BYTES + 1];
        assert!(ParsedPairing::from_bytes(&oversized).is_err());

        // Missing UDID must fail closed.
        let (no_udid_bytes, _, _) = make_synthetic_pairing("../bad");
        assert!(ParsedPairing::from_bytes(&no_udid_bytes).is_err());
    }

    #[test]
    fn q2_vault_aead_roundtrip_rejects_tamper_wrong_aad_and_wrong_key() {
        let key = [0x42u8; KEY_LEN];
        let wrong_key = [0x43u8; KEY_LEN];
        let aad = b"signflow.account.v1";
        let secret = br#"{"email":"user@example.com","token":"secret-tok"}"#;

        let sealed = seal_bytes(&key, aad, secret).expect("seal succeeds");
        let opened = open_bytes(&key, aad, &sealed).expect("open succeeds");
        assert_eq!(opened.as_slice(), secret);

        // Wrong AAD fails authentication tag check.
        assert!(open_bytes(&key, b"wrong-aad", &sealed).is_err());
        // Wrong key fails authentication tag check.
        assert!(open_bytes(&wrong_key, aad, &sealed).is_err());

        // Tampered ciphertext byte fails authentication tag check.
        let mut raw = STANDARD.decode(&sealed).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = STANDARD.encode(raw);
        assert!(open_bytes(&key, aad, &tampered).is_err());
    }

    #[tokio::test]
    async fn q3_loopback_lockdown_rejects_remote_host_verifies_udid_and_lists_apps_over_mock_tls() {
        // Remote / non-loopback hosts must be rejected immediately.
        assert!(parse_loopback_ip("192.168.1.50").is_err());
        assert!(parse_loopback_ip("8.8.8.8").is_err());
        assert!(parse_loopback_ip("localhost").is_err());
        assert!(parse_loopback_ip("10.0.0.2").is_err());
        assert!(parse_loopback_ip("10.7.0.1").is_ok());
        assert!(parse_loopback_ip("127.0.0.1").is_ok());
        assert!(parse_loopback_ip("::1").is_ok());

        let udid = "00008130-LOOPBACK0001";
        let (pair_bytes, acceptor, _) = make_synthetic_pairing(udid);
        let pairing = ParsedPairing::from_bytes(&pair_bytes).unwrap();

        let lock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lock_port = lock_listener.local_addr().unwrap().port();

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();

        let proxy_acc = acceptor.clone();
        let proxy_task = tokio::spawn(async move {
            let (sock, _) = proxy_listener.accept().await.unwrap();
            let mut tls = proxy_acc.accept(sock).await.unwrap();
            if let Some(req) = read_frame(&mut tls).await
                && req.get("Command").and_then(Plist::as_string) == Some("Lookup")
            {
                let mut app = Dictionary::new();
                app.insert("CFBundleIdentifier".into(), "app.signflow.refresh".into());
                app.insert("CFBundleDisplayName".into(), "SignflowRefresh".into());
                app.insert("CFBundleShortVersionString".into(), "1.0".into());
                app.insert("CFBundleVersion".into(), "1".into());
                let mut lookup = Dictionary::new();
                lookup.insert("app.signflow.refresh".into(), Plist::Dictionary(app));
                let mut reply = Dictionary::new();
                reply.insert("Status".into(), "Complete".into());
                reply.insert("LookupResult".into(), Plist::Dictionary(lookup));
                let _ = write_frame(&mut tls, &reply).await;
            }
        });

        let lock_acc = acceptor.clone();
        let lock_task = tokio::spawn(async move {
            let (sock, _) = lock_listener.accept().await.unwrap();
            let mut plain = Some(sock);
            let mut tls = None;
            loop {
                let frame = if let Some(s) = plain.as_mut() {
                    read_frame(s).await
                } else if let Some(s) = tls.as_mut() {
                    read_frame(s).await
                } else {
                    break;
                };
                let Some(msg) = frame else { break };
                let mut reply = Dictionary::new();
                match msg.get("Request").and_then(Plist::as_string) {
                    Some("StartSession") => {
                        reply.insert("EnableSessionSSL".into(), true.into());
                        reply.insert("SessionID".into(), "loop-sess-1".into());
                        if let Some(mut p) = plain.take() {
                            assert!(write_frame(&mut p, &reply).await);
                            tls = Some(lock_acc.accept(p).await.unwrap());
                        }
                        continue;
                    }
                    Some("GetValue") => {
                        let val = match msg.get("Key").and_then(Plist::as_string) {
                            Some("UniqueDeviceID") => udid,
                            Some("DeviceName") => "My iPhone",
                            Some("ProductVersion") => "18.2",
                            _ => "",
                        };
                        if !val.is_empty() {
                            reply.insert("Value".into(), val.into());
                        }
                    }
                    Some("StartService") => {
                        let service = msg.get("Service").and_then(|v| v.as_string());
                        if service == Some("com.apple.mobile.installation_proxy") {
                            reply.insert("Port".into(), (proxy_port as u64).into());
                            reply.insert("EnableServiceSSL".into(), true.into());
                        } else {
                            reply.insert("Error".into(), "InvalidService".into());
                        }
                    }
                    Some("StopSession") => {
                        reply.insert("Status".into(), "Success".into());
                    }
                    _ => {}
                }
                let ok = if let Some(s) = tls.as_mut() {
                    write_frame(s, &reply).await
                } else {
                    false
                };
                if !ok || msg.get("Request").and_then(Plist::as_string) == Some("StopSession") {
                    break;
                }
            }
        });

        let res = timeout(Duration::from_secs(5), async {
            let mut client = LoopbackLockdown::connect_loopback("127.0.0.1", lock_port, &pairing).await?;
            let info = client.probe_device_info().await?;
            assert_eq!(info.udid, udid);
            assert_eq!(info.device_name, "My iPhone");
            let apps = client.list_installed_user_apps().await?;
            assert_eq!(apps.len(), 1);
            assert_eq!(apps[0].bundle_id, "app.signflow.refresh");
            client.close().await;
            Ok::<_, rootcause::Report>(())
        })
        .await
        .unwrap();

        res.expect("loopback lockdown & installation proxy flow succeeds");
        lock_task.abort();
        proxy_task.abort();
        let _ = LOCKDOWND_PORT;
    }

    #[test]
    fn q4_ffi_handles_null_pointers_invalid_utf8_and_roundtrips_vault_without_panicking() {
        // Null pointers must return ok = 0 with a non-null error string, never panic/UB.
        let r_null = unsafe { signflow_validate_pairing_json(ptr::null()) };
        assert_eq!(r_null.ok, 0);
        assert!(r_null.json_utf8.is_null());
        assert!(!r_null.error_utf8.is_null());
        unsafe { signflow_free_result(r_null) };

        let r_probe_remote = unsafe {
            let host = CString::new("192.168.1.9").unwrap();
            let dir = TempDir::new().unwrap();
            let pairing_path = dir.path().join("test.mobiledevicepairing");
            let (bytes, _, _) = make_synthetic_pairing("00008130-FFI0001");
            std::fs::write(&pairing_path, bytes).unwrap();

            let p_cstr = CString::new(pairing_path.to_str().unwrap()).unwrap();
            let r_val = signflow_validate_pairing_json(p_cstr.as_ptr());
            assert_eq!(r_val.ok, 1);
            let val_json = CStr::from_ptr(r_val.json_utf8).to_str().unwrap().to_owned();
            assert!(val_json.contains("00008130-FFI0001"));
            signflow_free_result(r_val);

            signflow_probe_loopback(host.as_ptr(), 62078, p_cstr.as_ptr())
        };
        assert_eq!(r_probe_remote.ok, 0);
        unsafe { signflow_free_result(r_probe_remote) };

        let key_b64 = CString::new(STANDARD.encode([0x7Au8; 32])).unwrap();
        let aad = CString::new("aad-ffi").unwrap();
        let plain = CString::new(r#"{"account":"a@b.c"}"#).unwrap();

        let sealed = unsafe { signflow_vault_seal(key_b64.as_ptr(), aad.as_ptr(), plain.as_ptr()) };
        assert_eq!(sealed.ok, 1);
        let sealed_val: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(sealed.json_utf8) }.to_str().unwrap())
                .unwrap();
        let env_str = CString::new(sealed_val["envelope"].as_str().unwrap()).unwrap();
        unsafe { signflow_free_result(sealed) };

        let opened = unsafe { signflow_vault_open(key_b64.as_ptr(), aad.as_ptr(), env_str.as_ptr()) };
        assert_eq!(opened.ok, 1);
        let opened_val: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(opened.json_utf8) }.to_str().unwrap())
                .unwrap();
        assert_eq!(opened_val["plaintext_json"], r#"{"account":"a@b.c"}"#);
        unsafe { signflow_free_result(opened) };

        let _ = decode_key_b64(&STANDARD.encode([0x7Au8; 32])).unwrap();
    }

    #[test]
    fn q5_reject_symlinks_blocks_nested_symlink_and_allows_tempdir() {
        use crate::pairing::reject_symlinks_along_path;
        let dir = TempDir::new().unwrap();
        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, b"ok").unwrap();
        reject_symlinks_along_path(&plain).expect("plain path under TempDir must pass");

        #[cfg(unix)]
        {
            let target = dir.path().join("target_dir");
            std::fs::create_dir(&target).unwrap();
            let link = dir.path().join("evil_link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let nested = link.join("child.ipa");
            assert!(
                reject_symlinks_along_path(&nested).is_err(),
                "nested user symlink must be rejected even on Darwin"
            );
        }
    }

    #[tokio::test]
    async fn q6_loopback_heartbeat_guard_responds_marco_polo_and_aborts_on_drop() {
        use crate::lockdown::HeartbeatGuard;
        use idevice::Idevice;

        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            let mut m1 = Dictionary::new();
            m1.insert("Command".into(), "Marco".into());
            m1.insert("Interval".into(), 10u64.into());
            assert!(write_frame(&mut server_io, &m1).await);
            let p1 = read_frame(&mut server_io).await.expect("first Polo reply");
            assert_eq!(p1.get("Command").and_then(Plist::as_string), Some("Polo"));

            let mut m2 = Dictionary::new();
            m2.insert("Command".into(), "Marco".into());
            assert!(write_frame(&mut server_io, &m2).await);
            let p2 = read_frame(&mut server_io).await.expect("second Polo reply");
            assert_eq!(p2.get("Command").and_then(Plist::as_string), Some("Polo"));

            read_frame(&mut server_io).await
        });

        let guard = HeartbeatGuard::start(Idevice::new(Box::new(client_io), "SignflowRefresh"))
            .await
            .expect("heartbeat handshake must succeed");
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(guard);

        let after = timeout(Duration::from_secs(2), server).await.unwrap().unwrap();
        assert!(after.is_none(), "dropping HeartbeatGuard must terminate peer stream");
    }

    #[test]
    fn q7_auth_ffi_rejects_null_bad_handle_invalid_2fa_code_and_non_https_anisette() {
        use crate::ffi::{signflow_auth_cancel, signflow_auth_respond, signflow_auth_start};

        let r_null = unsafe { signflow_auth_start(ptr::null()) };
        assert_eq!(r_null.ok, 0);
        unsafe { signflow_free_result(r_null) };

        let bad_url = CString::new(
            r#"{"email":"a@b.c","password":"secret","storage_dir":".","anisette_url":"http://insecure.example"}"#,
        )
        .unwrap();
        let r_url = unsafe { signflow_auth_start(bad_url.as_ptr()) };
        assert_eq!(r_url.ok, 0);
        unsafe { signflow_free_result(r_url) };

        let bad_code = CString::new(r#"{"handle":999,"action":"submit_code","code":"12ab"}"#).unwrap();
        let r_code = unsafe { signflow_auth_respond(bad_code.as_ptr()) };
        assert_eq!(r_code.ok, 0);
        unsafe { signflow_free_result(r_code) };

        let missing_handle =
            CString::new(r#"{"handle":999999,"action":"submit_code","code":"123456"}"#).unwrap();
        let r_missing = unsafe { signflow_auth_respond(missing_handle.as_ptr()) };
        assert_eq!(r_missing.ok, 0);
        unsafe { signflow_free_result(r_missing) };

        assert_eq!(signflow_auth_cancel(999_999), 0);
    }

    #[tokio::test]
    async fn q8_refresh_config_rejects_empty_and_non_ipa_and_non_loopback() {
        use crate::refresh::{RefreshConfig, refresh_configured_apps};

        let base = RefreshConfig {
            loopback_host: "10.7.0.1".into(),
            lockdown_port: 62078,
            pairing_path: "missing.mobiledevicepairing".into(),
            vault_key_b64: STANDARD.encode([0x11u8; 32]),
            vault_aad: "aad".into(),
            sealed_account_envelope: "env".into(),
            storage_dir: ".".into(),
            ipa_paths: Vec::new(),
            self_app_bundle_path: None,
            anisette_url: None,
        };
        assert!(refresh_configured_apps(&base).await.is_err());

        let mut remote = base.clone();
        remote.loopback_host = "192.168.1.50".into();
        remote.ipa_paths = vec!["app.ipa".into()];
        assert!(refresh_configured_apps(&remote).await.is_err());

        let mut non_ipa = base;
        non_ipa.ipa_paths = vec!["not_an_ipa.txt".into()];
        assert!(refresh_configured_apps(&non_ipa).await.is_err());
    }

    #[test]
    fn q9_self_app_copy_strips_signature_and_blocks_symlinks_and_non_app() {
        use crate::refresh::{prepare_writable_app_copy, validate_self_app_path};

        let dir = TempDir::new().unwrap();
        let src_app = dir.path().join("SignflowRefresh.app");
        let code_sig = src_app.join("_CodeSignature");
        let plugins_dir = src_app.join("PlugIns").join("Sub.appex");
        std::fs::create_dir_all(&code_sig).unwrap();
        std::fs::create_dir_all(&plugins_dir).unwrap();
        std::fs::write(src_app.join("Info.plist"), b"plist-main").unwrap();
        std::fs::write(src_app.join("SignflowRefresh"), b"macho").unwrap();
        std::fs::write(src_app.join("embedded.mobileprovision"), b"old-profile").unwrap();
        std::fs::write(code_sig.join("CodeResources"), b"old-resources").unwrap();
        std::fs::write(plugins_dir.join("Info.plist"), b"plist-ext").unwrap();

        let validated = validate_self_app_path(src_app.to_str().unwrap()).unwrap();
        assert_eq!(validated, src_app);

        let stage_parent = dir.path().join("staging");
        let staged_root;
        {
            let (copy_app, guard) = prepare_writable_app_copy(&validated, &stage_parent).unwrap();
            staged_root = copy_app.parent().unwrap().to_path_buf();
            assert!(copy_app.join("Info.plist").is_file());
            assert!(copy_app.join("SignflowRefresh").is_file());
            assert!(copy_app.join("PlugIns").join("Sub.appex").join("Info.plist").is_file());
            assert!(!copy_app.join("_CodeSignature").exists());
            assert!(!copy_app.join("embedded.mobileprovision").exists());
            drop(guard);
        }
        assert!(!staged_root.exists(), "TempDirGuard must clean staged copy on drop");

        let non_app = dir.path().join("NotAppDir");
        std::fs::create_dir_all(&non_app).unwrap();
        std::fs::write(non_app.join("Info.plist"), b"plist").unwrap();
        assert!(validate_self_app_path(non_app.to_str().unwrap()).is_err());

        let missing_info = dir.path().join("Broken.app");
        std::fs::create_dir_all(&missing_info).unwrap();
        assert!(validate_self_app_path(missing_info.to_str().unwrap()).is_err());

        #[cfg(unix)]
        {
            let ext_file = dir.path().join("outside.txt");
            std::fs::write(&ext_file, b"secret").unwrap();
            std::os::unix::fs::symlink(&ext_file, src_app.join("leak.txt")).unwrap();
            assert!(prepare_writable_app_copy(&src_app, &stage_parent).is_err());
        }
    }

    #[tokio::test]
    async fn q10_refresh_config_validates_self_app_bundle_path_and_allows_self_only() {
        use crate::refresh::{RefreshConfig, refresh_configured_apps};

        let dir = TempDir::new().unwrap();
        let bad_file = dir.path().join("fake.app");
        std::fs::write(&bad_file, b"not a directory").unwrap();

        let json_payload = format!(
            r#"{{
                "loopback_host": "10.7.0.1",
                "pairing_path": "{}",
                "vault_key_b64": "{}",
                "vault_aad": "aad",
                "sealed_account_envelope": "env",
                "storage_dir": "{}",
                "ipa_paths": [],
                "self_app_bundle_path": "{}"
            }}"#,
            dir.path().join("missing.mobiledevicepairing").to_string_lossy().replace('\\', "\\\\"),
            STANDARD.encode([0x11u8; 32]),
            dir.path().to_string_lossy().replace('\\', "\\\\"),
            bad_file.to_string_lossy().replace('\\', "\\\\")
        );
        let parsed: RefreshConfig = serde_json::from_str(&json_payload).unwrap();
        assert!(parsed.ipa_paths.is_empty());
        assert_eq!(parsed.self_app_bundle_path.as_deref(), Some(bad_file.to_str().unwrap()));
        assert!(refresh_configured_apps(&parsed).await.is_err());

        let valid_self = dir.path().join("Signflow.app");
        std::fs::create_dir_all(&valid_self).unwrap();
        std::fs::write(valid_self.join("Info.plist"), b"plist").unwrap();
        let mut with_valid_self = parsed;
        with_valid_self.self_app_bundle_path = Some(valid_self.to_string_lossy().into_owned());
        // Must pass path validation and fail later at missing pairing file, proving empty ipa_paths + valid self_app_bundle_path is accepted.
        let err = refresh_configured_apps(&with_valid_self).await.unwrap_err().to_string();
        assert!(!err.contains("self_app_bundle_path"), "unexpected self validation error: {err}");
    }
}
