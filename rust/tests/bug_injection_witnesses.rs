#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use quiche::h3;
use quiche_codecert_harness::extracted_skip_ack::{
    check_gcongestion_recovery_skip_pn, check_legacy_recovery_skip_pn,
};
use quiche_codecert_harness::extracted_tokio_dgram::{
    pending_dgram_capacity, push_pending_dgrams,
};
use quiche_codecert_harness::{probe_retired_scids_ffi_address_only, repo_root, LiveQuicPair};

static CLEANED_PKGS: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();

fn run_witness<F: FnOnce()>(token: &str, f: F) {
    let res = catch_unwind(AssertUnwindSafe(f));
    if let Err(payload) = res {
        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic".to_string()
        };
        if msg.contains("COMPILE_ERROR_NOT_WITNESS") {
            panic!("{msg}");
        }
        if msg.contains(token) {
            panic!("{msg}");
        }
        panic!("{token}: {msg}");
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create_dir_all");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file_type");
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let s = entry.path();
        let d = dst.join(name);
        if ty.is_dir() {
            copy_dir_recursive(&s, &d);
        } else if ty.is_file() {
            fs::copy(&s, &d).expect("copy file");
        }
    }
}

fn ensure_cleaned_once(manifest: &Path, pkg: &str) {
    let set = CLEANED_PKGS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = set.lock().expect("CLEANED_PKGS lock");
    let key = (manifest.to_path_buf(), pkg.to_string());
    if guard.insert(key) {
        let _ = Command::new("cargo")
            .args(["clean", "--offline", "--manifest-path"])
            .arg(manifest)
            .args(["-p", pkg])
            .status();
    }
}

/// Runs a specific upstream `quiche` unit test compiled directly from a disposable
/// 2-member (`octets`, `quiche`) copy of `third_party/quiche/` (avoiding git deps
/// in unrelated workspace crates and guaranteeing zero writes inside `third_party/`),
/// enforcing compile-error non-spoofing (`COMPILE_ERROR_NOT_WITNESS`) and a
/// bounded runtime watchdog (for infinite-loop bugs such as `CVE-2025-7054`).
fn run_upstream_quiche_lib_test(test_filter: &str, timeout: Duration, token: &str) {
    let quiche_root = repo_root().join("third_party/quiche");
    assert!(
        quiche_root.join("quiche/Cargo.toml").exists(),
        "missing third_party/quiche/quiche/Cargo.toml"
    );

    let nonce = env::var("QUICHE_CODECERT_REBUILD_NONCE").unwrap_or_else(|_| "clean".to_string());
    let tag: String = nonce
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(32)
        .collect();
    let stage_root = env::temp_dir().join(format!(
        "quiche_cc_libtest_{}_{}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&stage_root);
    fs::create_dir_all(&stage_root).expect("mkdir stage_root");

    // Copy only crates needed by `quiche` lib unit tests (0 git deps, 100% offline).
    for sub in ["quiche", "octets", "qlog"] {
        copy_dir_recursive(&quiche_root.join(sub), &stage_root.join(sub));
    }
    let root_toml = fs::read_to_string(quiche_root.join("Cargo.toml"))
        .expect("read root Cargo.toml")
        .replace("\r\n", "\n");
    let old_members = "members = [\n  \"apps\",\n  \"buffer-pool\",\n  \"datagram-socket\",\n  \"h3i\",\n  \"netlog\",\n  \"octets\",\n  \"qlog\",\n  \"qlog-dancer\",\n  \"quiche\",\n  \"task-killswitch\",\n  \"tokio-quiche\",\n]";
    let trimmed = root_toml
        .replace(old_members, "members = [\n  \"octets\",\n  \"quiche\",\n]")
        .lines()
        .filter(|l| {
            !l.contains("path = \"./datagram-socket\"")
                && !l.contains("path = \"./h3i\"")
                && !l.contains("path = \"./netlog\"")
                && !l.contains("path = \"./task-killswitch\"")
                && !l.contains("path = \"./tokio-quiche\"")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(stage_root.join("Cargo.toml"), trimmed).expect("write trimmed Cargo.toml");

    // Reuse pre-locked offline lockfile if present so --offline works cleanly.
    let prelocked = repo_root().join("rust/quiche_lib_test.lock");
    if prelocked.exists() {
        fs::copy(&prelocked, stage_root.join("Cargo.lock")).expect("copy quiche_lib_test.lock");
    }

    let quiche_dir = stage_root.join("quiche");
    let manifest = quiche_dir.join("Cargo.toml");
    let lib_target = env::var("QUICHE_CODECERT_LIBTEST_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo_root().join("rust/target/quiche_libtest"));
    fs::create_dir_all(&lib_target).expect("mkdir lib_target");

    ensure_cleaned_once(&manifest, "quiche");

    // Step 1: compile test binary only (--no-run) and parse executable path from JSON.
    let mut build_cmd = Command::new("cargo");
    build_cmd
        .current_dir(&quiche_dir)
        .env("CARGO_TARGET_DIR", &lib_target)
        .env("RUSTC_WRAPPER", "")
        .args([
            "test",
            "--no-run",
            "--no-default-features",
            "--features",
            "ffi",
            "--lib",
            "--message-format=json",
        ]);
    if stage_root.join("Cargo.lock").exists() {
        build_cmd.arg("--offline");
    }
    let build_out = build_cmd.output().expect("spawn cargo test --no-run");
    let stdout = String::from_utf8_lossy(&build_out.stdout);
    let stderr = String::from_utf8_lossy(&build_out.stderr);
    if !build_out.status.success()
        || stderr.contains("could not compile")
        || stderr.contains("error[E")
    {
        let _ = fs::remove_dir_all(&stage_root);
        panic!(
            "COMPILE_ERROR_NOT_WITNESS: upstream quiche test build failed (rc={:?}): {}",
            build_out.status.code(),
            &stderr[..stderr.len().min(800)]
        );
    }

    let mut test_exe: Option<PathBuf> = None;
    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            if v.get("reason").and_then(|r| r.as_str()) == Some("compiler-artifact")
                && v.get("target")
                    .and_then(|t| t.get("name"))
                    .and_then(|n| n.as_str())
                    == Some("quiche")
                && v.get("profile")
                    .and_then(|p| p.get("test"))
                    .and_then(|b| b.as_bool())
                    == Some(true)
            {
                if let Some(exe) = v.get("executable").and_then(|e| e.as_str()) {
                    test_exe = Some(PathBuf::from(exe));
                }
            }
        }
    }
    let exe = test_exe.expect("COMPILE_ERROR_NOT_WITNESS: missing quiche lib test executable");

    // Step 2: execute test binary with bounded watchdog timeout.
    let mut child = Command::new(&exe)
        .current_dir(&quiche_dir)
        .args([test_filter, "--exact", "--nocapture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn quiche lib test executable");

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let out = child.wait_with_output().expect("collect output");
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let _ = fs::remove_dir_all(&stage_root);
            if !status.success() {
                if combined.contains("test result: FAILED") || combined.contains("panicked at") {
                    panic!("{token}: upstream test {test_filter} failed: {combined}");
                }
                panic!("COMPILE_ERROR_NOT_WITNESS: non-zero exit without test failure: {combined}");
            }
            return;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&stage_root);
            panic!(
                "{token}: upstream test {test_filter} hung > {:?} (infinite loop triggered)",
                timeout
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn witness_h1_retire_cid_infinite_loop() {
    run_witness("WITNESS_H1_RETIRE_CID_INFINITE_LOOP", || {
        // Exact upstream regression test for CVE-2025-7054: injects exotic
        // NEW_CONNECTION_ID frames causing self-retirement (seq == active_dcid_seq).
        // Clean 0.30.2 completes in <0.1s; reverted while-let spins forever (>3s timeout).
        run_upstream_quiche_lib_test(
            "tests::connection_id_retire_exotic_sequence::cc_algorithm_name_1___cubic__::discard_1_true",
            Duration::from_secs(3),
            "WITNESS_H1_RETIRE_CID_INFINITE_LOOP",
        );
    });
}

#[test]
fn witness_h2_path_event_queue_unbounded() {
    run_witness("WITNESS_H2_PATH_EVENT_QUEUE_UNBOUNDED", || {
        // Live public-API reproduction of CVE-2026-12707:
        // Saturate server path table (active_connection_id_limit = 2), then deliver
        // 200 valid encrypted 1-RTT packets from 200 distinct client source ports
        // reusing the same server SCID.
        let mut pair = LiveQuicPair::handshake(2, 16);
        let server_addr = pair.server_addr;

        // Drain initial events.
        while pair.server.path_event_next().is_some() {}

        let mut pkt = [0u8; 1500];
        for i in 0..200u16 {
            let _ = pair.client.stream_send(0, b"p", false);
            if let Ok((len, _si)) = pair.client.send(&mut pkt) {
                let spoofed_from: SocketAddr =
                    format!("127.0.0.1:{}", 30000 + i).parse().unwrap();
                let ri = quiche::RecvInfo {
                    from: spoofed_from,
                    to: server_addr,
                };
                let _ = pair.server.recv(&mut pkt[..len], ri);
            }
        }

        let mut ev_count = 0usize;
        while pair.server.path_event_next().is_some() {
            ev_count += 1;
        }
        assert!(
            ev_count < 50,
            "WITNESS_H2_PATH_EVENT_QUEUE_UNBOUNDED: server PathEvent queue grew unboundedly ({ev_count} events for 200 rotated ports)"
        );
    });
}

#[test]
fn witness_h3_h3_dgram_flow_map_unbounded() {
    run_witness("WITNESS_H3_H3_DGRAM_FLOW_MAP_UNBOUNDED", || {
        // Drives verbatim-extracted tokio-quiche PendingDgramBuffer across
        // PENDING_DGRAM_CAPACITY + 64 unseen distinct Quarter Stream IDs.
        let cap = pending_dgram_capacity();
        let len = push_pending_dgrams(0, cap + 64).expect("valid flow id");
        assert!(
            len <= cap,
            "WITNESS_H3_H3_DGRAM_FLOW_MAP_UNBOUNDED: PendingDgramBuffer len {len} exceeded cap {cap}"
        );
    });
}

#[test]
fn witness_h4_h3_qpack_field_budget_bypass() {
    run_witness("WITNESS_H4_H3_QPACK_FIELD_BUDGET_BYPASS", || {
        // Live end-to-end QUIC + HTTP/3 + QPACK reproduction of CVE-2026-12523:
        // 4 pseudo-headers (172 B RFC9114, 44 B raw) + 10x("hello","world")
        // (420 B RFC9114, 100 B raw). Raw total = 144 B < 260 B < 592 B RFC9114.
        let mut pair = LiveQuicPair::handshake(2, 16);
        let client_h3_cfg = h3::Config::new().expect("client h3 cfg");
        let mut server_h3_cfg = h3::Config::new().expect("server h3 cfg");
        server_h3_cfg.set_max_field_section_size(260);

        let mut h3_client =
            h3::Connection::with_transport(&mut pair.client, &client_h3_cfg).expect("h3 client");
        let mut h3_server =
            h3::Connection::with_transport(&mut pair.server, &server_h3_cfg).expect("h3 server");
        pair.advance();
        while h3_server.poll(&mut pair.server).is_ok() {}
        while h3_client.poll(&mut pair.client).is_ok() {}
        pair.advance();

        let mut req = vec![
            h3::Header::new(b":method", b"GET"),
            h3::Header::new(b":scheme", b"https"),
            h3::Header::new(b":authority", b"a.test"),
            h3::Header::new(b":path", b"/"),
        ];
        for _ in 0..10 {
            req.push(h3::Header::new(b"hello", b"world"));
        }

        let accepted = match h3_client.send_request(&mut pair.client, &req, true) {
            Err(h3::Error::ExcessiveLoad) => false,
            Ok(_) => {
                pair.advance();
                let mut got_headers = false;
                loop {
                    match h3_server.poll(&mut pair.server) {
                        Ok((_, h3::Event::Headers { .. })) => {
                            got_headers = true;
                            break;
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
                got_headers
            }
            Err(e) => panic!("unexpected send_request error: {e:?}"),
        };

        assert!(
            !accepted,
            "WITNESS_H4_H3_QPACK_FIELD_BUDGET_BYPASS: server accepted 592-byte RFC 9114 field section under max_field_section_size=260"
        );
    });
}

#[test]
fn witness_h5_optimistic_ack_cwnd_inflation() {
    run_witness("WITNESS_H5_OPTIMISTIC_ACK_CWND_INFLATION", || {
        // Exercise BOTH LegacyRecovery (congestion/recovery.rs) AND GRecovery
        // (gcongestion/recovery.rs) without short-circuiting so reverting either
        // hunk triggers WITNESS_H5_OPTIMISTIC_ACK_CWND_INFLATION.
        let mut failures = Vec::new();
        let ack_ranges = [42..43];
        if check_legacy_recovery_skip_pn(&ack_ranges, Some(42))
            != Err(quiche::Error::OptimisticAckDetected)
        {
            failures.push("LegacyRecovery accepted ACK covering skip_pn=42");
        }
        if check_gcongestion_recovery_skip_pn(&ack_ranges, Some(42))
            != Err(quiche::Error::OptimisticAckDetected)
        {
            failures.push("GRecovery accepted ACK covering skip_pn=42");
        }
        assert!(
            failures.is_empty(),
            "WITNESS_H5_OPTIMISTIC_ACK_CWND_INFLATION ({}/2 clauses violated): {}",
            failures.len(),
            failures.join("; ")
        );
        // Also run upstream live prevent_optimistic_ack when QUICHE_CODECERT_FULL_UPSTREAM=1
        if env::var("QUICHE_CODECERT_FULL_UPSTREAM").as_deref() == Ok("1") {
            run_upstream_quiche_lib_test(
                "tests::prevent_optimistic_ack::cc_algorithm_name_1___cubic__",
                Duration::from_secs(10),
                "WITNESS_H5_OPTIMISTIC_ACK_CWND_INFLATION",
            );
        }
    });
}

#[test]
fn witness_h6_cid_iter_ffi_uaf() {
    run_witness("WITNESS_H6_CID_ITER_FFI_UAF", || {
        // Live C-FFI reproduction of CVE-2026-11941:
        // Issue a second SCID, ask peer to retire SCID 0 so server has a live
        // owned retired SCID (`ConnectionId<'static>` = `Cow::Owned(Vec<u8>)`),
        // then iterate via `quiche_conn_retired_scid_iter` + `quiche_connection_id_iter_next`
        // across 8 iterations verifying zero heap-slot reclamation (zero UAF).
        for round in 0..8u8 {
            let mut pair = LiveQuicPair::handshake(3, 16);
            let scid1_bytes = [0x90u8.wrapping_add(round); 16];
            let scid1 = quiche::ConnectionId::from_ref(&scid1_bytes);
            pair.server
                .new_scid(&scid1, 0xF000_0000u128 + round as u128, false)
                .expect("server new_scid");
            pair.advance();
            pair.client.retire_dcid(0).expect("client retire_dcid(0)");
            pair.advance();

            assert!(
                pair.server.retired_scids() >= 1,
                "expected at least 1 retired SCID on server"
            );
            let out = probe_retired_scids_ffi_address_only(&mut pair.server, 1);
            assert!(out.returned, "expected retired SCID iterator to yield item 1");
            assert_eq!(out.len, 16, "expected 16-byte retired SCID");
            assert!(
                !out.ptr_reclaimed_by_spray,
                "WITNESS_H6_CID_ITER_FFI_UAF: pointer yielded by quiche_connection_id_iter_next was reclaimed by heap spray (dangling UAF on round {round})"
            );
        }
    });
}

#[test]
fn witness_m1_active_cid_limit_bypass() {
    run_witness("WITNESS_M1_ACTIVE_CID_LIMIT_BYPASS", || {
        // Live RFC 9000 Section 5.1 active_connection_id_limit enforcement across
        // BOTH hunks of patches/M1.diff without short-circuiting:
        // Clause 1 (Hunk 2, new_scid retire_if_needed=false): 3rd SCID at limit=2 -> IdLimit.
        // Clause 2 (Hunk 1, BoundedNonEmptyConnectionIdVecDeque::insert capacity=2*2-1=3):
        //   4th SCID with retire_if_needed=true -> IdLimit.
        let mut failures = Vec::new();
        {
            let mut pair = LiveQuicPair::handshake(2, 16);
            let c1 = quiche::ConnectionId::from_ref(&[0xA1; 16]);
            let c2 = quiche::ConnectionId::from_ref(&[0xA2; 16]);
            assert_eq!(pair.client.new_scid(&c1, 1, false), Ok(1));
            let res = pair.client.new_scid(&c2, 2, false);
            if res != Err(quiche::Error::IdLimit) {
                failures.push(format!("clause1(new_scid retire=false) got {res:?}"));
            }
        }
        {
            let mut pair = LiveQuicPair::handshake(2, 16);
            let c1 = quiche::ConnectionId::from_ref(&[0xB1; 16]);
            let c2 = quiche::ConnectionId::from_ref(&[0xB2; 16]);
            let c3 = quiche::ConnectionId::from_ref(&[0xB3; 16]);
            assert_eq!(pair.client.new_scid(&c1, 1, true), Ok(1));
            assert_eq!(pair.client.new_scid(&c2, 2, true), Ok(2));
            let res = pair.client.new_scid(&c3, 3, true);
            if res != Err(quiche::Error::IdLimit) {
                failures.push(format!("clause2(insert capacity=3 retire=true) got {res:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "WITNESS_M1_ACTIVE_CID_LIMIT_BYPASS ({}/2 clauses violated): {}",
            failures.len(),
            failures.join("; ")
        );
    });
}

#[test]
fn witness_m2_h3_headers_early_limit_bypass() {
    run_witness("WITNESS_M2_H3_HEADERS_EARLY_LIMIT_BYPASS", || {
        // Live HTTP/3 early HEADERS frame length enforcement (`quiche/src/h3/stream.rs`):
        // Server configures max_field_section_size=256 (max_encoded_headers_payload_size=384).
        // Client sends only the 6-byte frame header claiming a 100,000-byte HEADERS payload.
        // Clean 0.30.2 immediately rejects with Err(h3::Error::ExcessiveLoad).
        let mut pair = LiveQuicPair::handshake(2, 16);
        let mut server_h3_cfg = h3::Config::new().expect("server h3 cfg");
        server_h3_cfg.set_max_field_section_size(256);

        let mut h3_server =
            h3::Connection::with_transport(&mut pair.server, &server_h3_cfg).expect("h3 server");
        pair.advance();
        while h3_server.poll(&mut pair.server).is_ok() {}

        let mut frame_hdr = [0u8; 16];
        let mut oct = octets::OctetsMut::with_slice(&mut frame_hdr);
        oct.put_varint(0x01).unwrap(); // HEADERS
        oct.put_varint(100_000).unwrap(); // Declared length >> 384
        oct.put_bytes(&[0x00, 0x00]).unwrap();
        let n = oct.off();

        pair.client.stream_send(0, &frame_hdr[..n], false).unwrap();
        pair.advance();

        let res = h3_server.poll(&mut pair.server);
        assert!(
            matches!(res, Err(h3::Error::ExcessiveLoad)),
            "WITNESS_M2_H3_HEADERS_EARLY_LIMIT_BYPASS: expected early Err(ExcessiveLoad) on 100KB HEADERS header, got {res:?}"
        );
    });
}
