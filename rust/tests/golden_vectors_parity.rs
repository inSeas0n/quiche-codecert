#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use quiche::h3;
use quiche_codecert_harness::extracted_skip_ack::{
    check_gcongestion_recovery_skip_pn, check_legacy_recovery_skip_pn,
};
use quiche_codecert_harness::extracted_tokio_dgram::{
    pending_dgram_capacity, push_pending_dgrams,
};
use quiche_codecert_harness::{probe_source_ids_ffi, repo_root, LiveQuicPair};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct GoldenVectorsFile {
    total_vectors: usize,
    accept_vectors: usize,
    reject_vectors: usize,
    vectors: Vec<GoldenVector>,
}

#[derive(Debug, Deserialize)]
struct GoldenVector {
    id: String,
    category: String,
    a: u64,
    b: u64,
    c: u64,
    expected_ok: bool,
}

#[derive(Debug, Serialize)]
struct ParityMismatch {
    id: String,
    category: String,
    expected_ok: bool,
    actual_ok: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReceipt {
    schema_version: String,
    upstream_target: String,
    upstream_commit: String,
    total_vectors: usize,
    checked_vectors: usize,
    accept_vectors: usize,
    reject_vectors: usize,
    matched_vectors: usize,
    mismatches: Vec<ParityMismatch>,
    agreement_rate: f64,
    pearson_r: f64,
    status: String,
    zero_day_embargo_triggered: bool,
}

fn eval_h1_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let mut pair = LiveQuicPair::handshake(a, 16);
    for seq in 1..=b {
        let cid_bytes = vec![0x30 + seq as u8; 16];
        let cid = quiche::ConnectionId::from_ref(&cid_bytes);
        let token = 0xA000_0000_0000_0000u128 + seq as u128;
        if pair.server.new_scid(&cid, token, false).is_err() {
            return Ok(false);
        }
    }
    pair.advance();

    // Live quiche::Connection::retire_dcid: succeeds only when a spare DCID exists
    // and the requested sequence is active; then advance() verifies send() terminates
    // cleanly without entering an infinite RETIRE_CONNECTION_ID loop.
    match pair.client.retire_dcid(c) {
        Ok(()) => {
            pair.advance();
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

fn eval_h2_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    if a < 2 {
        return Ok(false);
    }
    let mut pair = LiveQuicPair::handshake(a, 16);
    // Issue enough server SCIDs so client can probe paths up to `a`, then probe `b`
    // distinct local ports. Clean quiche admits at most `a` concurrent paths and
    // bounds PathEvent queuing when rotated ports exceed `a`.
    for seq in 1..a {
        let cid_bytes = vec![0x40 + seq as u8; 16];
        let cid = quiche::ConnectionId::from_ref(&cid_bytes);
        let _ = pair
            .server
            .new_scid(&cid, 0xB000_0000u128 + seq as u128, false);
        let c_cid_bytes = vec![0x50 + seq as u8; 16];
        let c_cid = quiche::ConnectionId::from_ref(&c_cid_bytes);
        let _ = pair
            .client
            .new_scid(&c_cid, 0xC000_0000u128 + seq as u128, false);
    }
    pair.advance();

    // Drain any handshake path events.
    while pair.server.path_event_next().is_some() {}

    // Live probe_path checks path capacity bound directly on quiche::Connection:
    // path 0 is already active (1), so probing `b - 1` additional distinct local
    // addresses succeeds iff total paths `b <= a` (and `a <= c`).
    let mut all_admitted = a <= c;
    for i in 1..b {
        let new_local: SocketAddr = format!("127.0.0.1:{}", 25000 + i).parse().unwrap();
        if pair.client.probe_path(new_local, pair.server_addr).is_err() {
            all_admitted = false;
            break;
        }
        pair.advance();
    }
    // Also verify server PathEvent queue stays bounded after live migration probes.
    let mut evs = 0usize;
    while pair.server.path_event_next().is_some() {
        evs += 1;
    }
    if evs > (a as usize) * 8 + 8 {
        return Err(format!("unbounded server path events: {evs}"));
    }
    Ok(all_admitted)
}

fn eval_h3_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let cap = pending_dgram_capacity();
    let push_n = b.min(cap as u64 + 160) as usize;
    let Some(len) = push_pending_dgrams(a, push_n) else {
        return Ok(false);
    };
    if len > cap {
        return Err(format!("PendingDgramBuffer exceeded cap: {len} > {cap}"));
    }
    Ok(len as u64 <= c)
}

fn eval_h4_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let mut pair = LiveQuicPair::handshake(2, 16);
    let client_h3_cfg = h3::Config::new().expect("client h3 cfg");
    let mut server_h3_cfg = h3::Config::new().expect("server h3 cfg");
    server_h3_cfg.set_max_field_section_size(c);

    let mut h3_client =
        h3::Connection::with_transport(&mut pair.client, &client_h3_cfg).expect("h3 client");
    let mut h3_server =
        h3::Connection::with_transport(&mut pair.server, &server_h3_cfg).expect("h3 server");
    pair.advance();

    // Drain initial SETTINGS.
    while h3_server.poll(&mut pair.server).is_ok() {}
    while h3_client.poll(&mut pair.client).is_ok() {}
    pair.advance();

    let val = vec![b'v'; b as usize];
    let mut req = vec![
        h3::Header::new(b":method", b"GET"),
        h3::Header::new(b":scheme", b"https"),
        h3::Header::new(b":authority", b"a.test"),
        h3::Header::new(b":path", b"/"),
    ];
    for _ in 0..a {
        req.push(h3::Header::new(b"k", &val));
    }

    // If peer's advertised SETTINGS_MAX_FIELD_SECTION_SIZE rejects on send_request
    // or server rejects on poll() with ExcessiveLoad, both mean rejected (false).
    match h3_client.send_request(&mut pair.client, &req, true) {
        Ok(_sid) => {}
        Err(h3::Error::ExcessiveLoad) => return Ok(false),
        Err(e) => return Err(format!("unexpected send_request error: {e:?}")),
    }
    pair.advance();

    loop {
        match h3_server.poll(&mut pair.server) {
            Ok((_sid, h3::Event::Headers { .. })) => return Ok(true),
            Ok(_) => continue,
            Err(h3::Error::ExcessiveLoad) => return Ok(false),
            Err(h3::Error::Done) => {
                pair.advance();
                return Ok(false);
            }
            Err(_) => return Ok(false),
        }
    }
}

fn eval_h5_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let ranges = [a..b];
    let leg_ok = check_legacy_recovery_skip_pn(&ranges, Some(c)).is_ok();
    let g_ok = check_gcongestion_recovery_skip_pn(&ranges, Some(c)).is_ok();
    if leg_ok != g_ok {
        return Err(format!(
            "LegacyRecovery ({leg_ok}) vs GRecovery ({g_ok}) disagreed on [{a},{b}) skip={c}"
        ));
    }
    Ok(leg_ok)
}

fn eval_h6_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let cid_limit = (a + 2).max(2);
    let mut pair = LiveQuicPair::handshake(cid_limit, c as usize);
    for seq in 1..=a {
        let cid_bytes = vec![0x60 + seq as u8; c as usize];
        let cid = quiche::ConnectionId::from_ref(&cid_bytes);
        pair.client
            .new_scid(&cid, 0xD000_0000u128 + seq as u128, false)
            .map_err(|e| format!("new_scid failed: {e:?}"))?;
    }
    pair.advance();

    let out = probe_source_ids_ffi(&pair.client, b as usize);
    if out.ptr_reclaimed_by_spray {
        return Err("FFI CID pointer reclaimed by heap spray (UAF)".to_string());
    }
    if out.returned && out.len != c as usize {
        return Err(format!("CID len mismatch: {} != {}", out.len, c));
    }
    Ok(out.returned)
}

fn eval_m1_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let mut pair = LiveQuicPair::handshake(a, c as usize);
    // Initial SCID seq 0 already occupies 1 slot; attempt to issue `b - 1` more.
    for seq in 1..b {
        let cid_bytes = vec![0x70 + seq as u8; c as usize];
        let cid = quiche::ConnectionId::from_ref(&cid_bytes);
        match pair
            .client
            .new_scid(&cid, 0xE000_0000u128 + seq as u128, false)
        {
            Ok(_) => {}
            Err(quiche::Error::IdLimit) => return Ok(false),
            Err(e) => return Err(format!("unexpected new_scid err: {e:?}")),
        }
    }
    Ok(true)
}

fn eval_m2_live(a: u64, b: u64, c: u64) -> Result<bool, String> {
    let mut pair = LiveQuicPair::handshake(2, 16);
    let mut server_h3_cfg = h3::Config::new().expect("server h3 cfg");
    server_h3_cfg.set_max_field_section_size(a);

    let mut h3_server =
        h3::Connection::with_transport(&mut pair.server, &server_h3_cfg).expect("h3 server");
    pair.advance();
    while h3_server.poll(&mut pair.server).is_ok() {}

    // Send raw partial HTTP/3 HEADERS frame header on bidi stream `c`:
    // Frame Type = 0x01 (HEADERS), Frame Length = varint(b), followed by 2 dummy bytes.
    let mut frame_hdr = [0u8; 16];
    let mut oct = octets::OctetsMut::with_slice(&mut frame_hdr);
    oct.put_varint(0x01).expect("put type");
    oct.put_varint(b).expect("put len");
    oct.put_bytes(&[0x00, 0x00]).expect("put partial payload");
    let hdr_len = oct.off();

    pair.client
        .stream_send(c, &frame_hdr[..hdr_len], false)
        .expect("stream_send raw HEADERS header");
    pair.advance();

    match h3_server.poll(&mut pair.server) {
        Err(h3::Error::ExcessiveLoad) => Ok(false),
        Err(h3::Error::Done) => Ok(true),
        Ok(_) => Ok(true),
        Err(e) => Err(format!("unexpected h3 poll error: {e:?}")),
    }
}

fn compute_pearson(xs: &[f64], ys: &[f64]) -> f64 {
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut dx = 0.0;
    let mut dy = 0.0;
    for (x, y) in xs.iter().zip(ys.iter()) {
        let a = x - mx;
        let b = y - my;
        num += a * b;
        dx += a * a;
        dy += b * b;
    }
    if dx == 0.0 || dy == 0.0 {
        0.0
    } else {
        num / (dx * dy).sqrt()
    }
}

#[test]
fn golden_vectors_live_quiche_parity_160() {
    let root = repo_root();
    let gv_path = root.join("artifacts/golden_vectors.json");
    let raw = fs::read_to_string(&gv_path).expect("read artifacts/golden_vectors.json");
    let gv: GoldenVectorsFile = serde_json::from_str(&raw).expect("parse golden_vectors.json");

    assert_eq!(gv.total_vectors, 160, "expected 160 total golden vectors");
    assert_eq!(gv.vectors.len(), gv.total_vectors);
    assert_eq!(gv.accept_vectors, 80);
    assert_eq!(gv.reject_vectors, 80);

    let mut checked = 0usize;
    let mut matched = 0usize;
    let mut mismatches = Vec::new();
    let mut exp_vals = Vec::with_capacity(gv.total_vectors);
    let mut act_vals = Vec::with_capacity(gv.total_vectors);

    for v in &gv.vectors {
        checked += 1;
        let res = match v.category.as_str() {
            "H1_retire_cid" => eval_h1_live(v.a, v.b, v.c),
            "H2_path_event_queue" => eval_h2_live(v.a, v.b, v.c),
            "H3_h3_dgram_flow_map" => eval_h3_live(v.a, v.b, v.c),
            "H4_h3_qpack_budget" => eval_h4_live(v.a, v.b, v.c),
            "H5_optimistic_ack" => eval_h5_live(v.a, v.b, v.c),
            "H6_cid_iter_ffi" => eval_h6_live(v.a, v.b, v.c),
            "M1_active_cid_limit" => eval_m1_live(v.a, v.b, v.c),
            "M2_h3_headers_early_limit" => eval_m2_live(v.a, v.b, v.c),
            other => Err(format!("unknown category: {other}")),
        };
        let (actual_ok, detail) = match res {
            Ok(b) => (b, String::new()),
            Err(msg) => (!v.expected_ok, msg),
        };
        exp_vals.push(if v.expected_ok { 1.0 } else { 0.0 });
        act_vals.push(if actual_ok { 1.0 } else { 0.0 });
        if actual_ok == v.expected_ok {
            matched += 1;
        } else {
            mismatches.push(ParityMismatch {
                id: v.id.clone(),
                category: v.category.clone(),
                expected_ok: v.expected_ok,
                actual_ok,
                detail,
            });
        }
    }

    let agreement_rate = matched as f64 / gv.total_vectors as f64;
    let pearson_r = compute_pearson(&exp_vals, &act_vals);
    let passed = checked == gv.total_vectors && mismatches.is_empty();
    let zero_day_embargo_triggered = !mismatches.is_empty() || !passed;

    if env::var("QUICHE_CODECERT_WRITE_PARITY_RECEIPT").as_deref() == Ok("1") {
        let receipt = ParityReceipt {
            schema_version: "quiche-rust-parity-receipt-v1".to_string(),
            upstream_target: "cloudflare/quiche@0.30.2".to_string(),
            upstream_commit: "39247d722b59b470723cc4dad51ed2bad9f63d46".to_string(),
            total_vectors: gv.total_vectors,
            checked_vectors: checked,
            accept_vectors: gv.accept_vectors,
            reject_vectors: gv.reject_vectors,
            matched_vectors: matched,
            mismatches: mismatches.iter().map(|m| ParityMismatch {
                id: m.id.clone(),
                category: m.category.clone(),
                expected_ok: m.expected_ok,
                actual_ok: m.actual_ok,
                detail: m.detail.clone(),
            }).collect(),
            agreement_rate,
            pearson_r,
            status: if passed {
                "PASS_EXACT_PARITY".to_string()
            } else {
                "FAIL_PARITY_MISMATCH".to_string()
            },
            zero_day_embargo_triggered,
        };
        let out_path: PathBuf = root.join("artifacts/rust_parity_receipt.json");
        let mut json = serde_json::to_string_pretty(&receipt).expect("serialize receipt");
        json.push('\n');
        fs::write(&out_path, json).expect("write rust_parity_receipt.json");
    }

    assert_eq!(checked, gv.total_vectors, "must check every vector");
    assert!(
        mismatches.is_empty(),
        "parity mismatches ({}): {:?}",
        mismatches.len(),
        mismatches
    );
    assert!((agreement_rate - 1.0).abs() < 1e-12);
    assert!((pearson_r - 1.0).abs() < 1e-12);
}
