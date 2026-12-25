#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn read_lf(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

fn extract_unique(src: &str, start_anchor: &str, end_anchor: &str, label: &str) -> String {
    let start_matches: Vec<_> = src.match_indices(start_anchor).collect();
    assert_eq!(
        start_matches.len(),
        1,
        "{label}: expected unique start anchor match, got {}",
        start_matches.len()
    );
    let start_idx = start_matches[0].0;
    let rest = &src[start_idx..];
    let end_matches: Vec<_> = rest.match_indices(end_anchor).collect();
    assert!(
        !end_matches.is_empty(),
        "{label}: end anchor not found after start anchor"
    );
    let end_idx = end_matches[0].0;
    rest[..end_idx].to_string()
}

fn main() {
    // Force build.rs re-extraction across shared-CARGO_TARGET_DIR TempDir CVE-reintro runs.
    println!("cargo:rerun-if-env-changed=QUICHE_CODECERT_REBUILD_NONCE");
    println!("cargo:rerun-if-env-changed=QUICHE_CODECERT_BSSL_DIR");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap();
    let quiche_root = repo_root.join("third_party").join("quiche");

    let dgram_rs = quiche_root.join("tokio-quiche/src/http3/driver/datagram.rs");
    let mod_rs = quiche_root.join("tokio-quiche/src/http3/driver/mod.rs");
    let leg_rec_rs = quiche_root.join("quiche/src/recovery/congestion/recovery.rs");
    let g_rec_rs = quiche_root.join("quiche/src/recovery/gcongestion/recovery.rs");

    for p in [&dgram_rs, &mod_rs, &leg_rec_rs, &g_rec_rs] {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // 1. Extract verbatim DgramFlowId + PendingDgramBuffer from live tokio-quiche (CVE-2026-12708).
    let mod_src = read_lf(&mod_rs);
    let dgram_flow_id_slice = extract_unique(
        &mod_src,
        "pub const MAX_QUARTER_STREAM_ID: u64 = (1 << 60) - 1;",
        "/// Used by a local task to send [`OutboundFrame`]s to a peer on the",
        "tokio-quiche/mod.rs DgramFlowId",
    );

    let dgram_src = read_lf(&dgram_rs);
    let dgram_consts_slice = extract_unique(
        &dgram_src,
        "pub(crate) const PENDING_DGRAM_CAPACITY: usize = 2048;",
        "/// Extracts the DATAGRAM flow ID or quarter stream id proxied over the given",
        "tokio-quiche/datagram.rs consts",
    );
    let dgram_buf_slice = extract_unique(
        &dgram_src,
        "pub(crate) struct PendingDgram {",
        "#[cfg(test)]\nmod tests {",
        "tokio-quiche/datagram.rs PendingDgramBuffer",
    );

    let extracted_dgram = format!(
        r#"// AUTO-EXTRACTED VERBATIM FROM third_party/quiche/tokio-quiche/src/http3/driver/{{mod,datagram}}.rs
use std::collections::{{HashMap, VecDeque}};
use std::fmt;
use std::time::{{Duration, Instant}};
use hashlink::LinkedHashMap;

#[derive(Debug, Clone)]
pub enum InboundFrame {{
    Datagram(Vec<u8>),
}}

pub struct FlowCtx;
impl FlowCtx {{
    pub fn send_best_effort(&self, _frame: InboundFrame) {{}}
}}

{dgram_flow_id_slice}

{dgram_consts_slice}

{dgram_buf_slice}

impl PendingDgramBuffer {{
    pub fn current_len(&self) -> usize {{
        self.dgrams.len()
    }}
}}
"#
    );
    fs::write(out_dir.join("extracted_tokio_dgram.rs"), extracted_dgram).unwrap();

    // 2. Extract verbatim skip_pn optimistic-ACK checks from BOTH LegacyRecovery and GRecovery (CVE-2025-4820).
    let leg_src = read_lf(&leg_rec_rs);
    let leg_guard = extract_unique(
        &leg_src,
        "        for peer_sent_range in peer_sent_ack_ranges.iter() {",
        "            // Because packets always have incrementing numbers, they are always",
        "quiche/recovery/congestion/recovery.rs skip_pn guard",
    );
    let g_src = read_lf(&g_rec_rs);
    let g_guard = extract_unique(
        &g_src,
        "        for peer_sent_range in peer_sent_ack_ranges.iter() {",
        "            // Because packets always have incrementing numbers, they are always",
        "quiche/recovery/gcongestion/recovery.rs skip_pn guard",
    );

    let extracted_skip = format!(
        r#"// AUTO-EXTRACTED VERBATIM FROM third_party/quiche/quiche/src/recovery/{{congestion,gcongestion}}/recovery.rs
use std::ops::Range;
use quiche::{{Error, Result}};

pub fn check_legacy_recovery_skip_pn(
    peer_sent_ack_ranges: &[Range<u64>],
    skip_pn: Option<u64>,
) -> Result<()> {{
{leg_guard}
        }}
        Ok(())
}}

pub fn check_gcongestion_recovery_skip_pn(
    peer_sent_ack_ranges: &[Range<u64>],
    skip_pn: Option<u64>,
) -> Result<()> {{
{g_guard}
        }}
        Ok(())
}}
"#
    );
    fs::write(out_dir.join("extracted_skip_ack.rs"), extracted_skip).unwrap();

    // 3. Link BoringSSL static libraries built via OPENSSL_NO_ASM (Windows MSVC or Linux).
    let bssl_dir = env::var("QUICHE_CODECERT_BSSL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo_root.join("third_party").join("boringssl_build"));
    if bssl_dir.exists() {
        println!("cargo:rustc-link-search=native={}", bssl_dir.display());
        println!("cargo:rustc-link-lib=static=ssl");
        println!("cargo:rustc-link-lib=static=crypto");
        let target_os = env::var("CARGO_CFG_TARGET_OS");
        if target_os.as_deref() == Ok("windows") { println!("cargo:rustc-link-lib=advapi32"); }
        else if target_os.as_deref() == Ok("linux") { println!("cargo:rustc-link-lib=stdc++"); }
    }
}
