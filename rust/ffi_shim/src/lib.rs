//! Explicitly scoped C-FFI test shim for `cloudflare/quiche@0.30.2` CID iterators
//! (`quiche_conn_source_ids`, `quiche_conn_retired_scid_iter`,
//! `quiche_connection_id_iter_next`, `quiche_connection_id_iter_free`).
//!
//! Calls the real `#[no_mangle] extern "C"` symbols exported by `quiche` under
//! `--features ffi` (matching `quiche/include/quiche.h`) and verifies live
//! pointer provenance / non-reclamation without UB dereferences.

use std::ffi::c_void;
use std::ptr;

use libc::size_t;

extern "C" {
    fn quiche_conn_source_ids(conn: *const c_void) -> *mut c_void;
    fn quiche_conn_retired_scid_iter(conn: *mut c_void) -> *mut c_void;
    fn quiche_connection_id_iter_next(
        iter: *mut c_void,
        out: *mut *const u8,
        out_len: *mut size_t,
    ) -> bool;
    fn quiche_connection_id_iter_free(iter: *mut c_void);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfiCidStepOutcome {
    pub returned: bool,
    pub len: usize,
    pub ptr_reclaimed_by_spray: bool,
    pub bytes: Option<Vec<u8>>,
}

/// Drives `quiche_conn_source_ids` + `quiche_connection_id_iter_next` for
/// `step_1idx` calls (1-indexed), then frees the iterator cleanly.
pub fn probe_source_ids_ffi(
    conn: &quiche::Connection,
    step_1idx: usize,
) -> FfiCidStepOutcome {
    let iter = unsafe { quiche_conn_source_ids((conn as *const quiche::Connection).cast()) };
    assert!(!iter.is_null(), "quiche_conn_source_ids returned null");
    let outcome = unsafe { step_iter_and_check(iter, step_1idx, true) };
    unsafe { quiche_connection_id_iter_free(iter) };
    outcome
}

/// Drives `quiche_conn_retired_scid_iter` + `quiche_connection_id_iter_next` for
/// `step_1idx` calls (1-indexed), reading the borrowed bytes when live (`0.30.2`).
pub fn probe_retired_scids_ffi(
    conn: &mut quiche::Connection,
    step_1idx: usize,
) -> FfiCidStepOutcome {
    let iter = unsafe { quiche_conn_retired_scid_iter((conn as *mut quiche::Connection).cast()) };
    assert!(!iter.is_null(), "quiche_conn_retired_scid_iter returned null");
    let outcome = unsafe { step_iter_and_check(iter, step_1idx, true) };
    unsafe { quiche_connection_id_iter_free(iter) };
    outcome
}

/// Zero-dereference pointer-address-only provenance probe for CVE-reintro testing
/// (`CVE-2026-11941`): never calls `slice::from_raw_parts(out, out_len)` so even
/// under a delayed-quarantine allocator or ASan there is zero UB dereference.
pub fn probe_retired_scids_ffi_address_only(
    conn: &mut quiche::Connection,
    step_1idx: usize,
) -> FfiCidStepOutcome {
    let iter = unsafe { quiche_conn_retired_scid_iter((conn as *mut quiche::Connection).cast()) };
    assert!(!iter.is_null(), "quiche_conn_retired_scid_iter returned null");
    let outcome = unsafe { step_iter_and_check(iter, step_1idx, false) };
    unsafe { quiche_connection_id_iter_free(iter) };
    outcome
}

unsafe fn step_iter_and_check(
    iter: *mut c_void,
    step_1idx: usize,
    read_bytes: bool,
) -> FfiCidStepOutcome {
    if step_1idx == 0 {
        return FfiCidStepOutcome {
            returned: false,
            len: 0,
            ptr_reclaimed_by_spray: false,
            bytes: None,
        };
    }

    let mut out: *const u8 = ptr::null();
    let mut out_len: size_t = 0;
    let mut ok = false;

    for _ in 0..step_1idx {
        out = ptr::null();
        out_len = 0;
        ok = quiche_connection_id_iter_next(iter, &mut out, &mut out_len);
        if !ok {
            return FfiCidStepOutcome {
                returned: false,
                len: 0,
                ptr_reclaimed_by_spray: false,
                bytes: None,
            };
        }
    }

    // Sound pointer-address provenance check: while `iter` owns the backing
    // `Vec<u8>` buffer (clean 0.30.2), NO freshly allocated live `Vec<u8>` of
    // identical length can share the address `out`. Under reverted CVE-2026-11941
    // (where `ConnectionId::clone()` drops its temporary `Vec<u8>` on function
    // exit), the heap allocator reclaims the freed slot for one of the fresh
    // same-size allocations, caught purely via raw-pointer equality (zero UB
    // dereference of freed memory).
    let raw_addr = out as usize;
    let mut spray: Vec<Vec<u8>> = Vec::with_capacity(4096);
    let mut reclaimed = false;
    if out_len > 0 {
        for _ in 0..4096 {
            let buf = vec![0xEEu8; out_len];
            if buf.as_ptr() as usize == raw_addr {
                reclaimed = true;
                spray.push(buf);
                break;
            }
            spray.push(buf);
        }
    }

    let bytes = if read_bytes && !reclaimed && !out.is_null() && out_len > 0 {
        Some(std::slice::from_raw_parts(out, out_len).to_vec())
    } else if read_bytes && !reclaimed && out_len == 0 {
        Some(Vec::new())
    } else {
        None
    };

    drop(spray);

    FfiCidStepOutcome {
        returned: ok,
        len: out_len,
        ptr_reclaimed_by_spray: reclaimed,
        bytes,
    }
}
