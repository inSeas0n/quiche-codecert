#![forbid(unsafe_code)]

//! `#![forbid(unsafe_code)]` Rust verification harness driving live pinned
//! `cloudflare/quiche@0.30.2` (`quiche`, `quiche::h3`, verbatim-extracted
//! `tokio-quiche` `PendingDgramBuffer`/`DgramFlowId`, and verbatim-extracted
//! `LegacyRecovery`/`GRecovery` optimistic-ACK skip guards).

use std::net::SocketAddr;
use std::path::PathBuf;

pub mod extracted_tokio_dgram {
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/extracted_tokio_dgram.rs"));

    pub fn pending_dgram_capacity() -> usize {
        PENDING_DGRAM_CAPACITY
    }

    pub fn push_pending_dgrams(base_flow_id: u64, count: usize) -> Option<usize> {
        let base_fid = DgramFlowId::new(base_flow_id)?;
        let mut buf = PendingDgramBuffer::new();
        for i in 0..count {
            let fid_val = if i == 0 {
                base_fid.id()
            } else {
                (i as u64) % MAX_QUARTER_STREAM_ID
            };
            let fid = DgramFlowId::new(fid_val)?;
            buf.push(fid, InboundFrame::Datagram(vec![0xAB; 4]));
        }
        Some(buf.current_len())
    }
}

pub mod extracted_skip_ack {
    include!(concat!(env!("OUT_DIR"), "/extracted_skip_ack.rs"));
}

pub use quiche_codecert_ffi_shim::{
    probe_retired_scids_ffi, probe_retired_scids_ffi_address_only, probe_source_ids_ffi,
    FfiCidStepOutcome,
};

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("rust/ has repo parent")
        .to_path_buf()
}

pub fn quiche_cert_paths() -> (PathBuf, PathBuf) {
    let base = repo_root().join("third_party/quiche/quiche/examples");
    (base.join("cert.crt"), base.join("cert.key"))
}

pub fn make_client_server_configs(active_cid_limit: u64) -> (quiche::Config, quiche::Config) {
    let (cert, key) = quiche_cert_paths();
    let mut client = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("client cfg");
    client.verify_peer(false);
    client
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .expect("client alpn");
    client.set_max_idle_timeout(5_000);
    client.set_max_recv_udp_payload_size(1350);
    client.set_max_send_udp_payload_size(1350);
    client.set_initial_max_data(10_000_000);
    client.set_initial_max_stream_data_bidi_local(1_000_000);
    client.set_initial_max_stream_data_bidi_remote(1_000_000);
    client.set_initial_max_stream_data_uni(1_000_000);
    client.set_initial_max_streams_bidi(100);
    client.set_initial_max_streams_uni(100);
    client.set_active_connection_id_limit(active_cid_limit);

    let mut server = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("server cfg");
    server
        .load_cert_chain_from_pem_file(cert.to_str().unwrap())
        .expect("load cert");
    server
        .load_priv_key_from_pem_file(key.to_str().unwrap())
        .expect("load key");
    server
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .expect("server alpn");
    server.verify_peer(false);
    server.set_max_idle_timeout(5_000);
    server.set_max_recv_udp_payload_size(1350);
    server.set_max_send_udp_payload_size(1350);
    server.set_initial_max_data(10_000_000);
    server.set_initial_max_stream_data_bidi_local(1_000_000);
    server.set_initial_max_stream_data_bidi_remote(1_000_000);
    server.set_initial_max_stream_data_uni(1_000_000);
    server.set_initial_max_streams_bidi(100);
    server.set_initial_max_streams_uni(100);
    server.set_active_connection_id_limit(active_cid_limit);

    (client, server)
}

pub struct LiveQuicPair {
    pub client: quiche::Connection,
    pub server: quiche::Connection,
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
}

impl LiveQuicPair {
    pub fn handshake(active_cid_limit: u64, cid_len: usize) -> Self {
        let (mut c_cfg, mut s_cfg) = make_client_server_configs(active_cid_limit);
        let client_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let c_scid_bytes = vec![0x11u8; cid_len];
        let s_scid_bytes = vec![0x22u8; cid_len];
        let c_scid = quiche::ConnectionId::from_ref(&c_scid_bytes);
        let s_scid = quiche::ConnectionId::from_ref(&s_scid_bytes);

        let client = quiche::connect(
            Some("a.test"),
            &c_scid,
            client_addr,
            server_addr,
            &mut c_cfg,
        )
        .expect("quiche::connect");
        let server = quiche::accept(&s_scid, None, server_addr, client_addr, &mut s_cfg)
            .expect("quiche::accept");

        let mut pair = Self {
            client,
            server,
            client_addr,
            server_addr,
        };
        pair.advance();
        assert!(pair.client.is_established(), "client handshake must complete");
        assert!(pair.server.is_established(), "server handshake must complete");
        pair
    }

    pub fn advance(&mut self) {
        let mut buf = [0u8; 65535];
        for _ in 0..64 {
            let mut moved = false;
            loop {
                match self.client.send(&mut buf) {
                    Ok((len, send_info)) => {
                        moved = true;
                        let ri = quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        };
                        let _ = self.server.recv(&mut buf[..len], ri);
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => break,
                }
            }
            loop {
                match self.server.send(&mut buf) {
                    Ok((len, send_info)) => {
                        moved = true;
                        let ri = quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        };
                        let _ = self.client.recv(&mut buf[..len], ri);
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => break,
                }
            }
            if !moved {
                break;
            }
        }
    }
}
