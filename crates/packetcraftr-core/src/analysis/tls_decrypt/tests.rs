// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Cursor;
use std::net::Ipv4Addr;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

use crate::analysis::follow::{Collector as FollowCollector, PeerDirection};
use crate::analysis::http::{Collector as HttpCollector, Event as HttpEvent};
use crate::analysis::http2::{
    Collector as Http2Collector, Event as Http2Event, Limits as Http2Limits,
};
use crate::analysis::keylog::{KeyLog, Secret};
use crate::analysis::tls::{Collector as TlsCollector, Limits as TlsLimits, Status as TlsStatus};
use crate::analysis::{
    Session, SessionOptions, StreamRef, StreamTransport, application::Limits as AppLimits,
};
use crate::build::Builder;
use crate::capture_file::{
    Format, Limits as CaptureLimits, NormalizeOptions, PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, Reader,
    Writer, normalize_with_secrets, rewrite_with_secrets,
};
use crate::frame::{Frame, LinkType};
use crate::layer::Raw;
use crate::packet::Packet;
use crate::protocol::application::tls::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, Extension, Hello, HelloKind, Record, extension,
};
use crate::protocol::builtin;
use crate::protocol::network::Ipv4;
use crate::protocol::transport::Tcp;

use super::crypto::{
    HANDSHAKE_ENCRYPTED_EXTENSIONS, HANDSHAKE_END_OF_EARLY_DATA, HANDSHAKE_FINISHED,
    HANDSHAKE_KEY_UPDATE, TLS_VERSION_12, Tls12Cipher, Tls12Suite, Tls13Cipher, Tls13Suite,
};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn tls_record_wire(record: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + record.body.len());
    out.push(record.content_type);
    out.extend_from_slice(&record.legacy_version.to_be_bytes());
    out.extend_from_slice(&(record.body.len() as u16).to_be_bytes());
    out.extend_from_slice(&record.body);
    out
}

fn handshake_msg(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(kind);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn client_hello_wire(random: [u8; 32], suites: Vec<u16>, tls13: bool) -> Vec<u8> {
    let mut extensions = Vec::new();
    if tls13 {
        // supported_versions: length 2, 0x0304
        extensions.push(Extension {
            kind: extension::SUPPORTED_VERSIONS,
            data: Bytes::from_static(&[0x02, 0x03, 0x04]),
        });
    }
    let hello = Hello {
        kind: HelloKind::Client,
        record_version: TLS_VERSION_12,
        legacy_version: TLS_VERSION_12,
        random,
        session_id: Bytes::new(),
        cipher_suites: suites,
        compression: vec![0],
        extensions,
    };
    let tls = crate::protocol::application::tls::Tls::try_from(hello).unwrap();
    tls.wire().to_vec()
}

fn server_hello_wire(random: [u8; 32], suite: u16, tls13: bool) -> Vec<u8> {
    let mut extensions = Vec::new();
    if tls13 {
        extensions.push(Extension {
            kind: extension::SUPPORTED_VERSIONS,
            data: Bytes::from_static(&[0x03, 0x04]),
        });
    }
    let hello = Hello {
        kind: HelloKind::Server,
        record_version: TLS_VERSION_12,
        legacy_version: TLS_VERSION_12,
        random,
        session_id: Bytes::new(),
        cipher_suites: vec![suite],
        compression: vec![0],
        extensions,
    };
    let tls = crate::protocol::application::tls::Tls::try_from(hello).unwrap();
    tls.wire().to_vec()
}

struct TcpCaptureBuilder {
    builder: Builder,
    client_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    client_port: u16,
    server_port: u16,
    client_seq: u32,
    server_seq: u32,
    time_ms: u64,
    frames: Vec<Frame>,
}

impl TcpCaptureBuilder {
    fn new(client_port: u16, server_port: u16) -> Self {
        let mut cap = Self {
            builder: Builder::new(builtin::registry()),
            client_ip: Ipv4Addr::new(192, 0, 2, 10),
            server_ip: Ipv4Addr::new(192, 0, 2, 20),
            client_port,
            server_port,
            client_seq: 1000,
            server_seq: 2000,
            time_ms: 1_000,
            frames: Vec::new(),
        };
        cap.syn();
        cap
    }

    fn push_segment(&mut self, from_client: bool, flags: u16, payload: &[u8]) {
        let (src_ip, dst_ip, src_port, dst_port, seq, ack) = if from_client {
            (
                self.client_ip,
                self.server_ip,
                self.client_port,
                self.server_port,
                self.client_seq,
                self.server_seq,
            )
        } else {
            (
                self.server_ip,
                self.client_ip,
                self.server_port,
                self.client_port,
                self.server_seq,
                self.client_seq,
            )
        };
        let mut packet = Packet::default();
        packet
            .push(Ipv4 {
                source: src_ip,
                destination: dst_ip,
                ..Default::default()
            })
            .push(Tcp {
                source_port: src_port,
                destination_port: dst_port,
                sequence: seq,
                acknowledgment: ack,
                flags,
                window: 65535,
                ..Default::default()
            })
            .push(Raw::new(payload.to_vec()));
        let built = self
            .builder
            .build(packet, Default::default(), Default::default())
            .unwrap();
        let ts = UNIX_EPOCH + Duration::from_millis(self.time_ms);
        self.time_ms += 10;
        self.frames
            .push(Frame::new(Some(ts), LinkType::IPV4, built.bytes).unwrap());
        let advance = (payload.len() as u32)
            .wrapping_add(u32::from(flags & Tcp::SYN != 0))
            .wrapping_add(u32::from(flags & Tcp::FIN != 0));
        if from_client {
            self.client_seq = self.client_seq.wrapping_add(advance);
        } else {
            self.server_seq = self.server_seq.wrapping_add(advance);
        }
    }

    fn syn(&mut self) {
        self.push_segment(true, Tcp::SYN, &[]);
        self.push_segment(false, Tcp::SYN | Tcp::ACK, &[]);
        self.push_segment(true, Tcp::ACK, &[]);
    }

    fn client_data(&mut self, payload: &[u8]) {
        self.push_segment(true, Tcp::ACK, payload);
    }

    fn server_data(&mut self, payload: &[u8]) {
        self.push_segment(false, Tcp::ACK, payload);
    }

    fn client_retransmit_conflict(&mut self, seq: u32, payload: &[u8]) {
        let mut packet = Packet::default();
        packet
            .push(Ipv4 {
                source: self.client_ip,
                destination: self.server_ip,
                ..Default::default()
            })
            .push(Tcp {
                source_port: self.client_port,
                destination_port: self.server_port,
                sequence: seq,
                acknowledgment: self.server_seq,
                flags: Tcp::ACK,
                window: 65535,
                ..Default::default()
            })
            .push(Raw::new(payload.to_vec()));
        let built = self
            .builder
            .build(packet, Default::default(), Default::default())
            .unwrap();
        let ts = UNIX_EPOCH + Duration::from_millis(self.time_ms);
        self.time_ms += 10;
        self.frames
            .push(Frame::new(Some(ts), LinkType::IPV4, built.bytes).unwrap());
    }

    fn client_data_out_of_order(&mut self, first: &[u8], second: &[u8]) -> (u64, u64) {
        let base_seq = self.client_seq;
        let second_seq = base_seq.wrapping_add(first.len() as u32);
        let push_at = |cap: &mut Self, seq: u32, payload: &[u8]| -> u64 {
            let mut packet = Packet::default();
            packet
                .push(Ipv4 {
                    source: cap.client_ip,
                    destination: cap.server_ip,
                    ..Default::default()
                })
                .push(Tcp {
                    source_port: cap.client_port,
                    destination_port: cap.server_port,
                    sequence: seq,
                    acknowledgment: cap.server_seq,
                    flags: Tcp::ACK,
                    window: 65535,
                    ..Default::default()
                })
                .push(Raw::new(payload.to_vec()));
            let built = cap
                .builder
                .build(packet, Default::default(), Default::default())
                .unwrap();
            let ts = UNIX_EPOCH + Duration::from_millis(cap.time_ms);
            cap.time_ms += 10;
            cap.frames
                .push(Frame::new(Some(ts), LinkType::IPV4, built.bytes).unwrap());
            cap.frames.len() as u64
        };
        let second_frame = push_at(self, second_seq, second);
        let first_frame = push_at(self, base_seq, first);
        self.client_seq = base_seq.wrapping_add((first.len() + second.len()) as u32);
        (first_frame, second_frame)
    }

    fn fin(&mut self) {
        self.push_segment(true, Tcp::FIN | Tcp::ACK, &[]);
        self.push_segment(false, Tcp::FIN | Tcp::ACK, &[]);
    }

    fn to_pcapng(&self, dsb_keylog: Option<&[u8]>) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
        if let Some(secrets) = dsb_keylog {
            writer
                .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, secrets)
                .unwrap();
        }
        for frame in &self.frames {
            writer.write_frame(frame).unwrap();
        }
        writer.into_inner()
    }

    fn to_pcapng_with_dsb_after(&self, frame_count: usize, dsb_keylog: &[u8]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
        let split = frame_count.min(self.frames.len());
        for frame in &self.frames[..split] {
            writer.write_frame(frame).unwrap();
        }
        writer
            .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, dsb_keylog)
            .unwrap();
        for frame in &self.frames[split..] {
            writer.write_frame(frame).unwrap();
        }
        writer.into_inner()
    }
}

fn build_tls13_https_capture(
    suite_code: u16,
    secret_len: usize,
    alpn: Option<&[u8]>,
    app_request: &[u8],
    app_response: &[u8],
    fragment_request: bool,
    embed_dsb: bool,
) -> (Vec<u8>, String) {
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let client_random = [0xaa; 32];
    let server_random = [0xbb; 32];
    let c_hs_secret = Secret(vec![0x11; secret_len]);
    let s_hs_secret = Secret(vec![0x22; secret_len]);
    let c_app_secret = Secret(vec![0x33; secret_len]);
    let s_app_secret = Secret(vec![0x44; secret_len]);

    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_secret.0),
        hex(&client_random),
        hex(&s_hs_secret.0),
        hex(&client_random),
        hex(&c_app_secret.0),
        hex(&client_random),
        hex(&s_app_secret.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(50000, 443);
    cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));

    let mut server_flight = server_hello_wire(server_random, suite_code, true);
    // Middlebox CCS
    server_flight.extend_from_slice(&tls_record_wire(&Record {
        content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(&[0x01]),
    }));
    // EncryptedExtensions (with optional ALPN) + Finished
    let ee_body = if let Some(proto) = alpn {
        let mut ext = Vec::new();
        let names_len = (1 + proto.len()) as u16;
        let ext_len = 2 + names_len;
        let list_len = 4 + ext_len;
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.extend_from_slice(&extension::ALPN.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&names_len.to_be_bytes());
        ext.push(proto.len() as u8);
        ext.extend_from_slice(proto);
        ext
    } else {
        vec![0x00, 0x00]
    };
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee_body);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    cap.server_data(&server_flight);

    // Client Finished
    let c_fin = handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &c_fin,
        0,
    )));

    // Client ApplicationData
    let req_wire =
        tls_record_wire(&c_app.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, app_request, 3));
    if fragment_request && req_wire.len() > 10 {
        cap.client_data(&req_wire[..7]);
        cap.client_data(&req_wire[7..]);
    } else {
        cap.client_data(&req_wire);
    }

    // Server ApplicationData
    let resp_wire =
        tls_record_wire(&s_app.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, app_response, 0));
    cap.server_data(&resp_wire);
    cap.fin();

    let dsb = embed_dsb.then_some(keylog_text.as_bytes());
    (cap.to_pcapng(dsb), keylog_text)
}

#[test]
fn pcapng_dsb_round_trip_normalize_and_rewrite() {
    let keylog = b"CLIENT_RANDOM 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
    let cap = TcpCaptureBuilder::new(40000, 443);
    let with_dsb = cap.to_pcapng(Some(keylog));

    // Read observing secrets
    let mut reader = Reader::with_limits(Cursor::new(&with_dsb), Default::default()).unwrap();
    let mut observed = Vec::new();
    while reader
        .next_frame_observing_secrets(|ty, payload| {
            observed.push((ty, payload.to_vec()));
            Ok(())
        })
        .unwrap()
        .is_some()
    {}
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].0, PCAPNG_SECRETS_TYPE_TLS_KEY_LOG);
    assert_eq!(observed[0].1.as_slice(), keylog);

    // Normalize default strips DSB
    let mut stripped = Vec::new();
    let mut reader = Reader::with_limits(Cursor::new(&with_dsb), Default::default()).unwrap();
    normalize_with_secrets(
        &mut reader,
        &mut stripped,
        Format::PcapNg,
        NormalizeOptions::default(),
        None,
        |_, _| Ok(()),
        |_, _| Ok(true),
    )
    .unwrap();
    let mut stripped_reader =
        Reader::with_limits(Cursor::new(&stripped), Default::default()).unwrap();
    let mut stripped_secrets = Vec::new();
    while stripped_reader
        .next_frame_observing_secrets(|ty, payload| {
            stripped_secrets.push((ty, payload.to_vec()));
            Ok(())
        })
        .unwrap()
        .is_some()
    {}
    assert!(stripped_secrets.is_empty());

    // Normalize with preserve_decryption_secrets keeps DSB
    let mut preserved = Vec::new();
    let mut reader = Reader::with_limits(Cursor::new(&with_dsb), Default::default()).unwrap();
    normalize_with_secrets(
        &mut reader,
        &mut preserved,
        Format::PcapNg,
        NormalizeOptions {
            preserve_decryption_secrets: true,
            ..NormalizeOptions::default()
        },
        None,
        |_, _| Ok(()),
        |_, _| Ok(true),
    )
    .unwrap();
    let mut preserved_reader =
        Reader::with_limits(Cursor::new(&preserved), Default::default()).unwrap();
    let mut preserved_secrets = Vec::new();
    while preserved_reader
        .next_frame_observing_secrets(|ty, payload| {
            preserved_secrets.push((ty, payload.to_vec()));
            Ok(())
        })
        .unwrap()
        .is_some()
    {}
    assert_eq!(preserved_secrets.len(), 1);
    assert_eq!(preserved_secrets[0].1.as_slice(), keylog);

    // Verbatim rewrite_with_secrets injects DSB into a DSB-less capture
    let mut injected = Vec::new();
    let mut reader = Reader::with_limits(Cursor::new(&stripped), Default::default()).unwrap();
    rewrite_with_secrets(
        &mut reader,
        &mut injected,
        CaptureLimits::default(),
        Some((PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, keylog)),
        |_, _| Ok(()),
    )
    .unwrap();
    let mut injected_reader =
        Reader::with_limits(Cursor::new(&injected), Default::default()).unwrap();
    let mut injected_secrets = Vec::new();
    while injected_reader
        .next_frame_observing_secrets(|ty, payload| {
            injected_secrets.push((ty, payload.to_vec()));
            Ok(())
        })
        .unwrap()
        .is_some()
    {}
    assert_eq!(injected_secrets.len(), 1);
    assert_eq!(injected_secrets[0].1.as_slice(), keylog);
}

#[test]
fn tls13_https_decrypts_into_http1_with_keylog_and_with_dsb() {
    let req = b"GET /secret HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    for (suite, secret_len, fragment, embed_dsb) in [
        (0x1301_u16, 32, false, false),
        (0x1302, 48, true, false),
        (0x1303, 32, true, true),
    ] {
        let (pcapng, keylog_text) = build_tls13_https_capture(
            suite,
            secret_len,
            Some(b"http/1.1"),
            req,
            resp,
            fragment,
            embed_dsb,
        );
        let keylog = if embed_dsb {
            None
        } else {
            let mut kl = KeyLog::new();
            kl.append(keylog_text.as_bytes(), true);
            Some(kl)
        };
        let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                keylog,
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            collector,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut events = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    events.push(event);
                    Ok(())
                },
            )
            .unwrap();
        let messages: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                HttpEvent::Message(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(
            messages.len(),
            2,
            "suite {suite:#06x} embed_dsb={embed_dsb}"
        );
    }
}

#[test]
fn tls12_https_decrypts_into_http1_for_all_aead_suites() {
    let req = b"GET /tls12 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp = b"HTTP/1.1 204 No Content\r\n\r\n";

    for suite_code in [0x00a0_u16, 0x00a1, 0x00a4, 0x00a5, 0xc02f, 0xc030, 0xcca8] {
        let suite = Tls12Suite::from_cipher_suite(suite_code).unwrap();
        let client_random = [0x12; 32];
        let server_random = [0x34; 32];
        let master = Secret(vec![0x77; 48]);
        let keylog_text = format!("CLIENT_RANDOM {} {}\n", hex(&client_random), hex(&master.0));
        let (mut c_enc, mut s_enc) =
            Tls12Cipher::derive_pair(suite, &master, &client_random, &server_random).unwrap();

        let mut cap = TcpCaptureBuilder::new(51000, 443);
        cap.client_data(&client_hello_wire(client_random, vec![suite_code], false));
        cap.server_data(&server_hello_wire(server_random, suite_code, false));

        // Client CCS + encrypted Finished + encrypted HTTP request
        let mut c_flight = tls_record_wire(&Record {
            content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
            legacy_version: TLS_VERSION_12,
            body: Bytes::from_static(&[0x01]),
        });
        c_flight.extend_from_slice(&tls_record_wire(&c_enc.encrypt_record(
            CONTENT_TYPE_HANDSHAKE,
            &handshake_msg(HANDSHAKE_FINISHED, &[0xaa; 12]),
        )));
        c_flight.extend_from_slice(&tls_record_wire(
            &c_enc.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, req),
        ));
        cap.client_data(&c_flight);

        // Server CCS + encrypted Finished + encrypted HTTP response
        let mut s_flight = tls_record_wire(&Record {
            content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
            legacy_version: TLS_VERSION_12,
            body: Bytes::from_static(&[0x01]),
        });
        s_flight.extend_from_slice(&tls_record_wire(&s_enc.encrypt_record(
            CONTENT_TYPE_HANDSHAKE,
            &handshake_msg(HANDSHAKE_FINISHED, &[0xbb; 12]),
        )));
        s_flight.extend_from_slice(&tls_record_wire(
            &s_enc.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, resp),
        ));
        cap.server_data(&s_flight);
        cap.fin();

        let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));
        let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            collector,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut messages = 0;
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    if matches!(event, HttpEvent::Message(_)) {
                        messages += 1;
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(messages, 2, "TLS 1.2 suite {suite_code:#06x}");
    }
}

#[test]
fn tls13_http2_decrypts_on_port_443() {
    let mut client_h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // Empty SETTINGS frame (len=0, type=4, flags=0, stream=0)
    client_h2.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let server_h2 = vec![0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];

    let (pcapng, _) =
        build_tls13_https_capture(0x1301, 32, Some(b"h2"), &client_h2, &server_h2, false, true);
    let collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut frames = 0;
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if matches!(event, Http2Event::Frame(_)) {
                    frames += 1;
                }
                Ok(())
            },
        )
        .unwrap();
    assert!(frames >= 2);
}

#[test]
fn tls13_key_update_decrypts_in_follow() {
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0x99; 32];
    let server_random = [0x88; 32];
    let c_hs_s = Secret(vec![0x11; 32]);
    let s_hs_s = Secret(vec![0x22; 32]);
    let c_app_s = Secret(vec![0x33; 32]);
    let s_app_s = Secret(vec![0x44; 32]);

    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_s.0),
        hex(&client_random),
        hex(&s_hs_s.0),
        hex(&client_random),
        hex(&c_app_s.0),
        hex(&client_random),
        hex(&s_app_s.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_s).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_s).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_s).unwrap();

    let mut cap = TcpCaptureBuilder::new(52000, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    let mut sf = server_hello_wire(server_random, 0x1301, true);
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x11; 32]),
        0,
    )));
    cap.server_data(&sf);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x22; 32]),
        0,
    )));

    // Client sends app data, then KeyUpdate, then more app data with updated key
    let mut c_post =
        tls_record_wire(&c_app.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, b"before-", 0));
    c_post.extend_from_slice(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_KEY_UPDATE, &[0x00]),
        0,
    )));
    let mut c_app_2 = c_app.update_key().unwrap();
    c_post.extend_from_slice(&tls_record_wire(&c_app_2.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"after",
        0,
    )));
    cap.client_data(&c_post);
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"pong",
        0,
    )));
    cap.fin();

    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));
    let selector = StreamRef {
        transport: StreamTransport::Tcp,
        index: 0,
    };
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            stream: Some(selector),
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        FollowCollector::new(selector),
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut client_bytes = Vec::new();
    let mut server_bytes = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                match chunk.direction {
                    PeerDirection::ClientToServer => {
                        client_bytes.extend_from_slice(&chunk.bytes);
                    }
                    PeerDirection::ServerToClient => {
                        server_bytes.extend_from_slice(&chunk.bytes);
                    }
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(client_bytes, b"before-after");
    assert_eq!(server_bytes, b"pong");
}

#[test]
fn analyze_tls_decrypts_alpn_and_encrypted_fatal_alert() {
    // 1. TLS 1.3 ALPN from EncryptedExtensions
    let (pcapng, keylog_text) =
        build_tls13_https_capture(0x1301, 32, Some(b"h2"), b"hello", b"world", false, false);
    let mut collector = TlsCollector::new(TlsLimits::default()).unwrap();
    collector.append_keylog(keylog_text.as_bytes(), true);
    let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut sessions = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                sessions.push(event.session);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].status, TlsStatus::Complete);
    assert_eq!(
        sessions[0].server.as_ref().and_then(|s| s.alpn.as_deref()),
        Some("h2")
    );

    // 2. TLS 1.3 post-ServerHello encrypted fatal alert via embedded DSB
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0xde; 32];
    let server_random = [0xad; 32];
    let s_hs_s = Secret(vec![0x55; 32]);
    let keylog_alert = format!(
        "SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n",
        hex(&client_random),
        hex(&s_hs_s.0),
    );
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut cap = TcpCaptureBuilder::new(53000, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    let mut sf = server_hello_wire(server_random, 0x1301, true);
    // Encrypted fatal alert: level=2 (fatal), description=46 (certificate_unknown)
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_ALERT,
        &[2, 46],
        0,
    )));
    cap.server_data(&sf);
    cap.fin();

    let alert_pcapng = cap.to_pcapng(Some(keylog_alert.as_bytes()));
    let collector = TlsCollector::new(TlsLimits::default()).unwrap();
    let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
    let mut reader = Reader::with_limits(Cursor::new(&alert_pcapng), Default::default()).unwrap();
    let mut alert_sessions = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                alert_sessions.push(event.session);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(alert_sessions.len(), 1);
    assert_eq!(alert_sessions[0].status, TlsStatus::Alert);
    assert_eq!(alert_sessions[0].alerts.len(), 1);
    assert_eq!(alert_sessions[0].alerts[0].level, 2);
    assert_eq!(alert_sessions[0].alerts[0].description, 46);
}

#[test]
fn unsupported_cbc_suite_and_missing_keys_degrade_cleanly() {
    let mut cap = TcpCaptureBuilder::new(54000, 443);
    cap.client_data(&client_hello_wire([0xab; 32], vec![0xc013], false));
    cap.server_data(&server_hello_wire([0xcd; 32], 0xc013, false));
    cap.fin();
    let master = Secret(vec![0x99; 48]);
    let keylog_text = format!("CLIENT_RANDOM {} {}\n", hex(&[0xab; 32]), hex(&master.0));
    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));

    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut events = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                events.push(event);
                Ok(())
            },
        )
        .unwrap();
    // Cleanly produces zero HTTP messages and does not fail the run.
    assert!(events.is_empty());
}

fn build_tls13_capture_builder(
    alpn: Option<&[u8]>,
    app_request: &[u8],
    app_response: &[u8],
) -> (TcpCaptureBuilder, String) {
    let suite_code = 0x1301_u16;
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let client_random = [0xaa; 32];
    let server_random = [0xbb; 32];
    let c_hs_secret = Secret(vec![0x11; 32]);
    let s_hs_secret = Secret(vec![0x22; 32]);
    let c_app_secret = Secret(vec![0x33; 32]);
    let s_app_secret = Secret(vec![0x44; 32]);

    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_secret.0),
        hex(&client_random),
        hex(&s_hs_secret.0),
        hex(&client_random),
        hex(&c_app_secret.0),
        hex(&client_random),
        hex(&s_app_secret.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(55000, 443);
    cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));

    let mut server_flight = server_hello_wire(server_random, suite_code, true);
    let ee_body = if let Some(proto) = alpn {
        let mut ext = Vec::new();
        let names_len = (1 + proto.len()) as u16;
        let ext_len = 2 + names_len;
        let list_len = 4 + ext_len;
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.extend_from_slice(&extension::ALPN.to_be_bytes());
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&names_len.to_be_bytes());
        ext.push(proto.len() as u8);
        ext.extend_from_slice(proto);
        ext
    } else {
        vec![0x00, 0x00]
    };
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee_body);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    cap.server_data(&server_flight);

    let c_fin = handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &c_fin,
        0,
    )));
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        app_request,
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        app_response,
        0,
    )));
    cap.fin();
    (cap, keylog_text)
}

#[test]
fn late_pcapng_dsb_after_handshake_decrypts_http_http2_and_follow() {
    let req = b"GET /late-dsb HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate";
    let (h1_cap, h1_keylog) = build_tls13_capture_builder(Some(b"http/1.1"), req, resp);

    // 5 frames = SYN, SYN-ACK, ACK, ClientHello, ServerHello+EE+SF (DSB after initial handshake)
    // h1_cap.frames.len() = DSB at EOF after FIN
    for dsb_after in [5, h1_cap.frames.len()] {
        let pcapng = h1_cap.to_pcapng_with_dsb_after(dsb_after, h1_keylog.as_bytes());

        let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            collector,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut messages = 0;
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    if matches!(event, HttpEvent::Message(_)) {
                        messages += 1;
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(messages, 2, "http failed for dsb_after={dsb_after}");

        let selector = StreamRef {
            transport: StreamTransport::Tcp,
            index: 0,
        };
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                stream: Some(selector),
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            FollowCollector::new(selector),
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut client_bytes = Vec::new();
        let mut server_bytes = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |chunk| {
                    match chunk.direction {
                        PeerDirection::ClientToServer => {
                            client_bytes.extend_from_slice(&chunk.bytes);
                        }
                        PeerDirection::ServerToClient => {
                            server_bytes.extend_from_slice(&chunk.bytes);
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(client_bytes, req, "follow client dsb_after={dsb_after}");
        assert_eq!(server_bytes, resp, "follow server dsb_after={dsb_after}");
    }

    let mut client_h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    client_h2.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let server_h2 = vec![0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
    let (h2_cap, h2_keylog) = build_tls13_capture_builder(Some(b"h2"), &client_h2, &server_h2);
    let h2_pcapng = h2_cap.to_pcapng_with_dsb_after(5, h2_keylog.as_bytes());
    let collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&h2_pcapng), Default::default()).unwrap();
    let mut frames = 0;
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if matches!(event, Http2Event::Frame(_)) {
                    frames += 1;
                }
                Ok(())
            },
        )
        .unwrap();
    assert!(frames >= 2);
}

#[test]
fn tls13_zero_rtt_early_data_decrypts_in_http_and_follow() {
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0x41; 32];
    let server_random = [0x42; 32];
    let c_early_s = Secret(vec![0x05; 32]);
    let c_hs_s = Secret(vec![0x15; 32]);
    let s_hs_s = Secret(vec![0x25; 32]);
    let c_app_s = Secret(vec![0x35; 32]);
    let s_app_s = Secret(vec![0x45; 32]);

    let keylog_text = format!(
        "CLIENT_EARLY_TRAFFIC_SECRET {} {}\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_early_s.0),
        hex(&client_random),
        hex(&c_hs_s.0),
        hex(&client_random),
        hex(&s_hs_s.0),
        hex(&client_random),
        hex(&c_app_s.0),
        hex(&client_random),
        hex(&s_app_s.0),
    );

    let early_req = b"GET /early HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let later_req = b"GET /later HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let early_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly";
    let later_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nlater";

    for include_end_of_early_data in [true, false] {
        let mut c_early = Tls13Cipher::new(suite, &c_early_s).unwrap();
        let mut c_hs = Tls13Cipher::new(suite, &c_hs_s).unwrap();
        let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
        let mut c_app = Tls13Cipher::new(suite, &c_app_s).unwrap();
        let mut s_app = Tls13Cipher::new(suite, &s_app_s).unwrap();

        let mut cap = TcpCaptureBuilder::new(56000, 443);
        let mut c_first = client_hello_wire(client_random, vec![0x1301], true);
        c_first.extend_from_slice(&tls_record_wire(&c_early.encrypt_record(
            CONTENT_TYPE_APPLICATION_DATA,
            early_req,
            0,
        )));
        cap.client_data(&c_first);

        let mut s_first = server_hello_wire(server_random, 0x1301, true);
        let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
        s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
        s_first.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
            CONTENT_TYPE_HANDSHAKE,
            &s_hs_plain,
            0,
        )));
        cap.server_data(&s_first);

        let mut c_second = Vec::new();
        if include_end_of_early_data {
            c_second.extend_from_slice(&tls_record_wire(&c_early.encrypt_record(
                CONTENT_TYPE_HANDSHAKE,
                &handshake_msg(HANDSHAKE_END_OF_EARLY_DATA, &[]),
                0,
            )));
        }
        c_second.extend_from_slice(&tls_record_wire(&c_hs.encrypt_record(
            CONTENT_TYPE_HANDSHAKE,
            &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
            0,
        )));
        c_second.extend_from_slice(&tls_record_wire(&c_app.encrypt_record(
            CONTENT_TYPE_APPLICATION_DATA,
            later_req,
            0,
        )));
        cap.client_data(&c_second);

        let mut s_second =
            tls_record_wire(&s_app.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, early_resp, 0));
        s_second.extend_from_slice(&tls_record_wire(&s_app.encrypt_record(
            CONTENT_TYPE_APPLICATION_DATA,
            later_resp,
            0,
        )));
        cap.server_data(&s_second);
        cap.fin();

        let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));

        let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            collector,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut messages = 0;
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    if matches!(event, HttpEvent::Message(_)) {
                        messages += 1;
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            messages, 4,
            "include_end_of_early_data={include_end_of_early_data}"
        );

        let selector = StreamRef {
            transport: StreamTransport::Tcp,
            index: 0,
        };
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                stream: Some(selector),
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            FollowCollector::new(selector),
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut client_bytes = Vec::new();
        let mut server_bytes = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |chunk| {
                    match chunk.direction {
                        PeerDirection::ClientToServer => {
                            client_bytes.extend_from_slice(&chunk.bytes);
                        }
                        PeerDirection::ServerToClient => {
                            server_bytes.extend_from_slice(&chunk.bytes);
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            client_bytes,
            [early_req.as_slice(), later_req.as_slice()].concat()
        );
        assert_eq!(
            server_bytes,
            [early_resp.as_slice(), later_resp.as_slice()].concat()
        );
    }
}

#[test]
fn passthrough_fallback_preserves_interleaved_event_order_in_follow() {
    let ch = client_hello_wire([0x51; 32], vec![0x1301], true);
    let sh = server_hello_wire([0x52; 32], 0x1301, true);
    let c_app1 = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_APPLICATION_DATA,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(b"client-chunk-1-ciphertext"),
    });
    let s_app1 = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_APPLICATION_DATA,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(b"server-chunk-1-ciphertext"),
    });
    let c_app2 = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_APPLICATION_DATA,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(b"client-chunk-2-ciphertext"),
    });
    let s_app2 = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_APPLICATION_DATA,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(b"server-chunk-2-ciphertext"),
    });

    let mut cap = TcpCaptureBuilder::new(57000, 443);
    cap.client_data(&ch);
    cap.server_data(&sh);
    cap.client_data(&c_app1);
    cap.server_data(&s_app1);
    cap.client_data(&c_app2);
    cap.server_data(&s_app2);
    cap.fin();

    // No keylog matches this supported TLS 1.3 handshake, so follow falls back to passthrough.
    let pcapng = cap.to_pcapng(None);
    let selector = StreamRef {
        transport: StreamTransport::Tcp,
        index: 0,
    };
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            stream: Some(selector),
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        FollowCollector::new(selector),
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut chunks = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                chunks.push((chunk.direction, chunk.bytes.to_vec()));
                Ok(())
            },
        )
        .unwrap();

    assert_eq!(
        chunks,
        vec![
            (PeerDirection::ClientToServer, ch),
            (PeerDirection::ServerToClient, sh),
            (PeerDirection::ClientToServer, c_app1),
            (PeerDirection::ServerToClient, s_app1),
            (PeerDirection::ClientToServer, c_app2),
            (PeerDirection::ServerToClient, s_app2),
        ]
    );
}

#[test]
fn conflicting_retransmission_during_handshake_forwards_conflict_after_activation() {
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0x61; 32];
    let server_random = [0x62; 32];
    let c_hs_s = Secret(vec![0x11; 32]);
    let s_hs_s = Secret(vec![0x22; 32]);
    let c_app_s = Secret(vec![0x33; 32]);
    let s_app_s = Secret(vec![0x44; 32]);

    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_s.0),
        hex(&client_random),
        hex(&s_hs_s.0),
        hex(&client_random),
        hex(&c_app_s.0),
        hex(&client_random),
        hex(&s_app_s.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_s).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_s).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_s).unwrap();

    let mut cap = TcpCaptureBuilder::new(58000, 443);
    let ch = client_hello_wire(client_random, vec![0x1301], true);
    let ch_seq = cap.client_seq;
    cap.client_data(&ch);

    // Conflicting retransmission of the ClientHello sequence range before ServerHello arrives.
    let mut conflicting = ch.clone();
    conflicting[0] ^= 0xff;
    cap.client_retransmit_conflict(ch_seq, &conflicting);

    let mut s_flight = server_hello_wire(server_random, 0x1301, true);
    s_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]),
        0,
    )));
    cap.server_data(&s_flight);

    let mut c_flight = tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    ));
    c_flight.extend_from_slice(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"GET /conflict HTTP/1.1\r\nHost: example.test\r\n\r\n",
        0,
    )));
    cap.client_data(&c_flight);

    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        0,
    )));
    cap.fin();

    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));
    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut saw_conflict = false;
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if let HttpEvent::Issue(issue) = event
                    && issue.status == crate::analysis::http::Status::Conflict
                {
                    saw_conflict = true;
                }
                Ok(())
            },
        )
        .unwrap();
    assert!(saw_conflict);
}

#[test]
fn analyze_tls_retries_activation_when_dsb_arrives_after_server_hello() {
    let (alpn_cap, alpn_keylog) = build_tls13_capture_builder(Some(b"h2"), b"hello", b"world");
    for dsb_after in [5, alpn_cap.frames.len()] {
        let pcapng = alpn_cap.to_pcapng_with_dsb_after(dsb_after, alpn_keylog.as_bytes());
        let collector = TlsCollector::new(TlsLimits::default()).unwrap();
        let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut sessions = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    sessions.push(event.session);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(sessions.len(), 1, "alpn dsb_after={dsb_after}");
        assert_eq!(sessions[0].status, TlsStatus::Complete);
        assert_eq!(
            sessions[0].server.as_ref().and_then(|s| s.alpn.as_deref()),
            Some("h2"),
            "alpn dsb_after={dsb_after}"
        );
    }

    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0xce; 32];
    let server_random = [0xef; 32];
    let s_hs_s = Secret(vec![0x75; 32]);
    let keylog_alert = format!(
        "SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n",
        hex(&client_random),
        hex(&s_hs_s.0),
    );
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut cap = TcpCaptureBuilder::new(59000, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    let mut sf = server_hello_wire(server_random, 0x1301, true);
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_ALERT,
        &[2, 46],
        0,
    )));
    cap.server_data(&sf);
    cap.fin();

    for dsb_after in [5, cap.frames.len()] {
        let alert_pcapng = cap.to_pcapng_with_dsb_after(dsb_after, keylog_alert.as_bytes());
        let collector = TlsCollector::new(TlsLimits::default()).unwrap();
        let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
        let mut reader =
            Reader::with_limits(Cursor::new(&alert_pcapng), Default::default()).unwrap();
        let mut alert_sessions = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    alert_sessions.push(event.session);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(alert_sessions.len(), 1, "alert dsb_after={dsb_after}");
        assert_eq!(alert_sessions[0].status, TlsStatus::Alert);
        assert_eq!(alert_sessions[0].alerts.len(), 1);
        assert_eq!(alert_sessions[0].alerts[0].level, 2);
        assert_eq!(alert_sessions[0].alerts[0].description, 46);
    }
}

#[test]
fn tls_framing_preserves_per_record_provenance_for_coalesced_spans() {
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0x71; 32];
    let server_random = [0x72; 32];
    let c_hs_s = Secret(vec![0x11; 32]);
    let s_hs_s = Secret(vec![0x22; 32]);
    let c_app_s = Secret(vec![0x33; 32]);
    let s_app_s = Secret(vec![0x44; 32]);

    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_s.0),
        hex(&client_random),
        hex(&s_hs_s.0),
        hex(&client_random),
        hex(&c_app_s.0),
        hex(&client_random),
        hex(&s_app_s.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_s).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_s).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_s).unwrap();

    let mut cap = TcpCaptureBuilder::new(59500, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    let mut sf = server_hello_wire(server_random, 0x1301, true);
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]),
        0,
    )));
    cap.server_data(&sf);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));

    let rec1 = tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"GET /first HTTP/1.1\r\nHost: example.test\r\n\r\n",
        0,
    ));
    let rec2 = tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"GET /second HTTP/1.1\r\nHost: example.test\r\n\r\n",
        0,
    ));
    let (frame_first, frame_second) = cap.client_data_out_of_order(&rec1, &rec2);
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1",
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n2",
        0,
    )));
    cap.fin();

    // Test both live DecryptingDirection framing (DSB at start) and DetectingDirection buffering (DSB at EOF).
    for dsb_after in [0, cap.frames.len()] {
        let pcapng = cap.to_pcapng_with_dsb_after(dsb_after, keylog_text.as_bytes());
        let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            collector,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut messages = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    if let HttpEvent::Message(msg) = event {
                        messages.push(msg);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(messages.len(), 4, "dsb_after={dsb_after}");
        let req1_frames: Vec<u64> = messages[0]
            .sources
            .frames()
            .iter()
            .map(|f| f.number)
            .collect();
        let req2_frames: Vec<u64> = messages[1]
            .sources
            .frames()
            .iter()
            .map(|f| f.number)
            .collect();
        assert_eq!(req1_frames, vec![frame_first], "dsb_after={dsb_after}");
        assert_eq!(req2_frames, vec![frame_second], "dsb_after={dsb_after}");
    }
}

#[test]
fn one_sided_tls13_keylog_buffers_other_direction_until_late_dsb() {
    let req = b"GET /split-dsb HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nresp";
    let (cap, full_keylog) = build_tls13_capture_builder(Some(b"http/1.1"), req, resp);

    let mut client_lines = String::new();
    let mut server_lines = String::new();
    for line in full_keylog.lines() {
        if line.starts_with("CLIENT_") {
            client_lines.push_str(line);
            client_lines.push('\n');
        } else {
            server_lines.push_str(line);
            server_lines.push('\n');
        }
    }

    for server_dsb_after in [6, cap.frames.len()] {
        let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
        writer
            .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, client_lines.as_bytes())
            .unwrap();
        let mut wrote_server = false;
        for (idx, frame) in cap.frames.iter().enumerate() {
            if !wrote_server && idx == server_dsb_after {
                writer
                    .write_decryption_secrets(
                        PCAPNG_SECRETS_TYPE_TLS_KEY_LOG,
                        server_lines.as_bytes(),
                    )
                    .unwrap();
                wrote_server = true;
            }
            writer.write_frame(frame).unwrap();
        }
        if !wrote_server {
            writer
                .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, server_lines.as_bytes())
                .unwrap();
        }
        let pcapng = writer.into_inner();

        let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            collector,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut messages = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |event| {
                    if let HttpEvent::Message(msg) = event {
                        messages.push(msg);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            messages.len(),
            2,
            "both directions should decrypt for server_dsb_after={server_dsb_after}"
        );

        let follow = FollowCollector::new(StreamRef {
            transport: StreamTransport::Tcp,
            index: 0,
        });
        let session = Session::new(
            builtin::registry(),
            SessionOptions {
                decrypt_tls: true,
                ..SessionOptions::default()
            },
            follow,
        );
        let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
        let mut client_bytes = Vec::new();
        let mut server_bytes = Vec::new();
        session
            .run(
                &mut reader,
                |_| Ok(()),
                |chunk| {
                    match chunk.direction {
                        PeerDirection::ClientToServer => {
                            client_bytes.extend_from_slice(&chunk.bytes);
                        }
                        PeerDirection::ServerToClient => {
                            server_bytes.extend_from_slice(&chunk.bytes);
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(client_bytes, req);
        assert_eq!(server_bytes, resp);
    }
}

#[test]
fn tls_record_spanning_sources_propagates_provenance_union_failure() {
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0x81; 32];
    let server_random = [0x82; 32];
    let c_hs_s = Secret(vec![0x11; 32]);
    let s_hs_s = Secret(vec![0x22; 32]);
    let c_app_s = Secret(vec![0x33; 32]);
    let s_app_s = Secret(vec![0x44; 32]);
    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_s.0),
        hex(&client_random),
        hex(&s_hs_s.0),
        hex(&client_random),
        hex(&c_app_s.0),
        hex(&client_random),
        hex(&s_app_s.0),
    );
    let mut c_hs = Tls13Cipher::new(suite, &c_hs_s).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_s).unwrap();

    let mut cap = TcpCaptureBuilder::new(59600, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    let mut sf = server_hello_wire(server_random, 0x1301, true);
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]),
        0,
    )));
    cap.server_data(&sf);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));
    // Split one TLS record across two separate TCP segments so SourceSpanQueue::take must union them.
    let split_rec = tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"GET /union-fail HTTP/1.1\r\nHost: example.test\r\n\r\n",
        0,
    ));
    let mid = split_rec.len() / 2;
    cap.client_data(&split_rec[..mid]);
    cap.client_data(&split_rec[mid..]);
    cap.fin();
    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));

    // Tracker reserves 2048 bytes up front, each single SourceSet reserves 256 + size_of::<SourceFrame>() (280 bytes),
    // and union reserves 256 + 2 * 24 (304 bytes). With 2048 + 2 * 280 = 2608 bytes live for the two segments,
    // a budget of 2800 allows both single sets to live simultaneously while failing their union.
    let limits = crate::analysis::Limits {
        max_provenance_bytes: 2048
            + 2 * (256 + size_of::<crate::analysis::provenance::SourceFrame>())
            + 16,
        ..crate::analysis::Limits::default()
    };

    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            limits,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let err = session
        .run(&mut reader, |_| Ok(()), |_| Ok(()))
        .err()
        .expect("expected provenance limit error");
    assert!(
        matches!(
            err,
            crate::analysis::Error::Provenance(crate::analysis::provenance::Error::Limit { .. })
        ),
        "expected provenance limit error, got {err:?}"
    );
}

#[test]
fn decrypted_http2_stream_is_excluded_from_http1_collector() {
    let h2_client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let h2_server = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let (h2_cap, h2_keylog) = build_tls13_capture_builder(Some(b"h2"), h2_client, h2_server);

    // 1. With full keylog (EncryptedExtensions decrypted -> ALPN = "h2").
    let full_pcapng = h2_cap.to_pcapng(Some(h2_keylog.as_bytes()));
    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&full_pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(outcome.summary.messages, 0);
    assert_eq!(outcome.summary.malformed_messages, 0);

    // 2. With app-only keylog (no SERVER_HANDSHAKE_TRAFFIC_SECRET -> ALPN unknown, preface gated).
    let app_only: String = h2_keylog
        .lines()
        .filter(|line| line.contains("_TRAFFIC_SECRET_0"))
        .map(|line| format!("{line}\n"))
        .collect();
    let app_pcapng = h2_cap.to_pcapng(Some(app_only.as_bytes()));
    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&app_pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(outcome.summary.messages, 0);
    assert_eq!(outcome.summary.malformed_messages, 0);

    // 3. TLS 1.2 ServerHello with ALPN "h2" is also excluded from HTTP/1.
    let suite = Tls12Suite::from_cipher_suite(0xc02f).unwrap();
    let client_random = [0x91; 32];
    let server_random = [0x92; 32];
    let master = Secret(vec![0x55; 48]);
    let (mut c_cipher, mut s_cipher) =
        Tls12Cipher::derive_pair(suite, &master, &client_random, &server_random).unwrap();
    let mut cap = TcpCaptureBuilder::new(59700, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0xc02f], false));
    let sh_hello = Hello {
        kind: HelloKind::Server,
        record_version: TLS_VERSION_12,
        legacy_version: TLS_VERSION_12,
        random: server_random,
        session_id: Bytes::new(),
        cipher_suites: vec![0xc02f],
        compression: vec![0],
        extensions: vec![Extension {
            kind: extension::ALPN,
            data: Bytes::from_static(&[0x00, 0x03, 0x02, b'h', b'2']),
        }],
    };
    let sh_wire = crate::protocol::application::tls::Tls::try_from(sh_hello)
        .unwrap()
        .wire()
        .to_vec();
    cap.server_data(&sh_wire);
    let ccs = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(&[1]),
    });
    cap.client_data(&ccs);
    cap.server_data(&ccs);
    cap.client_data(&tls_record_wire(
        &c_cipher.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, h2_client),
    ));
    cap.server_data(&tls_record_wire(
        &s_cipher.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, h2_server),
    ));
    cap.fin();
    let tls12_keylog = format!("CLIENT_RANDOM {} {}\n", hex(&client_random), hex(&master.0));
    let tls12_pcapng = cap.to_pcapng(Some(tls12_keylog.as_bytes()));
    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&tls12_pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(outcome.summary.messages, 0);
    assert_eq!(outcome.summary.malformed_messages, 0);

    // 4. Conversely, ALPN "http/1.1" is excluded from HTTP/2 collector.
    let (h1_cap, h1_keylog) = build_tls13_capture_builder(
        Some(b"http/1.1"),
        b"GET /only-h1 HTTP/1.1\r\nHost: example.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    let h1_pcapng = h1_cap.to_pcapng(Some(h1_keylog.as_bytes()));
    let h2_collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        h2_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&h1_pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(outcome.summary.frames, 0);
    assert_eq!(outcome.summary.messages, 0);
}

#[test]
fn reused_port_443_generation_without_keys_does_not_bypass_port_filter() {
    let req1 = b"GET /gen1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngen1";
    let (mut cap, keylog_text) = build_tls13_capture_builder(Some(b"http/1.1"), req1, resp1);

    // Start a second TCP generation on the exact same 4-tuple (port 443) with unencrypted HTTP.
    cap.client_seq = 90_000;
    cap.server_seq = 120_000;
    cap.syn();
    cap.client_data(b"GET /gen2-unkeyed HTTP/1.1\r\nHost: example.test\r\n\r\n");
    cap.server_data(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngen2");
    cap.fin();

    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));
    let collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut targets = Vec::new();
    let outcome = session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if let HttpEvent::Message(msg) = event
                    && let Some(head) = msg.head
                    && let crate::protocol::application::http::StartLine::Request { target, .. } =
                        head.start
                {
                    targets.push(String::from_utf8_lossy(&target).into_owned());
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(outcome.summary.messages, 2);
    assert_eq!(targets, vec!["/gen1".to_string()]);
}

#[test]
fn filtered_capture_bounds_empty_and_comment_only_dsb_entries() {
    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    // Write empty DSBs and small comment-only DSBs before a frame excluded by filter.
    for _ in 0..20 {
        writer
            .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, b"")
            .unwrap();
    }
    for _ in 0..20 {
        writer
            .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, b"#")
            .unwrap();
    }
    let cap = TcpCaptureBuilder::new(59800, 443);
    writer.write_frame(&cap.frames[0]).unwrap();
    let pcapng = writer.into_inner();

    let filter = crate::filter::Filter::compile(
        "tcp.dstport == 9999",
        &builtin::registry(),
        Default::default(),
    )
    .unwrap();
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let options = crate::analysis::Options {
        filter: Some(&filter),
        ..crate::analysis::Options::default()
    };
    let summary =
        crate::analysis::run(&mut reader, builtin::registry(), &options, |_| Ok(())).unwrap();
    assert_eq!(summary.frames_matched, 0);
    assert!(
        summary.trailing_tls_secrets.iter().all(|b| !b.is_empty()),
        "empty DSB payloads must not be retained"
    );
    assert_eq!(summary.trailing_tls_secrets.len(), 20);

    // Exhaust the pending-secret budget with 1-byte entries and verify per-entry overhead caps retention.
    let mut pipeline = crate::analysis::FramePipeline::new(
        builtin::registry(),
        crate::analysis::Options::default(),
    )
    .unwrap();
    pipeline.append_tls_secrets(Bytes::new());
    let limit = crate::analysis::keylog::DEFAULT_KEYLOG_LIMIT_BYTES;
    let max_entries = limit / (1 + 64);
    for _ in 0..(max_entries + 100) {
        pipeline.append_tls_secrets(Bytes::from_static(b"#"));
    }
    let summary = pipeline.finish(Vec::new(), |_| Ok(())).unwrap();
    assert_eq!(summary.trailing_tls_secrets.len(), max_entries);
}

#[test]
fn aggregate_decryptor_buffer_bounds_many_unkeyed_tls_flows() {
    use super::stream::TcpTlsDecryptor;
    use crate::analysis::reassembly::tcp::{DataSources, Event as TcpEvent};
    use crate::analysis::{FlowKey, ScopedFlowKey, TcpEventRecord, scope::Interner};

    let budget = 32 * 1024;
    let mut decryptor = TcpTlsDecryptor::with_budget(8_192, budget);
    let keylog = KeyLog::new();
    let scope = Interner::default().intern(None, Vec::new()).unwrap();
    let ch = client_hello_wire([0xab; 32], vec![0x1301], true);
    let big_record = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_APPLICATION_DATA,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from(vec![0xef; 2048]),
    });

    let mut total_emitted = 0usize;
    let total_flows = 120u16;
    for i in 0..total_flows {
        let flow = ScopedFlowKey {
            scope,
            flow: FlowKey {
                source: std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                destination: std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
                source_port: 40_000 + i,
                destination_port: 443,
            },
        };
        let events = vec![
            TcpEventRecord {
                stream: u64::from(i),
                generation: 0,
                direction_generation: 0,
                decrypted_tls: false,
                tls_client: None,
                tls_alpn: None,
                delivery_frame: None,
                event: TcpEvent::Data {
                    flow: flow.clone(),
                    sequence: 1,
                    bytes: Bytes::from(ch.clone()),
                    sources: DataSources::Empty,
                },
            },
            TcpEventRecord {
                stream: u64::from(i),
                generation: 0,
                direction_generation: 0,
                decrypted_tls: false,
                tls_client: None,
                tls_alpn: None,
                delivery_frame: None,
                event: TcpEvent::Data {
                    flow,
                    sequence: 1 + ch.len() as u32,
                    bytes: Bytes::from(big_record.clone()),
                    sources: DataSources::Empty,
                },
            },
        ];
        let out = decryptor
            .transform(events, u64::from(i) + 1, &keylog)
            .unwrap();
        total_emitted += out.len();
        assert!(
            decryptor.buffered_bytes() <= budget,
            "buffered_bytes {} exceeded aggregate budget {budget} at flow {i}",
            decryptor.buffered_bytes()
        );
    }
    let flushed = decryptor
        .flush(Vec::new(), u64::from(total_flows) + 1, &keylog)
        .unwrap();
    total_emitted += flushed.len();
    assert_eq!(decryptor.buffered_bytes(), 0);
    assert_eq!(total_emitted, usize::from(total_flows) * 2);
}

#[test]
fn follow_routes_late_dsb_plaintext_emitted_on_other_flow_frame() {
    let req = b"GET /cross-flow-dsb HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let (cap, keylog_text) = build_tls13_capture_builder(Some(b"http/1.1"), req, resp);
    let other_flow = TcpCaptureBuilder::new(59901, 80);

    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    for frame in &cap.frames {
        writer.write_frame(frame).unwrap();
    }
    // Emit the DSB right before an unrelated TCP flow's frame so sync_keylog
    // drains stream 0's plaintext onto stream 1's FrameRecord.
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, keylog_text.as_bytes())
        .unwrap();
    writer.write_frame(&other_flow.frames[0]).unwrap();
    let pcapng = writer.into_inner();

    let follow = FollowCollector::new(StreamRef {
        transport: StreamTransport::Tcp,
        index: 0,
    });
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        follow,
    );
    let other_flow_frame = cap.frames.len() as u64 + 1;
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut client_bytes = Vec::new();
    let mut server_bytes = Vec::new();
    let mut chunk_frames = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                chunk_frames.push(chunk.number);
                match chunk.direction {
                    PeerDirection::ClientToServer => {
                        client_bytes.extend_from_slice(&chunk.bytes);
                    }
                    PeerDirection::ServerToClient => {
                        server_bytes.extend_from_slice(&chunk.bytes);
                    }
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(client_bytes, req);
    assert_eq!(server_bytes, resp);
    assert!(!chunk_frames.is_empty());
    assert!(
        chunk_frames.iter().all(|&frame| frame < other_flow_frame),
        "delayed plaintext must retain its original TCP-delivery frame, got {chunk_frames:?} vs other_flow_frame={other_flow_frame}"
    );
}

#[test]
fn tcp_stream_filter_retires_per_generation_tls_admission_state() {
    use crate::analysis::application::{DecryptedTlsPolicy, TcpStreamFilter};
    use crate::analysis::reassembly::tcp::{DataSources, Event as TcpEvent};
    use crate::analysis::{FlowKey, ScopedFlowKey, TcpEventRecord, scope::Interner};

    let mut filter = TcpStreamFilter::with_decrypted_tls(
        vec![80, 8080],
        AppLimits::default(),
        DecryptedTlsPolicy::Http1,
    );
    let scope = Interner::default().intern(None, Vec::new()).unwrap();
    let client = ScopedFlowKey {
        scope,
        flow: FlowKey {
            source: std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            destination: std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
            source_port: 54_321,
            destination_port: 443,
        },
    };
    let server = client.reverse();

    for generation in 0..50_u64 {
        let events = vec![
            TcpEventRecord {
                stream: 0,
                generation,
                direction_generation: generation,
                decrypted_tls: true,
                tls_client: Some(true),
                tls_alpn: Some(Bytes::from_static(b"http/1.1")),
                delivery_frame: None,
                event: TcpEvent::Closed {
                    flow: client.clone(),
                    reset: false,
                },
            },
            TcpEventRecord {
                stream: 0,
                generation,
                direction_generation: generation,
                decrypted_tls: true,
                tls_client: Some(false),
                tls_alpn: Some(Bytes::from_static(b"http/1.1")),
                delivery_frame: None,
                event: TcpEvent::Closed {
                    flow: server.clone(),
                    reset: false,
                },
            },
        ];
        filter.trailing(&events, generation + 1).unwrap();
        assert_eq!(filter.decrypted_stream_entries(), 0);
    }

    // Explicit ALPN rejections must not accumulate state across distinct streams.
    for stream in 1..200_u64 {
        let events = vec![TcpEventRecord {
            stream,
            generation: 0,
            direction_generation: 0,
            decrypted_tls: true,
            tls_client: Some(true),
            tls_alpn: Some(Bytes::from_static(b"h2")),
            delivery_frame: None,
            event: TcpEvent::Data {
                flow: client.clone(),
                sequence: 1,
                bytes: Bytes::from_static(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
                sources: DataSources::Empty,
            },
        }];
        let projected = filter.trailing(&events, stream).unwrap();
        assert!(projected.is_empty());
        assert_eq!(filter.decrypted_stream_entries(), 0);
    }
}

#[test]
fn rewrite_with_secrets_rejects_combined_metadata_run_over_limit() {
    use crate::capture_file::{Error as CaptureError, ReaderLimits};

    let cap = TcpCaptureBuilder::new(59902, 443);
    let existing_dsb = vec![b'#'; 512];
    let pcapng = cap.to_pcapng(Some(&existing_dsb));

    let tight_limits = ReaderLimits {
        max_metadata_bytes_per_frame: 700,
        ..ReaderLimits::default()
    };
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), tight_limits).unwrap();
    let injected = vec![b'#'; 300];
    let err = rewrite_with_secrets(
        &mut reader,
        Vec::new(),
        CaptureLimits::default(),
        Some((PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, &injected)),
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaptureError::MetadataByteLimit { limit: 700 }),
        "expected MetadataByteLimit, got {err:?}"
    );

    let small_block_limits = ReaderLimits {
        max_size: 256,
        ..ReaderLimits::default()
    };
    let mut reader =
        Reader::with_limits(Cursor::new(cap.to_pcapng(None)), small_block_limits).unwrap();
    let err = rewrite_with_secrets(
        &mut reader,
        Vec::new(),
        CaptureLimits::default(),
        Some((PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, &injected)),
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaptureError::SizeLimitExceeded { limit: 256, .. }),
        "expected SizeLimitExceeded, got {err:?}"
    );
}

#[test]
fn analyze_tls_charges_per_record_overhead_on_tiny_pending_post_hello_records() {
    let client_random = [0xa1; 32];
    let server_random = [0xa2; 32];
    let mut cap = TcpCaptureBuilder::new(59903, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    cap.server_data(&server_hello_wire(server_random, 0x1301, true));

    // Each 1-byte encrypted record charges 1 + size_of::<(Side, Record)>() bytes.
    // Sending enough tiny records in chunks must hit the per-session pending ceiling
    // and finalize the session cleanly even though raw payload bytes are tiny.
    let tiny_record = tls_record_wire(&Record {
        content_type: CONTENT_TYPE_APPLICATION_DATA,
        legacy_version: TLS_VERSION_12,
        body: Bytes::from_static(&[0xaa]),
    });
    let chunk: Vec<u8> = tiny_record.repeat(200);
    for _ in 0..40 {
        cap.server_data(&chunk);
    }
    let pcapng = cap.to_pcapng(None);

    let collector = TlsCollector::new(TlsLimits {
        max_sessions: 16,
        max_buffered_bytes: crate::analysis::tls::MAX_DIRECTION_BUFFER,
    })
    .unwrap();
    let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut emitted_before_finish = Vec::new();
    let mut sink = |event: crate::analysis::tls::SessionEvent| {
        emitted_before_finish.push(event.session);
        Ok(())
    };
    let pass = session.observe(&mut reader, |_| Ok(()), &mut sink).unwrap();
    assert_eq!(
        emitted_before_finish.len(),
        1,
        "tiny records with per-record overhead must finalize session before EOF"
    );
    assert_eq!(emitted_before_finish[0].status, TlsStatus::Complete);
    let _ = pass.finish(&mut |_| Ok(())).unwrap();
}

#[test]
fn analyze_tls_buffers_other_direction_until_late_dsb_when_initial_keylog_is_one_sided() {
    let h2_client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let h2_server = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let (cap, full_keylog) = build_tls13_capture_builder(Some(b"h2"), h2_client, h2_server);

    let client_only: String = full_keylog
        .lines()
        .filter(|line| line.starts_with("CLIENT_"))
        .map(|line| format!("{line}\n"))
        .collect();
    let server_only: String = full_keylog
        .lines()
        .filter(|line| line.starts_with("SERVER_"))
        .map(|line| format!("{line}\n"))
        .collect();

    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, client_only.as_bytes())
        .unwrap();
    for frame in &cap.frames {
        writer.write_frame(frame).unwrap();
    }
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, server_only.as_bytes())
        .unwrap();
    let pcapng = writer.into_inner();

    let collector = TlsCollector::new(TlsLimits::default()).unwrap();
    let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut sessions = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                sessions.push(event.session);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0].server.as_ref().and_then(|s| s.alpn.as_deref()),
        Some("h2")
    );
}

#[test]
fn split_early_data_http2_preface_is_excluded_from_http1_collector() {
    let suite = Tls13Suite::from_cipher_suite(0x1301).unwrap();
    let client_random = [0xb1; 32];
    let server_random = [0xb2; 32];
    let early_s = Secret(vec![0x11; 32]);
    let c_hs_s = Secret(vec![0x22; 32]);
    let s_hs_s = Secret(vec![0x33; 32]);
    let c_app_s = Secret(vec![0x44; 32]);
    let s_app_s = Secret(vec![0x55; 32]);

    let keylog_text = format!(
        "CLIENT_EARLY_TRAFFIC_SECRET {} {}\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&early_s.0),
        hex(&client_random),
        hex(&c_hs_s.0),
        hex(&client_random),
        hex(&s_hs_s.0),
        hex(&client_random),
        hex(&c_app_s.0),
        hex(&client_random),
        hex(&s_app_s.0),
    );
    let mut early = Tls13Cipher::new(suite, &early_s).unwrap();
    let mut c_hs = Tls13Cipher::new(suite, &c_hs_s).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_s).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_s).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_s).unwrap();

    let mut cap = TcpCaptureBuilder::new(59910, 443);
    cap.client_data(&client_hello_wire(client_random, vec![0x1301], true));
    // Split HTTP/2 preface across two 0-RTT early-data records before EncryptedExtensions arrives.
    cap.client_data(&tls_record_wire(&early.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"PRI",
        0,
    )));
    cap.client_data(&tls_record_wire(&early.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b" * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        0,
    )));
    let mut sf = server_hello_wire(server_random, 0x1301, true);
    let ee_body = [
        0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
    ];
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee_body),
        0,
    )));
    sf.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0xaa; 32]),
        0,
    )));
    cap.server_data(&sf);
    cap.client_data(&tls_record_wire(&early.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_END_OF_EARLY_DATA, &[]),
        0,
    )));
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0xbb; 32]),
        0,
    )));
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        0,
    )));
    cap.fin();
    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));

    let http_collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        http_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(outcome.summary.messages, 0);
    assert_eq!(outcome.summary.malformed_messages, 0);

    let h2_collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        h2_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert!(outcome.summary.frames >= 2);
}

#[test]
fn one_byte_decrypted_http2_preface_deliveries_wait_for_full_preface_without_alpn() {
    let suite_code = 0x1301_u16;
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let client_random = [0x81; 32];
    let server_random = [0x82; 32];
    let c_hs_secret = Secret(vec![0x61; 32]);
    let s_hs_secret = Secret(vec![0x62; 32]);
    let c_app_secret = Secret(vec![0x63; 32]);
    let s_app_secret = Secret(vec![0x64; 32]);

    // App-only keylog leaves ALPN unknown so TcpStreamFilter must sniff the 24-byte preface.
    let app_only_keylog = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_app_secret.0),
        hex(&client_random),
        hex(&s_app_secret.0),
    );
    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(55300, 443);
    cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));
    let mut server_flight = server_hello_wire(server_random, suite_code, true);
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    cap.server_data(&server_flight);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));

    // Send the 24-byte HTTP/2 client preface as 24 separate 1-byte TLS records.
    for byte in b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        cap.client_data(&tls_record_wire(&c_app.encrypt_record(
            CONTENT_TYPE_APPLICATION_DATA,
            std::slice::from_ref(byte),
            0,
        )));
    }
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        0,
    )));
    cap.fin();
    let pcapng = cap.to_pcapng(Some(app_only_keylog.as_bytes()));

    let http_collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        http_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(outcome.summary.messages, 0);
    assert_eq!(outcome.summary.malformed_messages, 0);

    let h2_collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        h2_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let outcome = session.run(&mut reader, |_| Ok(()), |_| Ok(())).unwrap();
    assert!(outcome.summary.frames >= 2);
}

#[test]
fn app_only_keylog_http1_stream_is_excluded_from_http2_collector() {
    let req = b"GET /app-only-h1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (h1_cap, h1_keylog) = build_tls13_capture_builder(Some(b"http/1.1"), req, resp);
    let app_only: String = h1_keylog
        .lines()
        .filter(|line| line.contains("_TRAFFIC_SECRET_0"))
        .map(|line| format!("{line}\n"))
        .collect();
    let pcapng = h1_cap.to_pcapng(Some(app_only.as_bytes()));

    let h2_collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        h2_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut issues = Vec::new();
    let outcome = session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if let Http2Event::Issue(issue) = event {
                    issues.push(issue);
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(outcome.summary.frames, 0);
    assert_eq!(outcome.summary.messages, 0);
    assert!(
        issues.is_empty(),
        "HTTP/1 traffic decrypted with app-only keylog must not produce HTTP/2 issues: {issues:?}"
    );
}

#[test]
fn debug_formatting_redacts_tls_secrets_in_records_and_summary() {
    let sentinel = "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef";
    let keylog = format!("CLIENT_TRAFFIC_SECRET_0 {} {}\n", "aa".repeat(32), sentinel);
    let cap = TcpCaptureBuilder::new(59911, 443);
    let pcapng = cap.to_pcapng(Some(keylog.as_bytes()));

    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    while let Some(record) = reader.next_record().unwrap() {
        let rendered = format!("{record:?}");
        assert!(
            !rendered.contains(sentinel),
            "CaptureRecord Debug leaked TLS secret: {rendered}"
        );
    }

    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut frame_debugs = Vec::new();
    let summary = crate::analysis::run(
        &mut reader,
        builtin::registry(),
        &crate::analysis::Options::default(),
        |record| {
            frame_debugs.push(format!("{record:?}"));
            Ok(())
        },
    )
    .unwrap();
    assert!(!frame_debugs.is_empty());
    for rendered in &frame_debugs {
        assert!(
            !rendered.contains(sentinel),
            "FrameRecord Debug leaked TLS secret: {rendered}"
        );
    }
    let summary_with_trailing = crate::analysis::Summary {
        trailing_tls_secrets: vec![Bytes::from(keylog)],
        ..summary
    };
    let rendered_summary = format!("{summary_with_trailing:?}");
    assert!(
        !rendered_summary.contains(sentinel),
        "Summary Debug leaked TLS secret: {rendered_summary}"
    );
}

#[test]
fn analyze_tls_buffers_handshake_records_when_app_key_arrives_before_handshake_key() {
    let h2_client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let h2_server = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let (cap, full_keylog) = build_tls13_capture_builder(Some(b"h2"), h2_client, h2_server);

    let app_only: String = full_keylog
        .lines()
        .filter(|line| line.contains("_TRAFFIC_SECRET_0"))
        .map(|line| format!("{line}\n"))
        .collect();
    let hs_only: String = full_keylog
        .lines()
        .filter(|line| line.contains("_HANDSHAKE_TRAFFIC_SECRET"))
        .map(|line| format!("{line}\n"))
        .collect();

    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, app_only.as_bytes())
        .unwrap();
    for frame in &cap.frames {
        writer.write_frame(frame).unwrap();
    }
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, hs_only.as_bytes())
        .unwrap();
    let pcapng = writer.into_inner();

    let collector = TlsCollector::new(TlsLimits::default()).unwrap();
    let session = Session::new(builtin::registry(), SessionOptions::default(), collector);
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut sessions = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                sessions.push(event.session);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0].server.as_ref().and_then(|s| s.alpn.as_deref()),
        Some("h2")
    );
}

#[test]
fn split_preserves_leading_dsb_across_chunks_and_rejects_late_dsb_after_closed_chunk() {
    use crate::capture_file::{Error as CaptureError, SplitOptions, split};

    let cap = TcpCaptureBuilder::new(59912, 443);
    let dsb = b"CLIENT_TRAFFIC_SECRET_0 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1111111111111111111111111111111111111111111111111111111111111111\n";

    // Leading DSB is replicated into every split chunk.
    let leading = cap.to_pcapng(Some(dsb));
    let mut reader = Reader::with_limits(Cursor::new(&leading), Default::default()).unwrap();
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let report = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(1),
            ..SplitOptions::default()
        },
        |_| Ok(Vec::new()),
        |_, bytes, _| {
            let len = bytes.len() as u64;
            chunks.push(bytes);
            Ok(Some(len))
        },
    )
    .unwrap();
    assert!(report.chunks.len() >= 2);
    for chunk in &chunks {
        let mut r = Reader::with_limits(Cursor::new(chunk), Default::default()).unwrap();
        let mut found = Vec::new();
        while r
            .next_frame_observing_secrets(|ty, data| {
                if ty == PCAPNG_SECRETS_TYPE_TLS_KEY_LOG {
                    found.extend_from_slice(data);
                }
                Ok(())
            })
            .unwrap()
            .is_some()
        {}
        assert_eq!(found, dsb);
    }

    // Late DSB arriving after chunk 0 closed is rejected instead of emitting undecryptable chunks.
    let late = cap.to_pcapng_with_dsb_after(2, dsb);
    let mut reader = Reader::with_limits(Cursor::new(&late), Default::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(1),
            ..SplitOptions::default()
        },
        |_| Ok(Vec::new()),
        |_, bytes, _| Ok(Some(bytes.len() as u64)),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaptureError::TransformMetadata(_)),
        "expected TransformMetadata error for late DSB after closed chunk, got {err:?}"
    );

    // Trailing DSB when --packets equals the total frame count is appended to the still-open chunk.
    let total_frames = cap.frames.len() as u64;
    let trailing = cap.to_pcapng_with_dsb_after(cap.frames.len(), dsb);
    let mut reader = Reader::with_limits(Cursor::new(&trailing), Default::default()).unwrap();
    let mut single_chunk: Vec<Vec<u8>> = Vec::new();
    let report = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(total_frames),
            ..SplitOptions::default()
        },
        |_| Ok(Vec::new()),
        |_, bytes, _| {
            let len = bytes.len() as u64;
            single_chunk.push(bytes);
            Ok(Some(len))
        },
    )
    .unwrap();
    assert_eq!(report.chunks.len(), 1);
    assert_eq!(report.chunks[0].frames, total_frames);
    let mut r = Reader::with_limits(Cursor::new(&single_chunk[0]), Default::default()).unwrap();
    let mut found = Vec::new();
    while r
        .next_frame_observing_secrets(|ty, data| {
            if ty == PCAPNG_SECRETS_TYPE_TLS_KEY_LOG {
                found.extend_from_slice(data);
            }
            Ok(())
        })
        .unwrap()
        .is_some()
    {}
    assert_eq!(found, dsb);

    // Trailing DSB that would exceed the active chunk's byte limit is still rejected.
    let mut reader = Reader::with_limits(Cursor::new(&trailing), Default::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(total_frames),
            max_bytes: Some(single_chunk[0].len() as u64 - 1),
            ..SplitOptions::default()
        },
        |_| Ok(Vec::new()),
        |_, bytes, _| Ok(Some(bytes.len() as u64)),
    )
    .unwrap_err();
    assert!(
        matches!(err, CaptureError::TransformMetadata(_)),
        "expected TransformMetadata error when trailing DSB exceeds max_bytes, got {err:?}"
    );
}

#[test]
fn tcp_decryptor_retains_pre_app_records_for_late_handshake_dsb_and_app_only_fallback() {
    use crate::analysis::application::{DecryptedTlsPolicy, TcpStreamFilter};
    use crate::analysis::pipeline::{Options as PipelineOptions, run as run_pipeline};
    use crate::analysis::reassembly::tcp::Event as TcpEvent;

    let h2_client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let h2_server = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let (cap, full_keylog) = build_tls13_capture_builder(Some(b"h2"), h2_client, h2_server);

    // Only server app key is loaded initially; client preface is unavailable and
    // SERVER_HANDSHAKE_TRAFFIC_SECRET arrives in a trailing DSB after the server frames.
    let server_app_only: String = full_keylog
        .lines()
        .filter(|line| line.starts_with("SERVER_TRAFFIC_SECRET_0 "))
        .map(|line| format!("{line}\n"))
        .collect();
    let server_hs_only: String = full_keylog
        .lines()
        .filter(|line| line.starts_with("SERVER_HANDSHAKE_TRAFFIC_SECRET "))
        .map(|line| format!("{line}\n"))
        .collect();

    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, server_app_only.as_bytes())
        .unwrap();
    for frame in &cap.frames {
        writer.write_frame(frame).unwrap();
    }
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, server_hs_only.as_bytes())
        .unwrap();
    let pcapng = writer.into_inner();

    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut h2_filter = TcpStreamFilter::with_decrypted_tls(
        vec![80, 8080],
        AppLimits::default(),
        DecryptedTlsPolicy::Http2,
    );
    let mut h1_filter = TcpStreamFilter::with_decrypted_tls(
        vec![80, 8080],
        AppLimits::default(),
        DecryptedTlsPolicy::Http1,
    );

    let mut decrypted_server_alpn = Vec::new();
    let mut h2_admitted = 0usize;
    let mut h1_admitted = 0usize;
    let options = PipelineOptions {
        tcp_events: true,
        track_sources: true,
        decrypt_tls: true,
        ..PipelineOptions::default()
    };
    let summary = run_pipeline(&mut reader, builtin::registry(), &options, |record| {
        for ev in record.tcp_events {
            if ev.decrypted_tls && matches!(ev.event, TcpEvent::Data { .. }) {
                decrypted_server_alpn.push(ev.tls_alpn.clone());
            }
        }
        for ev in h2_filter.observe(&record).unwrap() {
            if matches!(ev, crate::analysis::application::Event::Data(_)) {
                h2_admitted += 1;
            }
        }
        for ev in h1_filter.observe(&record).unwrap() {
            if matches!(ev, crate::analysis::application::Event::Data(_)) {
                h1_admitted += 1;
            }
        }
        Ok(())
    })
    .unwrap();
    for ev in &summary.trailing_tcp_events {
        if ev.decrypted_tls && matches!(ev.event, TcpEvent::Data { .. }) {
            decrypted_server_alpn.push(ev.tls_alpn.clone());
        }
    }
    for ev in h2_filter
        .trailing(&summary.trailing_tcp_events, summary.frames_read)
        .unwrap()
    {
        if matches!(ev, crate::analysis::application::Event::Data(_)) {
            h2_admitted += 1;
        }
    }
    for ev in h1_filter
        .trailing(&summary.trailing_tcp_events, summary.frames_read)
        .unwrap()
    {
        if matches!(ev, crate::analysis::application::Event::Data(_)) {
            h1_admitted += 1;
        }
    }
    assert_eq!(
        decrypted_server_alpn,
        vec![Some(Bytes::from_static(b"h2"))],
        "expected retained server EncryptedExtensions to recover h2 ALPN on late handshake DSB"
    );
    assert_eq!(
        h2_admitted, 1,
        "expected HTTP/2 decrypted stream filter to admit server stream once late DSB recovers h2 ALPN"
    );
    assert_eq!(
        h1_admitted, 0,
        "expected HTTP/1 decrypted stream filter to reject h2-ALPN server stream"
    );

    // App-only keylog (no handshake secret ever arrives) still decrypts a large HTTP/1
    // response exceeding MAX_DIRECTION_BUFFER by falling back to skipping unkeyed handshake records.
    let suite_code = 0x1301_u16;
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let client_random = [0xcc; 32];
    let server_random = [0xdd; 32];
    let c_hs_secret = Secret(vec![0x12; 32]);
    let s_hs_secret = Secret(vec![0x23; 32]);
    let c_app_secret = Secret(vec![0x34; 32]);
    let s_app_secret = Secret(vec![0x45; 32]);
    let http_app_only = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_app_secret.0),
        hex(&client_random),
        hex(&s_app_secret.0),
    );
    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut http_cap = TcpCaptureBuilder::new(55009, 443);
    http_cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));
    let mut server_flight = server_hello_wire(server_random, suite_code, true);
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    http_cap.server_data(&server_flight);
    http_cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));
    let request = b"GET /large HTTP/1.1\r\nHost: example.com\r\n\r\n";
    http_cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        request,
        0,
    )));
    let large_body = vec![b'X'; 300 * 1024];
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        large_body.len()
    )
    .into_bytes();
    response.extend_from_slice(&large_body);
    for chunk in response.chunks(16 * 1024) {
        http_cap.server_data(&tls_record_wire(&s_app.encrypt_record(
            CONTENT_TYPE_APPLICATION_DATA,
            chunk,
            0,
        )));
    }
    http_cap.fin();
    let http_pcapng = http_cap.to_pcapng(Some(http_app_only.as_bytes()));

    let http_collector = HttpCollector::new(AppLimits::default(), [80], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        http_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&http_pcapng), Default::default()).unwrap();
    let mut messages = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if let HttpEvent::Message(msg) = event {
                    messages.push(msg);
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[1].body_bytes, large_body.len() as u64);
}

#[test]
fn repeated_no_key_tuple_reuse_evicts_completed_detectors_for_later_keyed_generation() {
    let suite_code = 0x1301_u16;
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let mut frames = Vec::new();
    let client_port = 55123;
    let server_port = 443;

    // 4 completed TLS 1.3 generations on the same TCP tuple with no matching keys.
    for gen_idx in 0_u8..4 {
        let mut cap = TcpCaptureBuilder::new(client_port, server_port);
        let client_random = [0x10 + gen_idx; 32];
        let server_random = [0x20 + gen_idx; 32];
        let mut s_hs = Tls13Cipher::new(suite, &Secret(vec![0x30 + gen_idx; 32])).unwrap();
        cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));
        let mut server_flight = server_hello_wire(server_random, suite_code, true);
        server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
            CONTENT_TYPE_HANDSHAKE,
            &handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]),
            0,
        )));
        cap.server_data(&server_flight);
        cap.fin();
        frames.extend(cap.frames);
    }

    // 5th generation on the exact same TCP tuple with matching secrets in the keylog.
    let keyed_client_random = [0xaa; 32];
    let keyed_server_random = [0xbb; 32];
    let c_hs_secret = Secret(vec![0x41; 32]);
    let s_hs_secret = Secret(vec![0x42; 32]);
    let c_app_secret = Secret(vec![0x43; 32]);
    let s_app_secret = Secret(vec![0x44; 32]);
    let keylog_text = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&keyed_client_random),
        hex(&c_hs_secret.0),
        hex(&keyed_client_random),
        hex(&s_hs_secret.0),
        hex(&keyed_client_random),
        hex(&c_app_secret.0),
        hex(&keyed_client_random),
        hex(&s_app_secret.0),
    );
    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut keyed_cap = TcpCaptureBuilder::new(client_port, server_port);
    keyed_cap.client_data(&client_hello_wire(
        keyed_client_random,
        vec![suite_code],
        true,
    ));
    let mut server_flight = server_hello_wire(keyed_server_random, suite_code, true);
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    keyed_cap.server_data(&server_flight);
    keyed_cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));
    keyed_cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"GET /after-reuse HTTP/1.1\r\nHost: example.test\r\n\r\n",
        0,
    )));
    keyed_cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        0,
    )));
    keyed_cap.fin();
    frames.extend(keyed_cap.frames);

    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, keylog_text.as_bytes())
        .unwrap();
    for frame in &frames {
        writer.write_frame(frame).unwrap();
    }
    let pcapng = writer.into_inner();

    // Limit max_flows to 2 so completed no-key detectors would fill the table without eviction.
    let limits = crate::analysis::pipeline::Limits {
        max_flows: 2,
        ..Default::default()
    };

    let http_collector = HttpCollector::new(AppLimits::default(), [80], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            limits: limits.clone(),
            ..SessionOptions::default()
        },
        http_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut messages = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if let HttpEvent::Message(msg) = event {
                    messages.push(msg);
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        messages.len(),
        2,
        "expected keyed generation after repeated no-key tuple reuse to decrypt HTTP"
    );

    let selector = StreamRef {
        transport: StreamTransport::Tcp,
        index: 0,
    };
    let follow_collector = FollowCollector::new(selector);
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            stream: Some(selector),
            decrypt_tls: true,
            limits,
            ..SessionOptions::default()
        },
        follow_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut chunks = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                chunks.push(chunk.bytes);
                Ok(())
            },
        )
        .unwrap();
    let joined: Vec<u8> = chunks.into_iter().flat_map(|b| b.to_vec()).collect();
    assert!(
        joined
            .windows(b"/after-reuse".len())
            .any(|w| w == b"/after-reuse"),
        "expected follow stream to contain decrypted request after repeated no-key tuple reuse"
    );
}

#[test]
fn one_sided_keylog_preserves_cross_direction_order_in_follow_after_late_dsb() {
    let suite_code = 0x1301_u16;
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let client_random = [0x91; 32];
    let server_random = [0x92; 32];
    let c_hs_secret = Secret(vec![0x51; 32]);
    let s_hs_secret = Secret(vec![0x52; 32]);
    let c_app_secret = Secret(vec![0x53; 32]);
    let s_app_secret = Secret(vec![0x54; 32]);

    let server_keylog = format!(
        "SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&s_hs_secret.0),
        hex(&client_random),
        hex(&s_app_secret.0),
    );
    let client_keylog = format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\nCLIENT_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_hs_secret.0),
        hex(&client_random),
        hex(&c_app_secret.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(55200, 443);
    cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));
    let mut server_flight = server_hello_wire(server_random, suite_code, true);
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    cap.server_data(&server_flight);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"client-1",
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"server-1",
        0,
    )));
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"client-2",
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"server-2",
        0,
    )));
    cap.fin();

    // Server secrets arrive first; client secrets arrive in a trailing DSB after all frames.
    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, server_keylog.as_bytes())
        .unwrap();
    for frame in &cap.frames {
        writer.write_frame(frame).unwrap();
    }
    writer
        .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, client_keylog.as_bytes())
        .unwrap();
    let with_late_client_dsb = writer.into_inner();

    let selector = StreamRef {
        transport: StreamTransport::Tcp,
        index: 0,
    };
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            stream: Some(selector),
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        FollowCollector::new(selector),
    );
    let mut reader =
        Reader::with_limits(Cursor::new(&with_late_client_dsb), Default::default()).unwrap();
    let mut ordered = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                ordered.push((chunk.direction, chunk.bytes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        ordered,
        vec![
            (PeerDirection::ClientToServer, b"client-1".to_vec()),
            (PeerDirection::ServerToClient, b"server-1".to_vec()),
            (PeerDirection::ClientToServer, b"client-2".to_vec()),
            (PeerDirection::ServerToClient, b"server-2".to_vec()),
        ]
    );

    // When client secrets never arrive, server plaintext is still emitted in order at EOF.
    let server_only_pcapng = cap.to_pcapng(Some(server_keylog.as_bytes()));
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            stream: Some(selector),
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        FollowCollector::new(selector),
    );
    let mut reader =
        Reader::with_limits(Cursor::new(&server_only_pcapng), Default::default()).unwrap();
    let mut server_only_ordered = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                server_only_ordered.push((chunk.direction, chunk.bytes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        server_only_ordered,
        vec![
            (PeerDirection::ServerToClient, b"server-1".to_vec()),
            (PeerDirection::ServerToClient, b"server-2".to_vec()),
        ]
    );
}

fn client_hello_ech_wire(random: [u8; 32], suites: Vec<u16>) -> Vec<u8> {
    let hello = Hello {
        kind: HelloKind::Client,
        record_version: TLS_VERSION_12,
        legacy_version: TLS_VERSION_12,
        random,
        session_id: Bytes::new(),
        cipher_suites: suites,
        compression: vec![0],
        extensions: vec![
            Extension {
                kind: extension::SUPPORTED_VERSIONS,
                data: Bytes::from_static(&[0x02, 0x03, 0x04]),
            },
            Extension {
                kind: extension::ENCRYPTED_CLIENT_HELLO,
                // Outer ECH payload placeholder (client_hello_type = outer (0))
                data: Bytes::from_static(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]),
            },
        ],
    };
    let tls = crate::protocol::application::tls::Tls::try_from(hello).unwrap();
    tls.wire().to_vec()
}

fn encrypted_extensions_with_alpn(alpn: &[u8]) -> Vec<u8> {
    let mut alpn_ext = Vec::with_capacity(3 + alpn.len());
    alpn_ext.extend_from_slice(&((1 + alpn.len()) as u16).to_be_bytes());
    alpn_ext.push(alpn.len() as u8);
    alpn_ext.extend_from_slice(alpn);

    let mut exts = Vec::with_capacity(4 + alpn_ext.len());
    exts.extend_from_slice(&extension::ALPN.to_be_bytes());
    exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_ext);

    let mut body = Vec::with_capacity(2 + exts.len());
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &body)
}

#[test]
fn tls13_ech_session_resolves_inner_random_for_http_follow_and_tls() {
    let suite = Tls13Suite::Aes128GcmSha256;
    let outer_random = [0x11; 32];
    let inner_random = [0x22; 32];
    let decoy_random = [0x33; 32];
    let server_random = [0x44; 32];

    let c_hs_secret = Secret(vec![0x51; 32]);
    let s_hs_secret = Secret(vec![0x52; 32]);
    let c_app_secret = Secret(vec![0x53; 32]);
    let s_app_secret = Secret(vec![0x54; 32]);
    let decoy_secret = Secret(vec![0x99; 32]);

    let keylog_text = format!(
        "SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {} {}\n\
         SERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&decoy_random),
        hex(&decoy_secret.0),
        hex(&decoy_random),
        hex(&decoy_secret.0),
        hex(&inner_random),
        hex(&c_hs_secret.0),
        hex(&inner_random),
        hex(&s_hs_secret.0),
        hex(&inner_random),
        hex(&c_app_secret.0),
        hex(&inner_random),
        hex(&s_app_secret.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(50443, 443);
    cap.client_data(&client_hello_ech_wire(outer_random, vec![0x1301]));
    cap.server_data(&server_hello_wire(server_random, 0x1301, true));

    let mut server_hs_payload = encrypted_extensions_with_alpn(b"http/1.1");
    server_hs_payload.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0xaa; 32]));
    cap.server_data(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &server_hs_payload,
        0,
    )));
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0xbb; 32]),
        0,
    )));

    let req = b"GET /ech HTTP/1.1\r\nHost: inner.example\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nech-ok";
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        req,
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        resp,
        0,
    )));
    cap.fin();

    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));

    // HTTP/1.1 analysis decrypts using the resolved inner random.
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap(),
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut http_events = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |ev| {
                http_events.push(ev);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(http_events.len(), 2);
    assert!(matches!(
        &http_events[0],
        HttpEvent::Message(msg) if msg.header_wire.starts_with(b"GET /ech HTTP/1.1")
    ));
    assert!(matches!(
        &http_events[1],
        HttpEvent::Message(msg) if msg.header_wire.starts_with(b"HTTP/1.1 200 OK") && msg.body_bytes == 6
    ));

    // Follow analysis yields decrypted plaintext for both directions.
    let selector = StreamRef {
        transport: StreamTransport::Tcp,
        index: 0,
    };
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            stream: Some(selector),
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        FollowCollector::new(selector),
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut chunks = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |chunk| {
                chunks.push((chunk.direction, chunk.bytes.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        chunks,
        vec![
            (PeerDirection::ClientToServer, req.to_vec()),
            (PeerDirection::ServerToClient, resp.to_vec()),
        ]
    );

    // TLS analysis resolves the inner random and extracts encrypted ALPN.
    let session = Session::new(
        builtin::registry(),
        SessionOptions::default(),
        TlsCollector::new(TlsLimits::default()).unwrap(),
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut sessions = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |s| {
                sessions.push(s);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session.status, TlsStatus::Complete);
    assert!(sessions[0].session.client.as_ref().is_some_and(|c| c.ech));
    assert_eq!(
        sessions[0]
            .session
            .server
            .as_ref()
            .and_then(|s| s.alpn.as_deref()),
        Some("http/1.1")
    );
}

#[test]
fn tls13_ech_session_resolves_inner_random_with_app_only_keylog() {
    let suite = Tls13Suite::Aes128GcmSha256;
    let outer_random = [0x61; 32];
    let inner_random = [0x62; 32];
    let server_random = [0x63; 32];

    let c_hs_secret = Secret(vec![0x71; 32]);
    let s_hs_secret = Secret(vec![0x72; 32]);
    let c_app_secret = Secret(vec![0x73; 32]);
    let s_app_secret = Secret(vec![0x74; 32]);

    // App-only keylog keyed by inner_random (no handshake secrets).
    let keylog_text = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&inner_random),
        hex(&c_app_secret.0),
        hex(&inner_random),
        hex(&s_app_secret.0),
    );

    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(50444, 443);
    cap.client_data(&client_hello_ech_wire(outer_random, vec![0x1301]));
    cap.server_data(&server_hello_wire(server_random, 0x1301, true));
    cap.server_data(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0xcc; 32]),
        0,
    )));
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0xdd; 32]),
        0,
    )));

    let req = b"GET /ech-app-only HTTP/1.1\r\nHost: inner.example\r\n\r\n";
    let resp = b"HTTP/1.1 204 No Content\r\n\r\n";
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        req,
        0,
    )));
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        resp,
        0,
    )));
    cap.fin();

    let pcapng = cap.to_pcapng(Some(keylog_text.as_bytes()));
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap(),
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut http_events = Vec::new();
    session
        .run(
            &mut reader,
            |_| Ok(()),
            |ev| {
                http_events.push(ev);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(http_events.len(), 2);
    assert!(matches!(
        &http_events[0],
        HttpEvent::Message(msg) if msg.header_wire.starts_with(b"GET /ech-app-only HTTP/1.1")
    ));
    assert!(matches!(
        &http_events[1],
        HttpEvent::Message(msg) if msg.header_wire.starts_with(b"HTTP/1.1 204 No Content")
    ));
}

#[test]
fn server_first_http2_settings_before_client_preface_without_alpn_routes_correctly() {
    let suite_code = 0x1301_u16;
    let suite = Tls13Suite::from_cipher_suite(suite_code).unwrap();
    let client_random = [0x91; 32];
    let server_random = [0x92; 32];
    let c_hs_secret = Secret(vec![0x71; 32]);
    let s_hs_secret = Secret(vec![0x72; 32]);
    let c_app_secret = Secret(vec![0x73; 32]);
    let s_app_secret = Secret(vec![0x74; 32]);

    let app_only_keylog = format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}\nSERVER_TRAFFIC_SECRET_0 {} {}\n",
        hex(&client_random),
        hex(&c_app_secret.0),
        hex(&client_random),
        hex(&s_app_secret.0),
    );
    let mut c_hs = Tls13Cipher::new(suite, &c_hs_secret).unwrap();
    let mut s_hs = Tls13Cipher::new(suite, &s_hs_secret).unwrap();
    let mut c_app = Tls13Cipher::new(suite, &c_app_secret).unwrap();
    let mut s_app = Tls13Cipher::new(suite, &s_app_secret).unwrap();

    let mut cap = TcpCaptureBuilder::new(55311, 443);
    cap.client_data(&client_hello_wire(client_random, vec![suite_code], true));
    let mut server_flight = server_hello_wire(server_random, suite_code, true);
    let mut s_hs_plain = handshake_msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
    s_hs_plain.extend_from_slice(&handshake_msg(HANDSHAKE_FINISHED, &[0x55; 32]));
    server_flight.extend_from_slice(&tls_record_wire(&s_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &s_hs_plain,
        0,
    )));
    cap.server_data(&server_flight);
    cap.client_data(&tls_record_wire(&c_hs.encrypt_record(
        CONTENT_TYPE_HANDSHAKE,
        &handshake_msg(HANDSHAKE_FINISHED, &[0x66; 32]),
        0,
    )));

    // RFC 9113 §3.2 permits the server to send its initial SETTINGS before the client preface arrives.
    let server_settings = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x64";
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        server_settings,
        0,
    )));
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"PRI * HTTP/2.0\r\n",
        0,
    )));
    let server_window_update = b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00";
    cap.server_data(&tls_record_wire(&s_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        server_window_update,
        0,
    )));
    cap.client_data(&tls_record_wire(&c_app.encrypt_record(
        CONTENT_TYPE_APPLICATION_DATA,
        b"\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        0,
    )));
    cap.fin();
    let pcapng = cap.to_pcapng(Some(app_only_keylog.as_bytes()));

    let http_collector = HttpCollector::new(AppLimits::default(), [80, 8080], 1024 * 1024).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        http_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut http_events = Vec::new();
    let outcome = session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                http_events.push(event);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(outcome.summary.messages, 0);
    assert_eq!(outcome.summary.malformed_messages, 0);
    assert!(http_events.is_empty());

    let h2_collector =
        Http2Collector::new(AppLimits::default(), [80, 8080], Http2Limits::default()).unwrap();
    let session = Session::new(
        builtin::registry(),
        SessionOptions {
            decrypt_tls: true,
            ..SessionOptions::default()
        },
        h2_collector,
    );
    let mut reader = Reader::with_limits(Cursor::new(&pcapng), Default::default()).unwrap();
    let mut h2_issues = Vec::new();
    let outcome = session
        .run(
            &mut reader,
            |_| Ok(()),
            |event| {
                if let Http2Event::Issue(issue) = event {
                    h2_issues.push(issue);
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(outcome.summary.frames, 3);
    assert!(
        h2_issues.is_empty(),
        "unexpected HTTP/2 issues for server-first SETTINGS connection: {h2_issues:?}"
    );
}

#[test]
fn tcp_stream_filter_bounds_and_flushes_server_first_unknown_alpn_streams() {
    use crate::analysis::application::{DecryptedTlsPolicy, Event as AppEvent, TcpStreamFilter};
    use crate::analysis::provenance::{SourceFrame, Tracker};
    use crate::analysis::reassembly::tcp::{DataSources, Event as TcpEvent};
    use crate::analysis::{FlowKey, ScopedFlowKey, TcpEventRecord, scope::Interner};
    use std::time::UNIX_EPOCH;

    let scope = Interner::default().intern(None, Vec::new()).unwrap();
    let client = ScopedFlowKey {
        scope,
        flow: FlowKey {
            source: std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            destination: std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
            source_port: 54_322,
            destination_port: 443,
        },
    };
    let server = client.reverse();
    let tracker = Tracker::new(1024 * 1024, 64).unwrap();
    let src = |number| {
        DataSources::Single(
            tracker
                .single(SourceFrame {
                    number,
                    timestamp: UNIX_EPOCH,
                })
                .unwrap(),
        )
    };

    let server_only_event = |stream, bytes: &'static [u8]| TcpEventRecord {
        stream,
        generation: 0,
        direction_generation: 0,
        decrypted_tls: true,
        tls_client: Some(false),
        tls_alpn: None,
        delivery_frame: Some(1),
        event: TcpEvent::Data {
            flow: server.clone(),
            sequence: 1,
            bytes: Bytes::from_static(bytes),
            sources: src(1),
        },
    };

    let mut h1_eof = TcpStreamFilter::with_decrypted_tls(
        vec![80],
        AppLimits::default(),
        DecryptedTlsPolicy::Http1,
    );
    let mut h2_eof = TcpStreamFilter::with_decrypted_tls(
        vec![80],
        AppLimits::default(),
        DecryptedTlsPolicy::Http2,
    );
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let h1_out = h1_eof
        .trailing(&[server_only_event(1, response)], 1)
        .unwrap();
    let h2_out = h2_eof
        .trailing(&[server_only_event(1, response)], 1)
        .unwrap();
    assert_eq!(h1_out.len(), 1);
    assert!(matches!(&h1_out[0], AppEvent::Data(d) if d.bytes.as_ref() == response));
    assert!(h2_out.is_empty());
    assert_eq!(h1_eof.undecided_buffered_bytes(), 0);
    assert_eq!(h2_eof.undecided_buffered_bytes(), 0);
    assert_eq!(h1_eof.decrypted_stream_entries(), 0);
    assert_eq!(h2_eof.decrypted_stream_entries(), 0);

    // Budget enforcement: server-first data exceeding max_buffer_bytes resolves immediately instead
    // of buffering unboundedly.
    let tight_limits = AppLimits {
        max_buffer_bytes: 128,
        ..AppLimits::default()
    };
    let mut h1_budget =
        TcpStreamFilter::with_decrypted_tls(vec![80], tight_limits, DecryptedTlsPolicy::Http1);
    let mut h2_budget =
        TcpStreamFilter::with_decrypted_tls(vec![80], tight_limits, DecryptedTlsPolicy::Http2);
    let chunk = Bytes::from(vec![b'A'; 96]);
    let ev1 = TcpEventRecord {
        stream: 2,
        generation: 0,
        direction_generation: 0,
        decrypted_tls: true,
        tls_client: Some(false),
        tls_alpn: None,
        delivery_frame: Some(1),
        event: TcpEvent::Data {
            flow: server.clone(),
            sequence: 1,
            bytes: chunk.clone(),
            sources: src(1),
        },
    };
    let ev2 = TcpEventRecord {
        stream: 2,
        generation: 0,
        direction_generation: 0,
        decrypted_tls: true,
        tls_client: Some(false),
        tls_alpn: None,
        delivery_frame: Some(2),
        event: TcpEvent::Data {
            flow: server,
            sequence: 97,
            bytes: chunk,
            sources: src(2),
        },
    };
    let ev3 = TcpEventRecord {
        stream: 2,
        generation: 0,
        direction_generation: 0,
        decrypted_tls: true,
        tls_client: Some(true),
        tls_alpn: None,
        delivery_frame: Some(3),
        event: TcpEvent::Data {
            flow: client,
            sequence: 1,
            bytes: Bytes::from_static(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
            sources: src(3),
        },
    };
    let h1_flushed = h1_budget
        .trailing(&[ev1.clone(), ev2.clone(), ev3.clone()], 3)
        .unwrap();
    let h2_flushed = h2_budget.trailing(&[ev1, ev2, ev3], 3).unwrap();
    assert_eq!(h1_flushed.len(), 3);
    assert!(h2_flushed.is_empty());
    assert_eq!(h1_budget.undecided_buffered_bytes(), 0);
    assert_eq!(h2_budget.undecided_buffered_bytes(), 0);
}
