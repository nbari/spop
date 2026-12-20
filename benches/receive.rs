//! Receive-path benchmarks. Run with `cargo bench --bench receive`.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use bytes::BytesMut;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use spop::{
    SpopCodec, SpopFrame, Version,
    frame::{FrameFlags, FramePayload, Metadata},
    frames::{FrameCapabilities, HaproxyHello, haproxy_hello::HaproxyHelloFrame},
    varint::encode_varint_into,
};
use std::hint::black_box;
use tokio_util::codec::Decoder;

#[path = "../tests/support/mod.rs"]
#[allow(clippy::cast_possible_truncation)] // The shared fixture uses known-small wire lengths.
mod support;

fn notify(messages: &[&[u8]]) -> Vec<u8> {
    let mut body = vec![3, 0, 0, 0, 1, 1, 1];
    for value in messages {
        body.extend_from_slice(b"\x07request\x01\x04body\x09");
        encode_varint_into(u64::try_from(value.len()).unwrap(), &mut body);
        body.extend_from_slice(value);
    }
    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    frame
}

fn visit(frame: &dyn SpopFrame) {
    if let FramePayload::ListOfMessages(messages) = frame.payload() {
        for message in messages {
            black_box(message.name());
            message.args().for_each(|arg| {
                black_box(arg);
            });
        }
    }
}

fn codec(c: &mut Criterion) {
    let hello = HaproxyHelloFrame {
        metadata: Metadata {
            flags: FrameFlags::new(true, false),
            stream_id: 0,
            frame_id: 0,
        },
        payload: HaproxyHello {
            supported_versions: vec![Version::new(2, 0, 0)],
            max_frame_size: 16_380,
            capabilities: vec![FrameCapabilities::Pipelining],
            engine_id: Some("fixture".into()),
            healthcheck: Some(false),
        },
    }
    .serialize()
    .unwrap();
    let small = support::notify_frame(&[("path", "/value")]);
    let mut invalid = small.clone();
    *invalid.last_mut().unwrap() = 0xff;
    let binary = notify(&[&[0x80; 6]]);
    let mixed = support::check_request_frame(1, "/api", 10);
    let large = notify(&[&[0x80; 8192]]);
    let multiple = notify(&[b"first", b"second", b"third"]);
    let coalesced = [small.as_slice(), mixed.as_slice()].concat();

    let mut group = c.benchmark_group("receive");
    for (name, wire, count) in [
        ("hello", &hello, 1),
        ("string", &small, 1),
        ("lossy_string", &invalid, 1),
        ("binary", &binary, 1),
        ("mixed", &mixed, 1),
        ("large_binary", &large, 1),
        ("multiple_messages", &multiple, 1),
        ("coalesced_pair", &coalesced, 2),
    ] {
        group.throughput(Throughput::Bytes(u64::try_from(wire.len()).unwrap()));
        group.bench_function(name, |b| {
            let mut codec = SpopCodec::default();
            let mut buf = BytesMut::with_capacity(2 * wire.len());
            b.iter(|| {
                buf.extend_from_slice(wire);
                for _ in 0..count {
                    let frame = codec.decode(black_box(&mut buf)).unwrap().unwrap();
                    visit(black_box(frame.as_ref()));
                }
            });
        });
    }
    group.finish();

    let mut group = c.benchmark_group("receive_refusal");
    let mut codec = SpopCodec::default();
    // A complete NOTIFY that lacks FIN and a complete header with a pending body.
    let mut refused = BytesMut::from(&small[..]);
    refused[8] = 0;
    let mut partial = BytesMut::from(&small[..small.len() - 1]);
    group.bench_function("malformed", |b| {
        b.iter(|| {
            drop(black_box(
                codec.decode(black_box(&mut refused)).unwrap_err(),
            ));
        });
    });
    group.bench_function("incomplete", |b| {
        b.iter(|| black_box(codec.decode(black_box(&mut partial)).unwrap()));
    });
}

fn access(c: &mut Criterion) {
    let wire = support::check_request_frame(1, "/api", 10);
    let mut buf = BytesMut::from(&wire[..]);
    let frame = SpopCodec::default().decode(&mut buf).unwrap().unwrap();
    let FramePayload::ListOfMessages(messages) = frame.payload() else {
        unreachable!("NOTIFY fixture");
    };
    let message = messages.first().unwrap();
    let mut group = c.benchmark_group("receive_lookup");
    group.bench_function("get_near_end", |b| {
        b.iter(|| black_box(black_box(message).get(black_box("req_id"))));
    });
    group.bench_function("iterate_all", |b| {
        b.iter(|| {
            black_box(message).args().for_each(|arg| {
                black_box(arg);
            });
        });
    });
    group.bench_function("get_bytes_near_end", |b| {
        b.iter(|| black_box(black_box(message).get_bytes(black_box("req_id"))));
    });
    group.bench_function("get_bytes_at_near_end", |b| {
        b.iter(|| black_box(black_box(message).get_bytes_at(black_box(14))));
    });
}

criterion_group!(benches, codec, access);
criterion_main!(benches);
