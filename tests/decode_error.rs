// Test code: panicking on an unexpected result and casting known-small lengths is intended.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

//! The status [`DecodeError`] reports for each kind of frame the codec refuses, and the text of
//! the [`std::io::Error`] that carries it.
//!
//! The texts are asserted in full because scripts parse them.

use bytes::BytesMut;
use spop::{DecodeError, SpopCodec, StatusCode, encode_varint_into};
use std::io;
use tokio_util::codec::Decoder;

const HAPROXY_HELLO: u8 = 1;
const HAPROXY_DISCONNECT: u8 = 2;
const NOTIFY: u8 = 3;
const AGENT_HELLO: u8 = 101;
const AGENT_DISCONNECT: u8 = 102;
const ACK: u8 = 103;

const FIN: u32 = 0x1;
const ABORT: u32 = 0x2;
const RESERVED: u32 = 0x4;

const TAG_UINT32: u8 = 0x03;
const TAG_STRING: u8 = 0x08;

/// A frame with the given type and flags, stream and frame ids of 0, and `payload`.
fn frame(frame_type: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![frame_type];
    body.extend_from_slice(&flags.to_be_bytes());
    encode_varint_into(0, &mut body); // stream-id
    encode_varint_into(0, &mut body); // frame-id
    body.extend_from_slice(payload);

    let mut buf = (body.len() as u32).to_be_bytes().to_vec();
    buf.extend_from_slice(&body);
    buf
}

fn item_name(name: &str, buf: &mut Vec<u8>) {
    encode_varint_into(name.len() as u64, buf);
    buf.extend_from_slice(name.as_bytes());
}

fn string_item(name: &str, value: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    item_name(name, &mut buf);
    buf.push(TAG_STRING);
    encode_varint_into(value.len() as u64, &mut buf);
    buf.extend_from_slice(value.as_bytes());
    buf
}

fn uint32_item(name: &str, value: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    item_name(name, &mut buf);
    buf.push(TAG_UINT32);
    encode_varint_into(u64::from(value), &mut buf);
    buf
}

/// A HAPROXY-HELLO payload with every mandatory item, then `without` removed.
fn hello_payload(without: &str) -> Vec<u8> {
    let items = [
        (
            "supported-versions",
            string_item("supported-versions", "2.0"),
        ),
        ("max-frame-size", uint32_item("max-frame-size", 16380)),
        ("capabilities", string_item("capabilities", "pipelining")),
    ];
    items
        .into_iter()
        .filter(|(name, _)| *name != without)
        .flat_map(|(_, item)| item)
        .collect()
}

fn refuse_with(codec: &mut SpopCodec, bytes: &[u8]) -> io::Error {
    let mut src = BytesMut::from(bytes);
    codec
        .decode(&mut src)
        .expect_err("the codec must refuse this frame")
}

fn refuse(bytes: &[u8]) -> io::Error {
    refuse_with(&mut SpopCodec::default(), bytes)
}

/// The status of a refusal, after checking that it is an `InvalidData` carrying a [`DecodeError`].
fn status_of(err: &io::Error) -> StatusCode {
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<DecodeError>())
        .expect("the error carries a DecodeError")
        .status()
}

#[test]
fn frame_over_the_limit_is_bad_frame_size() {
    // The prefix alone is enough: the codec refuses before it buffers the body.
    let err = refuse_with(&mut SpopCodec::new(256), &1000_u32.to_be_bytes());

    assert_eq!(status_of(&err), StatusCode::BadFrameSize);
    assert_eq!(err.to_string(), "Failed to parse frame: TooLarge at byte 4");
}

#[test]
fn missing_fin_is_fragmentation_not_supported() {
    let err = refuse(&frame(NOTIFY, 0, &[]));

    assert_eq!(status_of(&err), StatusCode::FragmentationNotSupported);
    assert_eq!(err.to_string(), "Failed to parse frame: Alt at byte 4");
}

#[test]
fn missing_fin_wins_over_reserved_bits() {
    let err = refuse(&frame(NOTIFY, RESERVED, &[]));

    assert_eq!(status_of(&err), StatusCode::FragmentationNotSupported);
}

#[test]
fn abort_is_fragmentation_not_supported() {
    let err = refuse(&frame(NOTIFY, FIN | ABORT, &[]));

    assert_eq!(status_of(&err), StatusCode::FragmentationNotSupported);
    assert_eq!(err.to_string(), "Failed to parse frame: Verify at byte 4");
}

#[test]
fn reserved_flag_bits_are_invalid() {
    let err = refuse(&frame(NOTIFY, FIN | RESERVED, &[]));

    assert_eq!(status_of(&err), StatusCode::Invalid);
    assert_eq!(err.to_string(), "Failed to parse frame: Alt at byte 4");
}

#[test]
fn unknown_frame_type_is_invalid() {
    let err = refuse(&frame(0, FIN, &[]));

    assert_eq!(status_of(&err), StatusCode::Invalid);
    assert_eq!(err.to_string(), "Failed to parse frame: Alt at byte 4");
}

#[test]
fn agent_frame_types_are_invalid() {
    for frame_type in [AGENT_HELLO, AGENT_DISCONNECT, ACK] {
        let err = refuse(&frame(frame_type, FIN, &[]));

        assert_eq!(status_of(&err), StatusCode::Invalid, "type {frame_type}");
        assert_eq!(
            err.to_string(),
            "Failed to parse frame: NoneOf at byte 4",
            "type {frame_type}"
        );
    }
}

#[test]
fn hello_without_supported_versions_is_no_version() {
    let err = refuse(&frame(
        HAPROXY_HELLO,
        FIN,
        &hello_payload("supported-versions"),
    ));

    assert_eq!(status_of(&err), StatusCode::NoVersion);
    assert_eq!(err.to_string(), "Failed to parse frame: Tag at byte 4");
}

#[test]
fn hello_without_max_frame_size_is_no_frame_size() {
    let err = refuse(&frame(HAPROXY_HELLO, FIN, &hello_payload("max-frame-size")));

    assert_eq!(status_of(&err), StatusCode::NoFrameSize);
    assert_eq!(err.to_string(), "Failed to parse frame: Tag at byte 4");
}

#[test]
fn hello_without_capabilities_is_no_capabilities() {
    let err = refuse(&frame(HAPROXY_HELLO, FIN, &hello_payload("capabilities")));

    assert_eq!(status_of(&err), StatusCode::NoCapabilities);
    assert_eq!(err.to_string(), "Failed to parse frame: Tag at byte 4");
}

#[test]
fn hello_reports_the_first_missing_item_in_a_fixed_order() {
    let payload = string_item("capabilities", "pipelining");
    let err = refuse(&frame(HAPROXY_HELLO, FIN, &payload));

    assert_eq!(status_of(&err), StatusCode::NoVersion);
}

#[test]
fn hello_item_of_the_wrong_type_is_invalid() {
    // Each item in turn is present with the wrong type: an integer where a string is expected,
    // and a string where an integer is expected.
    let items = [
        ("supported-versions", uint32_item("supported-versions", 2)),
        ("max-frame-size", string_item("max-frame-size", "16380")),
        ("capabilities", uint32_item("capabilities", 1)),
    ];
    for (name, wrong) in items {
        let payload = [hello_payload(name), wrong].concat();
        let err = refuse(&frame(HAPROXY_HELLO, FIN, &payload));

        assert_eq!(status_of(&err), StatusCode::Invalid, "{name}");
        assert_eq!(
            err.to_string(),
            "Failed to parse frame: Tag at byte 4",
            "{name}"
        );
    }
}

#[test]
fn hello_with_an_unparsable_version_is_invalid() {
    let payload: Vec<u8> = [
        string_item("supported-versions", "two"),
        uint32_item("max-frame-size", 16380),
        string_item("capabilities", "pipelining"),
    ]
    .concat();
    let err = refuse(&frame(HAPROXY_HELLO, FIN, &payload));

    assert_eq!(status_of(&err), StatusCode::Invalid);
}

#[test]
fn disconnect_without_its_items_is_invalid() {
    let err = refuse(&frame(HAPROXY_DISCONNECT, FIN, &[]));

    assert_eq!(status_of(&err), StatusCode::Invalid);
    assert_eq!(err.to_string(), "Failed to parse frame: Tag at byte 4");
}

#[test]
fn truncated_item_list_is_invalid() {
    // The name claims 100 bytes and the frame ends after one.
    let err = refuse(&frame(HAPROXY_HELLO, FIN, &[100, b'x']));

    assert_eq!(status_of(&err), StatusCode::Invalid);
}

#[test]
fn malformed_notify_payload_is_invalid() {
    // The message name claims 100 bytes and the frame ends after one.
    let err = refuse(&frame(NOTIFY, FIN, &[100, b'x']));

    assert_eq!(status_of(&err), StatusCode::Invalid);
}

#[test]
fn truncated_frame_header_is_invalid() {
    // The body holds a frame type and nothing else: no flags.
    let mut bytes = 1_u32.to_be_bytes().to_vec();
    bytes.push(NOTIFY);
    let err = refuse(&bytes);

    assert_eq!(status_of(&err), StatusCode::Invalid);
}

#[test]
fn io_error_owns_the_decode_error() {
    let err = refuse(&frame(NOTIFY, 0, &[]));
    let text = err.to_string();

    let refusal = err
        .downcast::<DecodeError>()
        .expect("the error carries a DecodeError");

    assert_eq!(refusal.to_string(), text);
    assert_eq!(refusal.status(), StatusCode::FragmentationNotSupported);
}

#[test]
fn a_valid_frame_still_decodes() {
    let mut src = BytesMut::from(&frame(HAPROXY_HELLO, FIN, &hello_payload(""))[..]);

    let decoded = SpopCodec::default()
        .decode(&mut src)
        .expect("a valid HAPROXY-HELLO decodes");
    assert!(decoded.is_some());
}

#[test]
fn partial_input_waits_until_eof_without_a_disconnect_status() {
    let mut codec = SpopCodec::default();
    let mut src = BytesMut::from(&[0, 0, 0, 7, 3][..]);
    assert!(codec.decode(&mut src).unwrap().is_none());
    let err = codec.decode_eof(&mut src).unwrap_err();
    assert!(
        err.get_ref()
            .and_then(|err| err.downcast_ref::<DecodeError>())
            .is_none()
    );
    assert_eq!(src.as_ref(), &[0, 0, 0, 7, 3]);
}
