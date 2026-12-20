use crate::MAX_FRAME_SIZE_LIMIT;
use crate::{
    SpopFrame, StatusCode,
    frame::{FlagError, FrameFlags, FramePayload, FrameType, Message, Metadata, Slicer},
    frames::haproxy_disconnect::{HaproxyDisconnect, HaproxyDisconnectFrame},
    frames::haproxy_hello::{HaproxyHello, HaproxyHelloFrame},
    frames::notify::NotifyFrame,
    types::{RawTypedData, TypedData, raw_typed_data},
    varint::decode_varint,
};
use bytes::Bytes;
use nom::{
    Err, IResult, Parser,
    combinator::all_consuming,
    error::{Error, ErrorKind},
    number::{
        complete::{be_u8, be_u32},
        streaming::be_u32 as be_u32_streaming,
    },
};
use std::collections::HashMap;

/// Parse a frame from the input byte slice
///
/// # Errors
///
/// Returns an error if the input is incomplete, malformed, or contains an unsupported frame type.
pub fn parse_frame(input: &[u8]) -> IResult<&[u8], Box<dyn SpopFrame>> {
    parse_frame_with_limit(input, MAX_FRAME_SIZE_LIMIT)
}

/// Parse a frame, rejecting any frame whose declared length exceeds `max_frame_size`.
///
/// Prefer this over [`parse_frame`] once the HELLO handshake has settled on a value: it holds the
/// peer to what it actually agreed to. Both entry points share their framing and limit checks
/// with [`crate::SpopCodec`].
///
/// # Errors
///
/// Returns an error if the input is incomplete, malformed, exceeds `max_frame_size`, or contains
/// an unsupported frame type.
#[allow(clippy::indexing_slicing)]
pub fn parse_frame_with_limit(
    input: &[u8],
    max_frame_size: u32,
) -> IResult<&[u8], Box<dyn SpopFrame>> {
    let (remaining, parsed) =
        parse_packet(input, max_frame_size).map_err(|e| e.map(|refusal| refusal.error))?;
    let frame = match parsed {
        ParsedFrame::Control(frame) => frame,
        ParsedFrame::Notify(frame) => {
            let end = input.len() - remaining.len();
            frame.with_buffer(Bytes::copy_from_slice(&input[4..end]))
        }
    };
    Ok((remaining, frame))
}

pub(crate) enum ParsedFrame {
    Control(Box<dyn SpopFrame>),
    Notify(NotifyFrame),
}

/// A refused packet: the nom error that `parse_frame` and the codec's message report, and the
/// status an agent answers with. The nom kinds are shared between causes that need different
/// statuses (`Alt` covers a missing FIN, reserved flag bits and an unknown frame type), so the
/// status cannot be derived from the kind.
pub(crate) struct Refusal<'a> {
    pub(crate) error: Error<&'a [u8]>,
    pub(crate) status: StatusCode,
}

impl<'a> Refusal<'a> {
    const fn new(input: &'a [u8], code: ErrorKind, status: StatusCode) -> Self {
        Self {
            error: Error { input, code },
            status,
        }
    }
}

/// Tags an error from a payload or varint parser. Such parsers only fail on a malformed frame.
fn malformed(err: Err<Error<&[u8]>>) -> Err<Refusal<'_>> {
    err.map(|error| Refusal {
        error,
        status: StatusCode::Invalid,
    })
}

/// Parse one complete packet before consuming any input. Whole-frame errors refer to the
/// original input after the prefix. Payload parsers can only see the declared body.
///
/// The status of each refusal is documented on [`crate::codec::DecodeError::status`].
pub(crate) fn parse_packet(
    input: &[u8],
    limit: u32,
) -> Result<(&[u8], ParsedFrame), Err<Refusal<'_>>> {
    let (input, length) = be_u32_streaming(input).map_err(malformed)?;
    if length > limit {
        return Err(Err::Failure(Refusal::new(
            input,
            ErrorKind::TooLarge,
            StatusCode::BadFrameSize,
        )));
    }
    let (remaining, frame) = take_body(input, length).map_err(malformed)?;
    let frame_buf = frame;

    //A frame always starts with its type, on one byte, followed by metadata containing flags, on 4
    //bytes and a two variable-length integer representing the stream identifier and the frame
    //identifier inside the stream:
    //
    // FRAME       : <FRAME-TYPE:1 byte> <METADATA> <FRAME-PAYLOAD>
    let (frame, frame_type_byte) = be_u8(frame).map_err(malformed)?; // Read 1-byte frame type

    // Convert the byte to a FrameType
    let frame_type = FrameType::from_u8(frame_type_byte)
        .map_err(|_| Err::Error(Refusal::new(input, ErrorKind::Alt, StatusCode::Invalid)))?;

    // METADATA    : <FLAGS:4 bytes> <STREAM-ID:varint> <FRAME-ID:varint>
    let (frame, flags_value) = be_u32(frame).map_err(malformed)?; // Read 4-byte flags

    // Convert the flags to a FrameFlags
    let flags = FrameFlags::validate(flags_value).map_err(|fault| {
        // Both faults are reported as `Alt`, see `Refusal`.
        let status = match fault {
            FlagError::MissingFin => StatusCode::FragmentationNotSupported,
            FlagError::ReservedBits => StatusCode::Invalid,
        };
        Err::Error(Refusal::new(input, ErrorKind::Alt, status))
    })?;

    if flags.is_abort() {
        return Err(Err::Failure(Refusal::new(
            input,
            ErrorKind::Verify,
            StatusCode::FragmentationNotSupported,
        )));
    }

    let (frame, stream_id) = decode_varint(frame).map_err(malformed)?;
    let (frame, frame_id) = decode_varint(frame).map_err(malformed)?;

    // Create the metadata structure
    let metadata = Metadata {
        flags,
        stream_id,
        frame_id,
    };

    // Then comes the frame payload. Depending on the frame type, the payload can be
    // of three types: a simple key/value list, a list of messages or a list of
    // actions.
    //
    //     FRAME-PAYLOAD    : <LIST-OF-MESSAGES> | <LIST-OF-ACTIONS> | <KV-LIST>
    //
    //     LIST-OF-MESSAGES : [ <MESSAGE-NAME> <NB-ARGS:1 byte> <KV-LIST> ... ]
    //     MESSAGE-NAME     : <STRING>
    //
    //     LIST-OF-ACTIONS  : [ <ACTION-TYPE:1 byte> <NB-ARGS:1 byte> <ACTION-ARGS> ... ]
    //     ACTION-ARGS      : [ <TYPED-DATA>... ]
    //
    //     KV-LIST          : [ <KV-NAME> <KV-VALUE> ... ]
    //     KV-NAME          : <STRING>
    //     KV-VALUE         : <TYPED-DATA>
    //
    let frame_payload = frame;

    match frame_type {
        // 3.2.4. Frame: HAPROXY-HELLO
        // This frame is the first one exchanged between HAProxy and an agent, when the connection
        // is established.
        //
        // The payload of this frame is a KV-LIST. STREAM-ID and FRAME-ID are must be set 0.
        FrameType::HaproxyHello => {
            let mut parser = all_consuming(parse_key_value_pairs);

            let (_, payload) = parser.parse(frame_payload).map_err(malformed)?;

            // check mandatory items
            let hello = HaproxyHello::from_payload(payload)
                .map_err(|e| Err::Error(Refusal::new(input, ErrorKind::Tag, e.status())))?;

            let frame = HaproxyHelloFrame {
                metadata,
                payload: hello,
            };

            Ok((remaining, ParsedFrame::Control(Box::new(frame))))
        }

        // 3.2.8. Frame: HAPROXY-DISCONNECT
        // If an error occurs, at anytime, from the HAProxy side, a HAPROXY-DISCONNECT frame is
        // sent with information describing the error. HAProxy will wait an AGENT-DISCONNECT frame
        // in reply. All other frames will be ignored. The agent must then close the socket.
        //
        // The payload of this frame is a KV-LIST. STREAM-ID and FRAME-ID are must be set 0.
        FrameType::HaproxyDisconnect => {
            let mut parser = all_consuming(parse_key_value_pairs);

            let (_, payload) = parser.parse(frame_payload).map_err(malformed)?;

            // check mandatory items
            let disconnect = HaproxyDisconnect::try_from(payload).map_err(|_| {
                Err::Error(Refusal::new(input, ErrorKind::Tag, StatusCode::Invalid))
            })?;

            let frame = HaproxyDisconnectFrame {
                metadata,
                payload: disconnect,
            };

            Ok((remaining, ParsedFrame::Control(Box::new(frame))))
        }

        // 3.2.6. Frame: NOTIFY
        // Information are sent to the agents inside NOTIFY frames. These frames are attached to a
        // stream, so STREAM-ID and FRAME-ID must be set.
        //
        // The payload of NOTIFY frames is a LIST-OF-MESSAGES.
        FrameType::Notify => {
            let mut parser = all_consuming(|i| parse_list_of_messages(i, frame_buf));

            let (_, messages) = parser.parse(frame_payload).map_err(malformed)?;

            let frame = NotifyFrame { metadata, messages };

            Ok((remaining, ParsedFrame::Notify(frame)))
        }

        // AGENT-HELLO, AGENT-DISCONNECT and ACK are sent by an agent, never to one.
        _ => Err(Err::Failure(Refusal::new(
            input,
            ErrorKind::NoneOf,
            StatusCode::Invalid,
        ))),
    }
}

/// The prefix has already been consumed. Comparing the body length directly also works
/// when a body plus its prefix cannot be represented by a 32-bit usize.
fn take_body(input: &[u8], length: u32) -> IResult<&[u8], &[u8]> {
    nom::bytes::streaming::take(length)(input)
}

/// Parse entire KV-LIST payload
fn parse_key_value_pairs(input: &[u8]) -> IResult<&[u8], FramePayload<'_>> {
    let mut map = HashMap::new();
    let mut remaining = input;

    // Every pair consumes at least one byte (the varint length prefix of its name), so this
    // cannot spin. Folding directly into the map avoids the throwaway Vec `many0` would build.
    while !remaining.is_empty() {
        let (rest, (key, value)) = parse_key_value_pair(remaining)?;
        remaining = rest;

        // handle duplicate keys
        if map.insert(key, value).is_some() {
            return Err(nom::Err::Failure(Error::new(remaining, ErrorKind::Tag)));
        }
    }

    Ok((remaining, FramePayload::KVList(map)))
}

/// Parse a key-value pair (used in KV-LIST)
/// A KV-LIST is a list of key/value pairs. Each pair is made of:
/// - a name (STRING)
/// - a value (TYPED-DATA)
fn parse_key_value_pair(input: &[u8]) -> IResult<&[u8], (String, TypedData)> {
    let (input, (key, value)) = parse_raw_key_value_pair(input)?;

    // Lossy, like STRING values in `typed_data`. Argument names (`args <name>=<sample>`) are
    // copied from the configuration without any character check, so a strict conversion
    // turned one odd name into a frame error and a dropped connection. `HAProxy` does validate
    // `spoe-message` names, but they share this rule, as do KV-LIST keys.
    Ok((
        input,
        (
            String::from_utf8_lossy(key).into_owned(),
            value.into_owned(),
        ),
    ))
}

/// Parse a key-value pair, leaving its name and any STRING or BINARY payload as raw bytes.
fn parse_raw_key_value_pair(input: &[u8]) -> IResult<&[u8], (&[u8], RawTypedData<'_>)> {
    // KV-NAME is a <STRING> (varint length + bytes)
    let (input, key) = parse_raw_string(input)?;

    // KV-VALUE is a <TYPED-DATA>
    let (input, value) = raw_typed_data(input)?;

    Ok((input, (key, value)))
}

/// Parse a length-prefixed string, as raw bytes
fn parse_raw_string(input: &[u8]) -> IResult<&[u8], &[u8]> {
    let (input, length) = decode_varint(input)?;
    let length: usize = length
        .try_into()
        .map_err(|_| nom::Err::Error(Error::new(input, ErrorKind::TooLarge)))?;

    let (value, rest) = input
        .split_at_checked(length)
        .ok_or_else(|| Err::Error(Error::new(input, ErrorKind::Eof)))?;
    Ok((rest, value))
}

/// Parse entire list of messages payload
///
/// LIST-OF-MESSAGES : [ <MESSAGE-NAME> <NB-ARGS:1 byte> <KV-LIST> ... ]
/// MESSAGE-NAME     : <STRING>
///
/// Names and values are not copied: the messages point into `frame_buf`, which holds `input`.
fn parse_list_of_messages<'a>(
    input: &'a [u8],
    frame_buf: &[u8],
) -> IResult<&'a [u8], Vec<Message>> {
    let slicer = Slicer::new(frame_buf);
    let mut remaining = input;
    let mut messages = Vec::new();

    while !remaining.is_empty() {
        let (local_remaining, name) = parse_raw_string(remaining)?;

        let (rest, nb_args) = be_u8(local_remaining)?;
        remaining = rest;

        // Duplicate names are legitimate here, unlike in a KV-LIST: argument names are
        // optional, and `HAProxy` sends every unnamed argument with an empty name, so
        // `args src dst` arrives as two arguments both named "".
        //
        // NB-ARGS is untrusted, and every argument takes at least two bytes (a name length and
        // a type), so capping the capacity by what is left keeps a forged count from making
        // the parser allocate for arguments that cannot be there.
        let mut args = Vec::with_capacity(usize::from(nb_args).min(remaining.len() / 2));

        for _ in 0..nb_args {
            let (rest, (arg_name, value)) = parse_raw_key_value_pair(remaining)?;
            remaining = rest;
            args.push(slicer.arg(arg_name, value));
        }

        let message = Slicer::message(slicer.text(name), args);
        // The usual single-message packet needs exactly one slot. Keep amortized growth
        // for batches, whose message count is not present on the wire.
        if remaining.is_empty() && messages.is_empty() {
            return Ok((remaining, vec![message]));
        }
        messages.push(message);
    }
    Ok((remaining, messages))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::types::TypedDataRef;
    use std::net::Ipv4Addr;

    #[test]
    fn body_lengths_use_the_full_wire_width() {
        let body = b"abc";
        assert_eq!(take_body(body, 3), Ok((&b""[..], &body[..])));
        for length in [u32::MAX - 3, u32::MAX] {
            assert_eq!(
                take_body(body, length),
                Err(Err::Incomplete(nom::Needed::new(
                    length as usize - body.len()
                )))
            );
        }
    }

    /// A frame body of 0..=4 bytes used to leave the decoder wedged: the length check passed but
    /// the streaming `be_u8`/`be_u32` reported `Incomplete`, which the codec mapped to
    /// `Ok(None)` without consuming anything, so the same bytes were re-parsed forever.
    #[test]
    fn test_short_frame_body_errors_instead_of_stalling() {
        for declared_len in 0u32..=4 {
            let mut input = declared_len.to_be_bytes().to_vec();
            input.extend(std::iter::repeat_n(0x03, declared_len as usize));

            let result = parse_frame(&input);

            assert!(
                !matches!(result, Err(nom::Err::Incomplete(_))),
                "frame_length {declared_len} must not report Incomplete when all \
                 {declared_len} declared bytes are present"
            );
            assert!(
                result.is_err(),
                "frame_length {declared_len} is malformed and must be rejected"
            );
        }
    }

    /// The frame length prefix is attacker-controlled, so an absurd value must be rejected up
    /// front rather than making the framed reader buffer toward 4 GiB.
    #[test]
    fn test_oversized_frame_length_is_rejected() {
        let input = u32::MAX.to_be_bytes();
        assert!(matches!(
            parse_frame(&input),
            Err(nom::Err::Failure(_) | nom::Err::Error(_))
        ));

        // Just past the ceiling is rejected too, and not as Incomplete.
        let input = (MAX_FRAME_SIZE_LIMIT + 1).to_be_bytes();
        assert!(!matches!(
            parse_frame(&input),
            Err(nom::Err::Incomplete(_)) | Ok(_)
        ));
    }

    /// A truncated length prefix is the one place `Incomplete` is still correct.
    #[test]
    fn test_truncated_length_prefix_is_incomplete() {
        assert!(matches!(
            parse_frame(&[0x00, 0x00, 0x00]),
            Err(nom::Err::Incomplete(_))
        ));
    }

    #[rustfmt::skip]
    const HAPROXY_HELLO: &[u8] = &[
        0x00, 0x00, 0x00, 0x4e, // FRAME-LENGTH = 78 bytes
        0x01,                   // FRAME-TYPE = HAPROXY-HELLO
        0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
        0x00,                   // STREAM-ID = 0
        0x00,                   // FRAME-ID = 0
        // FRAME-PAYLOAD
        0x12,
            // "supported-versions"
            0x73, 0x75, 0x70, 0x70, 0x6f, 0x72, 0x74, 0x65,
            0x64, 0x2d, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f,
            0x6e, 0x73,
        0x08, 0x03, // TYPE=STRING, len = 3
            0x32, 0x2e, 0x30, // 2.0
        0x0e,
            // "max-frame-size"
            0x6d, 0x61, 0x78, 0x2d, 0x66, 0x72, 0x61, 0x6d,
            0x65, 0x2d, 0x73, 0x69, 0x7a, 0x65,
        0x03, // TYPE=UINT32,
            0xfc, 0xf0, 0x06,
        0x0c,
            // "capabilities"
            0x63, 0x61, 0x70, 0x61, 0x62, 0x69, 0x6c, 0x69,
            0x74, 0x69, 0x65, 0x73,
        0x08, 0x00, // TYPE=STRING, null
        0x0b,
            // "healthcheck"
            0x68, 0x65, 0x61, 0x6c, 0x74, 0x68, 0x63, 0x68,
            0x65, 0x63, 0x6b,
        0x11, // TYPE=BOOLEAN, true
    ];

    #[test]
    fn test_parse_haproxy_hello() {
        let (_, frame) = parse_frame(HAPROXY_HELLO).expect("Parses correctly");
        assert_eq!(frame.frame_type(), &FrameType::HaproxyHello);
        assert!(frame.metadata().flags.is_fin());
        assert!(!frame.metadata().flags.is_abort());
        assert_eq!(frame.metadata().stream_id, 0);
        assert_eq!(frame.metadata().frame_id, 0);

        match frame.payload() {
            FramePayload::KVList(kv_list) => {
                let data = kv_list
                    .get("supported-versions")
                    .expect("Has supported versions");
                assert_eq!(data, &TypedData::String("2.0".to_string()));

                let data = kv_list.get("max-frame-size").expect("Has max frame size");
                assert_eq!(data, &TypedData::UInt32(16380));

                let data = kv_list.get("capabilities").expect("Has capabilities");
                assert_eq!(data, &TypedData::String(String::new()));

                let data = kv_list.get("healthcheck").expect("Has healthcheck");
                assert_eq!(data, &TypedData::Bool(true));
            }
            _ => {
                panic!("Wrong type of payload");
            }
        }
    }

    #[test]
    fn test_parse_haproxy_disconnect() {
        let frame: &[u8] = &[
            0x00, 0x00, 0x00, 0x25, // FRAME-LENGTH = 37
            0x02, // FRAME-TYPE: HAPROXY-DISCONNECT
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x00, // STREAM-ID = 0
            0x00, // FRAME-ID = 0
            0x0b, // key: "status-code"
            0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x2d, 0x63, 0x6f, 0x64, 0x65, 0x03,
            0x00, // TYPE-UINT32=0
            0x07, // key: "message"
            0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x08,
            0x06, // TYPE-STRING, len = 6, "normal"
            0x6e, 0x6f, 0x72, 0x6d, 0x61, 0x6c,
        ];
        match parse_frame(frame) {
            Ok((_, spop_message)) => {
                assert_eq!(*spop_message.frame_type(), FrameType::HaproxyDisconnect);
                match spop_message.payload() {
                    FramePayload::KVList(messages) => {
                        assert_eq!(messages.get("status-code"), Some(&TypedData::UInt32(0)));
                        assert_eq!(
                            messages.get("message"),
                            Some(&TypedData::String("normal".into()))
                        );
                    }
                    _ => {
                        panic!("Expected a KVList payload, but got a different type");
                    }
                }
            }
            Err(e) => {
                panic!(
                    "Expected a valid HaproxyDisconnect frame, but got an incomplete frame: {e:?}"
                );
            }
        }
    }

    #[test]
    fn test_incomplete_frame() {
        let frame: &[u8] = &[
            0x00, 0x00, 0x00, 0xd7, // FRAME-LENGTH = 215 bytes
            0x03, // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x49, // STREAM-ID = 0x49/73
            0x01, // FRAME-ID = 1
            0x03, // message name: "tls"
            0x74, 0x6c, 0x73, 0x08, // NB-ARGS=8
            // ARG1
            0x11, // len = 17
            // "protocol_hello_id"
            0x70, 0x72, 0x6f, 0x74, 0x6f, 0x63, 0x6f, 0x6c, 0x5f, 0x68, 0x65, 0x6c, 0x6c, 0x6f,
            0x5f, 0x69, 0x64, 0x04, // TYPE=INT64,
            0xf3, 0x21, // ARG2
            0x0c, // len = 12
            // "http_version"
            0x68, 0x74, 0x74, 0x70, 0x5f, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e,
            // TYPE=STRING, len = 3
            // "2.0"
            0x08, 0x03, 0x32, 0x2e, 0x30, // ARG3
            0x12, // len = 18
            // "supported_versions"
            0x73, 0x75, 0x70, 0x70, 0x6f, 0x72, 0x74, 0x65, 0x64, 0x5f, 0x76, 0x65, 0x72, 0x73,
            0x69, 0x6f, 0x6e, 0x73, // TYPE=BYTES, len = 4
            0x09, 0x04, 0x03, 0x04, 0x03, 0x03, // TLS 1.3 and 1.2
            // ARG4
            0x07, // len = 7
            // "has_sni"
            0x68, 0x61, 0x73, 0x5f, 0x73, 0x6e, 0x69, // TYPE=BOOLEAN, true
            0x11, // ARG5
            0x04, // len =4
            // "alpn"
            0x61, 0x6c, 0x70, 0x6e, 0x08, 0x02,
            // TYPE=STRING, len = 2
            // "h2"
            0x68, 0x32, // ARG6
            0x0a, // len = 10
            // "cipherlist"
            0x63, 0x69, 0x70, 0x68, 0x65, 0x72, 0x6c, 0x69, 0x73, 0x74,
            // TYPE=BYTES, len = 38
            0x09, 0x26, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8,
            0xc0, 0x09, 0xc0, 0x13, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f,
            0x00, 0x35, 0xc0, 0x12, 0x00, 0x0a, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
            // ARG7
            0x07, // len = 7
            // "extlist"
            0x65, 0x78, 0x74, 0x6c, 0x69, 0x73, 0x74, // TYPE=BYTES, len = 22
            0x09, 0x16, 0x00, 0x00, 0x00, 0x0b, 0xff, 0x01, 0x00, 0x17, 0x00, 0x12, 0x00, 0x05,
            0x00, 0x0a, 0x00, 0x0d, 0x00, 0x10, 0x00, 0x2b, 0x00, 0x33,
            // ARG8 is missing
        ];
        match parse_frame(frame) {
            Err(nom::Err::Incomplete(_)) => {
                // This is expected, as the frame is incomplete
            }
            _ => {
                panic!("Expected an incomplete frame error, but got a valid frame");
            }
        }
    }

    // Test that a NOTIFY frame with no messages is parsed correctly
    #[test]
    fn test_parse_notify_no_messages() {
        let frame: &[u8] = &[
            0x00, 0x00, 0x00, 0x07, // FRAME-LENGTH = 7 bytes
            0x03, // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01, // STREAM-ID = 1
            0x01, // FRAME-ID = 1
        ];
        let (_, spop_message) = parse_frame(frame).expect("Parses correctly");
        assert_eq!(*spop_message.frame_type(), FrameType::Notify);
        assert!(spop_message.metadata().flags.is_fin());
        assert!(!spop_message.metadata().flags.is_abort());
        assert_eq!(spop_message.metadata().stream_id, 1);
        assert_eq!(spop_message.metadata().frame_id, 1);
        match spop_message.payload() {
            FramePayload::ListOfMessages(messages) => {
                assert!(messages.is_empty(), "Expected an empty list of messages");
            }
            _ => {
                panic!("Expected a Messages payload, but got a different type");
            }
        }
    }

    // Test that a NOTIFY frame with two messages is parsed correctly
    #[test]
    fn test_parse_notify_two_messages() {
        let frame: &[u8] = &[
            0x00, 0x00, 0x00, 0x13, // FRAME-LENGTH = 19 bytes
            0x03, // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01, // STREAM-ID = 1
            0x01, // FRAME-ID = 1
            0x04, // message name: "msg1"
            0x6d, 0x73, 0x67, 0x31, // "msg1"
            0x00, // NB-ARGS = 0
            0x04, // message name: "msg2"
            0x6d, 0x73, 0x67, 0x32, // "msg2"
            0x00, // NB-ARGS = 0
        ];
        let (_, spop_message) = parse_frame(frame).expect("Parses correctly");
        assert_eq!(*spop_message.frame_type(), FrameType::Notify);
        assert!(spop_message.metadata().flags.is_fin());
        assert!(!spop_message.metadata().flags.is_abort());
        assert_eq!(spop_message.metadata().stream_id, 1);
        assert_eq!(spop_message.metadata().frame_id, 1);
        match spop_message.payload() {
            FramePayload::ListOfMessages(messages) => {
                assert_eq!(messages.len(), 2, "Expected two messages");
            }
            _ => {
                panic!("Expected a Messages payload, but got a different type");
            }
        }
    }

    /// Prefixes a frame body with its 4-byte length.
    fn framed(body: &[u8]) -> Vec<u8> {
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        frame
    }

    /// Returns the only message of a parsed NOTIFY frame.
    fn single_message(frame: &[u8]) -> Message {
        let (rest, parsed) = parse_frame(frame).expect("Parses correctly");
        assert_eq!(rest, []);

        let FramePayload::ListOfMessages(messages) = parsed.payload() else {
            panic!("Expected a Messages payload, but got a different type");
        };
        assert_eq!(messages.len(), 1, "Expected one message");
        messages.first().cloned().expect("one message")
    }

    /// Argument names are optional (`args [name=]<sample>`), and `HAProxy` sends each unnamed
    /// argument with an empty name. This is what `args frontend=fe_id src dst` -- the example in
    /// SPOE.txt -- puts on the wire. It used to be rejected as a duplicate key, failing the
    /// whole frame and dropping the connection.
    #[test]
    fn test_parse_notify_unnamed_args() {
        #[rustfmt::skip]
        let body: &[u8] = &[
            0x03,                   // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01,                   // STREAM-ID = 1
            0x01,                   // FRAME-ID = 1
            0x04,                   // message name: "msg1"
                0x6d, 0x73, 0x67, 0x31,
            0x03,                   // NB-ARGS = 3
            0x08,                   // arg name: "frontend"
                0x66, 0x72, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x64,
            0x04, 0x01,             // TYPE=INT64, 1 (fe_id)
            0x00,                   // arg name: "" (src)
            0x06, 192, 0, 2, 1,     // TYPE=IPV4, 192.0.2.1
            0x00,                   // arg name: "" (dst)
            0x06, 198, 51, 100, 7,  // TYPE=IPV4, 198.51.100.7
        ];

        let message = single_message(&framed(body));
        assert_eq!(message.name(), "msg1");

        // Declaration order is preserved, which is the only way to tell unnamed args apart.
        assert_eq!(
            message.args().collect::<Vec<_>>(),
            vec![
                ("frontend", TypedDataRef::Int64(1)),
                ("", TypedDataRef::IPv4(Ipv4Addr::new(192, 0, 2, 1))),
                ("", TypedDataRef::IPv4(Ipv4Addr::new(198, 51, 100, 7))),
            ]
        );

        assert_eq!(message.get("frontend"), Some(TypedDataRef::Int64(1)));
        assert_eq!(message.get("missing"), None);
    }

    /// A repeated name is passed through as sent rather than rejected or collapsed;
    /// `Message::get` returns the first.
    #[test]
    fn test_parse_notify_repeated_named_args() {
        #[rustfmt::skip]
        let body: &[u8] = &[
            0x03,                   // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01,                   // STREAM-ID = 1
            0x01,                   // FRAME-ID = 1
            0x04,                   // message name: "msg1"
                0x6d, 0x73, 0x67, 0x31,
            0x02,                   // NB-ARGS = 2
            0x02, 0x69, 0x70,       // arg name: "ip"
            0x06, 192, 0, 2, 1,     // TYPE=IPV4, 192.0.2.1
            0x02, 0x69, 0x70,       // arg name: "ip"
            0x06, 198, 51, 100, 7,  // TYPE=IPV4, 198.51.100.7
        ];

        let message = single_message(&framed(body));
        assert_eq!(message.args().len(), 2);
        assert_eq!(
            message.get("ip"),
            Some(TypedDataRef::IPv4(Ipv4Addr::new(192, 0, 2, 1)))
        );
    }

    /// `HAProxy` accepts any bytes in an argument name (`args bad\xff=src` passes `haproxy -c`),
    /// and a strict UTF-8 check used to fail the whole frame over it.
    #[test]
    fn test_parse_notify_non_utf8_arg_name() {
        #[rustfmt::skip]
        let body: &[u8] = &[
            0x03,                   // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01,                   // STREAM-ID = 1
            0x01,                   // FRAME-ID = 1
            0x04,                   // message name: "msg1"
                0x6d, 0x73, 0x67, 0x31,
            0x01,                   // NB-ARGS = 1
            0x04,                   // arg name: "bad\xff"
                0x62, 0x61, 0x64, 0xff,
            0x06, 192, 0, 2, 1,     // TYPE=IPV4, 192.0.2.1
        ];

        let message = single_message(&framed(body));
        assert_eq!(
            message.get("bad\u{FFFD}"),
            Some(TypedDataRef::IPv4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        // The name matches after replacement; the value is a scalar, so it has no bytes.
        assert_eq!(message.get_bytes("bad\u{FFFD}"), None);
    }

    /// `HAProxy` sends string samples (url, path, headers) as they came off the wire, so a STRING
    /// can hold any bytes. `Message::get` replaces the invalid ones; `Message::get_bytes` must
    /// return what was sent.
    #[test]
    fn test_parse_notify_non_utf8_string_value() {
        #[rustfmt::skip]
        let body: &[u8] = &[
            0x03,                   // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01,                   // STREAM-ID = 1
            0x01,                   // FRAME-ID = 1
            0x04,                   // message name: "msg1"
                0x6d, 0x73, 0x67, 0x31,
            0x02,                   // NB-ARGS = 2
            0x03,                   // arg name: "url"
                0x75, 0x72, 0x6c,
            0x08, 0x05,             // TYPE=STRING, 5 bytes: "/a\xff\xc3("
                0x2f, 0x61, 0xff, 0xc3, 0x28,
            0x04,                   // arg name: "path"
                0x70, 0x61, 0x74, 0x68,
            0x08, 0x02,             // TYPE=STRING, 2 bytes: "/a"
                0x2f, 0x61,
        ];

        let message = single_message(&framed(body));
        assert_eq!(
            message.get("url"),
            Some(TypedDataRef::String("/a\u{FFFD}\u{FFFD}("))
        );
        assert_eq!(
            message.get_bytes("url"),
            Some(&[0x2f, 0x61, 0xff, 0xc3, 0x28][..])
        );
        assert_eq!(message.get_bytes("path"), Some(&b"/a"[..]));
    }

    /// NB-ARGS is untrusted: claiming 255 arguments with none present must fail cleanly.
    #[test]
    fn test_parse_notify_nb_args_larger_than_payload() {
        #[rustfmt::skip]
        let body: &[u8] = &[
            0x03,                   // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01,                   // STREAM-ID = 1
            0x01,                   // FRAME-ID = 1
            0x04,                   // message name: "msg1"
                0x6d, 0x73, 0x67, 0x31,
            0xff,                   // NB-ARGS = 255, but no arguments follow
        ];

        assert!(parse_frame(&framed(body)).is_err());
    }

    // Test that a NOTIFY frame with a message that is too short fails to parse.
    #[test]
    fn test_parse_notify_msg_too_short() {
        let frame: &[u8] = &[
            0x00, 0x00, 0x00, 0x1C, // FRAME-LENGTH = 28 bytes
            0x03, // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01, // STREAM-ID = 1
            0x01, // FRAME-ID = 1
            0x04, // message name: "msg1"
            0x6d, 0x73, 0x67, 0x31, // "msg1"
            0x00, // NB-ARGS = 0
            0x04, // message name: "msg2"
            0x6d, 0x73, 0x67, 0x32, // "msg2"
            0x01, // NB-ARGS = 1
            0x04, // arg name: "arg1"
            0x61, 0x72, 0x67,
            0x31, // "arg1"
                  // The next bytes are missing, so this is an incomplete frame
                  // 0x08, 0x02, // TYPE=STRING, len = 2
                  // 0x61, 0x62, // "ab"
        ];

        let res = parse_frame(frame);
        assert!(res.is_err(), "Expected an error for incomplete frame");
    }

    // Test that a NOTIFY frame with a message that is longer than the set
    // message length, fails to parse.
    #[test]
    fn test_parse_notify_msg_too_long() {
        let frame: &[u8] = &[
            0x00, 0x00, 0x00, 0x1C, // FRAME-LENGTH = 28 bytes
            0x03, // FRAME-TYPE: NOTIFY
            0x00, 0x00, 0x00, 0x01, // FLAGS = FIN
            0x01, // STREAM-ID = 1
            0x01, // FRAME-ID = 1
            0x04, // message name: "msg1"
            0x6d, 0x73, 0x67, 0x31, // "msg1"
            0x00, // NB-ARGS = 0
            0x04, // message name: "msg2"
            0x6d, 0x73, 0x67, 0x32, // "msg2"
            0x01, // NB-ARGS = 1
            0x04, // arg name: "arg1"
            0x61, 0x72, 0x67, 0x31, // "arg1"
            // Argument is too long by 2 bytes compared to frame-length
            0x08, 0x04, // TYPE=STRING, len = 4
            0x61, 0x62, 0x63, 0x64, // "abcd"
        ];
        let res = parse_frame(frame);
        assert!(res.is_err(), "Expected an error for incomplete frame");
    }
}
