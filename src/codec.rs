use crate::{
    MAX_FRAME_SIZE_LIMIT, SpopFrame, StatusCode,
    parser::{ParsedFrame, parse_packet},
};
use bytes::{Buf, BufMut, BytesMut};
use nom::error::ErrorKind;
use std::cell::RefCell;
use std::io;
use tokio_util::codec::{Decoder, Encoder};

thread_local! {
    /// Scratch buffer for frame serialization, reused across frames on this thread.
    ///
    /// Writing a frame is a long run of small writes, and those are markedly cheaper on
    /// `Vec<u8>` than through `BufMut` on `BytesMut` — measured at ~30% for a 4 KB frame.
    /// Staging into a reused `Vec` and handing the result over as one `put_slice` is both
    /// faster than writing into the `BytesMut` a byte at a time and allocation-free once warm,
    /// unlike `serialize()`, which allocates a fresh `Vec` every call.
    ///
    /// A thread-local rather than a field so that a `SpopCodec` stays cheap to copy around and
    /// the buffer is shared by every connection served on this thread.
    static ENCODE_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Codec for reading and writing SPOP frames over a `tokio_util::codec::Framed`.
///
/// Carries the largest frame it will accept. [`SpopCodec::default`] starts at
/// [`MAX_FRAME_SIZE_LIMIT`], which is only a backstop for the window before the HELLO handshake
/// has happened; call [`SpopCodec::set_max_frame_size`] with the negotiated value once
/// HAPROXY-HELLO has been parsed, so the peer is held to what it actually agreed to.
///
/// ```no_run
/// # use spop::{SpopCodec, MAX_FRAME_SIZE_LIMIT};
/// # use tokio_util::codec::Framed;
/// # fn f(stream: tokio::net::TcpStream) {
/// let mut socket = Framed::new(stream, SpopCodec::default());
/// // ... after parsing HAPROXY-HELLO and negotiating:
/// socket.codec_mut().set_max_frame_size(16380);
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpopCodec {
    max_frame_size: u32,
}

impl Default for SpopCodec {
    fn default() -> Self {
        Self {
            max_frame_size: MAX_FRAME_SIZE_LIMIT,
        }
    }
}

impl SpopCodec {
    /// Creates a codec that rejects frames larger than `max_frame_size`.
    #[must_use]
    pub const fn new(max_frame_size: u32) -> Self {
        Self { max_frame_size }
    }

    /// The largest frame this codec will accept.
    #[must_use]
    pub const fn max_frame_size(&self) -> u32 {
        self.max_frame_size
    }

    /// Sets the largest frame this codec will accept.
    ///
    /// Call this with the value returned by
    /// [`crate::frames::HaproxyHello::negotiate_max_frame_size`] once the handshake is done.
    pub const fn set_max_frame_size(&mut self, max_frame_size: u32) {
        self.max_frame_size = max_frame_size;
    }
}

/// A frame the codec refused, with the status to answer it with.
///
/// [`SpopCodec::decode`](Decoder::decode) reports it as the inner error of an [`io::Error`] of
/// kind [`io::ErrorKind::InvalidData`]. Borrow it with `err.get_ref()` then `downcast_ref`, or own
/// it with `io::Error::downcast`. The codec leaves the frame in the buffer, so answer with
/// AGENT-DISCONNECT carrying [`DecodeError::status`], then close the connection.
/// I/O errors such as EOF with a partial frame carry no `DecodeError`.
///
/// ```
/// use bytes::BytesMut;
/// use spop::{DecodeError, SpopCodec, StatusCode};
/// use tokio_util::codec::Decoder;
///
/// // A NOTIFY with the FIN flag unset.
/// let mut src = BytesMut::from(&[0, 0, 0, 7, 3, 0, 0, 0, 0, 1, 1][..]);
/// let err = SpopCodec::default().decode(&mut src).expect_err("FIN is unset");
///
/// let refusal = err
///     .get_ref()
///     .and_then(|e| e.downcast_ref::<DecodeError>())
///     .expect("the codec refused the frame");
/// assert_eq!(refusal.status(), StatusCode::FragmentationNotSupported);
/// assert_eq!(err.to_string(), "Failed to parse frame: Alt at byte 4");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
// Capitalised and carrying the position: scripts parse this text, so it is kept as it was before
// the type existed.
#[error("Failed to parse frame: {kind:?} at byte {offset}")]
pub struct DecodeError {
    status: StatusCode,
    /// The nom kind of the failure, kept for the text. [`DecodeError::status`] tells causes apart.
    kind: ErrorKind,
    offset: usize,
}

impl DecodeError {
    /// The status to send in AGENT-DISCONNECT.
    ///
    /// The status follows from what is wrong with the frame:
    ///
    /// | Frame | Status | Related `HAProxy` 3.2.0 code or specification |
    /// | --- | --- | --- |
    /// | Length prefix above the codec's limit | [`StatusCode::BadFrameSize`] | `src/mux_spop.c:2132-2133` |
    /// | FIN flag unset | [`StatusCode::FragmentationNotSupported`] | `src/mux_spop.c:2148-2149`, `doc/SPOE.txt:718-721` |
    /// | ABORT flag set | [`StatusCode::FragmentationNotSupported`] | spop policy for the flag defined at `doc/SPOE.txt:723-724` |
    /// | Reserved flag bits set | [`StatusCode::Invalid`] | `doc/SPOE.txt:1113` |
    /// | Unknown frame type | [`StatusCode::Invalid`] | `doc/SPOE.txt:778` |
    /// | AGENT-HELLO, AGENT-DISCONNECT or ACK received | [`StatusCode::Invalid`] | `src/mux_spop.c:2083-2084` |
    /// | HAPROXY-HELLO without `supported-versions` | [`StatusCode::NoVersion`] | `src/tcpcheck.c:922-933` |
    /// | HAPROXY-HELLO without `max-frame-size` | [`StatusCode::NoFrameSize`] | `src/tcpcheck.c:922-933` |
    /// | HAPROXY-HELLO without `capabilities` | [`StatusCode::NoCapabilities`] | `src/tcpcheck.c:922-933` |
    /// | Any other malformed frame | [`StatusCode::Invalid`] | `src/mux_spop.c:1676`, `:1686`, `:1696`, `:1713`, `:2275` |
    ///
    /// The references describe analogous receive paths on the `HAProxy` side. Its SPOP health
    /// check looks for version, frame size and capabilities in AGENT-HELLO. spop applies that
    /// missing-item order to HAPROXY-HELLO and keeps its existing precedence for mixed failures.
    /// It uses `FragmentationNotSupported` for missing FIN regardless of frame type. The mux's
    /// handshake path treats an agent HELLO or DISCONNECT with missing FIN as `Invalid`.
    ///
    /// Reasons behind the less obvious rows:
    ///
    /// - **Length prefix.** The specification table (`doc/SPOE.txt:1112`) and `HAProxy` up to 3.0
    ///   (`src/flt_spoe.c:1164-1165`) answer [`StatusCode::TooBig`]; `HAProxy` from 3.1 answers
    ///   `BadFrameSize`. It keeps `TooBig` for a NOTIFY of its own that does not fit
    ///   (`src/mux_spop.c:3267`). The codec limit is not the negotiated value until
    ///   [`SpopCodec::set_max_frame_size`].
    /// - **ABORT.** The protocol uses this flag to cancel processing (`doc/SPOE.txt:723-724`).
    ///   The 3.2 and 3.4 mux receive paths leave it unused. spop rejects it because it does not
    ///   support fragmented payloads.
    /// - **Reserved flag bits.** `HAProxy` ignores them. The codec refuses them, and `Invalid` is
    ///   the status `HAProxy` gives a frame header that fails its other sanity checks
    ///   (`src/mux_spop.c:2155`, `:2161`).
    /// - **Unknown frame type.** `HAProxy` drops the frame silently (`src/mux_spop.c:2232-2237`),
    ///   as the specification allows. The codec refuses it instead.
    /// - **HAPROXY-HELLO item of the wrong type, or a version that does not parse.** The item is
    ///   present, so this is `Invalid`, as in `src/mux_spop.c:1686`, `:1696` and `:1713`.
    ///
    /// Negotiation is not decoding. A version the agent cannot speak
    /// ([`StatusCode::BadVersion`]) or a `max-frame-size` below the minimum
    /// ([`StatusCode::BadFrameSize`]) decodes fine; see
    /// [`HaproxyHello::negotiate_version`](crate::frames::HaproxyHello::negotiate_version) and
    /// [`HaproxyHello::negotiate_max_frame_size`](crate::frames::HaproxyHello::negotiate_max_frame_size).
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }
}

impl Decoder for SpopCodec {
    type Item = Box<dyn SpopFrame>;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let (remaining, parsed) = match parse_packet(src, self.max_frame_size) {
            Ok(packet) => packet,
            Err(nom::Err::Incomplete(_)) => return Ok(None),
            Err(nom::Err::Error(refusal) | nom::Err::Failure(refusal)) => {
                let offset = refusal.error.input.as_ptr().addr() - src.as_ptr().addr();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    DecodeError {
                        status: refusal.status,
                        kind: refusal.error.code,
                        offset,
                    },
                ));
            }
        };
        let consumed = src.len() - remaining.len();
        let frame = match parsed {
            ParsedFrame::Control(frame) => {
                src.advance(consumed);
                frame
            }
            ParsedFrame::Notify(frame) => {
                let mut body = src.split_to(consumed);
                body.advance(4);
                frame.with_buffer(body.freeze())
            }
        };
        Ok(Some(frame))
    }
}

impl Encoder<Box<dyn SpopFrame>> for SpopCodec {
    type Error = io::Error;

    fn encode(&mut self, frame: Box<dyn SpopFrame>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        ENCODE_SCRATCH.with_borrow_mut(|scratch| {
            scratch.clear();
            frame.serialize_into(scratch)?;

            // Frames must not exceed the negotiated size in either direction. `HAProxy` checks
            // its own outgoing frames the same way (`spop_conn->max_frame_size` in
            // `src/mux_spop.c`) and answers an oversized one with status
            // [`crate::StatusCode::TooBig`]. Failing here surfaces the problem in the agent that
            // built the frame, instead of as an opaque connection teardown by the peer.
            //
            // `scratch` holds the 4-byte length prefix as well, which is not counted against
            // the limit.
            let payload_len = scratch.len().saturating_sub(4);
            if payload_len > self.max_frame_size as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "frame of {payload_len} bytes exceeds the negotiated max-frame-size of {} ({})",
                        self.max_frame_size,
                        crate::StatusCode::TooBig
                    ),
                ));
            }

            dst.put_slice(scratch);
            Ok(())
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Builds a frame header declaring `declared_len` bytes of body, followed by that many bytes.
    fn frame_declaring(declared_len: u32) -> BytesMut {
        let mut buf = BytesMut::new();
        buf.put_slice(&declared_len.to_be_bytes());
        buf.put_slice(&vec![0u8; declared_len as usize]);
        buf
    }

    #[test]
    fn test_default_uses_the_backstop() {
        assert_eq!(SpopCodec::default().max_frame_size(), MAX_FRAME_SIZE_LIMIT);
    }

    #[test]
    fn test_new_and_setter() {
        let mut codec = SpopCodec::new(4096);
        assert_eq!(codec.max_frame_size(), 4096);

        codec.set_max_frame_size(16380);
        assert_eq!(codec.max_frame_size(), 16380);
    }

    /// A frame larger than the configured limit must be refused, not buffered.
    #[test]
    fn test_frame_over_the_configured_limit_is_rejected() {
        let mut codec = SpopCodec::new(256);
        let mut src = frame_declaring(1000);

        let err = codec
            .decode(&mut src)
            .expect_err("a 1000-byte frame must be refused by a 256-byte codec");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// Outgoing frames are held to the same limit, as `HAProxy` does for its own.
    #[test]
    fn test_oversized_outgoing_frame_is_rejected() {
        use crate::actions::VarScope;
        use crate::frames::Ack;

        // A 256-byte limit against an ACK whose single variable value is 4 KB.
        let mut codec = SpopCodec::new(256);
        let mut dst = BytesMut::new();
        let big = "x".repeat(4096);
        let ack = Ack::new(1, 1).set_var(VarScope::Session, "big", big.as_str());

        let err = codec
            .encode(Box::new(ack), &mut dst)
            .expect_err("an oversized outgoing frame must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("max-frame-size"),
            "error should name the limit: {err}"
        );

        // Nothing may be written to the destination when the frame is refused.
        assert!(dst.is_empty(), "a refused frame must not be partly written");
    }

    /// The same frame goes out fine when the limit allows it.
    #[test]
    fn test_outgoing_frame_within_the_limit_is_written() {
        use crate::actions::VarScope;
        use crate::frames::Ack;

        let mut codec = SpopCodec::new(16380);
        let mut dst = BytesMut::new();
        let ack = Ack::new(1, 1).set_var(VarScope::Session, "ip_score", 42u32);

        codec.encode(Box::new(ack), &mut dst).expect("encode");
        assert!(!dst.is_empty());

        // The declared length must match what was written, minus the 4-byte prefix.
        let declared = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]) as usize;
        assert_eq!(declared, dst.len() - 4);
    }

    /// The same frame is accepted for parsing once the limit allows it, proving the rejection
    /// above came from the limit and not from the frame being malformed in some other way.
    #[test]
    fn test_limit_is_what_rejects_it() {
        // Declared length is within a generous limit, so the length check passes and parsing
        // proceeds far enough to fail on the frame *type* instead.
        let mut codec = SpopCodec::new(MAX_FRAME_SIZE_LIMIT);
        let mut src = frame_declaring(1000);

        let err = codec.decode(&mut src).expect_err("frame type 0 is invalid");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Either way the buffer must not be left untouched-and-silently-pending: a malformed
        // frame is an error, never `Ok(None)`.
        assert!(!src.is_empty());
    }

    /// The error used to be `format!("{e:?}")` of the nom error, which prints the rest of the
    /// read buffer byte by byte: a 64 KiB invalid frame made an error message of ~300 KB.
    #[test]
    fn test_error_message_does_not_embed_the_input() {
        let mut codec = SpopCodec::default();
        let mut src = frame_declaring(64 * 1024);

        let err = codec.decode(&mut src).expect_err("frame type 0 is invalid");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let message = err.to_string();
        assert!(
            message.len() < 200,
            "error message is {} bytes: {message:.200}",
            message.len()
        );

        // The frame type is the byte right after the 4-byte length prefix.
        assert!(
            message.ends_with("at byte 4"),
            "unexpected message: {message}"
        );
    }
}
