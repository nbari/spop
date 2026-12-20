Changelog
=========

## [0.15.0] - 2026-12-20

### Added

- `Message::get_bytes(name)` and `Message::get_bytes_at(index)` return the bytes `HAProxy` sent
  for a STRING or BINARY argument, where `Message::get` replaces invalid UTF-8 with U+FFFD.
  Contributed by @spnngl in [#17](https://github.com/nbari/spop/pull/17).
- `DecodeError` carries the status to answer a refused frame with in AGENT-DISCONNECT.
  Refusals keep the `InvalidData` kind and their `Display` text. Their `Debug` output now
  includes the structured error.
  `DecodeError::status` documents the mapping. Contributed by @spnngl in
  [#18](https://github.com/nbari/spop/pull/18).

### Changed

- Named message lookups resolve the value only after finding the first matching argument.

## 0.14.0 - 2026-11-20

### Changed

- Decode NOTIFY names and binary or valid UTF-8 values from shared storage, contributed by @phihos
  in [#15](https://github.com/nbari/spop/pull/15). A message can keep the entire socket
  read allocation alive. Copy individual values with `TypedDataRef::into_owned()` for long-term
  storage. Invalid UTF-8 still receives replacement characters.
- Validate framing before consuming the input. HELLO and DISCONNECT parse from borrowed bytes.
  Rejecting a frame preserves subsequent buffered data in place and preserves parser error
  positions. Length checks also work when the body plus prefix exceeds the 32-bit address range.
- Size a single-message list for one entry. On x86-64 this saves 240 requested bytes for a
  typical NOTIFY. Multi-message lists still grow as needed.

### Added

- `SpopFrame::as_haproxy_hello()` borrows the parsed HELLO for negotiation.
  `Ack::set_var_static` accepts a static name and `TypedDataRef<'static>` for replies.
- `Message::new` constructs a message for handler tests. `Message::args()` returns an
  ordered iterator. Both owned and borrowed typed values support conversion through `From`.

### Breaking

- Migrate `message.name` and `message.args` to `message.name()` and `message.args()`.
  `message.get(name)` returns `Option<TypedDataRef<'_>>`. Match `TypedDataRef::String(s)`
  for a borrowed `&str`.
- Exhaustive matches on `Action` must also handle `SetVarStatic`.

### Measurements

A 15-argument mixed NOTIFY carried two or ten binary request headers. Timings are medians of
seven alternating optimized runs of 150,000 iterations on one pinned x86-64 core with Rust
1.100.0 and one dependency graph. NOTIFY timings include reading every argument and dropping
the frame. Instruction counts cover the decoder alone over 100 frames in Callgrind.

| Per frame or operation | 0.13.1 | Merged #15 | 0.14.0 |
| --- | ---: | ---: | ---: |
| NOTIFY elapsed ns, two / ten headers | 861 / 868 | 617 / 614 | 588 / 600 |
| Decoder instructions, two / ten headers | 10,330 / 10,348 | 7,012 / 7,056 | 6,829 / 6,873 |
| NOTIFY allocation calls, warmed buffer | 27 | 3 | 3 |
| NOTIFY bytes requested, two / ten headers, warmed buffer | 1,335 / 1,481 | 1,208 / 1,208 | 968 / 968 |
| Two-action ACK build and encode, ns / allocation calls | 91 / 5 | 91 / 5 | 80 / 2 |
| Parsed HELLO negotiation, regular / health check, ns | 516 / 488 | 511 / 488 | 16 / 16 |
| Parsed HELLO negotiation allocations, regular / health check | 15 / 12 | 15 / 12 | 0 / 0 |

The 0.14.0 ACK column uses `Ack::set_var_static` for both actions, and the HELLO
column uses `SpopFrame::as_haproxy_hello()`. The earlier columns use `Ack::set_var`
and rebuild the HELLO from `frame.payload()`.

Run `cargo bench --bench roundtrip` for the mixed codec, ACK and HELLO benchmarks.
`cargo test --test decode_allocations` also checks a fresh receive buffer, which can cost one
additional allocation to establish shared ownership.

## 0.13.1 - 2026-10-02

### Added
- `examples/agent_args.rs`, an agent that reads its message arguments back: unnamed arguments by
  position, a repeated name through `Message::get` and a name that is not valid UTF-8. A new
  `args` SPOE engine in `haproxy.cfg` and `spoe-test.conf` drives it, and `scripts/integration.sh`
  checks its summary of every decoded argument against what HAProxy was configured to send. The
  script also sends it a malformed frame and checks the decode error stays short

### Changed
- `agent_tcp` and `agent_socket` log frame errors with `{e}` instead of `{e:?}`, so they print
  the short message (`Failed to parse frame: Alt at byte 4`) rather than wrapping it in
  `Custom { kind: InvalidData, error: ... }`

### Internal
- `scripts/integration.sh` compares response header values exactly; only header names are
  matched case-insensitively. Values that differed only in case used to pass
- `scripts/integration.sh` deletes its temporary log directory after a passing run and keeps it,
  printing its path, after a failure

## 0.13.0 - 2026-10-02

### Fixed
- Accept NOTIFY messages with unnamed arguments. Argument names are optional in `spoe-message`
  (`args [name=]<sample> ...`; SPOE.txt's own example is `args frontend=fe_id src dst`), and
  `HAProxy` sends every unnamed argument with an empty name. Two or more of them used to be
  rejected as duplicate keys, so the frame failed to decode and the agent lost its connection.
  Reproduced against HAProxy 3.2.25 and 3.4.6
- Accept argument names that are not valid UTF-8. `HAProxy` copies them from the configuration
  without any character check, and a strict conversion failed the whole frame. Names are now
  decoded lossily, the same way STRING values already were. The decoder is shared, so message
  names and KV-LIST keys are decoded lossily too
- Codec errors no longer embed the read buffer. The message was `{e:?}` of the nom error, which
  prints the rest of the buffered input byte by byte, so an invalid frame of up to
  `max_frame_size` (1 MiB before the handshake) produced an error string several times that
  size. It now reports the error kind and byte offset, e.g. `Failed to parse frame: Alt at byte 4`

### Changed
- **Breaking:** `Message.args` is now `Vec<(String, TypedData)>` instead of
  `HashMap<String, TypedData>`, in declaration order, which is the only way to tell unnamed
  arguments apart. To migrate, replace `message.args.get("name")` and `message.args["name"]` with
  `message.get("name")`, which returns an `Option`; `for (name, value) in &message.args`, `len()`
  and `is_empty()` keep compiling. KV-LIST payloads (HELLO, DISCONNECT) are unchanged
- Repeated argument names are kept, in order, where 0.12.0 rejected the whole frame and dropped
  the connection. `Message::get` returns the first
- Decoding a NOTIFY no longer builds a hash map per message: no hashing of argument names, and
  the arguments are stored in a `Vec` sized exactly instead of an over-allocated hash table. The
  number of allocations per frame is unchanged; each allocates less. Measured against 0.12.0 on a
  NOTIFY carrying `log-request` with three string arguments, and the ACK answering it:

  | | 0.12.0 | 0.13.0 |
  |---|---|---|
  | full loop through `SpopCodec` | ~439 ns | ~363 ns |
  | `parse_frame` | ~301 ns | ~230 ns |
  | decode through `SpopCodec` | ~315 ns | ~246 ns |
  | bytes allocated per `parse_frame`, 1 / 3 arguments | 602 / 631 | 318 / 459 |

  The encode path is unchanged. As before, treat the timings as indicative: they come from one
  run on one machine

### Added
- `Message::get`, which returns the first argument with a given name
- `scripts/integration.sh` and `just integration [VERSION]`: both example agents behind the
  official HAProxy image, checking that a response carries the variable each agent set. CI runs
  it against HAProxy 3.2 and 3.4

### Internal
- Fix the tests for clippy's new `assert_is_empty` lint (Rust 1.99), which failed the build
- The README example uses `mode spop` and `option spop-check`, matching `haproxy.cfg`, and now
  declares the messages in its `[test-socket]` scope, without which `haproxy -c` rejected it
- `MAX_FRAME_SIZE_LIMIT` documents how much larger a decoded frame can be than its wire form,
  another reason to call `SpopCodec::set_max_frame_size` after the handshake

## 0.12.0 - 2026-08-21

### Fixed
- Fix a permanent decode stall: the frame type and flags were read with `nom::number::streaming`
  parsers even though the frame body is already fully buffered, so a frame declaring a length of
  0-4 returned `Incomplete`, which the codec mapped to `Ok(None)` without consuming the bytes.
  The connection then re-parsed the same input forever while its buffer only grew
- Bound the varint continuation bytes: `decode_varint` had no cap, so an overlong varint
  overflowed the shift and the accumulator - a panic in debug builds, a silently wrong value in
  release. Reachable from the first varint of every frame
- Reject a frame length above `MAX_FRAME_SIZE_LIMIT` (1 MiB). The length prefix is four bytes and
  untrusted, and was only compared against what was currently buffered. A peer claiming ~4 GiB
  produces a frame that never completes, so the codec never advances the read buffer and it
  accumulates everything the peer sends, without bound and never reclaimed. The peer must transmit
  those bytes to occupy them, so this is memory exhaustion rather than amplification. The ceiling
  is derived from what the protocol allows: `max-frame-size`
  must fall in `[256, tune.bufsize - 4]` and `tune.bufsize` defaults to 16384, so the negotiated
  size is normally 16380 — 1 MiB leaves about 64x headroom
- Encode every `TypedData` variant in a KV-LIST. Only `String` and `UInt32` were handled, so the
  other eight - including the `Bool` that HAPROXY-HELLO carries as `healthcheck` - were written as
  a key with no value. Both the encoder and the length calculation now delegate to
  `TypedData::to_bytes` / `TypedData::serialized_len`

### Added
- The codec now also rejects **outgoing** frames above the negotiated size, returning an error
  naming `StatusCode::TooBig`. `HAProxy` checks its own outbound frames the same way
  (`spop_conn->max_frame_size` in `src/mux_spop.c`), and failing locally surfaces the problem in
  the agent that built the frame instead of as an opaque teardown by the peer
- `StatusCode` for the SPOP error codes, with `HAProxy`'s own reason strings. Unassigned values
  round-trip through `StatusCode::Other`, since the spec lets agents define their own
- `SUPPORTED_VERSION`, `MIN_FRAME_SIZE`, and `MAX_FRAME_SIZE_LIMIT` constants
- `HaproxyHello::negotiate_version` and `HaproxyHello::negotiate_max_frame_size`.
  `supported_versions` was parsed but never used, and the examples hardcoded a version;
  `HAProxy` now announces only SPOP 2.0
- `SpopFrame::serialize_into`, which appends to an existing buffer instead of allocating
- `FrameCapabilities::as_str`, and `Copy` for `FrameFlags`, `Metadata`, `VarScope`, and
  `FrameCapabilities`
- `varint::encode_varint_into` and `varint::varint_len` are now public, replacing the removed
  `encode_varint`
- `parser::parse_frame_with_limit`, which enforces an explicit ceiling. `parse_frame` remains and
  applies `MAX_FRAME_SIZE_LIMIT`, so callers using it directly are unaffected
- `SpopCodec::new`, `SpopCodec::set_max_frame_size`, `SpopCodec::max_frame_size`, and a `Default`
  impl
- Benchmarks under `benches/`. `decode.rs` touches only `parse_frame`, whose signature survived
  the 0.11/0.12 API changes, so `just bench-ab [REF]` can swap `src/` for any revision and still
  build — `roundtrip.rs` and `frames.rs` use current-only API and are not comparable that way

### Changed
- `anyhow`, `futures`, `rand` and `tokio` moved from `[dependencies]` to `[dev-dependencies]`.
  None of them was referenced anywhere in `src/` — they are used only by the examples, the
  benchmarks and the doctests. The public API never exposed them, so this is not an API break: a
  downstream crate now compiles 17 crates instead of 42, and no longer has `tokio`'s `full`
  feature set unioned into its build. `tokio` arrives via `tokio-util` with `default,sync`
  rather than `fs`, `process`, `signal`, `net`, `rt-multi-thread` and the rest.

  It can still break a *build* in one narrow case: code that used `tokio` features it never
  declared itself, and compiled only because this crate's `features = ["full"]` enabled them
  through feature unification. The fix is to declare the features that code actually uses.
  Declaring `tokio`, `tokio-util` and `futures` was always required either way — a Cargo
  dependency of this crate was never importable from a downstream one
- `SpopCodec` no longer allocates a `Vec` and copies it for every outbound frame; it stages into
  a reused buffer and hands it over in one write
- Faster on the decode side. The structural changes are described in the next entry; the
  measured effect on a NOTIFY carrying `log-request` with three string arguments, and the ACK
  answering it:

  | | 0.11.0 | 0.12.0 |
  |---|---|---|
  | full loop through `SpopCodec` | ~516 ns | ~410 ns |
  | `parse_frame` | ~399 ns | ~294 ns |
  | decode through `SpopCodec` | ~414 ns | ~319 ns |
  | encode an ACK through `SpopCodec` | ~87.5 ns | ~85.9 ns |

  Treat those as indicative, not precise. Repeated `just bench-ab 0.11.0` runs on one developer
  laptop put the `parse_frame` improvement anywhere between 5% and 25%, because the baseline run
  and the comparison run are separate processes and each picks up whatever CPU and cache state
  the machine happens to be in. The median across runs sits near 20%. Measure on your own
  hardware before relying on a number.

  What does not depend on measurement: the encode path performs one fewer allocation and one
  fewer free per outbound frame, and decoding a KV-LIST or a message argument list no longer
  builds a `Vec` that is immediately discarded. Those are structural, and the encode figure above
  reflects that the change there buys an allocation rather than wall clock.
- Parse KV-LISTs and message arguments straight into their map instead of building a throwaway
  `Vec` first, pre-size the maps where the count is known, and hash each key once instead of twice
- `FrameCapabilities::from_str` no longer allocates via `to_lowercase`

### Breaking
- `SpopCodec` now carries the largest frame it will accept, so it is a struct rather than a unit
  struct. Construct it with `SpopCodec::default()` (starting at `MAX_FRAME_SIZE_LIMIT`) or
  `SpopCodec::new(max_frame_size)`:

  ```diff
  - Framed::new(stream, SpopCodec)
  + Framed::new(stream, SpopCodec::default())
  ```

  Then hold the peer to what the handshake agreed, in the HAPROXY-HELLO branch where you already
  compute the value for AGENT-HELLO:

  ```rust
  socket.codec_mut().set_max_frame_size(max_frame_size);
  ```

  Nothing else changes: the frame loop, `payload()`, `metadata()`, `TypedData`, and the `Ack`
  builders are all untouched
- Removed `Metadata::serialize` and `varint::encode_varint`. Both allocated a `Vec` per call and
  had no callers anywhere, including inside this crate. Use `Metadata::write_to` or
  `varint::encode_varint_into` with a buffer you already own

### Notes
- Restricted the `GITHUB_TOKEN` in both workflows, closing all five open CodeQL
  `actions/missing-workflow-permissions` alerts. `test.yml` gets one workflow-level
  `contents: read`, since every job there only checks out and builds. `deploy.yml` was not
  flagged — it already set `contents: write` at the root — but that granted write to every job
  including the crates.io publish, so it now reads by default and only the two jobs that create
  release assets opt into write
- Fixed the release workflow's changelog extraction. `awk "/## $VERSION/,/^## /"` never worked:
  the range's start line also matches its end pattern, so the range closed immediately and every
  GitHub release fell back to the literal text "Release version X" instead of the changelog
- `spoa_agent/.containerenv`, an artifact podman leaves in the mounted directory, was tracked and
  shipped inside the published `.crate`. Untracked, and `spoa_agent/` is now git-ignored
- CI now runs `cargo doc --no-deps --all-features`. It previously ran fmt, clippy, check and test
  but never rustdoc, so a broken intra-doc link — an error under `warnings = "deny"` — would have
  published a crate that lands on docs.rs with no documentation
- Reviewed against `HAProxy` master a second time. All 15 status codes, both TYPED-DATA nibble
  masks (`SPOP_DATA_T_MASK 0x0F` / `SPOP_DATA_FL_MASK 0xF0`), the boolean `0x10` true flag, all
  six frame type IDs, and the supported-version table match byte for byte. The frame-size
  architecture now mirrors `HAProxy`'s: a pre-negotiation default, narrowed once the handshake
  completes, enforced on both directions
- `decode_varint` bounds the shift but does not reject non-minimal encodings, so a malformed
  varint can decode to a wrong value rather than an error. `HAProxy`'s decoder behaves the same
  way, and it cannot reach past the function: string and binary lengths are bounds-checked
  against the remaining input, so an inflated length errors instead of over-reading
- The examples treat a connection reset, abort, unexpected EOF, or broken pipe as a normal end of
  life rather than logging it as a frame error. `HAProxy` closes abruptly after an
  `option spop-check` health check, so the old code logged a scary-looking error on every one
- Migration is two lines per connection handler, both shown above. `^0.11` consumers must opt in
  by bumping the version, since this is a breaking release
- The codec now enforces the negotiated `max-frame-size` rather than only the 1 MiB backstop.
  Worst-case memory held by one stalled connection drops from 1 MiB to the negotiated size,
  normally 16380 bytes
- Verified against `HAProxy` master (3.4.0 stable, `doc/SPOE.txt` spec version 1.2): the wire
  protocol is unchanged and this crate is conformant
- `haproxy.cfg` now uses `mode spop` with `option spop-check`, which is what current `HAProxy`
  documents and which exercises the health-check path the examples already implemented
- `FramePayload::KVList` is a `HashMap`, so KV pairs are emitted in a nondeterministic order.
  This is protocol-legal but prevents byte-exact round-trip assertions on KV frames
- `just run` now passes `--security-opt label=disable`. With SELinux enforcing, `agent_socket`
  creates `spoa.sock` after the mount is labelled, so the container was denied access to it;
  `:z` does not help because it only relabels pre-existing content. Previously invisible because
  the server health checks were commented out

## 0.11.0 - 2026-03-09

### Changed
- Reduce allocations during frame handling by borrowing metadata, message lists, and action lists instead of cloning them, thanks @famfo
- Update frame serialization to operate on borrowed slices for `NOTIFY` and `ACK` payloads
- Use binary notation for varint bit masks for readability

### Breaking
- Change the public `SpopFrame` trait to return `Cow<'_, Metadata>` and `FramePayload<'_>`
- Change `FramePayload::ListOfMessages` and `FramePayload::ListOfActions` to hold borrowed slices instead of owned `Vec`s

## 0.10.8 - 2026-02-22

### Fixed
- Fix 32-bit build failure: use `usize` instead of `u64` for `nom::take()` lengths (#12)

## 0.10.6 - 2025-12-08

### Fixed
- Fixed all clippy warnings (146+ issues) with strict lints enabled
- Fixed rustdoc broken intra-doc links
- Replaced `unwrap()` with proper error handling in production code

## 0.10.2
- NOTIFY: Handle empty or multiple messages in a list, thanks @chantra

## 0.10.1
- parser: Handle incomplete frames, thanks @chantra

## 0.10.0
- types: Add a macro_rules to generate From/TryFrom implementations for TypedData, thanks @chantra

## 0.9.2
- Fixed disconnect: look up for "status-code", not "max-frame-size", thanks @chantra

## 0.9.1
- Added tcp example

## 0.9.0
- SpopCodec for encoding/decoding to use with tokio_util::codec
- Removed SpopFrameExt

## 0.8.4
- Implement typed data serialization for all types & test_parse_haproxy_hello, thanks @vipera

## 0.8.0
- Using Semver to parse the "supported-versions" field (major.minor)

## 0.7.0
- structs for frames
- SpopFrame trait for frame handling
- SpopFrameExt for serializing the frames

## 0.6.0
- Implemented HAPROXY/AGENT - DISCONNECT

## 0.5.0
- ACK (ACTION-UNSET-VAR) working
- example covering on-client-session and on-frontend-http-request

## 0.4.0
- ACK (ACTION-SET-VAR) working
- Frame handling improved

## 0.1.0
- First release
