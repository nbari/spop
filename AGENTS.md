# Contributing to spop

spop parses HAProxy SPOP frames in the request path, including for WAF agents.
Preserve protocol behavior and pay attention to per-request latency, allocations,
and memory held across connections. Follow [AI_POLICY.md](AI_POLICY.md). A human
reviews, understands, and owns each contribution. Use human authorship in commit
metadata and co-author trailers.

## Keep the request path efficient

- Use borrowed frame data and existing buffers where their lifetimes fit. The
  NOTIFY decoder stores names and valid text and binary values as ranges into
  shared bytes. Field access should stay allocation-free. Avoid adding per-field
  copies, owned collections, or reference-count operations to this path.
- Account for what stays alive. A retained `Message` can pin an entire socket
  read allocation. Copy individual values with `TypedDataRef::into_owned()` when
  they need to outlive the message. The thread-local encode scratch is shared by
  connections on the same thread and retains capacity between frames. Consider
  that retained memory alongside bytes allocated per frame.
- Reuse the parsed HELLO with `as_haproxy_hello()` and use `Ack::set_var_static`
  for static ACK names and values. Preserve buffer reuse in serialization. For
  changes to the encode path, measure the cost of building the frame and writing
  it into a reused destination.
- Keep runtime dependencies and features small. Dependencies used only by
  examples, benchmarks, and tests belong in `dev-dependencies`.

The progression from borrowed frame values to shared NOTIFY storage and lower
agent overhead is documented in [#13](https://github.com/nbari/spop/pull/13),
[#15](https://github.com/nbari/spop/pull/15), and
[#16](https://github.com/nbari/spop/pull/16).

## Preserve protocol and API behavior

- After HELLO negotiation, apply the negotiated frame limit with
  `SpopCodec::set_max_frame_size` for both directions. Bound reservations by
  validated lengths and check length arithmetic on 32-bit targets. Validate a
  complete frame before consuming or sharing its bytes. Leave partial input and
  rejected frames in place, including bytes read ahead for a subsequent frame.
- Preserve argument order, unnamed and repeated arguments, and first-match
  lookup through `Message::get`. Keep the existing lossy UTF-8 behavior for
  text and byte-for-byte behavior for binary values. Changes to borrowed text
  ranges must preserve the bounds, lifetime, and UTF-8 validation invariants.
- Keep codec errors bounded and report the error kind and byte offset without
  including frame contents. Request data may contain sensitive headers or bodies.
- Treat public types, trait methods, ownership, and error behavior as downstream
  contracts. Explain intentional compatibility changes and give a migration
  example in [CHANGELOG.md](CHANGELOG.md).

## Measure hot-path changes

Use benchmarks that exercise the path being changed. Keep fixtures representative
and reuse the synthetic frames in [tests/support](tests/support/mod.rs).

| Change | Benchmark |
| --- | --- |
| Slice parser | `cargo bench --locked --bench decode` |
| ACK serialization and buffer reuse | `cargo bench --locked --bench frames` |
| NOTIFY decoding with field access and frame drop | `cargo bench --locked --bench roundtrip -- codec_reused_buffer` |
| Static and owned ACK actions | `cargo bench --locked --bench roundtrip -- two_action_ack` |
| HELLO negotiation | `cargo bench --locked --bench roundtrip -- hello_negotiation` |

The `round_trip/notify_to_ack` case measures decode through ACK encoding with a
fresh input buffer per iteration. Use `codec_reused_buffer` for the cost of
reading and dropping decoded fields with a long-lived socket buffer.

Keep [decode.rs](benches/decode.rs) limited to `parse_frame` so
`just bench-ab <ref>` can compare a compatible baseline's `src/` with committed
`HEAD` using the current manifest and fixtures. Run it in a clean, disposable
worktree. Its source checkout can leave baseline-only files behind. Each
invocation runs a single baseline-then-candidate pair. For reported comparisons,
use separate checkouts with equivalent workloads and measurement boundaries.

For performance changes, report the baseline and candidate revisions, commands,
workload, CPU and target, Rust version, and relevant build flags. Use the same
environment and dependency graph when possible. Alternate repeated runs and
report medians. Name the benchmark binary as well as the case, since `decode`
and `roundtrip` share some case names. For memory changes, report allocation
calls, bytes requested, and retained capacity where relevant, along with how
you measured them. For NOTIFY changes, include a small frame and a mixed request
with binary headers.

## Verify and submit

- Run `just clippy` for formatting, Clippy, and Rust tests. For changes to
  ownership, frame parsing, or serialization, use
  `cargo test --locked --test decode_allocations` to rerun the focused tests.
  The budgets bound allocation calls in the covered cases. Explain any
  intentional increase with measurements.
- Run `just integration 3.2` and `just integration 3.4` for wire behavior or
  agent changes. Set `CONTAINER_ENGINE=docker` if using Docker. For length and
  integer changes, use the 32-bit Linux commands in
  [the `test32` job](.github/workflows/test.yml). Run
  `cargo doc --locked --no-deps --all-features` for public API or rustdoc changes.
- Target `develop` with signed commits and plain imperative commit subjects.
  Describe the impact on downstream callers, the checks you ran, and any
  relevant benchmark results. Record user-facing changes under `## Unreleased`
  in [CHANGELOG.md](CHANGELOG.md).
