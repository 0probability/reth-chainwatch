# Chainwatch Reth Patch Manifest

## Pinned base

- Upstream repository: `https://github.com/paradigmxyz/reth`
- Upstream base SHA: `b9abbcc1b982755baa9021e6874e2e58936ca65f`
- Working branch: `chainwatch/p2p-security`

## D9: full transaction discard before decoding

- Commit: `3697063eb8a499e7ee702f13b171d98e669cdadd`
- Subject: `fix(eth): discard full transactions before decoding`
- Files:
  - `crates/net/eth-wire/src/eth_snap.rs`
  - `crates/net/eth-wire/src/ethstream.rs`
  - `crates/net/network/src/config.rs`
  - `crates/net/network/src/manager.rs`
  - `crates/net/network/src/session/active.rs`
  - `crates/net/network/src/session/mod.rs`
  - `crates/net/network/src/session/tests.rs`

D9 remains unchanged by the D7 patch. Full `Transactions` payloads are discarded before
transaction-object decoding, ETH/SNAP filtering stays separate, and SNAP `GetStorageRanges` ID
`0x02` remains unaffected.

## D7: strict outbound dial authorization (uncommitted)

Purpose: install one manager-owned `DialAuthorizer`; require a private one-shot `DialPermit` for
every outbound producer; consume and revalidate at the final TCP boundary; revoke generations
through an independent control path; bound manager commands and concurrent dials.

Files:

- `crates/net/network-api/src/lib.rs`
  - Defines opaque `DialContext` claims shared with post-handshake session reporting.
  - Documents legacy raw connect APIs as rejected.
- `crates/net/network-api/src/events.rs`
  - Adds `SessionInfo::dial_context` for post-handshake revalidation by the adapter.
- `crates/net/network-types/src/peers/config.rs`
  - Caps concurrent outbound dials at 16.
- `crates/net/network/src/dial_authorizer.rs`
  - New `DialAuthorizer` trait, `DialPermit`, private mint/consume semantics, errors, and the
    compatibility permissive authorizer.
  - Permits carry an opaque Reth-minted `DialTicket`; the authorizer records it and the final gate
    asks the authorizer about its own record (no copied-claim trust).
  - The permit owns the authorizer it was issued by and releases its ticket on drop when unused.
- `crates/net/network/src/dial_revocation.rs`
  - New monotonic revocation high-water mark with a level-triggered waker.
- `crates/net/network/src/shutdown_signal.rs`
  - New non-lossy shutdown signal (atomic request + retained completion).
- `crates/net/network/src/config.rs`
  - Installs the single authorizer at construction and exposes the builder hook.
  - `chainwatch_p2p_security` now requires an authorizer and the secure profile rejects the
    permissive one.
- `crates/net/network/src/manager.rs`
  - Wires the authorizer, bounded normal queue, priority control queue, final revocation handling,
    and rejection of raw connects.
- `crates/net/network/src/network.rs`
  - Bounded `NetworkHandle` command queue; authorized connect APIs; queue-full observability.
  - Shutdown and revocation are atomic signals, not queued messages, so they cannot be lost when a
    queue is saturated.
- `crates/net/network/src/peers.rs`
  - Issues permits for refill and requested peers; requires a permit for `PeerAction::Connect`;
    revokes queued generations and releases peer slots.
- `crates/net/network/src/session/mod.rs`
  - Requires permits for outbound sessions; final synchronous consume immediately before TCP
    connect; post-handshake revalidation; generation cancellation; hard 16-dial cap.
- `crates/net/network/src/session/handle.rs`
  - Carries pending-session generation and established-session dial context.
- `crates/net/network/src/session/counter.rs`
  - Exposes pending outbound count for the hard cap.
- `crates/net/network/src/state.rs`
  - Requires permits on `StateAction::Connect`; removes revoked state actions and releases peers.
- `crates/net/network/src/swarm.rs`
  - Passes permits to the session manager; reports established dial context.
- `crates/net/network/src/error.rs`
  - Handles dial-authorization failures as non-fatal, low-backoff session errors.
- `crates/net/network/src/lib.rs`
  - Exports the authorization interface.
- `crates/net/network/src/test_utils/dial_authorizer.rs`
  - Deterministic test authorizer.
- `crates/net/network/src/test_utils/mod.rs`
  - Exports the test authorizer.
- `crates/net/network/src/transactions/mod.rs`
  - Initializes the new session-info field in tests.
- `crates/net/network/tests/it/connect.rs`
  - Uses the authorized connect API.

## D7.2: budgeted inbound frames (uncommitted)

Purpose: no production path can retain inbound backing memory without retaining its
reservation on the shared 128 MiB inbound budget.

Breaking API change (no semver compatibility claimed):

- `ConnectionHandler::Connection` is now `Stream<Item = BudgetedFrame>` instead of
  `Stream<Item = BytesMut>` (`reth-ecies::ingress::BudgetedBuffer`, re-exported as
  `reth_eth_wire::frame::BudgetedFrame`). This affects external implementers of
  `ConnectionHandler` in `reth-network`.
- A `BudgetedFrame` owns its allocation's `AllocationLease`. Implementers must keep the frame
  value alive while reading its bytes (`frame.bytes()`, `&frame[..]`, `AsRef<[u8]>`,
  `std::io::Read`) and may mutate it in place (`frame.set_byte(index, value)`).
- It is deliberately not `Clone` and exposes no owned `BytesMut`/`Bytes` conversion: cloning a
  `BytesMut` copies into a new allocation, which would need its own reservation. Returning
  unbudgeted raw buffers is no longer supported because the reservation would be released while
  the bytes are still retained.
- To adapt an existing implementation, change the stream item type, keep the frame alive through
  decode (decoded protocol messages own their data), and wrap locally encoded outbound bytes with
  an uncharged lease only where no inbound budget applies.
- The in-workspace example `examples/custom-rlpx-subprotocol` is migrated.


## Dependency and scope statement

- No `Cargo.toml` or `Cargo.lock` changes.
- No dependency additions or upgrades.
- No Chainwatch repository changes.
- No unrelated Reth crate changes.
- D7 was committed as `e5912732877b16b579658b99c0b57a05c0b6d5b9` (`fix(network): enforce
  Chainwatch dial authorization`) on top of D9 `3697063eb8a499e7ee702f13b171d98e669cdadd`,
  itself on the pinned base `b9abbcc1b982755baa9021e6874e2e58936ca65f`.

## D7.1: ingress and privacy hardening (uncommitted)

Purpose: enforce the approved resource and privacy limits at the correct points in the inbound
path, for the Chainwatch secure profile.

New security limits (pinned by `chainwatch_p2p_security`):

- ETH maximum message payload: 4 MiB (`CHAINWATCH_ETH_MAX_MESSAGE_SIZE`).
- Global inbound byte budget across all peer connections: 128 MiB
  (`CHAINWATCH_INGRESS_BUDGET_BYTES`).
- Maximum concurrent ETH decoders: 4 (`CHAINWATCH_ETH_DECODE_LIMIT`).

Where each is enforced:

- ETH frame size: `P2PStream::poll_next` computes the declared uncompressed length from the snappy
  preamble and checks it against the primary ETH protocol's `ProtocolIngressLimits` before
  allocating or decompressing. The ETH limit is installed in
  `RlpxProtocolMultiplexer::into_eth_satellite_stream` from `eth_max_message_size`. SNAP keeps its
  own limits.
- Global budget: `P2PStream` reserves the declared frame length on a `SharedInboundBudget` before
  `BytesMut::zeroed`, parking (not dropping) the already-read frame when exhausted. The
  reservation is owned by the `BudgetedFrame` itself and travels with it into the inbound queue,
  so it is released only when the last owner of the frame (or a view of it) is dropped. One
  `SharedInboundBudget` is created in `NetworkConfig` and cloned into every session.
- Decoder concurrency: `EthStream::poll_next` acquires a permit from a `DecodeLimiter` for the
  synchronous decode only, parking when all four are busy. One `DecodeLimiter` is created in
  `NetworkConfig` and shared by every session.

Files:

- `crates/net/eth-wire/src/ingress.rs` (new): `SharedInboundBudget`, `SharedInboundGuard`,
  `DecodeLimiter`, `DecodePermit`.
- `crates/net/eth-wire/src/lib.rs`: exports the ingress types.
- `crates/net/eth-wire/src/p2pstream.rs`: shared-budget reservation before decompression.
- `crates/net/eth-wire/src/multiplex.rs`: ETH frame limit and guard handoff into the inbound
  queue.
- `crates/net/eth-wire/src/ethstream.rs`: decode limiter around the ETH decode.
- `crates/net/network/src/ingress_limits.rs` (new): limit constants.
- `crates/net/network/src/privacy.rs` (new): `RedactedEndpoint` and an endpoint-leak detector.
- `crates/net/network/src/config.rs`: limit fields; `chainwatch_p2p_security` pins them.
- `crates/net/network/src/manager.rs`: defensive secure-limit rejection; session wiring.
- `crates/net/network/src/session/mod.rs`: installs the budget and limiter per session.
- `crates/net/network/src/error.rs`: `InsecureResourceLimits`; address redaction in messages.
- `crates/net/network/src/lib.rs`: module declarations.
- `crates/net/network/src/{manager,peers,swarm}.rs` and `session/{mod,tests,active}.rs`: endpoint
  log redaction and updated call sites.

Tests performed (offline):

- `cargo test -p reth-eth-wire --offline`: 111 + 3 + 1 + 6 + 2 passed (includes D9 discard, NPH,
  SNAP `0x02`, shared-budget retention, decode-limiter parking).
- `cargo test -p reth-network --lib --offline`: 367 passed.
- `cargo test -p reth-network --test it --offline`: 77 passed, 1 ignored.
- `cargo test -p reth-network-types --offline`: 1 passed.
- `cargo clippy -p reth-eth-wire -p reth-network -p reth-network-api -p reth-network-types
  --offline --all-targets -- -D warnings`: clean.
- `git diff --check`: clean.

Remaining limitations:

- The global budget covers decompressed frames retained in the ETH/satellite inbound queues and
  the decode buffer. It does not cover the raw ECIES read buffer (`Framed` grows it to hold one
  frame), per-connection outgoing buffers, or protocol objects that are not frames. A single
  raw frame is bounded by the 24-bit ECIES header length field.
- The ETH frame limit is applied to the primary ETH protocol; SNAP has its own negotiated limits.
- The decoder limiter counts decodes, not separate sessions; a session parked on the limiter
  yields to the runtime, so revocation and shutdown paths are not blocked.
- Endpoint redaction covers `reth-network` production logs and `NetworkError` display. Errors
  wrapping `io::Error` keep the OS message, but std does not embed socket addresses in them.
