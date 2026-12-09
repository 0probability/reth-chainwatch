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

## Dependency and scope statement

- No `Cargo.toml` or `Cargo.lock` changes.
- No dependency additions or upgrades.
- No Chainwatch repository changes.
- No unrelated Reth crate changes.
- D7 is intentionally uncommitted pending owner review.
