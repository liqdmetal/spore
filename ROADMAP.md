# Spore roadmap — what's shipped, what's left

*Authoritative per-carrier status lives in
[`README.md`](README.md#chain--carrier-status) and
[`docs/CARRIER_MATRIX.md`](docs/CARRIER_MATRIX.md). This roadmap tracks done vs.
remaining; it does not re-state live status.*

## Cross-network messaging

- [x] **Base ↔ DERO pilot.** One operator sent a Base message, verified
  decryption on DERO and routed a reply back to Base. The recipient approved
  a burn in Phantom. The reply slot went from 164 bytes to zero.
- [ ] **Next test.** Two people on separate devices exchange pinned invites,
  send both ways and verify receipt after going offline. Check expiry, wrong
  pins and duplicate protection after restart.
- [ ] **Automatic burn prompt.** Verify that a fresh delivery triggers
  exactly one wallet prompt without clicking Burn. Wallet approval is required.

See the [network roadmap](docs/NETWORK_EXPANSION.md#any-network-to-any-network)
for the pilot setup, operator requirements and privacy limits.

## Shipped

### Transport + privacy core
- **m³ chain seam** (`internal/chain`): `Chain` + `Watch` + `Burner`. Core has
  zero chain-specific dependency (proven by mock chain + 7 real backends).
- **DERO** — whisper (no-relay unicast), long bodies, rooms, browser UI.
  Live, mainnet-verified.
- **EVM / Solana** — mailbox delivery + auto-burn after receipt. Solana redeemed
  on mainnet on 2026-12-29 (program `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf`;
  delivery → decryption → burn receipt in `docs/LIVE_CHAIN_WALKTHROUGH.md`).
  EVM live on Base with the deployment receipt published in docs/LIVE_NODES.md §3.
- **E2 secure layer** (`internal/secure`, `0xE0` envelope) for public chains.
- **X3DH + Double Ratchet** (`internal/ratchet`, `internal/ratchetwire`, `0xE2`):
  forward-private, post-compromise healing, AAD-bound to the session, ratchet
  rollback on failed decrypt. Interop vectors in `docs/`.
- **Multi-device sync** (`e2-device`): encrypted state export/import, durable
  device ledger, collision detection, and fail-closed sends on flagged sessions.

### Compostability
- Off-chain TTL body store (`internal/store`), crash-safe write ordering.
- EVM `burn(to,seq)` + Solana `burn(idx)` after delivery; `chain.Watch`
  auto-burn.
- Durable encrypted local ratchet state with append-only anti-rollback log.
- `maildb` purge + `spore panic` verifiable local wipe.
- **Continuity vault v1:** encrypted recipient-wrapped payload, signed check-in
  chain, deterministic missed-deadline evaluation, and explicit local release.
  See [`docs/CONTINUITY.md`](docs/CONTINUITY.md). No automatic fund movement.
- **Continuity observer v1:** independent Ed25519 observer keys and signed
  release-ready notices bound to an exact vault state. Observers see no plaintext,
  recipient keys, or wallet authority.
- **Continuity quorum v1:** thresholded N-of-M independent attestations bound to
  the exact check-in epoch; quorum-gated recipient release remains explicit and
  non-custodial.
- **Continuity watch v1:** signed local watch checkpoints, one metadata-only
  release-ready event per exact epoch, and durable at-least-once notification
  retry through the existing outbox. No automatic release or wallet action.

### Serverless body transport (spore-peer)
- **`sporepeer://` store backend** (`internal/peerstore`): E2 bodies ride the
  P2P peer transport instead of the always-on HTTP mailbox. Bidirectional —
  a sender's node holds and serves,  recipient fetches by CID — with `sha256 == cid` verified on both sides of
  the socket. Wire frames are specified in
  [`docs/WIRE_SPEC.md`](docs/WIRE_SPEC.md) §5; setup in
  [`docs/PEER_SETUP.md`](docs/PEER_SETUP.md).
- **`spore serve` daemon** (`cmd/spore/serve`): long-lived hold with graceful
  drain, loopback-by-default binding, and `-reap-every` background composting
  on top of read-time `410 gone` enforcement. Drop-in with the Rust
  `spore-peer serve --dir` in both directions.
- **Cross-binary interop, both directions, gated:** a real Rust
  `spore-peer fetch` from a Go-served hold, and a Go client against a real
  Rust server — including the verbatim `404 not found` / `410 gone` error
  strings crossing the binary boundary — run in CI and locally via
  `scripts/gates.sh`.
- **Shared conformance vectors:** `docs/interop-vectors.json` is consumed by
  both implementations (Rust-side `spec_*` tests skip loudly only when the
  spore checkout is absent).
- **Hold-layout contract (§7):** `<cid>.body` / `.exp` / `.expms` with
  crash-safe write ordering and sub-second (millisecond) TTL precision that
  old and new binaries read compatibly.
- **Security review with hash-pinned remediations:**
  [`AUDIT-SPOREPEER.md`](AUDIT-SPOREPEER.md), enforced by the doc-refs
  checker in the local gate suite (`scripts/gates.sh`), not by a workflow.

### Continuity vault — shipped protocol slices
- **Continuity chain anchor v1:** optional DERO commitment to the exact vault,
  quorum policy, check-in sequence, and deadline. Posting is explicit and
  re-verifies state immediately before the wallet call; no automatic action.
- **Strict artifact validation:** versioned continuity JSON rejects unknown and
  duplicate fields, trailing data, malformed bindings, stale epochs, and null
  identifiers.

### Continuity vault — remaining production slices
- Independent second-machine recovery drill with protected key transfer.
- Independent cryptographic review and controlled live-chain evidence.
- Notification deployment hardening beyond the explicit local watch/outbox workflow.
- No automatic wallet spending or irreversible account actions.

### Carriers (all carry the same opaque 74-byte pointer, no downgrade)
- **Nostr** (signed events, NIP-09 best-effort delete), **Bitcoin**
  (`OP_RETURN` ≤80B, signer-injected), **Cosmos** (configurable memo seam),
  **TON** (configurable comment seam). XMR refused for E2 (8-byte seam too
  small) rather than downgraded.

### Email-class features
- Delivery receipts, `reply-e2`, `forward-e2`, session/thread listing.
- Attachments (`-out-dir` / `-msg-file`), ntfy notifications (metadata only).
- Offline compose queue (`compose`/`flush`), HMAC-sealed + path-contained.
- Local `maildb`: contacts + allowlist, threads, tokenized/scoped/highlighted
  search.

### Settlement (the moat)
- **Pay-with-message**: `-amount 5.5dero` rides the SAME atomic tx as the
  pointer (DERO + EVM-calldata; wire-tested). Other carriers refuse `-amount`
  rather than silently underpay.
- In-thread **invoice / payment** envelopes (`msg invoice`, `msg pay`).
- **HTLC escrow in chat:** `-escrow htlc` locks `-amount` in the
  mainnet RelayHTLC contract; `msg escrow claim` (preimage, locally verified
  first) and `msg escrow refund` close it in-thread with a
  `spore/escrow/v1` settlement notice riding the session.
- **Relay-dex settlements in chat:** `msg dex swap|wrap|unwrap` invoke the
  RelayDEX/RelayWrappedDero contracts and announce the outcome in-thread via
  a `spore/dex/v1` envelope (ingest renders it, ledger records it);
  `msg dex fees` publishes the exact in-contract fee schedule and the
  SPORE_SAP_* contract-ID configuration state. All sap entry points refuse
  locally when a contract ID is unconfigured — the empty-SCID invoke the
  fund path previously allowed is gone.
- **Settlements render in the browser:** `spore web` classifies typed
  plaintexts (escrow/dex/invoice/payment/receipt) with the SAME parsers the
  CLI ingest uses and the inbox renders them as styled cards — never raw
  envelope JSON; a client-side sniff backstops servers predating the field.

### Private work handoff
- Registration-linked `work-order handoff`: signed private brief/policy, one
  provider deliverable, and explicit buyer accept/reject over existing E2 sessions.
- Commitment and exact-result binding, encrypted bounded/expiry-pruned state,
  exact-pointer retry, and explicit plaintext export for human review.
- Crash-safe encrypted receive journal, idempotent application recovery, and
  domain-separated signed persistence receipts bound to exact event/terms/session.
  `handoff status` highlights delivery uncertainty and required human actions;
  receipts never imply reading, acceptance, independent verification, or payment.
- `work-order register -out` exports a local observation, **not** a server-signed
  receipt or proof of actor ownership. No new RelayOS handlers, automatic
  execution, independent verification, or work-order settlement. See
  [`docs/PRIVATE_HANDOFF.md`](docs/PRIVATE_HANDOFF.md) for operational limits.

### Onboarding + ops
- `spore init` one-shot identity kit + `config.json` defaults (every E2 command
  picks them up; explicit flags always win).
- **Single-use prekey batches**: offline `prekeybatch gen` (identity key never
  leaves the device), `push` to the mailbox, `GET /prekey` pops one bundle per
  sender. Restart never resurrects a popped bundle.
- `relay run` with authenticated mailbox hop + per-body exponential backoff.
- `status` / `doctor` health + preflight.

### File sharing — Swarm v1 (on main, unreleased as of v0.15.0)
- **`spore share` / `spore fetch`** (`internal/swarm`, [`docs/SWARM.md`](docs/SWARM.md)):
  one file of any size as encrypted, content-addressed pieces in any body
  store, with a 65-byte ticket; every byte is verified on fetch and a holder
  that serves wrong bytes is dropped.
- **Multi-holder fetch** (`-holders`, `-parallel`) and **finding holders
  without a tracker**: signed mycelium holder records (`spore.swarm.holder/v1`)
  read from the substrate fabric. Paying holders is not built.

## Remaining (honest, rough priority order)

### Production evidence gates before broader feature breadth

| # | Gate | Why it is required |
|---|---|---|
| P0 | Independent continuity protocol review | Local tests do not replace external cryptographic review. |
| P0 | Two-party live E2E and adversarial soak | Mainnet/self-message/local-Anvil evidence is not equivalent to independent-recipient production proof. |
| P1 | Recovery drill and protected vault-copy runbook | A continuity product must survive operator/device loss, not just decrypt in one test process. |
| P1 | Anchor live-chain evidence | Wallet-history readback is implemented; controlled funded posting and reorg/finality evidence remain. |
| P1 | Watch deployment hardening | Local metadata-only watch/outbox is implemented; scheduling, provider hardening, and recovery operations remain. |

Closed since drafting: **Windows CI and release provenance** (Windows
build+vet+test and `-race` jobs in CI; keyless SLSA attestation on release
artifacts) and **bounded parsers** (E2 wire bounds + fuzz-smoke targets;
continuity strict decode with size caps). Continuous fuzzing is local now:
the pre-push gate runs `scripts/fuzz-smoke.sh` over the wirefuzz and
ratchetwire targets, after both the ClusterFuzzLite pipelines (retired with
the CI workflows) and the OSS-Fuzz upstream submission (declined as
premature, google/oss-fuzz PR 16145) — same libFuzzer binaries, no service.
What those pipelines did on a schedule, `scripts/fuzz-soak.sh` now does
locally: a timed pass over the same targets that saves and minimizes what it
finds and reports the change since the last pass — and because a schedule that
quietly stops starting looks exactly like a quiet week, `--doctor` checks that
its launcher, its registration, and its `PATH` still let it run at all. A pass
also proposes what it found: the corpus on one rolling branch whose pull request
is updated in place, so a finding does not sit in a working tree waiting to be
noticed — and review has one request to read, not one per night. Once the branch
carries it the working tree is restored to `HEAD`, so a finding stops sitting in
`git status` too, and a night that hands nothing over leaves the corpus exactly
where it was.

### Product roadmap after the evidence gates

#### v0.8.0 — shipped: the EVM carrier readied for the wire

At v0.8.0 release time, the real-chain deployment was still planned for
v0.9.0; the Base deployment later shipped in v0.19.0 (receipt:
`docs/LIVE_NODES.md` §3). v0.8.0 shipped the EVM signing/config groundwork
plus the settlement and relay hardening that landed alongside it:

- **EVM:** local EIP-155 tx signing, the `spore evm-proxy` loopback signing
  proxy in front of read-only public RPCs, and the per-chain default
  MyceliumMailbox config seam (`evm_mailbox`) —
  the Base address later shipped in v0.19.0 (receipt in docs/LIVE_NODES.md §3).
- **Settlement:** the durable notice outbox — money-first settlement
  commands queue failed counterparty notices and re-announce them, pinned
  by kill -9 crash windows and nine derosim E2E tests.
- **Relay:** the work-order prepare/identity boundary (only `register`
  reaches the network), DEL-escaping canonical JSON, and the opt-in
  live-registration smoke contract.
- **Continuity:** the reaper watchdog alerts on stale time past the
  reaper's cadence, not watch-count deltas — no more false frozen alerts.

#### v0.9.0 — E2 pointer deployment on the EVM mailbox contract

**Shipped on Base (chain 8453):** `spore msg send-e2 -to 0x…` works
end-to-end through the deployed `MyceliumMailbox`, with compost-on-delivery
proven on chain; the receipt and two-party proof are in `docs/LIVE_NODES.md`
§3. The carrier-matrix EVM row now reads "live; Base deployment receipt
published".

The Base deployment, two-party proof, and receipt-backed default shipped in v0.19.0; their canonical evidence is in docs/LIVE_NODES.md §3.
See docs/LIVE_NODES.md §3 for measured fees and limits.

**Already in-repo (built, tested, pinned):**

- **The contract:** `contracts/MyceliumMailbox.sol` — per-recipient sequenced
  inbox, an `Inbox(to,from,seq,cid)` log for cheap `eth_getLogs` delivery
  discovery (no full block scan), recipient-only `read`/`burn`. It stores
  only opaque pointer bytes and never holds a key.
- **The backend wiring:** `internal/evm/mailbox.go` — `deliver(to,data)`
  encoding, log decode, `read(to,seq)`, and `burn(to,seq)` wired through
  `chain.Watch`'s auto-burn (burn failure never fails a delivery). Verified
  on Anvil end-to-end, including the post-burn empty-slot compost proof.
  The raw-calldata path remains payable when no mailbox is configured;
  the shipped Base config default selects the non-payable mailbox-contract
  path, where the CLI refuses `-amount` rather than underpaying.
- **The deploy path:** `spore contract deploy-mycelium` signs and broadcasts
  the EIP-155 creation tx itself (hand-rolled over btcec, no go-ethereum
  dependency; signing + address derivation pinned byte-for-byte against
  go-ethereum vectors) and verifies code before printing the `-mailbox`
  address. Base deployment receipt and address:
  docs/LIVE_NODES.md §3.
- **Pinned creation bytecode:** `tools/mycelium.bin` is real solc v0.8.26
  output of the documented pipeline, held in place by
  `TestPinnedMyceliumBytecode`, `TestDeployTxCarriesPinnedMyceliumCode`, and
  `TestSolcRecompileMatchesPinned` — no supply-chain gap between "what was
  audited" and "what gets deployed".
- **The fee measure:** `spore contract estimate` answers "what does this
  deployment cost" in one command — live `eth_gasPrice` × live
  `eth_estimateGas` for the deploy (and deliver, once `-mailbox` points at
  a deployment), with a clearly-labeled conservative constant for burn
  (empty-slot burns revert the estimate; real burns are typically cheaper).
  This is must-do #4's "measure, don't assume" made mechanical.
- **The local proof harness:** `scripts/anvil_e2e.sh` drives the whole
  two-party arc — pinned-bytecode deploy through the real deploy path, prekey
  publish, `send-e2 -mailbox`, receive with auto-burn, and the empty-slot read
  — on a throwaway Anvil it starts itself, with no keys, no network, and no
  funder. It is the zero-cost pre-flight for Phase A, runs in `gates.sh`
  (self-skipping where foundry is absent), and it earned its keep immediately:
  it caught that `msg recv-e2` never set `AutoBurn`, so the E2 path left every
  delivered pointer in the mailbox slot while the legacy `msg recv` path
  burned correctly.

**v0.19.0 deployment status:**

1. **Deployed on Base (chain 8453).** `MyceliumMailbox` creation receipt
   is in `docs/LIVE_NODES.md` §3.
2. **Two-party E2E proven on Base.** A → B `send-e2` → receive →
   auto-burn → empty-slot proof is recorded in §3.
3. **Default mailbox address shipped.** `spore init -chain evm` writes
   the receipt-backed Base default; the explicit opt-out remains available.
4. **Fees and limits:** see docs/LIVE_NODES.md §3 for the measured round trip.
5. **(Stretch, not shipped)** pay-with-message through the contract path;
   this remains outside the deployment done-bar.

**Done in v0.19.0:**

- [x] `MyceliumMailbox` deployed on a real EVM chain; creation txid + address
      published in `docs/LIVE_NODES.md` and reflected in the carrier matrix.
- [x] Two-party `send-e2` → receive → auto-burn proven against that
      deployment, with the burned slot verified empty on-chain.
- [x] Default `-mailbox` address wired into per-chain config defaults.
- [x] CARRIER_MATRIX + README EVM rows updated to "live" with the same
      honesty standard as the DERO/Solana rows.

Deliberately **not** in v0.9.0: cross-chain identity proof (item #10 below).
EVM delivery here is DERO-independent — the recipient is an EVM address and
the ratchet is X3DH as today; cross-chain rendezvous is its own later gate.

| # | Item | Why it's gated / what it needs |
|---|---|---|
| 1 | **Finish escrow + swap UX in chat** | **HTLC close and dex settlements are both in-thread.** Escrow: `msg escrow claim/refund` (see shipped notes). Swap: `msg dex swap|wrap|unwrap` invoke RelayDEX/RelayWrappedDero and announce via `spore/dex/v1` envelopes; `msg dex fees` publishes the in-contract rake (90/10 LP/treasury, atomic swaps free) per docs/BUSINESS.md. Contract IDs now have a real config seam (`SPORE_SAP_HTLC_SC/DEX_SC/WDERO_SC` env) with local refusals — previously `sap.HTLCContractID` was never seeded, so the HTLC fund path sent an empty SCID. **Two-party soak shipped:** `spore derosim serve` (wallet-RPC simulator with honest RelayHTLC/RelayDEX/RelayWrappedDero semantics — hash-verified claims, expiry refunds, constant-product min-out, 1:1 wrap mint/burn) + `scripts/escrow_dex_soak.sh` drive real CLI processes both sides through bootstrap → fund→claim → fund→refund → swap → wrap/unwrap → receipts-ledger + web-card checks (31 green). The soak forced the swap input leg into existence: `msg dex swap -amount <n><ta-token>` (was a zero-deposit invoke that moved nothing). |
| 2 | **Tokenized search execution** — **shipped** | `maildb.Search` now prefilters through the inverted index (`PositionsContaining`: one vocabulary scan unions the positions of tokens containing any query term — a provable superset under substring semantics), the index is rebuilt on `Open` so search survives restart, `Purge` rebuilds it so compaction can never misalign positions, and `mail search` gained `-any`/`-not` OR/NOT flags. Exact `matchesQuery` semantics are unchanged and pinned by equivalence tests. |
| 3 | **Bitcoin/TON value carriage** | Their `PostPayload` discards the amount hint today, so `-amount` is refused on them. Real support needs Bitcoin dust-output + fee/UTXO wiring and a TON value-bearing message. |
| 4 | **Deploy `MyceliumMailbox.sol`** | The deploy path is now in-repo: `spore contract deploy-mycelium` signs and broadcasts the EIP-155 creation tx itself (hand-rolled over btcec, no go-ethereum dep; signing + address derivation pinned byte-for-byte against go-ethereum vectors, happy path stub-node-tested) and verifies code before printing the `-mailbox` address. Deployed on Base; receipt and two-party proof are in docs/LIVE_NODES.md §3. The solc creation bytecode is now **committed and pinned**: `tools/mycelium.bin` is the real solc v0.8.26 output of the documented pipeline, held in place by `TestPinnedMyceliumBytecode` (sha256 + solc-shape checks: constructor prologue, embedded-runtime size consistency, solc metadata marker), `TestDeployTxCarriesPinnedMyceliumCode` (the signed creation tx the deploy path broadcasts must embed the pinned bytes exactly), and `TestSolcRecompileMatchesPinned` (re-runs the pipeline from the repo root — solc metadata is path-sensitive — and byte-diffs; skips where solc 0.8.26 isn't installed). Regenerating artifact + pins is a deliberate paired act. **Shipped on Base (v0.19.0).** |
| 5 | **Solana cross-wallet delivery** — **shipped** | Redeployed the fixed SBPF v3 program on mainnet 2026-12-29 (`7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf`) and recorded delivery, decryption and burn in `docs/LIVE_CHAIN_WALKTHROUGH.md`. Same-host endpoints; no two-machine run yet. |
| 6 | **XMR live-verify** | Pruned `monerod` syncing; needs a real `monero-wallet-rpc`. Scope stays short-signal + off-chain rendezvous (no native payload encryption, no E2 pointer). |
| 7 | **L1 mempool catch (~1–2s)** | Rust scanner on derohe-rs watches the node txpool and decrypts before mining. |
| 8 | **Relay fabric interconnection** — **shipped** | Relay nodes forwarding encrypted pointers across a mesh; bodies never touch the fabric (spore-peer carries them). F1 relay verbs, F2 Go client + `spore fabric subscribe` drain into E2 ingestion + `-route-fabric` on send, F3 drain-union dedupe + jitter + operator knobs — all **shipped** and adversarially reviewed ([`AUDIT-RELAYFABRIC.md`](AUDIT-RELAYFABRIC.md)); a real E2 send's pointer rides the fabric from real send to real drain in the gates. See [`docs/RELAY_FABRIC.md`](docs/RELAY_FABRIC.md): `freg`/`fput`/`fpop` on the spore-peer socket, epoch-salted fabric handles (rotation rides prekey-batch epochs, zero coordination via dual-publish), registration bound to contact-seed possession. F4 (transport adapters, cover traffic, onion publish) is designed in [`docs/RELAY_FABRIC_F4.md`](docs/RELAY_FABRIC_F4.md), not built. |
| 9 | **More chains** (Zcash / ARRR / Decred / Verge) | Each a `chain.Chain` backend reusing the envelope/relay pattern. |
| 10 | **Cross-chain identity proof** (DERO↔EVM) | Research crypto — the hard piece. Gates true interchain messaging. |

## Honest notes
- **Serverless bodies shipped** (see the spore-peer section above) — the last
  always-on-server dependency for body delivery is gone, and the pointer rail
  went serverless too (#8 relay fabric shipped). The remaining real
  product leaps are in-chat settlement (#1) and deep search (#2); #3–#7, #9,
  #10 are integrations with real-node dependencies or research, not "tonight"
  work.
- Where a chain has no native encrypted rail, m³ supplies secrecy — the
  tradeoff is metadata (a tx/event/inbox record exists) stays visible at that
  layer, same as DERO whisper's honest limit.
- **Cross-chain direct messaging is impossible** (different key crypto).
  Cross-chain = rendezvous/relay + identity proof (#12), signaling + handoff.
- Group *broadcast* still needs a relay or an SC — no-relay is unicast by
  construction.
- **Immutable carriers keep the pointer scrap forever.** Compostability is
  cryptographic (bodies rot, local state wipes), not chain-erasure. No protocol
  can promise otherwise; we don't.
