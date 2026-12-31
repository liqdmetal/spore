# Spore Production Roadmap

*Derived from `../spore-stack-audit-2026-09-07.md`. Defines what separates a production-ready private messenger from a research artifact, the minimum viable trust model, and the ordered work to get there.*

---

## 1. The line between research artifact and product

A research artifact says "the crypto is sound." A product must be able to say all of the following simultaneously:

1. **An attacker who can reach your network cannot read, delete, or spend.** (MOSTLY: C1/C2 token gating and C3 SSRF allowlists shipped — `serve` defaults to `127.0.0.1:8099` and a non-loopback bind is refused without `-allow-remote`, 14 gated bind sites (6 CheckBind, 6 CheckUnauthenticatedBind, 2 CheckPlaintextBind), 10 of them under `cmd/spore`. That figure used to be the number of FILES in `cmd/spore` containing a gate call rather than the number of sites, so it matched no population at any commit; pinned by `cmd/spore/roadmap_bar1_gated_bind_sites_is_a_census_test.go`. Open: DERO whisper payloads are not envelope-authenticated, so the 'delete' half holds only where inbox records are signed.)
2. **You can prove a message came from the person you think it did.** (ON EVM/XMR/SOLANA: signed envelope v2 (0xE1) binds an Ed25519 signature to the recipient's key; receive requires an out-of-band pin and refuses unsigned or unknown signers. ON DERO: signed envelopes also require a pin. DERO-native unsigned whispers are refused by default and require `-allow-unauthenticated-dero`. E2 first contact requires a verified pinned contact bundle; `-allow-unpinned-e2` is the explicit compatibility exception. Threat model: `docs/SENDER_AUTH.md`.)
3. **Delivery works end-to-end on every live chain.** (FIXED at the branch reachable from `4efb26a`: Solana receive delivers every message past the first (`inboxToIncoming` keys each `TxID`/`BurnKey` by `m.Seq`, and `TestWatchDeliversEverySolanaMessage` requires all three of `sol-inbox-0..2` delivered exactly once); the burn path is un-bricked with bank tests (`internal/chain/burn_test.go`, 3 tests, `AutoBurn` wired in `chain.Watch`); and spore-peer frames by status byte rather than content sniffing (`out = append(out, 0x00)` in `sporepeer.go`), so the ~1.6% rejection class is gone. Open: XMR end-to-end has never carried a real per-order payment -- `billcmd.go` prints that honest limit at run time and XMR live-verify waits on a real `monero-wallet-rpc`, so this bar is not simply "true".)
4. **The data-at-rest story matches the data-on-chain story.** (FIXED for `messages.log`: lines are AEAD-sealed and `TrimLog` runs on the reap cadence from `mailboxcmd.go` and `mailboxhost.go` under `DefaultLogTTL`, so the forever-plaintext log the audit found is gone. Open: undated legacy lines cannot have a TTL applied and are dropped rather than retained.)
5. **An ordinary user cannot configure it into an unsafe state by default.** (The DEFAULTS are measured safe; the residual is the OPT-IN path. MEASURED 2026-12-08 at `e0fe3fd`: all ten production `"listen"` registrations default to `127.0.0.1` (8099, 8555, 19191 x2, 19192 x2, 19292 x2, 19300, 20219), and all three true-by-default bools are justified safety-positive (`auto-burn` x2 erases the on-chain copy after delivery; `privacy` keeps the operator from learning who talks to whom), pinned by `cmd/spore/listen_defaults_census_test.go` and `cmd/spore/bootdef_defaults_census_test.go`. This bullet used to record the opposite — that the dangerous surfaces WERE the defaults — which no longer described the tree, and bar 5 of `cmd/spore/roadmap_product_bars_match_the_tree_test.go` now measures that claim against the source instead of trusting the sentence. STILL OPEN, and this is why the bar is not ticked. THE TOKEN HALF IS CLOSED AND THIS SENTENCE USED TO SAY IT WAS NOT. It claimed that a tokenless non-loopback bind was announced with a warning line instead of being turned down. MEASURED 2026-12-08 at `3a33a1c`, every guard driven with `0.0.0.0:19191` and an empty token: all six `CheckBind` surfaces (daemon, channel, web, mailbox run, relay run, derosim serve) REFUSE, and both `CheckUnauthenticatedBind` surfaces (spore serve, spore -store-serve) REFUSE without their acknowledgement flag. Eight of eight refuse; not one path warns instead. The stale sentence told operators to distrust a gate that holds, and it is now pinned by `cmd/spore/bind_gate_refusal_is_measured_not_asserted_test.go`, whose census fails on an unclassified new bind guard. THE TLS HALF IS CLOSED AND THIS SENTENCE USED TO SAY IT WAS OPEN. It claimed two sites WARN rather than refuse when `-cert` is unset on a non-loopback bind (`mailboxcmd.go`, `mailboxhost.go`), so decrypted messages and user bodies could cross the wire in the clear after one stderr line. MEASURED 2026-12-08 by driving the binary built from `6d720be`: `mailbox run -listen 0.0.0.0:19191 -token <t>` REFUSES with exit 2 and `mailbox host -listen 0.0.0.0:19292` REFUSES with exit 1, each naming -cert/-key and the deliberate-consent flag `-allow-plaintext`, while a loopback bind is not refused; both surfaces sit on `safehttp.CheckPlaintextBind`, and `cmd/spore/tls_warn_on_non_loopback_is_driven_test.go` drives both in a child process so the refusal cannot be deleted with the suite green. That matters precisely BECAUSE the token gate works: a bearer token over plaintext HTTP is sent in the clear on every request, so the two halves are not independent and closing one alone would merely move the exposure rather than remove it. Receive authentication now fails closed: `msg recv` requires `-key` and a pinned `-pin`; mailbox receive refuses signed mail until a contact key is pinned; E2 receive requires a verified pinned contact bundle in `-maildb`. DERO-native unsigned whispers and unpinned E2 first contact require explicit compatibility opt-ins.)

Rule of thumb: ship nothing that listens on a socket until (1) and (5) hold.

## 2. Minimum viable trust model — what the user trusts, nothing else

The minimum viable trust model is the floor, not the ceiling. The user trusts exactly four things and nothing more:

- the code they ran (audit + reproducible build or signed release),
- their own keys (device-local, never leaves),
- the chain's security model (DERO ring sigs, EVM/Solana consensus) for delivery and ordering,
- their own capacity to read a doc and not paste a secret into a chat.

A hosted service is the opposite of that model: it asks the user to trust a third party with reachability. That's a different product (Model B), sold separately with its own honest limits. The core product is the zero-server path.

## 3. The six invariants (the audit translates these into test gates)

Relying on names is fragile; the testable properties are the contract.

| # | Name | What it means in plain terms | The audit's test label |
|---|---|---|---|
| T1 | Authenticity | A message in your inbox is one your contact's key produced, not a network injection. Until this lands, "from Alice" is a claim, not a fact. | Sender Authentication (H1) |
| T2 | Confidentiality | No party other than the sender and receiver endpoints ever holds the plaintext or the key material that can recover it. | Confidentiality review |
| T3 | Least exposure | Every network listener defaults to loopback. Binding to a real interface is an explicit, justified choice, not the default. | Loopback-by-default audit (C1/C2) |
| T4 | Rottable at rest | Anything the user can recover, an attacker who later takes the disk cannot — or the retention is explicit and bounded (a log with a retention policy the user chose), not indefinite. | Data-at-rest review (H5) |
| T5 | Best-effort availability, never trusted delivery | Any relay, mailbox, or peer can silently drop bodies. The protocol does not depend on their honesty for secrecy or authenticity; it only depends on them for latency and reach. Withholding is equivalent to nonexistence from the protocol's point of view — the user retries, gives up, or uses a paid path. | Availability / DoS review |
| T6 | Content-addressing everywhere bodies land | A body is accepted only if sha256(body) == the CID the pointer references. No body is served because "it looks like the right size" or "the relay said so." | spore-peer framing audit (H4) |

These six are the product. Everything else is implementation detail or UX.

## 4. P0 — get the floor (the stuff that, if missing, means this is not a product)

P0 is the non-negotiable floor. Items below are not "nice to have" — each one is a gate that says "this is still research."

**P0-1 — loopback by default, token-gated when it must cross one — COMPLETE.** Every listener that can touch user data binds to `127.0.0.1` unless the user explicitly opts into a real interface, and anything that crosses a network boundary authenticates the other side with a bearer token or equivalent. This closes the "anyone on the LAN can talk to your daemon" class of bug. Audit items C1/C2.

**P0-2 — a malicious or mistaken remote store cannot hand you garbage and have you treat it as mail — COMPLETE.** spore-peer (and any future body-fetch path) must check that a fetched body hashes to the CID in the pointer before it becomes plaintext. The old behavior — accepting a body because it arrived — is the class of bug that lets a hostile peer feed you ciphertext that decrypts to garbage or, worse, to something that looks like mail. Audit item H4. The honest caveat: the frame protocol as implemented today rejects ~1.6% of valid bodies because it once treated "starts with ASCII 4/5" as an error signal. That is now fixed, but it is the exact shape of the bug class — verify framing by CID, not by content sniffing.

**P0-3 — the Solana burn path must actually work, and the mailbox must not hand out the same message twice — COMPLETE.** Two delivery bugs made it into a release: `burn` was bricked (a body delivered once could be re-served), and the mailbox could hand out the same message to the same recipient more than once under some conditions. Both are delivery-integrity bugs, not "edge cases." Fix + bank-level tests.

**P0-4 — no plaintext secrets in default logs, no default listeners on real interfaces, no default curl of a hard-coded remote — COMPLETE.** The audit found plaintext secrets in logs, listeners on real interfaces by default, and a default outbound connection to a hard-coded remote. All three are "the default configuration leaks or exposes" bugs. Fix the defaults; a power user who wants different behavior can opt in.

**P0-5 — the "messages rot" claim must be true, including the things you write to disk for convenience — COMPLETE.** A log file that grows without bound and contains message metadata is not "compostable." If you ship a feature that persists anything message-related, it either has a retention policy the user controls or it is not a compostable messenger.

**P0-6 — sender authentication — COMPLETE (2026-12-28).** This is T1. All receive paths now fail closed: `msg recv` requires a local key and out-of-band sender pin; mailbox receive refuses signed mail until a contact key is pinned; E2 receive requires a verified pinned contact bundle before accepting a peer. DERO-native unsigned whispers and unpinned E2 first contact require explicit compatibility opt-ins. Regression tests cover the default refusals and opt-ins. See §8 and `docs/SENDER_AUTH.md`.

**P0-7 — reproduce the build / sign the release — COMPLETE.** A user cannot audit a binary they cannot rebuild or verify. Either the build is reproducible or the release is signed and the signing key's trust story is documented. Pick one and make it real.

**Shipped at v0.16.0** — both halves: releases carry SLSA keyless provenance, `SHA256SUMS` and per-asset `.sha256`, and all six v0.16.0 binaries rebuild byte-for-byte from the tag on an independent host with the Go version go.mod pins (`scripts/release-reproduce.sh`). Measured 2026-12-27; **measured again for v0.17.0 on 2026-12-30** — all six published binaries rebuilt byte-for-byte from the tag on a Windows amd64 host with Go 1.27.5. See §10 for what moved with it.

## 5. P1 — make it a real messenger (sender authentication, documented honest limits, one full live chain end-to-end)

P1 is what turns the floor into a product. P0 says "the defaults don't leak and bodies aren't garbage." P1 says "the messenger is actually authenticated and the user knows what 'private' does and does not mean."

**P1-1 — sender authentication — COMPLETE.** T1 holds. The user pins contacts out of band, the product verifies the sender's key against the pin, and the honest-caveat doc says what authentication does not cover (device compromise, metadata, the out-of-band step). The receive defaults refuse unknown senders; DERO-native unsigned and unpinned E2 compatibility require explicit opt-ins.

**P1-2 — privacy guide complete.** [Chain-by-chain privacy](docs/CHAIN_PRIVACY.md) covers metadata, trust, retention and operational status. Revisit it whenever a carrier changes.

**P1-3 — one full end-to-end path on a live chain, documented, with the honest caveats attached.** A real DERO or Solana send → receive → burn, run by a human following the docs, with the known limits stated next to it. Not a script. Not a testnet-only path. A human should be able to follow the docs and get a message end-to-end on a live chain, and the docs should tell them what that does and does not prove.

**Status: complete (2026-12-30 UTC).** The rebuilt Solana mailbox was deployed at `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf` on 2026-12-29 and a real mainnet send → receive → burn was recorded in the [walkthrough](docs/LIVE_CHAIN_WALKTHROUGH.md): delivery `38ai2Rym…`, decryption of the challenge by the recipient, burn `Bg2jRu4j…`, and a finalized inbox read showing slot 0 with zero-length data. Honest limit: both endpoints ran on one host with separate identities and wallets, so this is not a two-person/two-machine confirmation. Code: commit `37c6f6e`; deployment record: [solana-program/README.md](solana-program/README.md).

**P1-4 — deprecate or clearly quarantine anything that is not E2.** Legacy paths that are not forward-private must be either deprecated, clearly labeled as legacy in the product, or quarantined behind an explicit opt-in. The default path must be E2. Backward compatibility is a real requirement, but it must not be the default marketing story.

## 6. P2 — harden for other people (hosted path honest limits, DoS, one external review, fuzz the framing)

P2 is what lets other people use this without the author in the loop. It is also the point where the product stops being "the author's messenger" and starts being a thing.

**P2-1 — the hosted/Model-B path has honest limits written down and visible to the buyer.** A hosted mailbox sees traffic patterns, timing, and volume. That is the product. The honest limit is that the hosted path is not metadata-private, and the buyer should know that before they pay. Write it down in the product docs, not just in a design doc. Make the self-host path the privacy-default, and make the hosted path the convenience path with its honest tradeoffs stated.

**P2-2 — DoS resilience on the body-fetch and relay paths.** A hostile peer, relay, or mailbox can try to exhaust the receiver by feeding it bodies, frames, or requests. The receiver must bound its cost per body/frame/request and must not do unbounded work in response to an untrusted input. This is the difference between "works on a friendly network" and "works when someone dislikes you."

**P2-3 — one external review, or an honest explanation of why not.** The audit says this is the gating item for "other people should rely on this." Either there is an external review with named reviewers and a published record, or the product's marketing says "single-reviewer, unaudited" and the user can decide. The honest move is to say which one it is.

**P2-4 — fuzz the body-fetch and framing paths.** spore-peer's framing is the kind of code that has "rejects ~1.6% of valid bodies" bugs. Fuzz the framing and body-fetch paths with malformed frames, bad CIDs, oversized bodies, and duplicate requests, and fix whatever turns up. The audit point H4 was about framing; fuzzing is how you make sure the fix is real and stays real.

## 7. P3 — ecosystem bets (only after the above hold)

These are meaningful only if P0–P2 are done. They are not part of the floor.

- **DERO L1 mempool catch (1–2s receive).** Nice-to-have latency improvement. Only pursue once the E2 receive path is correct on every live chain; a fast wrong answer is worse than a slow right one.
- **Gas-sponsored EVM mailbox delivery.** The Base MyceliumMailbox deployment and recipient-paid burn proof shipped in v0.19.0 (receipt: `docs/LIVE_NODES.md` §3). Sponsorship remains future work: it would make EVM delivery cheaper and more usable for non-technical recipients, and depends on sender authentication landing (P1-1).
- **Cross-chain identity proof.** The honest version of this is hard and gated. Do not market "cross-chain messenger" until there is a real identity proof; the current honest story is "same-chain delivery, cross-chain is future work."

## 8. Sender authentication (T1) — complete

Envelope v2 verifies an Ed25519 signature over a transcript bound to the recipient. Product receive defaults require a pin: public-chain `msg recv` requires `-key` and `-pin`, mailbox receive refuses signed mail without a configured contact pin, and E2 receive checks the peer identity against a verified pinned contact bundle in `-maildb` before processing first contact or continuations. Signed DERO envelopes follow the same pin rule.

DERO-native unsigned whispers are refused unless `-allow-unauthenticated-dero` is explicitly enabled. E2 first contact without a matching pinned bundle is refused unless `-allow-unpinned-e2` is explicitly enabled. Both compatibility paths are visibly announced. Policy regression tests pass as part of the full Go suite.

## 9. What "production-ready" means here

Production-ready does not mean "no bugs." It means:

- the defaults do not leak secrets or expose listeners (P0-1, P0-4),
- a hostile body-fetch cannot make the receiver treat garbage as mail (P0-2, P0-4),
- delivery actually burns and does not re-serve (P0-3),
- "messages rot" is true including disk artifacts (P0-5),
- the user can verify who sent a message (P1-1 = T1),
- the honest limits are documented for every live chain (P1-2),
- and the product does not claim compostability, forward secrecy, or metadata privacy where it does not have them.

Until those hold, the honest label is "research artifact with a working pipe," not "private messenger." That label is not an insult; it is the accurate shipping status, and the roadmap above is the ordered list of things that turn the label into "product."

## 10. Status (as of the audit)

- **P0 mostly complete.** Loopback defaults + token gating (C1/C2), relay SSRF allowlist + quotas (C3), Solana seq-keyed dedup (H2), Solana burn un-bricked with bank tests (H3), spore-peer status-frame protocol (H4), encrypted + TTL-trimmed message log (H5), footguns removed. All suites green (Go 64 pkgs, 60 of them carrying tests; Rust 8 tests in `tools/iroh-carrier`; Solana program 9 tests). Go counts updated 2026-12-30 after `internal/penumbra` (63/59 after `internal/zano`, 62/58 after `internal/zec`, 61/57 after `internal/bulletin` landed; the line read 60/56 from 2026-12-14 to the v0.16.0 cut); the line previously read `Go 20 pkgs, Rust 14 tests`, which matched neither the Go package count nor the Rust test count on this tree.
- **P1 sender authentication complete (H1).** Shipped: signed prekeys + envelope v2 (0xE1), HKDF identity binding, strict signed-envelope verification, fail-closed contact pinning on receive paths, and explicit compatibility opt-ins for DERO-native unsigned whispers and unpinned E2 first contact. Threat model: `docs/SENDER_AUTH.md`.
- **Wire spec done:** `docs/WIRE_SPEC.md` + `docs/interop-vectors.json`; conformance tests: Go in this tree (`internal/secure` `TestSpec*`, 4 tests) and the Rust `spec_*` tests in the sibling `spore-peer` repo (`src/spore_peer.rs`) — that crate is not vendored here, this repository tracks 0 `.rs` files named `spore_peer.rs`.
- **P0 items 0/7 still open — the floor is closed; every §4 item is marked COMPLETE (2026-12-30).**
  §4 declares SEVEN P0 items and all seven are marked COMPLETE. The evidence
  is recorded in this section: loopback
  defaults + token gating (C1/C2), CID verification on body-fetch and relay
  paths (H4), Solana burn + seq dedup (H2/H3), removed footguns (C3/H5),
  encrypted + TTL-trimmed message log (H5), sender authentication (§8), and
  the reproducible build + SLSA provenance. See §4 for the per-item record.
  This line used to read `1/10`: a denominator that was never this document's
  population, over a numerator that was not a P0 item. Sender
  authentication is now complete (see the P1 line below).
  **Open but NOT P0 items, so they do not count toward the fraction:**
  **metrics** (zero `/metrics` handlers in `cmd/spore`) and the XMR
  honest-or-off decision below.
The XMR honest-or-off decision is also still
  open — `billcmd.go` prints the honest limit at run time ("XMR MODE IS
  EXPERIMENTAL — one live round trip completed 2026-10-27/28 ... but no real
  payment has arrived on a per-order subaddress") and `ROADMAP.md` still carries
  XMR live-verify as pending a real `monero-wallet-rpc`, but no document records
  the decision itself, so the item stands. One P0 item shipped because
  v0.16.0 rebuilds reproducibly: on 2026-12-27 all six published binaries were
  rebuilt byte-for-byte from the tag on an independent host (Windows amd64; Go
  1.27.1 via GOTOOLCHAIN; the workflow's own flags), and
  `scripts/release-reproduce.sh` now does that rebuild and digest comparison. The
  item is **P0-7** reproduce-the-build / sign-the-release: its reproduce half is
  now measured, and the sign half — SLSA keyless provenance, `SHA256SUMS`,
  per-asset `.sha256` — has shipped on tag-push releases since v0.10.2. See §4.
  Four that this line once listed are SHIPPED and were removed by measurement,
  three at `3179d2b` and one at `e8b7c86`.
  REMOVED because the tree measures them
  done: **`spore doctor`** (`main.go` dispatches `case "doctor"`, `doctorcmd.go`
  holds 6 check names, 8 test files), **DoS caps on the channel box** (9 `Max*` fields
  — MaxLines, MaxPollBytes, MaxRooms, MaxPresence, MaxDataLen, MaxSenderLen,
  MaxAddrLen, MaxNameLen, MaxSaveEvery — with **63** selector references to those
  fields in the non-test Go of `internal/channel/`, and
  `doscost_test.go` + `load_caps_test.go` + `channel_test.go` policing them), **fuzz targets**
  (25 `func Fuzz` targets tracked), and **Tor/proxy support** — corrected
  2026-12-07 at `e8b7c86`: `doctorcmd.go` registers `-tor`, `-tor-proxy` and
  `-tor-timeout` and calls `runTorDoctor(doctorTorOpts{...})`, so the SOCKS5
  client in `doctortor.go` is reachable from the CLI. Before that, `spore doctor
  -tor` died on its own advertised flag with `flag provided but not defined:
  -tor` while 525 lines of tested proxy code sat unreachable, which is what the
  previous parenthetical recorded. This entry and the predicate in
  `roadmap_open_items_match_the_tree_test.go` had to move in one commit, and
  `TestTheTorPredicateAsksWhetherTheClientIsREACHABLE` now pins the shipped
  state rather than the defect. A stale open-list is not cosmetic: it reads
  as capacity that does not exist, so work is re-done or an outside reviewer
  reports gaps that are already closed. `cmd/spore/roadmap_open_items_match_the_tree_test.go`
  now measures this line against the tree and fails in BOTH directions — a
  shipped item still listed as open, or an absent item quietly dropped from the
  list.

**Beta gate (the honest "production-ready for a private messenger" claim):** T1–T6 all hold; DERO + one public chain (Solana) deliver/burn correctly under a 48h adversarial testnet soak; spore-peer has fuzz-clean framing; an external reviewer can run a default deployment with only the docs and find no C-level finding. Until then, every artifact should say what this audit says: sound core, unshippable edges.

## 11. Network expansion (plan)

The carrier plan for everything beyond the ten live carriers lives in
[`docs/NETWORK_EXPANSION.md`](docs/NETWORK_EXPANSION.md). Summary, in order:

- **Phase A — finish what is wired (no new chain code):** Base mainnet
  `MyceliumMailbox` deploy (gated on a funded deployer key), `spore web` EVM
  mode returning an unsigned `deliver()` tx and scanning EVM inbox logs,
  extension panel EVM send/receive, and a second-party Solana receipt.
- **Phase B — private-pointer chains (512-byte memo ≥ 74-byte pointer):**
  Zcash shielded memo first, then Namada, then Zano; Penumbra, Aleo and Aztec
  are watch-only until the sidecar architecture is decided (their proofs or
  private state need Rust/JS).
- **Phase C — reach only:** EVM chains beyond Base (same contract, one deploy
  per chain id), Cosmos/TON/Tron memo polish.
- **Phase D — wallets and devices:** no DERO light wallet exists upstream;
  `derohe-rs` `wasm-light-client` is an address/key helper, not a wallet;
  Phantom/EVM signing bridge shipped at v0.18.0; multi-device E2 unblocks
  after the daemon EVM mode.

Every candidate keeps the 74-byte pointer rule, keeps the static pure-Go
binary where it can, states what the chain reveals in `docs/CHAIN_PRIVACY.md`,
and needs one real mainnet receipt before it is called live.

**Status (mission board in `docs/NETWORK_EXPANSION.md`):** A2a + A4 shipped —
`spore web -e2-chain evm` answers `/e2/send` with an unsigned
`MyceliumMailbox.deliver()` transaction and scans Inbox logs in `/e2/recv`
(stub JSON-RPC node tests), and the extension panel routes that unsigned tx
through the connected Phantom/MetaMask/Rabby wallet, refusing a wrong-chain
wallet before signing (mock EIP-6963 E2E). Real Base run still gated on A1.
Next check: B1a (`internal/zec` Zallet JSON-RPC carrier; B1 desk pass found
Zcash feasible only as a wallet-RPC carrier, not a pure-Go light client), then
A1 when a funded deployer key is available.
