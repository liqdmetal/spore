# Spore releases

Release notes per tag, newest first. Binaries are stamped with
`git describe --tags --always` at build time (`spore version` prints it).

## v0.19.0 — Base mainnet (2026-12-31)

New EVM identities now use the verified MyceliumMailbox on Base (chain 8453). Run `spore init -chain evm -store nostr://relay.damus.io,nos.lol` for a new identity. Existing users can set `evm_mailbox` in config.json without replacing keys. Custom contracts and the explicit opt-out remain available.

- The CLI and web daemon check the network before sending to the shipped mailbox. The web daemon can read the mailbox from the selected identity kit.
- Nostr retrieval now uses the indexed x tag with a legacy lookup fallback.
- The mainnet CLI walkthrough verified delivery, decryption, recipient burn and an empty slot. Both wallets need gas. Transaction history and relay copies may remain. Browser wallet validation is still at the simulated stage.
- Includes experimental carrier work for Zcash, Namada, Zano, Penumbra, Aleo and Aztec. See the network roadmap for test coverage.

[Base setup](https://github.com/liqdmetal/spore/blob/v0.19.0/docs/ONBOARDING.md#base-mainnet) · [Receipts](https://github.com/liqdmetal/spore/blob/v0.19.0/docs/LIVE_NODES.md) · [Network roadmap](https://github.com/liqdmetal/spore/blob/v0.19.0/docs/NETWORK_EXPANSION.md)

Six CLI binaries for Windows, Linux and macOS, each with a SHA-256 checksum. The browser extension is distributed separately from these binaries.

## v0.18.0 — the browser release (2026-12-30)

Thirteen commits, 45 files, +4,799/−40 vs `v0.17.0`. The extension
side panel ships, the daemon grows a DERO wallet surface, and the EVM wallet
bridge lands for Phantom / MetaMask / Rabby. No wire-format change.

### Browser side panel (MV3) — `extension/`

A toolbar side panel over the user's own local `spore web` daemon: 4-second
active / 60-second idle polling, contacts with recipient resolution, typed
receipt cards (raw JSON hidden), txid replay dedupe, bearer-token settings
with an auth banner on 401, and a `GET /e2/status` readiness probe that is
read-only (never drains `/e2/recv`). The service worker is the sole
`/e2/recv` consumer; `chrome.alarms` backs up the unread badge. The extension
holds no spore identity key, ratchet state or wallet key. Tests: 18 unit
tests, 22 mock E2E checks in headless Chromium (`Extensions.loadUnpacked` —
branded Chrome 159 ignores `--load-extension`), 11 real-daemon checks against
a real `spore web` binary with a stub DERO wallet RPC.

### DERO wallet routes and strip

`spore web` with `-wallet-rpc` + `-allow-browser-spend` now serves read-only
`GET /wallet/status` (address, balance, unlocked, height) and a plain
payload-less `POST /wallet/send` (ringsize 0 = wallet default, zero amounts
refused, whole-unit DERO parsed to atomic with 5 decimals, 4 KiB body cap →
413), both behind the existing bearer token. `/e2/status` reports whether they
are mounted, and `internal/dero` gains `Client.Transfer`. The extension shows
the balance and address in a wallet strip and a send form that confirms the
txid and refreshes the balance.

### EVM wallet bridge (EIP-1193 / EIP-6963)

Content scripts on loopback tabs discover page-provided wallets (EIP-6963
announcements with a `window.ethereum` fallback) and relay `provider.request`
through the service worker. The options page connects (shows address + chain;
`Base` for `0x2105`) and the worker can submit `eth_sendTransaction`. The
wallet signs in its own process and returns only an address or tx hash —
spore identity keys never come from the wallet. The daemon side of EVM send
(an unsigned `deliver()` tx) and a Base mailbox deployment are the next unit
(`docs/NETWORK_EXPANSION.md` Phase A).

### Hardening and honesty (P1-4, P2-1..P2-4)

`spore send` (Model A, plaintext on argv, no X3DH) is labelled LEGACY on every
run and in the help and user guide. `POST /e2/send` caps its request body at
1 MiB (413 over cap). `FuzzHTTPServerHandler` fuzzes the body-store HTTP
handler (over-cap PUT is 413, never 200; 200 bodies always hash to their CID).
`docs/SECURITY_STATUS.md` states the single-reviewer/unaudited status and the
hosted-path limits, and the P0 status lines were reconciled with the tree. The
two-machine Solana mainnet receipt (Linux sender → Windows recipient, v0.17.0
binaries) is recorded in `docs/LIVE_CHAIN_WALKTHROUGH.md`.

### Network plan

`docs/NETWORK_EXPANSION.md` (new; `ROADMAP-PRODUCTION.md` §11) ranks the next
carriers: Phase A is already-wired work (Base mailbox, `spore web` EVM mode,
panel EVM UI, second-party Solana receipt); Phase B is private-pointer chains
(Zcash shielded memo, Namada, Zano first; Penumbra, Aleo, Aztec watch-only
pending a sidecar decision); Phase C is reach-only; Phase D covers wallets and
notes that no DERO light wallet exists upstream.

## v0.17.0 — the fail-closed release (2026-12-30)

11 commits, 54 files, +1,086/−576 vs `v0.16.0`. Receive paths now fail closed on first contact, and the Solana mailbox is live on mainnet again after its November closure.

### Fail-closed receives (P0-6, P1-1)

`msg recv` requires its local `-key` and at least one out-of-band `-pin`;
mailbox receive rejects signed mail until a sender pin is configured;
`msg recv-e2` and `fabric subscribe` require a verified pinned contact bundle
in `-maildb` before accepting that peer's handshake or messages. On DERO,
native unsigned whispers are refused by default; `-allow-unauthenticated-dero`
is the explicit compatibility opt-in. Unpinned E2 first contact can be enabled
only with `-allow-unpinned-e2`. Signed DERO envelopes still require a pinned
signer, including when native unsigned whispers are opted in. No wire-format
change; the previous behavior remains available only behind the named flags.

### Solana mailbox redeployed (P1-3, P0-3)

Rebuilt for SBPF v3 (83,312 bytes, platform-tools v1.58) and deployed on
mainnet at `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf`;
`internal/solana.DefaultProgramID` now points at it. `inboxToIncoming` skips
burned (zero-length) slots, so a restarted receiver does not pay for a
redundant burn or warn about a legacy frame. The first mainnet E2 delivery,
decryption and burn receipt (delivery `38ai2Rym…`, burn `Bg2jRu4j…`, finalized
empty slot) is recorded in `docs/LIVE_CHAIN_WALKTHROUGH.md`; both endpoints
ran on one host. No wire-format change.

### Privacy guide and release tooling (P1-2, P0-7)

`docs/CHAIN_PRIVACY.md` states what each of ten carriers exposes.
`scripts/release-reproduce.sh` rebuilds the six binaries of a tag from a
scratch worktree and compares their digests with the published assets.

**Reproducible build (measured 2026-12-30):** all six published v0.17.0
binaries rebuilt byte-for-byte from the tag with `scripts/release-reproduce.sh`
on a Windows amd64 host (Go 1.27.5).

## v0.16.0 — the swarm release (2026-12-27)

78 commits, 180 files, +21,001/−239 vs `v0.15.0`. Two new capabilities — a ticket that carries a file over any body store, and signed public bulletin snapshots as a library — plus a run of mailbox, retention and machine-surface fixes, the DERO sender-privacy correction, and the roadmap claims turned into derived tests. No wire-format break.

### Swarm v1: one file, any body store

`spore share -store URL -file F -ticket-out TICKET` splits a file into encrypted, content-addressed pieces written to any body store (disk, HTTP mailbox, Nostr, sporepeer, iroh — each to its own read cap) and writes the 65-byte ticket to a new 0600 file. The ticket is the only way to read the file: it never touches argv, stdout or a log line. `spore fetch -ticket-file TICKET -out F` verifies every byte before the output appears (the output is written only once the whole file verified); a holder that serves bytes that do not hash to the piece it was asked for is dropped for the rest of the fetch. `spore fetch -holders HOST:PORT,...` draws pieces from several `spore serve` nodes at once (`-parallel 4`), and `-holder-records FILE` finds holders without a tracker by reading signed mycelium holder records (`spore.swarm.holder/v1`) from the fabric, independent operators first. Pieces carry a deadline (`-ttl`, default 168h). Paying holders is not built. Design and vectors: `docs/SWARM.md`, `docs/swarm-vectors.json`, `docs/swarm-holder-vectors.json`. The pre-push fuzz smoke and the corpus harvest now run the swarm targets.

### Public bulletin snapshots (library only)

`internal/bulletin`: a publisher posts a bounded, expiring public snapshot for a channel — content hash, deadline and monotonically increasing sequence signed with a pinned Ed25519 identity — stored as a content-addressed Nostr event; readers verify publisher signature, body hash, channel, sequence and expiry. The relay key is separate from the publisher identity. It is a best-effort relay commons (no canonical latest pointer, no trusted availability, no global deletion guarantee) and it has no CLI command yet; `internal/bulletin/public-bulletin-v1.dvm` is a simulator-only DVM prototype.

### Mailbox / machine surface — say what it knows

- The machine-readable mailbox surface now states whether signer attribution is possible, whether sender pinning is armed, and how much signer-less mail can never be signed.
- It also states a record's retention fate, a refused-payload count the CLI printed and the JSON did not, whether rotation would act on the count, and marks the refusal count as lifetime.
- A corrupt refusal record loaded as one holding no refusals; a prekey queue that could not be persisted answered 404 like an empty one; a held text whisper was re-announced on every re-scan; a list counted a malformed record as a verified signer; a trim's report could not say whether age rot ran.
- An announced `MaxAge` was never enforced on the worker's own clock.

### Retention and bounds

- A composed draft was plaintext at rest with no lifetime; plaintext `-out-dir` writes had no retention window at all.
- The saved body name was a display truncation and a path (`e2`).
- The money ledger was the one disk artifact nothing bounded; a channel box announced a retention it refused to enforce.
- A `-reap` of zero panicked four daemons after they announced they were up.
- The store's durable write leg kept a body it could never serve, and a wrong-length substitution was never classified as one; the put ceiling was stated three ways and only one was measured.

### Docs — what is true, and what is tested

- DERO sender privacy: `README.md`, `WHISPER.md`, `design.md`, `docs/ONBOARDING.md`, `docs/USER_GUIDE.md`, `docs/USE_CASES.md` and `docs/MODEL_B_SERVICE.md` now state that a May 2024 disclosure showed a DERO transaction payload can be brute-forced to reveal sender, receiver, amount and payload; that spore has not verified a fix or tested its own DERO transactions; and that DERO should not be counted on to hide who talks to whom.
- Roadmap and release figures became derived tests rather than prose: the burn-test count read by equality, the 525-line proxy figure, the caps clause's third file, the channel-cap enforcement references, the fuzz-target census (declarations, not phrases), the doctor and fuzz counts, the P0 status denominator, bar 5's listen registrations and the gated bind sites (sites, not files). Per-release diffstats are now derived from the git tag ranges they name.
- Three docs claimed CI verifies the commit citations — no workflow runs that checker; `docs/INDEX.md` was missing two docs and nothing read it; two fabric docs gave the rate limit in units 60x apart; `docs/WIRE_SPEC.md` now names the sibling `spore-peer` repo the Rust conformance tests live in; the mailbox host's measured figures state their basis.
- CodeRabbit reviews disabled (local runners only).
- The rolling fuzz corpus haul (20 hauls, Oct 7–25) is merged.

Full suite: `go test ./...` — 57 packages ok, 0 failures. Built for linux, darwin and windows on amd64 and arm64, with checksums and SLSA provenance. Reproducible: all six binaries rebuild byte-for-byte from this tag on an independent host (measured 2026-12-27 at the P0-7 closure) — `scripts/release-reproduce.sh` does the rebuild and compares the digests.

## v0.15.0 — the absent-vs-zero release (2026-12-08)

218 commits, 494 files, +58,911/−625 vs `v0.13.0`. Seventeen fixes since
`v0.14.0`, every one of them the same class: a surface that answered "nothing"
when the truth was "never probed", or created the thing it was asked to
inspect. The range is measured from `v0.13.0`, the last published tag before
this one: the `v0.14.0` tag was made in a local clone and never pushed, so no
GitHub release exists for it and this is the first published tag that carries
its work (see the v0.14.0 entry below).

mailbox / maildb
- A trim over an absent log CREATED one, via temp file and rename, and reported
  a clean pass over ten zero counters. `TrimReport.NoLog` now names the state
  and no file is created.
- A lookup that created the mailbox it looked in: `get` on a never-created path
  printed the same bytes as `get` on an existing one and left a fresh key behind.
- A mailbox that never existed read as an empty one, and reading it made one.
- A payload the subscriber could not store was counted nowhere.
- A pass that preserved an unparsable line told the daemon nothing.
- Every tenant's pin state was announced under one name.
- A stated-empty pin file was announced as an absent one.

maildb
- A purge that removed nothing printed one sentence for four different
  situations.
- The store's refusal advertised a command this binary does not have.

store / scanhub
- A mirror that could not be asked was read as a mirror that said no.
- A payload no subscriber took was counted as delivered.

docs
- A comment closed the last open roadmap item, and a predicate cannot.

Full suite: `go test ./...` — 55 packages ok, 0 failures. Built for linux,
darwin and windows on amd64 and arm64, with checksums and SLSA provenance.

## v0.14.0 — sender authentication reaches the reader, and every store read leg checks its own bytes (2026-12-06)

201 commits, 475 files, +53,211/−579 vs `v0.13.0`. No breaking change and no
wire-format break: this is a range of fixes and features, not a redesign. Two
things in it change what a user can actually observe.

### The signer the codec already verified is now the signer you see

`internal/secure` has verified every envelope signature and returned the
signing key for some time. The product did not read it. `Mailbox.Deliver` called
`Codec.DecodeText` — the variant with no signer return — so every delivered
message recorded `Message.Sender`, which is `chain.Incoming.Sender`: a string
the chain backend supplied that no signature vouches for. The same was true of
the whisper receive loop, which called only `DecodeText`/`DecodePointer`. So the
cryptographic half was implemented, tested, and unobservable at the one place a
user looks.

Measured at the old ingress, same payload and same codec: `recv.DecodeText`
returns text and no signer; `recv.DecodeTextSender` returns text and a 32-byte
key. Both succeed on the same bytes. That key was being computed and dropped.

Now `Message` carries `SenderSigPub` and `printMessage` prints two different
facts as two different things: the chain sender is routing, and a second line
says `signed by <hex>` or `unsigned: no signature vouches for the claimed
sender`. MEASURED on a signed message and an unsigned one carrying the same
claimed sender: both used to render identically. They no longer do, and two
different signers under one claimed sender differ.

### Pinning is armed on every receive path, not just the library

A signature proves who holds the key; pinning is what turns that into
enforcement. `Codec.Pin` had exactly one call site in the tree and it was a
test, and `msg recv` registered no `-pin` flag at all — so a user following the
documented receive path (`docs/SENDER_AUTH.md:31` says "once the recipient pins
their contacts' sig keys, unpinned senders' mail never decodes") could not arm
the thing the doc promised. `mailbox host` had the same gap, and it is the only
mode that serves remote users.

The hosted fix is deliberately not a host-level flag: one process serves N
mailboxes, and a host-level pin list would arm one operator's contacts on every
tenant's inbox, so alice pinning her friend would silently refuse bob's mail.
The allowlist is per-recipient data, so it lives in that recipient's own
directory as `pins.json`. Absent is not malformed — a mailbox with no
`pins.json` keeps the documented un-pinned mode — while a file that exists and
cannot be parsed is FATAL, because continuing would run the mailbox
unauthenticated while the operator believed a trust anchor was armed.

HONEST RESIDUAL, and it is unchanged by this release: pinning still ships
UNARMED by default, so authenticity is attribution until `-pin` is used. DERO
keeps `NewRecvCodecLegacy`, so a DERO-native whisper carries no signer for any
pin to check; pinning on that chain narrows accepted mail to envelopes rather
than extending over everything, and `msg recv` says so at run time.

### Content addressing, on the read legs that were still taking bytes on arrival

Invariant T6 says a body is served only if it hashes to the CID the pointer
references. Nineteen fix commits in this range are that one class, and the
sharpest ones are all the same shape: a reader that served whatever the
substrate handed back.

- `DiskStore.Get` — the durable substrate behind `spore daemon`, the mailbox,
  the relay and peerstore — verified nothing. The filename is the address and
  the contents were never re-derived from it. Measured through the real store
  and then through the real HTTP server over it: a body overwritten on disk was
  served with `hashes_to_cid=false`. It now refuses with `ErrBodyMismatch` and
  does not return the bytes it refused.
- The mailbox's pull surface (`GET /body/<cid>`), the one path a recipient uses
  to collect mail, was the one path that never checked. It refused a mismatch
  with 500 and `X-Spore-Cause: body-mismatch` rather than 404 — the pointer
  exists and the store answered, so the caller's remedy is fetch again or ask
  another peer, not "this message never existed".
- Errors on that leg are matched with `errors.Is` rather than a `switch` on the
  sentinel, because a substrate that wraps `ErrNotFound` used to fall through
  and report a missing body as a server fault.

### Compost and retention

A re-posted body was stored twice because the dedup check keyed on the CID; a
re-posted body's second on-chain slot was never composted; the compost path
erased the on-chain slot before the message was delivered. A burn deadline the
records cannot hold was stored as immortal (`deadline.UnixMilli()` overflows,
and a client asking for an immediate burn got 200 for ever) — reachable from an
untrusted `POST /put` header. Retention requests the reader could not parse
became "keep it for ever" on three separate surfaces.

### Carriers, doctor, and the rest of the range

- A LoRa pager carrier (`e4052ac`, reference bridge and wire contract), its
  doctor check with redacted counts, explicit cursor-eviction resync, and a
  bind gate behind `CheckUnauthenticatedBind`.
- `spore doctor` gains a network diagnostics lane — DNS/TLS/QUIC/latency/NAT/
  clock/storage with a scorecard — and verifies the LoRa bridge round trip
  rather than only its status.
- Close-to-free carrier selection with a tier policy (`64d9381`).
- `ratchetwire` pads continuation replies to 256-byte buckets and advertises
  once per session to opt replies into padding.
- A Grin slate must be bound to the swap it belongs to, or a session
  authenticates a substitute (`79ba861`).
- A mailbox reclaim control existed only in a method nobody could reach.

### Gate

`go test ./...` — 55 packages `ok`, rc 0, on `0dec25f`. `writefuzz` (464 s),
`store` (68 s) and `whisper` (10 s) are the long poles.

**Published in v0.15.0, not on its own.** This tag was never pushed to the
remote, so no GitHub release and no binaries were published under it; the
first published tag that contains this work is v0.15.0.

## v0.13.0 — a holder's vault catches up from the inbox (2026-11-10)

11 commits, 21 files, +2322/−25 vs `v0.12.0`. Continuity shipped as a file you
carried to holders by hand, so a copy that fell behind kept releasing on a
deadline the owner had already revoked. This release lets the owner's signed
check-ins travel over the thread they already use, and lets a holder adopt them
on arrival.

### A check-in a stale copy can adopt

`continuity check-in -emit ENVELOPE` writes the owner-signed chain, and
`continuity merge -vault V -checkins ENVELOPE` adopts it. The rules are the ones
the vault itself enforces: same vault and owner key, a strictly forward sequence
whose `prev` digest matches, a recomputed deadline, and every record's signature
re-verified. Merging needs no private key, is atomic, and is idempotent — a
replay reports "already current" and writes nothing, while a foreign vault, a
broken chain or a bad signature is refused with the file left byte-identical.

`continuity status -warn 6h -exit-code` turns staleness into an exit code a
monitor can branch on: 10 due soon, 11 releasable.

### The watcher adopts before it judges

`continuity watch -checkins A[,B]` merges arriving envelopes *before* deciding
whether the deadline passed, so a holder who receives the owner's proof while
preparing a release no longer reports a deadline the owner already revoked.
Adoption is forward-only and same-chain only, and a refused envelope does not
move the watch state — the next genuine check-in still lands.

### The envelope rides the thread

`spore msg checkin -to HOLDER -session SID -checkins ENVELOPE` sends an envelope
the owner already signed over an open ratchet session: no owner key, no new
transport, nothing extra for the carrier to learn. `spore msg recv-e2 …
-continuity-vault V` merges it as it arrives — one line, no file copying, no
manual `merge` — with the same checks as `merge` and an atomic write.

A message that claims the type but fails verification is reported as a refusal
and changes nothing: not adopted, not recorded as a chat body. Without the flag
the receiver still names the vault and sequence and says it did not adopt, so the
artifact is visible before a copy exists. No chain or ratchet wire-format change:
`spore/continuity-checkins/v1` rides inside the existing encrypted frame, and an
older peer shows it as a message instead of adopting it.

### Everything else in the range

- `docs/PAY_IN_XMR.md` — the buyer walkthrough behind the v0.11.0 Monero work:
one thread, one wallet payment, a dual-signed receipt, with the honest line first
(`msg pay` does not move XMR; it refuses rather than print PAID over a transfer
that never happened). It is anchored from ONBOARDING, and the `msg invoice`
example in `MONERO_SETTLEMENT.md` now shows the real `-to -session` shape.
- The provenance check v0.12.0's notes described landed just after that tag and now
runs in the gate suite: `scripts/release-provenance-verify.sh` verifies the assets
of the release the notes call current with `slsa-verifier`. A check that runs and
fails is a failure; an absent tool or an unpublished tag is a named skip.
- `scripts/rehearsal-continuity-checkin.sh` — the live rehearsal, with its own
loopback ports and workspace: a simulated carrier, a real mailbox relay, two CLI
identities and a running inbox.

### What was verified, and what was not

The continuity package tests cover the envelope parser, adoption, replay and
refusal byte-identity; an ingestor test drives a real ratchet session through the
same `ingest()` both transports call; the rehearsal ran green on Windows Git Bash
and on WSL2 Ubuntu, where the holder's copy went `checkins=1 → 2 → 3`, verified
and byte-identical to the owner's, with a foreign vault refused in between and
ordinary chat unaffected.

Honest limits: the rehearsal's carrier is the DERO wallet-RPC simulator, not the
network, so fee and block-timing behaviour is untested; its vault is sealed to a
throwaway recipient key because adoption needs no key, so release decryption is
covered only by the continuity tests. `watch` remains metadata-only, and adoption
proves the owner's chain forwarded — not that the owner is alive right now.

No wire-format change.

### Assets verified after publication

All six binaries were downloaded from this release on 2026-11-10 and checked three
ways: against `SHA256SUMS`, through
`scripts/release-provenance-verify.sh --tag v0.13.0 --all` running `slsa-verifier`
v2.7.1 against the tag's `multiple.intoto.jsonl`, and by executing the published
`spore-windows-amd64.exe`, which prints `spore v0.13.0`.

| Asset | SHA-256 |
|---|---|
| spore-darwin-amd64 | `e595e2abadebd313d365d72078f5dd44ede9e01d16208fc2043353f20510ce3e` |
| spore-darwin-arm64 | `ed25b567c3b93c066c8c8663bf3cbd76df28a1df3a753010777f3d265c714875` |
| spore-linux-amd64 | `d1c944f31395a954881693e0ad23bd40211f201edce99e51835a0ef50d3ef790` |
| spore-linux-arm64 | `3b733d216c713cf1a929ff4d155e80e54a716a66d8493e442e7e447bb9c0a4a9` |
| spore-windows-amd64.exe | `62b65d71580f3ac252f8cc6a6ac9ea4d72cb45b213d07ee7ef2eeaa0b470fd71` |
| spore-windows-arm64.exe | `6df4697a4ece3335de8503d1c5c84ca8f22e7c80ce56f52af7fe5b7d43cb17fa` |

Every `sha256sum -c SHA256SUMS` line reported `OK`, and the verifier reported each
of the six assets `ok` with `--source-uri github.com/liqdmetal/spore --source-tag
v0.13.0`. The tag itself was pushed with the pre-push hook's documented
`--no-verify` hatch: a tag-only push carries no branch refs, so lefthook reports
`no matching push files` and the fail-closed guard refuses to read that as a pass.
The tagged commit had already run and passed the full gate suite
(`ALL GATES GREEN — spore@2d76443`) before the tag existed, and the binaries'
trust rests on the workflow's attestation verified above, not on that local run.

## v0.12.0 — a Tor probe you can run yourself, with fallbacks that name themselves (2026-11-09)

5 commits, 10 files, +1092/−16 vs `v0.11.1`. The first release since v0.11.0 where the
product itself moved, and it moves in the direction the docs kept promising: a claim
you can test instead of one you have to trust.

### `spore doctor -tor`

`spore doctor -tor` dials every carrier row from ONBOARDING.md through a SOCKS5 proxy
(Tor's SocksPort by default) and prints the payload each one returned: `chainId 0x2105`,
`getHealth ok`, a real Tron block ID, an Esplora tip, Cosmos `node_info`, a TON
masterchain seqno, the relay page, and — with `-store` — the mailbox route.

- **Bodies, not status codes.** A 200 is often a Cloudflare challenge page, and
  TronGrid answers 403 while working fine direct. Each row must show evidence or fail.
- **The dialer is stdlib SOCKS5 CONNECT** — no new dependency — and there is no direct
  fallback, because a probe that silently bypassed the proxy would report a green table
  for traffic that never touched it.
- **The circuit names itself.** An exit check reports the IP, and a SOCKS proxy that is
  not Tor is labelled as such rather than presented as a Tor result.

### Fallbacks that name themselves

A carrier now lists its documented endpoint first and the public mirror behind it. The
first endpoint that returns real evidence passes the row, and the note names it *plus*
why the other failed: `fallback solana-rpc.publicnode.com answered: getHealth ok;
api.mainnet-beta.solana.com: Your IP or provider is blocked from this endpoint`.

Both alternatives were rejected on purpose. Hardcoding one endpoint made a working
carrier a permanent red row (the official Solana RPC refuses Tor exits). A quiet
fallback would have hidden that the documented endpoint stopped working. Measured on
two circuits: TronGrid 403'd every user-agent from one and answered normally from
another, which is why the row is a measurement and the table says so.

### What the live runs changed in the docs

Solana and Tron rows now name the `publicnode` endpoints and explain why. "What was
measured" records the circuits and the per-exit caveat. And one failure was the probe's
own: the Cosmos REST gateway returns `default_node_info`, which the check did not accept,
so a healthy carrier failed — fixed with the real body shape pinned in a test.

### A release that cannot half-land

v0.11.1 shipped its notes while three install pins still said v0.11.0. A new gate now
compares the newest RELEASES.md heading with the README release row, both README pins,
the slsa `--source-tag`, and the ONBOARDING `vTAG`, failing on any disagreement or a pin
that vanished. It runs pre-push and inside release-readiness.

No wire-format change.

### Assets verified after publication

All six binaries were downloaded from this release on 2026-11-09 and checked four ways:
against `SHA256SUMS`, against each asset's own `.sha256`, against the digests in
`multiple.intoto.jsonl` from the tag run, and against that attestation's signature.

| Asset | SHA-256 |
|---|---|
| spore-darwin-amd64 | `e89e4fbfec9d502e4b18dd78514cc49ae2cf0e908b74a237298d52bb688e1f3d` |
| spore-darwin-arm64 | `adb633d33eac1ec5df079963c68e8440db4c1f5371950a3125d2168986ab3661` |
| spore-linux-amd64 | `69cb5af2902018824c3563c308add9ab1675ad83072037553d12f5c61c8cf8e5` |
| spore-linux-arm64 | `616576ee8805adee20e49c2160f653228bceb6a043186490d15cbe22f3fcd2a1` |
| spore-windows-amd64.exe | `f770a1f4b6f86dfeae1205f324e0d627d379e79909615c64936a6f24589c72af` |
| spore-windows-arm64.exe | `6b666fcd5122c6ace9618b58a5e18da0720b5d7cc8ae3b9739629a88300fe739` |

Every `.sha256` file agreed with its asset, and every asset name appeared as a provenance
subject with the same digest. The signature itself was then checked, not only the payload
it covers: `slsa-verifier` v2.7.1 verified all six assets against `multiple.intoto.jsonl`
with `--source-uri github.com/liqdmetal/spore --source-tag v0.12.0`, and `--all` reported
each of them `ok`. The earlier digest comparison had decoded the DSSE payload, which shows
the payload agrees with `SHA256SUMS` but not that this repository's release workflow signed
it; the verifier run is what establishes that, so the gate suite now carries it
(`scripts/release-provenance-verify.sh`, run against the release these notes call current).
Where `slsa-verifier` is absent, the tag is unpublished, or GitHub is unreachable, that
gate prints its reason and a skip — never a pass it did not earn.



## v0.11.1 — Tails/Whonix onboarding, and Tor reachability measured (2026-11-09)

8 commits, 8 files, +281/−84 vs `v0.11.0`. No product code changed: the binaries
are built from the same source as v0.11.0, so behaviour is identical. What moved
is who the client is for, and what the docs are allowed to claim.

### An amnesic-client path

[ONBOARDING.md](ONBOARDING.md) now has a Tails/Whonix section: no-root install,
the `SPORE_HOME` choice between amnesia and Persistent Storage, the hosted-mailbox
recipe, an onion-service recipe for `spore serve`, and a carrier-by-carrier Tor
table. Every carrier has a Tor path except the UDP sidecars, which have none by
construction.

### Reachability that was measured, not guessed

The table is filled from probes through a real Tor circuit (2026-11-09, exit
`109.70.100.9`), sent with the client user-agent, checking response **bodies**:
Base (`0x2105`), Solana `getHealth`, TronGrid and `tron-rpc.publicnode.com`,
Blockstream Esplora, toncenter, Cosmos publicnode and the damus relay all
answered. Three traps are recorded because they mislead: `mainnet.base.org`
returns 200 with a Cloudflare challenge page, TronGrid 403s a bare `curl`
user-agent while accepting the Go one, and `mempool.space` fails direct as well,
so that one is not a Tor finding.

### The rehearsal that was forcing the docs to lie

The v0.9.0 release-day rehearsal applied its frozen patches to a moving `HEAD`, so
every later docs commit read as a broken freeze and the cure each time was to
re-derive the patch — the opposite of frozen. Worse, README and ONBOARDING could
only keep matching while they called the Base EVM deployment "pending". Both
rehearsal scripts now extract their tree from the patch base (`cb1e74c`,
overridable with `SPORE_RELEASE_REHEARSAL_BASE`) and take the current tooling, and
the original frozen patch is restored byte for byte.

The EVM row stays at "deployment pending" on purpose: `KnownMailboxDeployments`
ships empty until a Base deployment publishes its §3 receipt, and
`TestDocClaimsMatchRegistryState` refuses a doc that flips first. No wire-format
change.

## v0.11.0 — Monero settles end to end, and a job becomes a signed receipt (2026-11-09)

52 commits, 78 files, +14,131/−279 vs `v0.10.2`. This is the first release since
v0.10.0 where the product itself moved, and both features are optional by
design: a provider chooses whether a receipt exists at all, and Monero billing
is still behind `-xmr-unverified`.

### Monero settles through `bill watch`

- **XMR is a money asset** — `2.5xmr` is billable beside `25dero`, with
  piconero exactness: a sub-piconero amount is refused, not rounded.
- **Per-order subaddresses** — `spore bill address` issues one fresh
  subaddress per order, labels it, and records it in the ledger `bill watch`
  reads back. Attribution no longer depends on a hand-written map.
- **`bill watch -xmr-unverified`** — a confirmation floor, a hold on
  unattributed payments, and the five guards in
  [MONERO_SETTLEMENT.md](MONERO_SETTLEMENT.md) §5, with a mock-RPC test in the
  shape `internal/xmr` uses.
- **Digest, not Basic** — the wallet RPC refuses Basic outright. The poller
  authenticates the way `internal/xmr` does; the live run found this, not a
  mock.
- **`bill reconcile`, and drift at startup** — the issued-address ledger is
  diffed against the wallet's `get_address`, each proposal names the command
  that adopts an address only the wallet knows, and `bill watch` reports drift
  when it starts, so an unrecorded address is visible before a payment lands
  on it.
- **The live round trip is done** — one real payment carried through
  provisioning into a receipt on the Hetzner wallet (MONERO_SETTLEMENT §8
  step 5), recorded in [LIVE_NODES.md](LIVE_NODES.md).

DERO bill watch no longer loses a payment held for a missing batch: its
watermark pins the way the Monero branch does, instead of advancing past a
payment it could not attribute.

### Job receipts: a signed record of work

[JOB_RECEIPT_V1.md](JOB_RECEIPT_V1.md) fixes the canonical record, and
`spore sign receipt create|sign|verify` emits and verifies it with the role's
fixed statement enforced — a signature asserting something else is refused.
Two optional records ship beside it:

- **spend** — a provider-blind accounting record with a salted commitment, so
  a client can account for money spent without the provider's participation.
- **export / tally** — the §9 rows with per-row evidence and a fixed sort, and
  the §8 aggregation rules over a directory of job receipts; `tally -proofs`
  verifies the optional `tx_proof` block that `bill watch` now attaches at
  provisioning time.

A published fixture vector and a test reproduce the §6 sign-and-verify
sequence byte for byte. The gap is named in the doc rather than implied: there
is no chain client, so `tally` can check that a receipt cites a txid you
confirmed, never that the transaction exists.

### Tron as a cheap E2 pointer carrier

`internal/tron` carries an E2 pointer in a TRON memo on the cheap tier, and
[CLOSE-FREE-ROUTING.md](CLOSE-FREE-ROUTING.md) is the carrier assessment that
priced it against the alternatives.

### The store stops losing bodies, and the tests stop lying

- `spore store sweep` lists and reclaims `.body` files with no deadline
  record, behind an age guard — the one state reap can never repair, because
  reap discovers candidates by globbing `*.exp`. `WIRE_SPEC.md` now states the
  store's concurrency contract: `Put`, `Reap` and `Delete` are serialized
  against each other, which is what closed the window that produced those
  orphans.
- The reap ticker no longer drops expired bodies that arrive without an access
  marker, with a regression test.
- Golden-file generators write atomically and are opt-in
  (`SPORE_REGEN_VECTORS=1`), so `go test ./...` can no longer rewrite
  `interop-vectors.json` under a parallel run.
- The sub-second and approval-timing tests anchor their windows instead of
  racing their own setup, which is what made the full suite fail at random.

No wire-format change: the `WIRE_SPEC.md` edits are the store contract above.

### Arming a clone is one command, and a push cannot skip it

- `scripts/setup.sh` installs the hooks and the credential guard, verifies
  both, and exits non-zero naming the exact command to run; `--check` audits
  without changing anything.
- The pre-push shim fails closed: an empty diff range refuses instead of
  skipping, and a same-tree force push (a reword) is recognised as nothing to
  gate rather than reported as a bypass.
- A duplicated GitHub account in the credential store is refused fast at push
  time and reported at arm time — the ambiguity used to hang a push on a
  picker no terminal can answer.
- `--check` warns when `go`/`gofmt` are not on PATH, because the gates fail
  closed and a push otherwise dies at `go build ./...` in 30 ms.

### Gates that fail for real reasons

- Gate runs are serialized: a busy machine reports itself instead of reading
  as a slow gate, and the timings log keeps the history honest.
- `-race` finds a C toolchain itself on Windows instead of dying on a bare
  PATH, and the sepolia self-check names what failed instead of exiting in one
  silent second.
- The rehearsal cleanup trap can no longer fail an otherwise green run.
- `scripts/defender-exclusions.ps1` excludes the Go build paths from Defender
  real-time scanning: measured 58.5 → 21.4 Defender CPU-seconds per two `-race`
  runs, and 55.5 s → 41.5 s for the gate under contention.

### Artifacts

All six targets (linux/darwin/windows × amd64/arm64) build on GitHub Actions
from the tag, each with a `.sha256` sibling plus `SHA256SUMS`, and
`multiple.intoto.jsonl` from the SLSA generic generator pinned at `v2.1.0`:

```bash
slsa-verifier verify-artifact spore-linux-amd64 \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/liqdmetal/spore --source-tag v0.11.0
```

Attestation attaches on tag-push runs; a manual workflow-dispatch rebuild of an
existing tag skips it. As in v0.10.x this ships `cmd/spore` only — the in-repo
Go `cmd/spore-peer` is built from source when needed.

`spore version` reports `v0.11.0`.

## v0.10.2 — release notes come from the tag annotation (2026-10-25)

No messenger code changed since v0.10.1. One pipeline fix, proven end to end.

- `publish` no longer creates releases with `gh release create --notes-from-tag`.
  That flag reads the tag from the local checkout and silently falls back to the
  commit subject when the annotation is not there — which is why the v0.10.1
  release page showed a one-line body. The step now reads the tag object through
  the API (falling back to the commit message for a lightweight tag) and creates
  the release with `--notes-file`.
- The v0.10.1 release body was corrected in place to its tag annotation.

All six targets build on GitHub Actions from the tag, each with a `.sha256`
sibling plus `SHA256SUMS`, and `multiple.intoto.jsonl` from the SLSA generic
generator pinned at `v2.1.0`:

```bash
slsa-verifier verify-artifact spore-linux-amd64 \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/liqdmetal/spore --source-tag v0.10.2
```

Attestation attaches on tag-push runs; a manual workflow-dispatch rebuild of an existing tag skips it — check the release for `multiple.intoto.jsonl` before verifying.

`spore version` reports `v0.10.2`. Behaviour is identical to v0.10.1.

## v0.10.1 — first pipeline-built release, with SLSA provenance (2026-10-25)

No messenger code changed since v0.10.0. This tag ships the same source built
end to end by `.github/workflows/release.yml`, and it is the first release that
exists because of that pipeline rather than a local cross-compile.

- All six targets (linux/darwin/windows × amd64/arm64) build on GitHub Actions
  from the tag, each with a `.sha256` sibling plus `SHA256SUMS`.
- `multiple.intoto.jsonl` comes from the SLSA generic generator pinned at
  `v2.1.0` and covers all six digests:

  ```bash
  slsa-verifier verify-artifact spore-linux-amd64 \
    --provenance-path multiple.intoto.jsonl \
    --source-uri github.com/liqdmetal/spore --source-tag v0.10.1
  ```

- A dispatch rebuild or a re-pushed tag replaces the binaries and drops the
  previous attestation before uploading, so stale provenance can never sit
  next to new digests.

`spore version` reports `v0.10.1`. Behaviour is otherwise identical to
v0.10.0, which stays published without provenance.

## v0.10.0 — iroh E2 body store, peer transport, and E2-over-peer PUT (2026-10-25)

Bodies can live somewhere other than a relay: content-addressed storage with
portable BLAKE3 locators, fetched over disk, a peer, or an iroh sidecar.

- **Iroh E2 store** — `iroh://`, `disk://` and `peer://` schemes, a Rust
  `spore-iroh` sidecar, and **E2 Pointer V2** on the ratchet wire protocol
  carrying the locator. Peer discovery, the peerstore server and device
  approval moved with it.
- **Wired into production** — the iroh config moved out of the dead `e2Store`
  path into `newE2BodyStore`, the constructor the send path actually calls, so
  the schemes work outside tests.
- **iroh-blobs 0.103.1** — 0.100 through 0.103.0 are yanked from crates.io.
- **spore-peer PUT** — `{"put": {"cid": "<64 hex>", "body": "<hex body>"}}`
  stores a ciphertext on the peer with a 24-hour expiry and confirms receipt,
  so an encrypted body can travel to the peer directly, bypassing the relay.
  The transport is unauthenticated: trusted LAN or VPN only.

### Artifacts

Six statically linked Go binaries (`CGO_ENABLED=0`), one per target —
linux/darwin/windows × amd64/arm64 — each with a `.sha256` sibling plus
`SHA256SUMS`, built and attached by `.github/workflows/release.yml` when the
tag is pushed. The shipped linux/amd64 artifact was downloaded from the
release and run; the full `spore demo` lifecycle was exercised on Windows
amd64 and Linux amd64 on the same source.

Two gaps, named rather than implied: this release has **no SLSA provenance**
(v0.7.0–v0.8.6 shipped `multiple.intoto.jsonl`; this build is attested only by
its workflow run and checksums), and it carries **no `spore-peer` binaries** —
neither the in-repo Go `cmd/spore-peer` nor the historical Rust peer/sidecar are
built by that workflow (build `cmd/spore-peer` from source when needed).

It also settles the numbering: v0.10.0 supersedes `v0.9.0` (tagged, never
released) and `v0.5.1` (a stray tag with no assets), and is a minor bump
because the store and peer transport are features.

## v0.9.0 — fabric refusals counted, prekey health in status and doctor, and the mailbox ships (2026-10-16)

Operator-visible health for the encrypted E2 path, plus the work that
landed since v0.8.6.

- Fabric refusals are counted and persisted per state directory, and
  `status` reports the count. A refused fabric is now visible instead of
  silently dropped.
- `status` and `doctor` warn on prekey pool health, and `doctor -json`
  emits the `spore/doctor/v1` read-only report (no network, no store
  writes, no key material). `docs/status-v1.schema.json` pins the status
  shape, checked by `scripts/verify-status-schema.py`.
- The prekey pool gains validation, persistence, throttling, and
  count-failure handling, each covered by tests.
- `ONBOARDING.md` gains a section for the new health checks.
- Also in this release: the encrypted incident pager, private DAO review
  and work-order handoff protocols, persisted derosim wallet state across
  restarts, mailbox deploy units with the wallet RPC login kept out of
  argv, and a scheduled fuzz soak that keeps and reports what it finds.

**Superseded by v0.10.0.** This tag was never published with binaries, and the
work since has shipped as v0.10.0, the current production release.

## v0.8.6 — the station pages you: watch mode, Prometheus, and a daily drill (2026-10-05)

Ten commits that turn the always-on approver station into a fully
observable, gated, alerting service — plus one fix the new CI exercise
caught before it could bite.

- `station-health.sh` gains `-w`/`--watch`: a live tripwire that follows
  the heartbeat log and stops non-zero on the FIRST violation or malformed
  line. It follows with a pure-bash chunked reader — GNU tail block-buffers
  its stdout when piping, which stalled small-append delivery indefinitely
  (a violating heartbeat could sit untripped; found by the new sentinel and
  proven with a >4KB flush experiment) — and it follows copytruncate and
  rename rotation, exits 2 (never a silent pass) when the file vanishes or
  cannot be reopened, and exits 130 on Ctrl-C.
- `-prometheus`: `spore msg approval-metrics` renders the summary as the
  Prometheus text exposition format (`spore_approval_*` gauges: volumes,
  statuses, skip reasons, locks live/orphaned/oldest age, oldest-pending
  age, outbox latencies) for a scraper or the node_exporter textfile
  collector.
- Multi-queue scraping: repeated `-dir` puts several pipelines into ONE
  exposition, every series labeled `queue="..."`; `-dir path=name` gives a
  station a friendly label instead of a raw path. Zero or one plain `-dir`
  keeps the v0.8.5 output byte-identical (proven against a pre-refactor
  binary capture). Multi-queue refuses `-out-dir` and `-state-dir` — outbox
  and ledger latencies belong to one pipeline.
- `station-health-alert.sh`: an example alerting wrapper — runs the gate in
  `-w` mode and POSTs one JSON object (source, at, host, file, exit_code,
  text, detail) to a webhook on the first trip (posts as-is to Slack
  incoming webhooks), then resumes watching after a cooldown. `--dry-run`
  tests the whole path without a receiver; `--once` exits with the gate's
  code for cron/systemd supervision and 4 when delivery itself fails; the
  webhook can come from `STATION_HEALTH_WEBHOOK` so the secret stays out of
  argv.
- `approval-drill-watch.yml`: a daily sentinel in the pin-freshness pattern
  — the real-process double-sign drill, the watch self-metrics live smoke,
  and a live fire of the health gate in batch AND `-w` mode (healthy holds,
  an orphan trips, a vanish exits 2). Opens and updates one tracking issue
  on red, auto-closes on green. It earned its keep on day one: its watch
  exercise exposed the tail-buffering stall above.
- The three machine-readable renderings of `approval-metrics` (`-json`,
  `-envelope`, `-prometheus`) are mutually exclusive by validation, and the
  latency-family rendering is pinned byte-exact by test.

Runbook §3.2/§3.3 document the gate and the wrapper; §5 documents the
shared-textfile patterns.

## v0.8.5 — the heartbeat names its station, and the log gets a health gate (2026-10-05)

Everything an operator needs to scrape and gate an always-on approver
station from one JSONL file, on top of v0.8.4.

- `-metrics-json` heartbeat mode: `spore msg approve -watch -metrics-every 1m
  -metrics-json` emits each self-metrics report as **one compact JSON line**
  on stdout — the exact `approval-metrics -json` object per line, scrapeable
  by log dashboards.
- Every heartbeat carries `station`: the emitting station's hostname (the
  same tag its signing locks name as holder) and PID, so several stations
  teeing into one aggregated JSONL stream stay distinguishable. Pre-v0.8.5
  lines have no `station` object; parsers must tolerate its absence.
- `spore msg approval-metrics -envelope` emits the exact same compact
  heartbeat line, one shot with no `-watch`, so a cron scrape appends to the
  file the live station already writes. `-json` and `-envelope` are
  alternative output formats; passing both is refused with exit 2.
- `scripts/station-health.sh` turns the JSONL log into a pass/fail gate:
  non-zero exit on orphaned signing locks, lock ages at/over the 60 s
  stale-break line, pending requests at/over the 15-minute approval expiry,
  malformed heartbeat lines, or a log with no heartbeats at all. Wire it
  after the `tee` (runbook §3.2).
- The audited spore-peer contract pin advanced to `2918e2b62088` (spore-peer
  main; nine fuzzing-infrastructure commits, no wire-format change) after
  the contract suite ran green against it — release and interop artifacts
  build at that pin.

## v0.8.4 — idempotent batch approve (2026-10-05)

One fix that un-reddens the release pipeline: batch approve is idempotent
over its own output. A rerun that finds its own valid approval at the
output path (a race loser arriving just after the winner released the
lock, or a plain rerun) skips as `already signed` instead of failing on
exclusive-create; a foreign or corrupt file at that path keeps the loud
failure, so a rerun never overwrites one. This makes the Linux CI race
suite deterministic — and main green again.

## v0.8.3 — the station watches itself (2026-10-05)

Two items on top of v0.8.2: the queue watcher degrades gracefully through
filesystem races instead of crying failure, and an always-on station reports
its own pipeline health on a schedule.

- Watcher filesystem races are handled quietly: a request deleted between
  the directory scan and its read is skipped (`request vanished mid-scan`)
  instead of failed, and the metrics lock view flags orphaned locks — a lock
  whose guarded request file is gone — as `(request gone)` residue.
- A `-watch` approver station can self-report: `-metrics-every 10m` prints
  the full `approval-metrics` summary on stdout once per period (`0`
  disables), so an always-on station shows its own queue, ledger, locks, and
  outbox latencies without a second terminal.

## v0.8.2 — operator visibility for the approval pipeline (2026-10-04)

Four hardening-and-visibility items on top of v0.8.1: the approval pipeline
now shows its live contention, the replay guard is proven on every chain,
the TTL has teeth at its worst moment, and a closing window announces
itself.

- `approval-metrics` gains a live lock view: the `locks` section reports how
  many signing locks are live in the queue right now, with each holder
  (`host/pid`) and age — operator-visible contention and crash recovery, in
  both text and `-json`.
- The requester-side replay guard is now proven end-to-end in the two-device
  loops for every chain: DERO reruns the send with the same approval (refused,
  no second transfer), Solana retries after an ambiguous broadcast (refused,
  exactly one `sendTransaction` ever reached the node).
- The 15-minute TTL is proven at its worst moment: an approval that expires
  between signing and the send rerun is refused before the nonce burn and
  before any broadcast.
- The send rerun warns on stderr when an approval has under two minutes of
  TTL headroom left — it still broadcasts, but a stalled handoff announces
  itself before it becomes an expiry.

## v0.8.1 — second-device capability approvals, concurrent-station hardening (2026-10-04)

**One line:** a `spore` send no longer moves value on its own — the exact
chain, recipient, amount, and pointer must be countersigned by a second
device holding a different key, and the nonce can broadcast at most once.

29 commits, 31 files, +7,800/−159 vs `v0.8.0`.

### The model

`spore msg send-e2 -require-approval APPROVER_PUBLIC_KEY_HEX` does not
broadcast. It writes a signed *capability request* — an envelope pinning the
exact chain, sender, recipient, amount, E2 pointer, session, a 15-minute TTL,
and a random 16-byte nonce — and exits with instructions. A second device
reviews and signs the request; the requester reruns the *same* send with
`-approval-file SIGNED.json`. Before broadcasting, spore burns the nonce into
an exclusive-create replay ledger, so a retry after an ambiguous RPC result
can never double-send. Escrow/HTLC is refused on the capability path by
design.

### Multi-chain gates

| action | chain | payable |
|---|---|---|
| `dero.transfer-with-pointer` | dero | yes, `amount_atomic > 0` |
| `evm.deliver-with-pointer` | evm | no, `amount_atomic` must be 0 |
| `solana.deliver-with-pointer` | solana | no, `amount_atomic` must be 0 |

The EVM gate targets the MyceliumMailbox delivery path and refuses
`-amount` outright — never silently underpay. The Solana gate re-verifies the
inbox PDA pre-broadcast.

### Approver CLI toolbox

```bash
spore msg inspect-approval -file ENVELOPE.json [-state-dir D] [-json] [-require-approver HEX]
spore msg list-approvals -dir QUEUE -state-dir D        # one-line queue table
spore msg approve -request FILE -identity KEY -out FILE [-confirm]
spore msg approve (-request A,B | -request-dir DIR) -identity KEY -out-dir DIR [-confirm] [-json] [-state-dir D]
spore msg approve -request-dir QUEUE -identity KEY -out-dir DIR -watch [-every 30s]
spore msg approval-metrics [-dir QUEUE] [-out-dir OUTBOX] [-state-dir D] [-json]
```

- **Batch signing** aggregates per-request outcomes (`signed` / `skipped` /
  `failed` with a reason) instead of aborting at the first bad file; skips
  cover already-signed, invalid, expired, replay-spent, and other-approver
  envelopes. Without `-confirm` everything is a dry run.
- **`-watch`** turns the batch into an always-on approver station: it rescans
  the queue until SIGINT/SIGTERM and stays quiet about requests it has
  already reported.
- **`list-approvals`** prints the queue table and, on request, ready-to-run
  requester rerun commands — the handoff from approval to broadcast is a
  copy-paste.
- **`approval-metrics`** summarizes queue history, the signed-approval
  outbox, and the spent ledger — pending age, signed counts, approval→post
  latency — as text or JSON.

### Concurrent-station hardening

Multiple approver stations on the same queue are safe by construction:

- Every signing path takes a per-request sibling lock
  (`<request>.lock`, `O_CREATE|O_EXCL`, owner-stamped `<hostname> <pid>`).
- A live foreign holder is a quiet skip; the next scan re-classifies the
  request as already signed.
- Locks self-heal: a holder that crashes mid-sign is broken immediately when
  the lock provably names a dead process on the same host, otherwise once it
  ages past the 60 s TTL. Remote or unknown owners stay TTL-only — a PID from
  another host means nothing locally.
- Outputs are exclusive-create, so a rerun never overwrites an existing
  approval.

Proven by an 8-station in-process race test and a live two-process watch
station drill: two real OS processes race the real watch cycle over one
shared queue and outbox, and each request is signed exactly once.

### EVM deployment-day tooling

- `spore contract estimate` — the funding math as one command.
- `scripts/sepolia_rehearsal.sh` — hermetic Phase-A rehearsal: stub chain,
  no faucet, no live dependencies.
- Pre-staged shipped default-mailbox defaults.

### For operators

`docs/APPROVAL_RUNBOOK.md` is the end-to-end workflow: the model (§0),
requester and approver flows, watch stations, batch rules, metrics (§5), and
operating notes.

### Verification

189 tests in `cmd/spore`, including two-device end-to-end approval loops over
the real simulated DERO, EVM, and Solana surfaces, deterministic metrics
tests, the concurrency race suite, the two-process station drill, and
settlement outbox crash tests. All gates green at the tag.

### Artifacts

Release binaries (built from `71fcdbb`, stamped `v0.8.1`): linux amd64/arm64,
darwin amd64/arm64, windows amd64 — checksums in the release directory
(`SHA256SUMS`). Build from source:

```bash
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=$(git describe --tags --always)" \
  -o spore ./cmd/spore/
```

## Earlier releases (v0.8.0 and older)

This file starts at v0.8.1. Every tag before that was described in its tag
annotation — the text the modern release pipeline uses for release notes — so
the table keeps the whole tag history in one place. Dates are the tags' own;
v0.1.0–v0.3.0 are lightweight tags, so their row shows the subject of the commit
they point at.

| Tag | Date | Description |
|---|---|---|
| [v0.8.0](https://github.com/liqdmetal/spore/releases/tag/v0.8.0) | 2026-09-27 | the EVM carrier readied for the wire |
| [v0.7.0](https://github.com/liqdmetal/spore/releases/tag/v0.7.0) | 2026-09-23 | first release shipping the full stack for every platform |
| [v0.6.0](https://github.com/liqdmetal/spore/releases/tag/v0.6.0) | 2026-09-18 | the relay fabric (roadmap #8): F1 verbs, F2 client + drain, F3 redundancy hardening, audited in [`AUDIT-RELAYFABRIC.md`](../AUDIT-RELAYFABRIC.md) |
| [v0.5.1](https://github.com/liqdmetal/spore/releases/tag/v0.5.1) | 2026-10-22 | stray tag: repeats v0.5.0's description and carries no assets |
| [v0.5.0](https://github.com/liqdmetal/spore/releases/tag/v0.5.0) | 2026-10-22 | production-ready E2 store path |
| [v0.4.0](https://github.com/liqdmetal/spore/releases/tag/v0.4.0) | 2026-09-13 | anonymous relay hop for E2 body writes; settle CLI; green suite (37 packages) |
| [v0.3.0](https://github.com/liqdmetal/spore/releases/tag/v0.3.0) | 2026-09-05 | `docs: FULL_PICTURE — the blockchain live pager system, end to end` |
| [v0.2.1](https://github.com/liqdmetal/spore/releases/tag/v0.2.1) | 2026-09-05 | `feat: mycelium status — connection health HUD` |
| [v0.2.0](https://github.com/liqdmetal/spore/releases/tag/v0.2.0) | 2026-09-05 | `chore: gofmt liveevmsend driver` |
| [v0.1.0](https://github.com/liqdmetal/spore/releases/tag/v0.1.0) | 2026-09-05 | `feat: package mycelium v0.1.0 — version flag, peer setup guide, release binary` |

The ordering is version order, not date order: v0.5.0 and v0.5.1 were tagged on
2026-10-22 onto earlier commits, after v0.6.0 had already been cut. The v0.1.0–
v0.3.0 subjects use the project's earlier name, mycelium, which still survives
in identifiers such as the EVM mailbox contract.
