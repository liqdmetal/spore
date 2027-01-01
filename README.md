# Spore — m³ · Multi-chain Private Messenger

**In one line:** an E2E-encrypted, **forward-private, compostable** messenger
that rides any of eight chains — you talk wallet-to-wallet, money and message
in the same atomic transaction, and everything rots on your schedule. No
central server. No VC. No token.

**Want to send your first message? → [`docs/ONBOARDING.md`](docs/ONBOARDING.md)**
Two commands: `spore init` then `spore msg send-e2 …`. (`spore demo` runs with
no chain and no wallet if you just want to see it work.)

**Using different networks?** The [Base ↔ DERO pilot](docs/NETWORK_EXPANSION.md#any-network-to-any-network)
completed a mainnet round trip with one operator and a shared encrypted body
store. The operator paid destination postage. A wallet-approved burn cleared
the Base reply slot. The next test uses two people on separate devices.
Build from source for this pilot. The v0.19.0 binaries predate routing.

**Install (checksum-verified `spore`; optional `spore-peer` when the selected
release provides a matching asset):**

The current Go release workflow targets linux/macOS/Windows, amd64 + arm64,
for `spore` only. The installers skip a missing peer asset with a notice.
`cmd/spore-peer` in this repo is a Go E2 direct-body server; it is distinct
from the historical Rust transport and is not built by this workflow.
The shared executable name does not establish protocol compatibility.

```bash
curl -fsSL https://raw.githubusercontent.com/liqdmetal/spore/main/scripts/install.sh | sh   # linux/macOS/WSL
```
```powershell
irm https://raw.githubusercontent.com/liqdmetal/spore/main/scripts/install.ps1 | iex        # Windows
```

Then `spore demo` — the full send → receive → burn lifecycle, no wallet, no
setup. Tag-push release runs are configured to attach SLSA keyless provenance;
manual workflow-dispatch runs skip it. Check the selected release for
`multiple.intoto.jsonl`, verifiable with
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier).

## Security status

**Single-reviewer, unaudited.** The protocol, the Go implementation, the
Solana mailbox program and the live receipts below were written and reviewed
by one person (the author). There is no external security audit, no published
external review record, and no bug bounty. Treat it as research-grade
software: use fresh keys and small amounts, and do not rely on it where a
defect could hurt, expose or fire someone. Details:
[`docs/SECURITY_STATUS.md`](docs/SECURITY_STATUS.md).

## Releases

**P0-6 sender authentication is complete (2026-12-28).** Spore refuses
unpinned senders by default. `msg recv` needs `-key` and an out-of-band
`-pin`; E2 receive requires a verified pinned contact in `-maildb`. Native
unsigned DERO whispers and unpinned E2 first contact each require explicit compatibility flags:
`-allow-unauthenticated-dero` and `-allow-unpinned-e2`. Details:
[`docs/SENDER_AUTH.md`](docs/SENDER_AUTH.md) and
[`docs/RELEASES.md`](docs/RELEASES.md).

| Version | Date | Highlights |
|---|---|---|
| **[v0.19.0](https://github.com/liqdmetal/spore/releases/tag/v0.19.0)** | 2026-12-31 | **Base mainnet** · [Set up the verified mailbox](docs/ONBOARDING.md#base-mainnet) with `spore init -chain evm`. Public Nostr retrieval fixed. |
| **[v0.18.0](https://github.com/liqdmetal/spore/releases/tag/v0.18.0)** | 2026-12-30 | **The browser release**: a Manifest V3 side-panel extension over your own local `spore web` daemon (typed receipt cards, contact resolution, txid dedupe, `/e2/status` probe, sole `/e2/recv` consumer, keys never in the browser); DERO wallet routes `GET /wallet/status` + plain `POST /wallet/send` behind `-wallet-rpc` + `-allow-browser-spend` with a wallet strip in the panel; an EIP-1193 / EIP-6963 EVM wallet bridge for Phantom / MetaMask / Rabby; `spore send` visibly labelled LEGACY; `/e2/send` body capped at 1 MiB; body-store HTTP handler fuzzed; single-reviewer/unaudited status and hosted limits written down; the two-machine Solana mainnet receipt; and `docs/NETWORK_EXPANSION.md` (ROADMAP §11) planning the next carriers. No wire-format break. Full history: docs/RELEASES.md |
| **[v0.17.0](https://github.com/liqdmetal/spore/releases/tag/v0.17.0)** | 2026-12-30 | **The fail-closed release**: receive paths refuse unknown senders by default — `msg recv` needs its local `-key` and an out-of-band `-pin`, mailbox receive and `msg recv-e2` require a pinned sender or contact bundle, and DERO-native unsigned whispers or unpinned E2 first contact need the explicit `-allow-unauthenticated-dero` / `-allow-unpinned-e2` flags; the Solana mailbox is live on mainnet again (SBPF v3 `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf`, burned slots skipped, real delivery → decryption → burn receipt in `docs/LIVE_CHAIN_WALKTHROUGH.md`); chain-by-chain privacy guide for ten carriers; release-reproduce script for the published binaries. No wire-format break. Full history: docs/RELEASES.md |
| [v0.16.0](https://github.com/liqdmetal/spore/releases/tag/v0.16.0) | 2026-12-27 | **The swarm release**: one file of any size, split into encrypted content-addressed pieces in any body store and fetched back with every byte verified — `spore share` writes a 65-byte ticket to a 0600 file, `spore fetch` draws pieces from several `spore serve` holders (a holder serving wrong bytes is dropped) or finds them through signed mycelium holder records with no tracker; paying holders is not built. Also `internal/bulletin` (signed, expiring public snapshots on Nostr — library only, no CLI yet); the machine-readable mailbox surface now states what it knows (signer attribution possible, pinning armed, signer-less mail, retention fate, lifetime refusal count); retention gaps closed (plaintext drafts, `-out-dir` writes, the money ledger, channel boxes); the DERO sender-privacy correction after the May 2024 disclosure; roadmap figures turned into derived tests; and the rolling fuzz corpus haul merged. No wire-format break. Full history: docs/RELEASES.md |
| [v0.15.0](https://github.com/liqdmetal/spore/releases/tag/v0.15.0) | 2026-12-08 | **The absent-vs-zero release**: seventeen fixes of one class — a surface that answered "nothing" when the truth was "never probed", or created the thing it was asked to inspect. A mailbox trim over an absent log no longer creates one; a lookup no longer creates the mailbox it looked in; a missing pin file and a stated-empty one are announced differently; a purge that removed nothing says which of four things happened; a mirror that could not be asked is no longer read as a mirror that said no; a payload no subscriber took is no longer counted as delivered. This is also the first published tag carrying v0.14.0's work (sender attribution reaches the reader, per-recipient pin lists, hash-checked store reads) — v0.14.0 was tagged locally and never pushed, so it has no GitHub release of its own. No wire-format change. Full history: docs/RELEASES.md |
| v0.14.0 — no GitHub release of its own; shipped inside v0.15.0 | 2026-12-06 | **Sender authentication reaches the reader**: the signer `internal/secure` already verified is now the signer you see — `Message.SenderSigPub` is recorded and `printMessage` prints `signed by <hex>` or `unsigned: no signature vouches for the claimed sender`, where a signed and an injected message carrying the same claimed sender used to render identically. `msg recv` gains `-pin`, and `mailbox host` reads a per-recipient `pins.json` so one tenant's contacts are never armed on another's inbox. Also the read legs that still took bytes on arrival: `DiskStore.Get` and the mailbox pull surface now refuse a body that does not hash to its CID (`ErrBodyMismatch`, 500 + `X-Spore-Cause: body-mismatch`), a burn deadline the records cannot hold is no longer stored as immortal, and retention requests that cannot be parsed no longer become "keep it for ever". A LoRa pager carrier and a network diagnostics lane in `spore doctor` round out the range. No wire-format change. Full history: docs/RELEASES.md |
| **[v0.13.0](https://github.com/liqdmetal/spore/releases/tag/v0.13.0)** | 2026-11-10 | **Continuity check-ins over the thread**: an owner's signed check-in envelope can ride an existing E2 session (`spore msg checkin`), and a holder's vault copy adopts it on arrival with `recv-e2 -continuity-vault` — same vault and owner key, forward-only sequence, verified chain, atomic and idempotent, with a foreign or tampered envelope refused and the file left byte-identical. `continuity merge` brings a stale copy current by hand, and `continuity watch -checkins` adopts before judging a deadline, so a proof that arrives while a release is being prepared is not ignored. Also the Monero buyer walkthrough (`docs/PAY_IN_XMR.md`) and the provenance gate whose verification v0.12.0 described. No wire-format change. Full history: docs/RELEASES.md |
| [v0.12.0](https://github.com/liqdmetal/spore/releases/tag/v0.12.0) | 2026-11-09 | **A Tor probe you can run yourself**: `spore doctor -tor` dials every carrier through a SOCKS5 proxy and prints the payload each one returned — `chainId 0x2105`, `getHealth ok`, a real Tron block, an Esplora tip, Cosmos `node_info`, a TON masterchain seqno, the relay page — with each carrier's documented endpoint tried first and a named public mirror behind it, so a blocked official edge reads as a fallback instead of a dead carrier. Also the gate that stops a version bump half-landing. No wire-format change. Full history: docs/RELEASES.md |
| [v0.11.1](https://github.com/liqdmetal/spore/releases/tag/v0.11.1) | 2026-11-09 | **An amnesic-client release**: `docs/ONBOARDING.md` gains a Tails/Whonix section — no-root install, the `SPORE_HOME` choice between amnesia and Persistent Storage, a hosted-mailbox recipe, an onion-service recipe for `spore serve`, and a carrier-by-carrier Tor table filled from measurements (Base, Solana, TronGrid, Blockstream Esplora, toncenter, Cosmos and Nostr all answered through a real Tor circuit; bodies checked, not status codes). Also pins the v0.9.0 release rehearsal to the patch base, so doc edits stop reading as broken freezes. No product code change: binaries behave as v0.11.0. Full history: docs/RELEASES.md |
| [v0.11.0](https://github.com/liqdmetal/spore/releases/tag/v0.11.0) | 2026-11-09 | **Monero settles end to end** (`2.5xmr` billable, one fresh subaddress per order, Digest-authenticated wallet polling, `bill reconcile` plus a startup drift check, proven with a real payment on the live wallet), and **a job becomes a signed receipt** (`spore sign receipt create|sign|verify|spend|export|tally`, role statements enforced, optional chain-proof block). Also the orphan-body sweep, serialized `Put`/`Reap`, a TRON memo carrier for E2 pointers, and gates that can no longer skip or hang. No wire-format change. Full history: docs/RELEASES.md |
| [v0.10.2](https://github.com/liqdmetal/spore/releases/tag/v0.10.2) | 2026-10-25 | First pipeline-built release: all six Go targets built on GitHub Actions with `.sha256` + `SHA256SUMS` per asset, SLSA keyless provenance attached on tag pushes, release notes from the tag annotation. Ships `cmd/spore` only — no `spore-peer` asset (the E2 direct-body server `cmd/spore-peer` is in-repo Go, built from source when needed). Full history: docs/RELEASES.md |
| **[v0.8.0](https://github.com/liqdmetal/spore/releases/tag/v0.8.0)** | 2026-09-27 | The **EVM carrier readied for the wire**: local EIP-155 signing, the loopback `spore evm-proxy` in front of read-only public RPCs, the per-chain `evm_mailbox` config seam, and a durable settlement notice outbox pinned by crash-window tests — plus the relay work-order prepare/identity boundary, DEL-escaping canonical JSON, and a reaper-watchdog staleness fix. At v0.8.0 release time, the Base deployment was planned for v0.9.0; the Base EVM deployment later shipped in v0.19.0 (receipt: docs/LIVE_NODES.md §3). |
| **[v0.7.0](https://github.com/liqdmetal/spore/releases/tag/v0.7.0)** | 2026-09-23 | First release shipping the **full stack**: `spore` (Go) for all six targets (linux/macOS/Windows × amd64/arm64) plus the Rust `spore-peer` transport for five of them, per-asset `.sha256` checksums, and SLSA keyless provenance for every binary. Installers verify before they swap anything into place. |

Pin the install with `SPORE_RELEASE=v0.19.0`, and verify a downloaded binary
the way CI does with `slsa-verifier … --source-tag v0.19.0` — full recipe in
[`docs/ONBOARDING.md`](docs/ONBOARDING.md#get-the-binary). One honest
historical caveat for the Rust peer packages described above: Windows arm64
was excluded. This does not describe the in-repo Go E2 peer or establish the
asset inventory of a newer release; check that release before installing. The
Rust peer now tags its own releases at github.com/liqdmetal/spore-peer/releases
(v0.2.0 ships five binaries with checksums and SLSA provenance).

---

## What makes Spore different

| | Signal | Session | Telegram+TON | **Spore** |
|---|---|---|---|---|
| Forward secrecy (Double Ratchet) | ✓ | ✓ | partial | ✓ |
| Post-compromise healing | ✓ | ✓ | ✗ | ✓ |
| No central server | ✗ | ✓ (onion) | ✗ | ✓ (chain + your own node) |
| **Money moves WITH the message, same atomic tx** | ✗ | ✗ | custodial bots | **✓ native (DERO/EVM)** |
| **Messages compost** (bodies expire, mailbox burns, local panic-wipe) | ✗ | ✗ | ✗ | **✓** |
| Single-use prekeys served without exposing your identity key | — | — | — | **✓** |

Settlement-native, compostable, self-hosted private messaging is an empty
category. Spore is the messaging fruiting body on the Relay/Sap settlement
rail — money and words become the same atomic object, and both rot.

## The mycorrhizal model (m³)

In a forest, trees look separate — underground they are joined by a shared
mycorrhizal network exchanging nutrients and warnings. That is Spore:

- **Trees = endpoints.** Each an independent wallet + node on its own chain.
- **Spore = the substrate underneath.** A no-relay transport letting any tree
  signal another — quietly, point-to-point.
- **m³ = the network that emerges:** trees on different chains, joined through
  one underground fabric.

## Architecture (the honest model)

Spore carries **only an opaque 74-byte pointer on-chain**. The ratcheted
ciphertext, the handshake, and the message body stay **off-chain** in a
TTL-bound store and are reaped after expiry. A permanent chain can't forget a
transaction — so Spore never pretends to. What it guarantees:

> **The message body composts. The permanent carrier retains only an opaque,
> non-decryptable pointer scrap.**

- **X3DH + Double Ratchet** (`internal/ratchet`, `internal/ratchetwire`): every
  new conversation is `0xE2`, forward-private, post-compromise healing. The
  legacy `0xE1` envelope, DERO-native whispers, and one-shot long-body path
  remain **compatibility-only** and are documented as **not** forward-private.
- **Off-chain bodies** (`internal/store`): content-addressed, TTL-evicted,
  crash-safe (the expiry record is written before the body, so a crash can
  never leave an un-reapable ciphertext).
- **Single-use prekeys** (`internal/mailbox`): `GET /prekey` pops one
  pre-signed public bundle per sender — two senders never get the same OPK.
  The mailbox never touches your identity/SPK private keys; bundles are signed
  offline (`spore prekeybatch`).
- **Durable local state**: ratchet sessions are endpoint-local, encrypted at
  rest, anti-rollback (append-only sequence log survives restart), and
  inactivity-expiring.
- **No downgrade**: an unsupported carrier refuses rather than silently
  falling back to a legacy plaintext-forever path.

## Chain / carrier status

[Chain privacy guide](docs/CHAIN_PRIVACY.md) · [Solana mailbox](solana-program/README.md)

| Carrier | Backend | Pointer transport | Compost | Status |
|---|---|---|---|---|
| **DERO** | `internal/dero` | native encrypted tx payload carrying opaque E2 pointer | body TTL | **live, mainnet** |
| **EVM** | `internal/evm` | mailbox contract / calldata | `burn(to,seq)` after delivery | **live on Base; deployment receipt published** (LIVE_NODES §3) |
| **Solana** | `internal/solana` | recipient inbox PDA | `burn(idx)` clears slot data | **live, mainnet** (redeployed 2026-12-29; delivery → decryption → burn receipt in [walkthrough](docs/LIVE_CHAIN_WALKTHROUGH.md)) |
| **Nostr** | `internal/nostr` | signed event content | NIP-09 delete (best-effort) | carrier impl |
| **Bitcoin** | `internal/bitcoin` | `OP_RETURN` (≤80B) | body-only (chain immutable) | carrier impl, signer-injected |
| **Cosmos SDK** | `internal/cosmos` | configurable memo field | chain-specific | configurable seam |
| **TON** | `internal/ton` | configurable comment | no universal burn | configurable seam |
| **Tron** | `internal/tron` | transfer memo (tx `data` field), V1 74 B / V2 106 B | body TTL; a transfer is immutable, so no burn is claimed | cheap-tier memo carrier |
| Monero (XMR) | `internal/xmr` | 8-byte payment id — **money, not a pointer carrier** | off-chain rendezvous | **payment asset: a real payment settled through `bill watch`** (MONERO_SETTLEMENT §8); the E2 pointer is refused, not downgraded |

Full carrier matrix, invariants, and deployment order:
[`docs/CARRIER_MATRIX.md`](docs/CARRIER_MATRIX.md).

## Private work coordination with RelayOS

Register an objective commitment with RelayOS, then exchange the private brief,
acceptance policy, and one deliverable through an established Spore E2 session.
The buyer explicitly accepts or rejects the exact result; signed, hash-linked
events and pending pointers live in an encrypted, expiry-pruned local store.
Crash-safe receive journaling and signed application-persistence receipts keep
carrier success distinct from peer persistence and human approval. `handoff status`
shows queued, blocked, posted-but-unconfirmed, and peer-persisted items plus the
next operator action; `handoff recover` repairs an unfinished local receive.
`spore work-order handoff --help` lists the workflow. See
[`docs/PRIVATE_HANDOFF.md`](docs/PRIVATE_HANDOFF.md) for a complete example.

This is private coordination, **not** automatic execution, independent outcome
verification, or payment. The registration export is a local observation, not a
server-signed receipt. The RelayOS adapter still implements registration only.

## SapTournament reminders

The [private tournament inbox](docs/TOURNAMENT_INBOX.md) can deliver a refund reminder over Spore E2 and verify it against the receiving device's SapTable.

## Private DAO gatekeeper review

`spore dao-review` sends private proposal evidence to an explicit pinned reviewer
roster, freezes proposal/policy commitments and membership in a signed manifest,
and collects final signed approve/reject decisions. A strict-majority approval
certificate can be verified offline against an independently authenticated review
hash, without exporting private evidence or policy. This proves scoped reviewer
approval, **not** on-chain membership, automatic voting, execution, or spending
authority. See [`docs/DAO_REVIEW.md`](docs/DAO_REVIEW.md) for the workflow,
privacy boundaries, and recovery limits.

## Payments (settlement-native)

Money rides the **same transaction** as the pointer on DERO and EVM-calldata —
atomically, trustlessly, no custody. Spore never holds your funds; your wallet
signs.

- `spore msg send-e2 -amount 5.5dero …` — pay with the message.
- `spore msg invoice -amount 25dero …` — request payment in-thread.
- `spore msg pay -invoice <id> …` — settle: money + proof ride one atomic tx.

Bitcoin/TON value carriage is refused today (their backends discard the amount
hint) rather than silently sending an unpaid message as if paid.

## CLI (everything after `spore init` picks up config defaults)

Browser UI: `spore web -e2-dir …` serves the built-in chat page; the Manifest V3
side-panel extension in [`extension/`](extension/README.md) adds a toolbar panel
that talks only to that local daemon — see
[extension/README.md](extension/README.md) for install, the `/e2/status` probe
and honest limits. With `-wallet-rpc` + `-allow-browser-spend` the same daemon
also serves read-only `GET /wallet/status` and plain `POST /wallet/send` (DERO),
which the extension surfaces as a wallet strip.

```
spore init                     # one-shot onboarding: identity kit + config.json
spore demo                     # see it work — no chain, no wallet

# Forward-private E2 (the real messenger):
spore msg send-e2   -to ADDR (-bundle F | -bundle-url URL) -pinned-sig HEX [-ringsize 8|16] [-amount 5.5dero] [-msg-file F|-]
spore msg recv-e2   [-auto-ack] [-maildb F] [-out-dir D] [-continuity-vault F] [-ntfy URL]
spore msg reply-e2  -to ADDR -session HEX      # continue a thread
spore msg forward-e2 -to ADDR -file F …        # new session, same body
spore msg sessions                             # list thread/session ids
spore msg invoice|pay -session HEX -amount N   # in-thread settlement
spore msg checkin -to ADDR -session HEX -checkins F  # continuity check-ins, adopted by recv-e2 -continuity-vault
spore msg compose | flush                      # offline send queue (HMAC-sealed)
spore msg mail add|list|block|threads|search|purge   # local contacts + search

# Prekey discovery (single-use):
spore prekeybatch gen|push|status

# Infra:
spore mailbox host|list|get    # hosted ciphertext/prekey service
spore msg recv-e2               # client-side E2 receive/decrypt
spore relay run                # store-and-forward hop (auth + backoff)
spore status | doctor          # health HUD + preflight

# Serverless (no home node): bodies live on a public Nostr relay commons.
#   -store nostr://relay.damus.io,nos.lol  -store-key ~/.spore/store.key
#   (any E2 command; dedicated key required — see docs/CARRIER_MATRIX.md)

# Compostability as a user feature:
spore panic [-home ~/.spore] [-confirm]   # verifiable local wipe of keys/state/maildb/spool

# Explicit continuity vault (no automatic fund movement):
spore continuity create -owner-key FILE -recipient-pub HEX[,HEX,...] -file PAYLOAD -out VAULT
spore continuity check-in -vault VAULT -owner-key FILE [-emit ENVELOPE]
spore continuity merge -vault VAULT -checkins ENVELOPE [-out VAULT]
spore continuity status -vault VAULT [-at UNIX] [-warn 6h] [-exit-code]
spore continuity release -vault VAULT -recipient-key FILE -out PAYLOAD [-at UNIX]
spore continuity verify -vault VAULT
spore continuity watch-init -vault VAULT -observer-key KEY -out WATCH_STATE
spore continuity watch -vault VAULT -observer-key KEY -state WATCH_STATE -notice NOTICE -outbox OUTBOX -webhook URL [-at UNIX] [-flush] [-checkins ENVELOPE[,ENVELOPE]]
spore continuity recovery-create -vault VAULT [-policy POLICY] [-quorum QUORUM] [-anchor ANCHOR] [-receipt RECEIPT] [-watch WATCH_STATE] [-notice NOTICE] -out BUNDLE
spore continuity recovery-verify -bundle BUNDLE
spore continuity recovery-restore -bundle BUNDLE -dir EMPTY_DIR

# N-of-M independent observer release:
spore continuity quorum-create -vault VAULT -threshold N -attester-pub HEX[,HEX,...] -out POLICY
spore continuity attest -vault VAULT -policy POLICY -observer-key KEY -out ATTESTATION [-at UNIX]
spore continuity quorum -policy POLICY -attestations A1[,A2,...] -out QUORUM
spore continuity verify-quorum -quorum QUORUM [-vault VAULT]
spore continuity release-quorum -vault VAULT -quorum QUORUM -recipient-key KEY -out PAYLOAD [-at UNIX]

# Optional chain commitment (opaque IDs only; posting is explicit):
spore continuity anchor-create -vault VAULT -policy POLICY -out ANCHOR
spore continuity anchor-verify -anchor ANCHOR -vault VAULT -policy POLICY
spore continuity anchor-post -anchor ANCHOR -vault VAULT -policy POLICY -to DERO_ADDR [-rpc URL] [-rpc-user USER] [-ringsize 8|16] [-receipt RECEIPT]  # password is prompted securely
spore continuity anchor-check -receipt RECEIPT -anchor ANCHOR [-rpc URL] [-rpc-user USER]  # wallet-history payload readback
```

Plaintext is **never** an argv flag (shell history, `ps`, and crash reports
read argv) — use `-msg-file` or stdin. Run `spore` with no args for full usage.

## Privacy model (honest limits)

- **Forward-private + compostable** on the E2 path; legacy paths are not. DERO E2 posts accept only `-ringsize 8` or `-ringsize 16`, defaulting to 16.
- **No relay**: a whisper is a real tx that P2P-fans to the recipient's node.
- **Metadata is visible**: "a tx happened at ~time" is chain-wide public.
  EVM/Solana/Bitcoin/TON expose tx metadata
  (content stays private via the off-chain ratchet body). ntfy sees "you got a
  message" + a short txid, never the body.
- **Do not count on DERO to hide who is talking to whom.** Its ring signatures
  are meant to hide the sender, but a [May 2024 disclosure](https://gist.github.com/kayabaNerve/b754e9ed9fa4cc2c607f38a83aa3df2a)
  showed that a transaction's payload could be brute-forced to reveal the
  sender, receiver, amount and payload. Older wallets hid the sender only.
  We have not verified a fix or tested spore's own DERO transactions. Bodies
  encrypted by spore's off-chain ratchet use separate keys.
- **Not for people at risk.** Spore has had no independent security audit. If
  exposure could get someone hurt, jailed or fired, use an audited messenger.
- **Immutable carriers keep the pointer scrap forever** — deleting an off-chain
  body does not erase the on-chain pointer. No protocol can promise otherwise.
- **Local plaintext**: `maildb` stores decrypted snippets for search (0600,
  purge-able); the spool stores queued plaintext (0600, HMAC-sealed). `panic`
  wipes both.
- Threat model: [`docs/SENDER_AUTH.md`](docs/SENDER_AUTH.md) ·
  wire formats: [`docs/WIRE_SPEC.md`](docs/WIRE_SPEC.md) ·
  ratchet: [`docs/RATCHET.md`](docs/RATCHET.md).

## Self-host (the privacy default)

**Three deployment postures**, from zero infrastructure to fully self-hosted:

| | **Serverless** | **Home node** (encouraged) | **Hosted** (Model B) |
|---|---|---|---|
| You run | **nothing** | chain node + `spore mailbox host` (+ optional `spore relay run`) | nothing — you pay the operator |
| Off-chain bodies | `nostr://` public relay commons (`-store nostr://relay1,relay2`) | your mailbox over TLS + token | the service's mailbox (blind courier) |
| Prekey discovery | manual bundle exchange (`-bundle FILE`), or your own mailbox | your mailbox serves `GET /prekey` | the service's mailbox |
| Who's in the middle | nobody you pay; relays see ciphertext-by-CID | nobody | the service sees traffic + timing, never content |
| Trade-off | 256 KiB body cap, deletion is best-effort (the ratchet is the real erasure) | needs an always-on box | **not metadata-private** — the operator can see IP, timing, volume and body sizes; self-host is the privacy default |

The serverless posture is the no-servers endgame: point `-store` at
`sporepeer://` (the two endpoints run everything — see the store table
above) or at `nostr://` relays, exchange bundles out-of-band, and no one
operates anything
for you. Bodies are content-addressed ciphertext on a public commons; deletion
is best-effort, so the **ratchet's erased keys are what actually makes old
messages unreadable** — see
[`docs/CARRIER_MATRIX.md`](docs/CARRIER_MATRIX.md#off-chain-body-stores-mailbox-vs-the-serverless-commons)
for the honest limits.

→ [`docs/HOME_NODE.md`](docs/HOME_NODE.md) (copy-paste) ·
[`docs/MODEL_B_SERVICE.md`](docs/MODEL_B_SERVICE.md) ·
[`docs/MODEL_B_RUNBOOK.md`](docs/MODEL_B_RUNBOOK.md)

## Build & test

```
go build ./...   # builds clean
go vet ./...     # clean
go test ./...    # all packages green
go test -race ./internal/ratchetwire ./internal/mailbox ./internal/relay   # race-clean
```

Go 1.23.1+. No CGO.

One command runs the whole pre-push suite — gofmt/vet/tests, the doc-refs
pin checker, and (when a spore-peer checkout is present next to this one)
its cargo build/fmt/clippy/test gates plus the `-race` cross-binary interop
run against the freshly built Rust binary:

```
scripts/gates.sh           # the full suite
scripts/gates.sh --quick   # inner loop: skips the Rust gates and -race/interop
```

A lefthook pre-push hook runs the full suite automatically on every
`git push` (escape hatches: `LEFTHOOK=0 git push …` or `--no-verify`).
Nothing in `.git/config` is versioned, so a **fresh clone has no hook at all**
and its pushes skip every gate without saying so. Arm the clone — hooks plus
the credential guard described below — with one command:

```
scripts/setup.sh           # install whatever is missing, then verify
scripts/setup.sh --check   # verify only; changes nothing (safe in CI)
```

It exits non-zero naming the exact fix when either guard is unarmed, and a
second run on a set-up machine changes nothing. `scripts/install-global-hooks.sh`
does the hook half on its own and self-verifies;
`scripts/verify-hooks.sh` detects drift on any machine against the committed
`scripts/hooks-manifest.sha256`.

Pushes authenticate through `scripts/git-credential-guard.sh`, a bounded
wrapper in front of Git Credential Manager. When the store holds two
accounts for one host, `git push` asks for a credential with no username, GCM
answers with an interactive account picker, and with no terminal to answer it
the push waits forever with no output — the failure that cost 120 s per push
on 2026-10-25. The guard refuses that case in under a second, naming the
accounts and the `git-credential-manager github logout` that clears the
duplicate, and kills any other helper stall after ten seconds
(`GIT_CRED_GUARD_TIMEOUT`). Enable it once per clone:

```
scripts/git-credential-guard.sh --install             # this clone
scripts/git-credential-guard.sh --install --global    # every repo
scripts/git-credential-guard.sh --uninstall           # back to plain GCM
```

`GIT_CRED_GUARD=0 git push …` bypasses it for a single command. The
pre-push gate in `scripts/gates.sh` refuses a push from a clone that never
armed it, so the omission fails the push instead of waiting for the first
ambiguity to hurt.

**Keep exactly one account per host.** GCM's store is keyed by *username*, not
by identity, so a second entry is not necessarily a second account: on
2026-10-30 this machine held `liqdmetal` and `x-access-token` whose secrets
were byte-identical and which both authenticated as `liqdmetal`. Two keys is
all it takes for every username-less credential query — every `git push` — to
hit the picker and hang, which is the state the guard has to refuse. Check it
before it bites, on a fresh clone and after any `gh`/`git-credential-manager`
login:

```
git-credential-manager github list     # expect one line per host
```

`scripts/setup.sh --check` runs the same query and refuses to call the clone
ready while two accounts are stored, so arming a clone catches the duplicate
before a push does. More than one line means a duplicate. Drop the redundant name, keeping the one
you actually authenticate as (the guard's refusal names both, so a push tells
you the same thing), then confirm the plain path works with no account named
and no token in the URL:

```
git-credential-manager github logout x-access-token
printf 'protocol=https\nhost=github.com\n\n' | git credential fill   # returns in <1s
git push                                                              # no prompt
```

The removal is local to the GCM store — no repo config, token file or
environment variable is involved — and a later `gh auth login` can re-create a
duplicate, so re-check rather than assuming it stays clean.

## Sustainability (FOSS, grassroots — no VC, no token)

Spore is BSD-3 free software. It stays free. The operator (not the protocol)
can earn from optional convenience — see [`docs/BUSINESS.md`](docs/BUSINESS.md):
hosted Model-B mailboxes, settlement rake on in-chat escrow/swaps (sap/relay-dex),
and an optional business tier. None of it is required to use Spore privately and
forever-free.

## Roadmap

See [`ROADMAP.md`](ROADMAP.md). Shipped recently: E2 (0xE2) forward-private
transport, 4 new carriers, pay-with-message + in-thread invoices, local maildb
(contacts/threads/search), offline compose queue, single-use prekey batches,
one-shot onboarding, panic wipe, multi-device state sync via `e2-device`, serverless bodies over `spore-peer`
(`sporepeer://` store backend, `spore serve` daemon, cross-binary Go↔Rust
interop tests), and direct E2 body fetch via `disk://` + `spore-peer serve`.
Next: tokenized search, in-chat settlement (escrow/swap), and documentation cleanup following the v0.19.0 Base EVM deployment (receipt: `docs/LIVE_NODES.md` §3).

## Docs

Every document, by topic: [`docs/INDEX.md`](docs/INDEX.md). The short list:

- **Start here** — [`docs/ONBOARDING.md`](docs/ONBOARDING.md) (zero to first
  message), [`docs/FRIENDS.md`](docs/FRIENDS.md) (one conversation in five
  minutes), [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) (the DERO path in depth).
- **Running it** — [`docs/HOME_NODE.md`](docs/HOME_NODE.md),
  [`docs/MODEL_B_SERVICE.md`](docs/MODEL_B_SERVICE.md),
  [`docs/NOTIFICATIONS.md`](docs/NOTIFICATIONS.md),
  [`docs/NTFY_BETA.md`](docs/NTFY_BETA.md).
- **Continuity and money** — [`docs/CONTINUITY.md`](docs/CONTINUITY.md),
  [`docs/MONERO_SETTLEMENT.md`](docs/MONERO_SETTLEMENT.md),
  [`docs/PAY_IN_XMR.md`](docs/PAY_IN_XMR.md),
  [`docs/JOB_RECEIPT_V1.md`](docs/JOB_RECEIPT_V1.md).
- **Protocol** — [`docs/WIRE_SPEC.md`](docs/WIRE_SPEC.md),
  [`docs/RATCHET.md`](docs/RATCHET.md),
  [`docs/MESSAGE_DATAFLOW.md`](docs/MESSAGE_DATAFLOW.md),
  [`docs/SENDER_AUTH.md`](docs/SENDER_AUTH.md),
  [`docs/MULTIDEVICE.md`](docs/MULTIDEVICE.md).
- **Working with others** — [`docs/PRIVATE_HANDOFF.md`](docs/PRIVATE_HANDOFF.md),
  [`docs/DAO_REVIEW.md`](docs/DAO_REVIEW.md),
  [`docs/APPROVAL_RUNBOOK.md`](docs/APPROVAL_RUNBOOK.md),
  [`docs/HOOKED_INTEGRATION.md`](docs/HOOKED_INTEGRATION.md).
- **Why and what for** — [`VISION.md`](VISION.md), [`ROADMAP.md`](ROADMAP.md),
  [`docs/USE_CASES.md`](docs/USE_CASES.md), [`docs/BUSINESS.md`](docs/BUSINESS.md).

## License

BSD 3-Clause. Spore is clean-room Go; it imports no derohe source. derohe-rs
(the Rust port used for L1) and the historical Rust `spore-peer` remain separate
BSD-3-Clause projects; the E2 direct-body server is `cmd/spore-peer` in this repo.
