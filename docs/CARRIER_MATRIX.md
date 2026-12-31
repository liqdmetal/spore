# Spore Carrier Matrix

This project carries only the canonical 0xE2 pointer on permanent or semi-permanent
transports. X3DH handshake data, ratchet headers, and ciphertext remain in the
TTL-bound off-chain body store. A carrier that cannot carry the pointer must
return an explicit unsupported error; it must never downgrade to a legacy
one-shot message.

## Current and planned carriers

[What each carrier exposes and what survives a burn](CHAIN_PRIVACY.md)

| Carrier | Pointer transport | Body lifecycle | Delivery discovery | Burn/erase semantics | Status |
|---|---|---|---|---|---|
| DERO | Typed native payload | Off-chain TTL/reaping | Wallet/chain scan | Native payload is immutable; pointer remains | Live E2 path |
| EVM | Mailbox contract payload | Off-chain TTL/reaping | Contract mailbox | `burn(to, seq)` after delivery when enabled | live; Base deployment receipt published in LIVE_NODES.md §3 |
| Solana | Mailbox-program payload | Off-chain TTL/reaping | Inbox account scan | `burn(idx)` after delivery when enabled | Live · mainnet, redeployed 2026-12-29 ([receipt](LIVE_CHAIN_WALKTHROUGH.md)) |
| Monero | Existing payment-ID seam is too small | Off-chain TTL/reaping | Authenticated rendezvous required | No pointer burn in current seam | Explicitly unsupported for direct E2 pointer |
| Nostr | Signed event content containing pointer | Relay retention/deletion is best-effort | Relay pool + recipient tag | NIP-09 deletion request, best-effort | Carrier implementation |
| Bitcoin | `OP_RETURN` output, maximum 80 bytes | Off-chain TTL/reaping | Esplora-compatible indexer | Immutable; body-only compost | Carrier implementation |
| Cosmos SDK chains | Configured memo/message field | Off-chain TTL/reaping | Configured LCD/RPC/indexer | Chain-specific; no generic burn claim | Configurable carrier seam |
| TON | Configured comment/payload field | Off-chain TTL/reaping | Configured API/indexer | No generic burn claim | Configurable carrier seam |
| Tron | Transfer memo (tx `data` field), V1 and V2 | Off-chain TTL/reaping | TronGrid/TronScan API | No primitive; transfer is immutable, body-only compost | Cheap-tier memo carrier (`internal/tron`), shipped in v0.11.0 |
| LoRa | Radio frame via local modem bridge, V1 only (74 B / 100 chars) | Off-chain TTL/reaping | Bridge `/recv` frame log poll | No primitive; frame is immutable, body-only compost | Pager-tier carrier (`internal/lora`) behind a modem-bridge HTTP client (SX126x-class hardware or a Helium-like hotspot gateway owns the radio; no raw RF in Go; reference bridge + wire contract in `internal/lora/bridge.go` and `docs/LORA_BRIDGE.md`). V1-only: PointerV2 is refused outright (airtime budget), regional plans below 74 B maximum payload are refused rather than fragmented, and duty-exhausted sends are refused before transmission (client `/status` pre-flight + bridge 429) — bodies are fetched over IP, never fragmented over LoRa. Free airtime but duty-cycle limited (SF9 ~431 ms, SF10 780 ms per pointer per PointerAirtimeMS; ~46-84/hour at 1% duty, ~1,100-2,000/day sustained; public-network fair-use may lower the effective rate); minutes-scale latency (RX windows); lossy best-effort; NO sender anonymity on air (link-local addressing is visible to any receiver in range) |

## Carrier invariants

1. The carrier receives canonical pointer bytes only; it never receives plaintext or ratchet ciphertext.
2. Pointer parsing is strict: version, route handle, CID, and nonzero expiry must all be valid.
3. Incoming records that are not valid E2 pointers are rejected as legacy or unsupported. They are not reinterpreted.
4. Body expiry is independent of the permanent carrier record. Deleting an off-chain body does not erase an immutable chain transaction.
5. A delete/burn operation is not claimed unless the underlying transport has a real deletion primitive. Best-effort relay deletion is not the same as chain erasure.
6. Every new conversation uses E2. DERO-native short-whisper and long-body command names are compatibility aliases for the E2 pointer/body path; the old E1/native payloads remain receive-only compatibility modes; DERO's familiar whisper and long-body names are E2 aliases.

## Deployment order

1. Nostr: lowest fee and infrastructure barrier; validate relay-pool behavior and deletion semantics first.
2. Bitcoin: strongest settlement/censorship-resistance anchor; develop on signet/testnet before mainnet, and enforce the 80-byte pointer ceiling.
3. Cosmos: integrate one configured SDK chain through an explicit memo/message profile before claiming generic IBC-wide support.
4. TON: integrate one explicit API/indexer and wallet sender profile before claiming universal TON transaction support.
5. Tron: cheap-tier memo carrier — **shipped** (`internal/tron`, v0.11.0, so this
   is the profile it was built to rather than a step still to take). Pin one
   explicit TronGrid/TronScan profile (`BaseURL` + `PostPath`/`ListPath`/
   `HeightPath`, request `visible=true` so addresses arrive base58) and a wallet
   `Sender` before posting. Unlike TON, the carrier accepts both V1 (74 B /
   100-char memo) and V2 (106 B / 144-char memo); both sit under the ~200 B memo
   ceiling. No burn is claimed — a transfer memo is immutable, so delivered
   pointers are composted only off-chain via the body TTL.

Cosmos and TON are deliberately profiles/seams rather than invented universal backends. Each supported profile must document its exact transaction endpoint, message field, indexer query, fee behavior, and whether delivery is final.

## Prekey bundle discovery

`spore msg send-e2` accepts a recipient's public X3DH bundle two ways:

- `-bundle FILE.json` — a bundle saved to disk out-of-band (e.g. shared over a separate secure channel).

- `-bundle-url URL [-bundle-token TOKEN]` — fetched live via `GET /prekey` from the recipient's mailbox (`internal/mailbox`'s `PUT/GET /prekey` route), optionally through a bearer-token-gated `HandlerToken` mailbox.

These are mutually exclusive; the CLI refuses both or neither. Discovery is a transport convenience only, never a trust boundary substitute: `EstablishInitiator` still verifies the fetched bundle's `SPK_sig` against the caller-supplied `-pinned-sig`, so a compromised or malicious mailbox can at worst withhold or serve a stale bundle (causing `send-e2` to fail loudly) — it cannot forge a bundle that passes signature pinning, and the discovery request is a bodyless GET that never carries plaintext, ciphertext, or any private key material.

### Single-use batches (the OPK guarantee at the serving layer)

`PUT /prekey-batch` accepts N **pre-signed public bundles** (generated offline by `spore prekeybatch gen` — the identity/SPK private keys never reach the mailbox). `GET /prekey` **pops one bundle per request** (durable before the response), so two senders can never receive the same one-time prekey. On exhaustion the mailbox falls back to the static `/prekey` bundle when one was published (degraded 3-DH mode, documented in `docs/RATCHET.md` §10), else 404. Restart never resurrects a popped bundle.

## Off-chain body stores and direct E2 peer

`-store` selects where the ratchet-encrypted frame lives. Six schemes, one `store.Store` seam:

| `-store` | Who runs it | Best for / limits |
|---|---|---|
| `http(s)://host` | your mailbox or a paid Model-B operator | hosted delivery, larger attachments, managed TTL reaping |
| `nostr://relay1,relay2` | public relay commons | no operator-owned mailbox; relay retention/deletion remains best-effort |
| `disk://<directory>` | the sender | local durable E2 body; pair with `spore-peer serve` |
| `peer://<host:port>` | receiver connects directly to sender | receiver-only direct TCP fetch; no DHT, NAT traversal, TLS, or authentication |
| `iroh://` | sender writes to local Iroh store; receiver fetches through paired provider(s) | E2 Pointer V2 carries both SHA-256 CID and Iroh BLAKE3 locator; Go adapter and Windows release-binary loopback verified; public-network behavior unverified |
| `sporepeer://host:port` | nobody — only the two endpoints | the no-SERVERS endgame proper: the sender's node holds and serves; the receiver fetches P2P |

`sporepeer://` rides the spore-peer JSON subset (WIRE_SPEC §5): pair it with `-store-dir ~/.spore/hold` (where YOUR bodies live) and `-store-serve 0.0.0.0:8099` (bind the listener your contact points at). The `spore` binary then serves bodies itself — a drop-in Go replacement for `spore-peer serve --dir` — and fetches from the peer's node by CID, with sha256 verified on every hop and TTL composting on the holder's own disk (on access, or on a background cadence with `-store-reap-every`). Interoperates with the Rust `spore-peer serve/fetch` in both directions, including the old raw-body server fallback.

Honest limits of `sporepeer://`: **both endpoints must be online** for a fetch (the sender's node is the store — that is the privacy property, and the cost); the JSON subset has **no transport auth**, so anyone who can reach the port can fetch whatever ciphertext is still held (inert without the ratchet key; bind to loopback/firewall if that is unacceptable); a fetch fails with `ErrNotFound` when the sender's copy has composted — a retry cannot resurrect a reaped body.

### Direct peer flow (CLI)

The sender writes E2 frames to `disk://<directory>` and runs `spore-peer serve --dir <directory>`. The receiver uses `-store peer://<reachable-host:port>`. The Go server fetches only by CID, verifies `SHA-256(body)`, rejects expired/missing bodies, and reaps local expired files at startup and once per minute. It receives ciphertext only; it never receives ratchet keys.

The server binds to loopback by default. For two devices, use a reachable trusted LAN/VPN address and share it out of band. This is direct host-to-host TCP, not a public relay: the peer sees the serving endpoint and fetch timing, and the sender must remain reachable until retrieval. The browser UI does not expose a direct TCP listener; use HTTP/Nostr there.

### Iroh E2 carrier status

`tools/iroh-carrier/` remains experimental and is not production-certified. Pointer V2 carries both the SHA-256 ciphertext CID and the Iroh BLAKE3 locator, so receivers do not depend on the sender's local index. DERO uses compact `W=0xE221` + `I/C/D` (omitting the redundant route) to stay within the 111-byte payload-0 budget; the receiver still checks the SHA-256 CID before parsing or decrypting. Other pointer codecs carry the route and locator separately.

Local verification now covers Rust unit/process loopback tests, a Windows release-binary transfer with four concurrent writers and four parallel readers, Go Iroh-store round trips, independent indexes, codec round-trips, tampering, and the DERO size limit. CI is configured for Ubuntu/Windows/macOS format, lint, test, and release builds; no hosted run is implied. `iroh-blobs 0.103.0` is pre-1.0, and no public-network test has been run. The Minimal preset omits default relay/address lookup and does not provide NAT traversal. Provider tickets must be exchanged out of band; they are addresses, not access-control tokens. See `tools/iroh-carrier/README.md` for CLI use, limits, build/test commands, and the security boundary.

`nostr://` publishes bodies as signed NIP-01 events (`kind 1977`, tags `cid` + `exp`, content = base64 ciphertext) and fetches by content address. It requires `-store-key`: a **dedicated** signing key, because publishing to a commons is linkable by pubkey — reusing the ratchet identity or a chain key would let a relay tie storage activity to messaging identity. `spore init` generates it at `store.key`, and `panic -home` wipes it.

**Honest limits of the commons (read before relying on it):**

1. **Bodies are public-by-CID.** Anyone holding the CID can fetch the ciphertext from any relay. The CID is sha256(ciphertext), revealed only inside the ratchet-encrypted pointer, so it is unguessable — same trust model as the mailbox's content-addressed `/body/<cid>`, minus the operator. The ciphertext is inert without the per-message ratchet key.
2. **Deletion is best-effort.** NIP-09 deletion requests are advisory; a relay MAY ignore them and relays you never published to may hold copies. The real compost guarantee is the **ratchet**: consumed message keys are erased, so a lingering ciphertext cannot be decrypted. `Delete`/`Reap` shrink the footprint; they do not promise global erasure.
3. **Size cap** (256 KiB): relays reject large events. Big attachments belong on the HTTP mailbox.
4. `Reap`/`Delete` only reach bodies **we** signed. A recipient can Get a body it never Put but cannot delete it — correct, since deleting someone else's body would be a censorship vector.
5. `Len` reports locally-published bodies, not a global census: a commons has no authoritative index.

Hostile-relay defenses, all tested: served bytes must hash to the requested CID (`ErrCIDMismatch`), the publisher's signature must verify (unsigned/forged events are ignored), the `exp` tag is honoured, and **an all-relays-down outage is a distinct error — never masquerading as `ErrNotFound`**, so a network failure can't be mistaken for an expired body.

## Value carriage (pay-with-message)

`chain.PostPayload` takes an `amountHint`: native transfer value rides the SAME tx as the pointer — money and message are atomic (both land or neither does). Per-carrier truth:

| Carrier | `-amount` | Mechanism |
|---|---|---|
| DERO | ✅ supported | `PostPayloadAmount` (atomic units; 1 DERO = 100000). Wire-tested. |
| EVM | ✅ supported (calldata path) | tx `value` in wei. The mailbox-contract path is NOT payable: `(msg send-e2|msg pay) -amount` is refused there rather than silently dropping the value; the E2 carrier uses the calldata path. |
| Bitcoin | ❌ refused | backend discards the hint (dust-output value wiring not done) — the CLI refuses `-amount` rather than silently underpaying |
| TON | ❌ refused | backend discards the hint (value-bearing message not wired) |
| Nostr / Cosmos / Solana / XMR | ❌ refused | relays hold no value / memo seam / program mailbox / no E2 |

In-thread settlement (`msg invoice` / `msg pay`) rides the same rails: an invoice is a ratcheted envelope; `pay` attaches the value AND posts a payment envelope referencing the invoice id, so the proof of payment is end-to-end encrypted like everything else.
