# LoRa Bridge Contract — DRAFT v0.1

Status: **DRAFT — not yet implemented as a production bridge.**
The carrier client (`internal/lora`, `Backend`) already speaks this
contract. Pre-existing working-tree scaffolding implements it only as a
test/example reference, **not** as a production bridge: the in-memory
`internal/lora/bridge.go` (+ `bridge_test.go`) and the runnable example
`cmd/lorabridge/main.go`. Both are untracked scaffolding from earlier
work; neither owns a radio, persists state, or is Helium-ready. No
hardware/Helium bridge is shipped or claimed. Nothing in this document
claims live radio coverage or HNT earning.

Spore's LoRa carrier is a **pager-tier wake-up/pointer channel**, not a
data pipe. Exactly one canonical 74-byte PointerV1 (100 base64 chars)
rides the air per send; the message body is fetched over IP from the
relay/mailbox the pointer locates. The bridge owns the radio (SX126x-class
or a Helium-like hotspot gateway); Spore contains no RF code.

## 1. Conformance

- **Bridge** (server): MUST implement `POST /send`, `GET /recv`,
  `GET /status` as below, MUST refuse oversize and over-budget sends
  before transmission, MUST NOT log payloads or addresses.
- **Client** (Spore `internal/lora`): MUST run its checks in the order in
  §5 and MUST NOT retry a refused send silently.
- A bridge that cannot confirm a frame reached air MUST be configured
  with `DeliveryGuaranteed=false`, in which case the client refuses to
  send at all (`ErrDeliveryNotGuaranteed`) rather than calling a blind
  TX "sent".

## 2. Transport and binding

- Plain HTTP JSON on localhost / private LAN (`http://127.0.0.1:PORT` or
  `https://…`). No authentication in v0.1 — the bridge is trusted local
  infrastructure, like a wallet RPC. A bridge MUST NOT be exposed to the
  public internet without adding auth (out of scope for this draft).
- Client timeout default 15 s per request; response bodies capped at
  1 MiB, error bodies at 4 KiB (client-enforced).
- All requests/responses are JSON; unknown response fields are ignored,
  unknown request fields SHOULD be ignored (forward compatibility).

## 3. Payload limits

| Rule | Value |
|---|---|
| Pointer size | exactly 74 B (`PointerV1Size`), canonical `base64.StdEncoding`, 100 chars |
| Pointer validity | version byte `1`, reserved byte `0`, non-zero 8-byte little-endian burn deadline at offset 66 |
| PointerV2 (106 B) | **refused distinctly** (`ErrV2Refused`) — never degraded, never fragmented |
| Regional ceiling | 242 B for EU868 / US915 / AU868; `MaxPayload` may only lower it |
| Plan floor | effective max < 74 B → refuse (`ErrPlanTooSmall`); the carrier never fragments a pointer across frames |
| Bodies | **never** on this interface — any payload that is not exactly a V1 pointer is rejected as malformed (`ErrMalformedPayload`) |

## 4. Endpoints

### 4.1 `POST /send`

Request: `{"to": string, "from": string, "payload": string}` — `to`
required, `from` is the sender's device address (may be empty for a
bridge that attributes frames itself), `payload` per §3.

- **200** → `{"txid": "<bridge send id>"}`. The txid is a best-effort link
  identifier only — not a chain txid, not a delivery guarantee. An empty
  txid is a client error (`lora: bridge send missing txid`).
- **400** → malformed JSON, empty `to`, or non-canonical/V2 payload.
  Body: `{"error": "<short code string>"}`. Nothing transmitted, no
  airtime debited.
- **405** → wrong method. **429** → `{"error": "duty_cycle_exhausted"}`:
  nothing transmitted, nothing stored, no debit.
- **5xx** → bridge/modem fault. Client surface (exact, from `lora.go`
  `post()`): non-200 → `bridge /send: status <N>: <body, ≤4 KiB>`;
  transport failure → the raw `http` error verbatim (which embeds the
  full bridge URL — redacted at display by probeChain (D1 resolved, §10)). The caller may retry
  later (subject to §5).

### 4.2 `GET /recv?since=<seq>`

Response: `{"frames": [{"id", "from", "to?", "payload", "seq", "sf", "rssi", "at"}],
  "oldest_seq": <seq>, "cursor_evicted": <bool>}` (the two extra
  fields are advisory; older clients read only `frames`).

- Returns frames with `seq >= since`, ascending. `since` absent/invalid
  means `0` (reference bridge); clients always send it.
- `seq` is the bridge's monotonically increasing frame counter and doubles
  as the carrier's chain height (`Height()` = `Status().Seq`).
- Client filtering (not bridged): frames below the cursor, frames whose
  `from` equals the client's own address (self-send), and frames whose
  payload is not a canonical V1 pointer are skipped silently — other
  protocols may share the channel.
- **405** wrong method; non-200 → `bridge /recv: status <N>: <body>`;
  transport failure → raw `http` error verbatim (embeds the URL; redacted at display by probeChain, D1 resolved §10).


### 4.2.1 Retention policy (bounded frame log)

Two independent bounds, applied by `trimLocked` on every locked
access (mutations, /recv, /status, and at load):

- **Count cap** — `MaxRetainedFrames` newest frames are kept
  (default 10000; config: `BridgeConfig.MaxRetainedFrames`, CLI:
  `lorabridge -max-frames`; non-positive selects the default — there
  is no unlimited mode).
- **Age expiry (TTL)** — frames older than `FrameTTL` expire
  (default 24h; config: `BridgeConfig.FrameTTL`, CLI:
  `lorabridge -frame-ttl`; negative = never expires). Expiry works
  on a quiet bridge: /recv and /status trim in memory without any
  new traffic, load trims frames that aged out while down, and the
  next mutation persists the trimmed snapshot. Frames carry an
  `at` receipt timestamp on the wire for exactly this; legacy frames
  loaded from a pre-TTL state file (no timestamp) expire at once
  rather than living forever.

Trimming happens before persist, so both the in-memory log and any
persisted snapshot stay bounded. Trimming never reuses or resets
seq, and never touches duty debits.

- A `/recv?since=<seq>` whose cursor points before `oldest_seq`
  (i.e. at frames that have been trimmed or expired) returns the
  retained frames only, plus `"cursor_evicted": true` and the
  `oldest_seq`. The client can treat that as 're-sync from
  oldest_seq' — silent replay is impossible (evicted bytes are
  gone) and silent skip is impossible (the flag says so). Cursors
  inside or past the retained window report `"cursor_evicted":
  false`. `since=0` on an untrimmed log is not an eviction
  (oldest_seq is 1). The Go carrier client enforces this:
  `ListIncoming` on an evicted cursor returns `*CursorEvictedError`
  (never a partial tail), and `chain.Watch` resyncs from `OldestSeq`
  via the `chain.CursorResyncer` interface while surfacing the
  eviction once on its error channel. The Aurora shim's
  `BridgeClient.recv_full` exposes the same fields and counts each
  eviction as a `cursor_resyncs` metric.

### 4.3 `GET /status`

Response (counts only — safe for `spore doctor`):

```json
{"airtime_used_ms": 1800, "airtime_budget_ms": 36000, "duty_cycle_pct": 1.0, "sf": 10, "rx_window_s": 2, "seq": 11}
```

| Field | Meaning |
|---|---|
| `airtime_used_ms` / `airtime_budget_ms` | Airtime debited inside the rolling budget window vs. the window's budget |
| `duty_cycle_pct` | Sub-band duty limit as configured on the bridge (reference bridge default 1.0; the client reports whatever the bridge sends — it has no default of its own) |
| `sf` | Spreading factor in use (7–12); client falls back to SF10 estimate if out of range |
| `rx_window_s` | Class-A style receive window after TX, for scheduler batching |
| `seq` | Frame counter (§4.2) |

`airtime_budget_ms <= 0` means **unknown**, not exhausted.

## 5. Client send order (normative)

`PostPayload` evaluates, in order, and stops at the first failure —
refusals 1–5 happen before any bridge call:

1. Config valid: bridge URL http/https with host and no userinfo, region
   known (case-insensitive, trimmed; EU868|US915|AU868), `MaxPayload`
   non-negative — else error. (Client `Address` is *not* required to
   send; it is sent verbatim as `from`, possibly empty, and used only
   for self-send filtering on receive.)
2. `to` non-empty.
3. Effective max payload ≥ 74 B — else `ErrPlanTooSmall`.
4. `DeliveryGuaranteed` — else `ErrDeliveryNotGuaranteed`.
5. Pointer canonical V1 — else `ErrV2Refused` / `ErrMalformedPayload`.
6. **Duty pre-flight:** `GET /status`; if it errors, the send fails with
   that error (a bridge we cannot interrogate is a bridge we do not use).
   If `budget > 0` and `used >= budget` or `used + PointerAirtimeMS(sf)
   > budget` → `ErrDutyExhausted`, bridge never asked to transmit.
7. `POST /send`; empty txid → error.

## 6. Duty-cycle accounting

- Budget = `duty_cycle_pct / 100 × budget_window` (reference default:
  1% of 1 h = 36,000 ms). The window is rolling: debits older than the
  window expire.
- One frame's debit = estimated time-on-air at the bridge's SF
  (`PointerAirtimeMS`: Semtech formula, 125 kHz, CR 4/5, 8-symbol
  preamble; ≈0.4 s at SF9, ≈0.8 s at SF10 for 74 B). The estimate is a
  **pre-flight heuristic, not metrology** — bridges SHOULD debit their
  measured airtime when they have it; the estimate only gates "could one
  more frame plausibly fit".
- Pure duty math at 1% (36 s airtime/hour) bounds one device to
  ≈46 frames/hour at SF10 (780 ms) or ≈84/hour at SF9 (431 ms) — pager
  rate, by design. Network fair-use / Data-Credit limits on a public
  network may lower the real rate further; the "60–100/day" figure in
  older carrier comments conflates such fair-use with duty math and
  should not be quoted as a duty-cycle derivation (D2 resolved — carrier
  comments corrected, pinned by TestPointerAirtimeRateMath).
- Both sides enforce: client pre-flight (§5, step 6) and bridge 429 (§4.1).
  A refusal on either side debits nothing and stores nothing.

## 7. Failure modes

| # | Condition | Client sees | Retry? |
|---|---|---|---|
| F1 | No bridge configured (`BaseURL` empty/invalid) | `lora: invalid bridge base URL` / doctor row "not configured" | After configuring |
| F2 | Bridge unreachable / timeout / non-200 | `/status`: `lora: bridge status: <err>` (wrapped). `/send`, `/recv`: non-200 → `bridge <path>: status <N>: <body>`; transport failure → raw `http` error (embeds the URL in the carrier error; redacted at display by probeChain, D1 resolved §10). Both doctor surfaces redact at display: generic probe via probeChain `<endpoint>` (D1 resolved), dedicated `lora-bridge` check to "modem bridge unreachable (check -rpc bridge URL; no address recorded)" | Yes — transient |
| F3 | Oversize / V2 / malformed pointer | `ErrV2Refused` / `ErrMalformedPayload` (client) or 400 (bridge) | No — fix the caller |
| F4 | Regional plan < 74 B | `ErrPlanTooSmall` | No — wrong plan |
| F5 | Blind TX bridge (`DeliveryGuaranteed=false`) | `ErrDeliveryNotGuaranteed` | No — configure confirmed TX, or don't use LoRa |
| F6 | Duty budget cannot fit one frame | `ErrDutyExhausted` (client) or 429 (bridge) | Later, when the window rolls |
| F7 | `/send` 200 but empty txid | `lora: bridge send missing txid` | Treat as failed send |
| F8 | Non-pointer frames on `/recv` | Skipped silently (other protocols) | n/a |
| F9 | Self frames on `/recv` | Skipped (own `from`) | n/a |
| F10 | Bridge 5xx (modem busy, radio fault) | `bridge <path>: status 5xx: <body>` for `/send`/`/recv`; `lora: bridge status: bridge /status: status 5xx: <body>` for `/status` | Yes — transient |

Degradation rule: every failure above is contained to the LoRa row/check —
the run completes all other checks and never falls back to a plaintext
or unauthenticated path. Containment is not a green exit: `spore doctor`
exits 1 whenever any check failed (including a failed LoRa row), so
"degrades cleanly" means *isolated and reported*, not *silently ok*.

## 8. Privacy

- The pointer is opaque E2 locator bytes (ratchetwire). The bridge sees
  only its 100-char encoding and MUST NOT log payloads, addresses, or
  per-frame timings — aggregate counts only.
- `from`/`to` are link-local LoRa addresses, visible to any receiver in
  range on any LoRa network: **no sender anonymity on air**, only content
  opacity. E2E/padding protections (ratchetwire reply padding) apply to
  the body fetched over IP, not to link-layer addressing.
- The dedicated `lora-bridge` doctor check carries counts only — never
  the bridge URL, device address, or payload. The *generic* chain probe
  (`probeChain`, shared with Tron/TON) does **not** yet redact: its
  failure detail can embed the full bridge URL from Go `http` transport
  errors. The generic probe now redacts identically (D1 resolved, §10).

## 9. Helium-like mapping (informative)

```
sensor/node ──LoRaWAN──▶ hotspot/gateway ──▶ bridge (this contract)
                                                │  /send /recv /status
                                                ▼
                                          Spore client ──IP──▶ relay/mailbox (body)
```

- The hotspot/gateway owns the SX126x radio; `/send` maps to one
  LoRaWAN uplink on a Spore-reserved FPort, `/recv` to the gateway's
  frame log, `/status` to the gateway's airtime ledger.
- `from`/`to` map to DevEUI/DevAddr-derived device addresses; LoRaWAN
  MIC/session keys stay below the bridge and never appear in this
  contract. Prefer **confirmed** uplinks (or an ACK'd TX profile) to earn
  `DeliveryGuaranteed=true`; unconfirmed/blind TX stays refused (F5).
- ADR and regional duty rules are the gateway's, not Spore's. Each pointer
  costs the operator Data Credits on Helium; `/status` is the budget
  gauge. This contract neither earns HNT nor proves coverage —
  Proof-of-Coverage remains Helium's mechanism.

## 10. Known discrepancies (doc vs. code, docs-only audits do not fix code)

- **D1 — RESOLVED (URL in generic probe output).** `probeChain` (doctor/status,
  shared with Tron/TON) now passes both failure details through
  `redactProbeDetail`: scheme URLs and `dial tcp host:port` become
  `<endpoint>`, so generic probe output matches the dedicated
  `lora-bridge` check (verified against an unreachable bridge: the
  LoRa rows of doctor output contain no URL/host; sabotaging the
  redaction fails the test). Note the carrier *errors* themselves still
  embed the URL internally — redaction is a display-layer duty
  (probeChain and the lora-bridge check); any new surface printing
  carrier errors must redact the same way. The separate wallet-recv
  check still prints its endpoint by design (it interprets `-rpc` as a
  wallet endpoint, not a bridge) and is outside D1.
- **D2 — RESOLVED (stale daily-rate figure).** The `internal/lora` package
  comment and `docs/CARRIER_MATRIX.md` claimed ~60-100 msgs/day/device
  (and ~0.3-0.5 s/frame at SF10). Code evidence contradicts both:
  `PointerAirtimeMS` gives 431 ms (SF9) and 780 ms (SF10) per 74 B
  pointer, so a 1% sub-band budget (BridgeStatus 36,000 ms/hour) sustains
  ~46-84 pointers/hour (~1,100-2,000/day) — the old figure was ~20x low
  and conflated public-network fair-use. Both comments now state the
  duty-math bound with the fair-use caveat, and `TestPointerAirtimeRateMath`
  pins airtime + sustained rate to the code.
- **D3 — RESOLVED (scaffolding characterised).** The split, verified
  against the working tree (`git status`: all three files untracked `??`):
  - **Scaffolding (NOT production):** `internal/lora/bridge.go` (in-memory
    stand-in: no radio, no `seq` persistence, no Helium integration),
    `internal/lora/bridge_test.go`, `cmd/lorabridge/main.go` (demo runner).
    Each file now carries a `STATUS — SCAFFOLDING (D3…)` banner pointing
    here and to §11. They demonstrate this contract; they do not satisfy
    the production-bridge gate.
  - **Real:** the carrier client + airtime/duty model (`internal/lora`), tier
    classification, and doctor/status wiring — exercised end to end only
    against the scaffolding bridge or a fake bridge in tests.
  "Untracked" describes the working-tree state at audit time, not a code
  property: committing these files would not make them production. A
  production bridge MUST own the radio and persist `seq` (see §11).

## 11. Open questions / non-goals

- Authentication/binding for a non-localhost bridge (v0.1: trusted LAN
  only; any public exposure needs a new design, not a flag).
- Frame retention/TTL and cursor resync after bridge restart (seq
  persistence) — IMPLEMENTED in the reference bridge: StateFile
  (lorabridge -state FILE) snapshots frames + seq + duty debits to
  JSON after every mutation and loads at construction; a corrupt
  file fails construction instead of resetting cursors. Bounded
  retention is implemented too: count cap (MaxRetainedFrames,
  default 10000, -max-frames) and age expiry (FrameTTL, default
  24h, -frame-ttl), trimmed on the persist path and on reads so a
  quiet bridge still expires; evicted cursors are signalled via
  cursor_evicted/oldest_seq (§4.2.1). A production bridge MUST
  persist seq across restarts or clients will re-read or skip frames.
- PointerV2, fragmentation, and multi-frame bodies: explicitly out of
  scope; any future size change is a new contract version.
- Live radio coverage, HNT earning, and Proof-of-Coverage: non-goals.

## 12. Test plan (when implementation is approved)

- Round-trip: A sends → B receives the identical 74-byte pointer; A
  never receives its own frame; cursor `since` respected.
- Refusals-before-transmission: V2, 200-byte, and malformed payloads
  (accepted-send counter and airtime ledger unchanged); sub-74 B plan;
  blind bridge; duty-exhausted at client pre-flight and at bridge 429.
- Status/doctor: reachable bridge renders airtime/duty/SF/RX-window;
  unreachable renders a redacted failure; unconfigured renders a skip.
- Sabotage: disabling the client pre-flight MUST fail the
  duty-exhausted test (proves the refusal is the pre-flight, not luck).
