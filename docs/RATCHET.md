# Spore Ratchet — X3DH + Double Ratchet

*Status: the 0xE2 ratcheted path and CLI integration are shipped and tested;
new DERO whisper/long-body command names route through E2, while old 0xE1 and
native records remain receive-only compatibility data. The multi-device state
bundle and collision guard are also shipped, but concurrent sending from two
unsynced devices is still unsafe by design. This design makes
compromise-of-key ≠ compromise-of-history on the ratcheted path. Companion docs:
`SENDER_AUTH.md` (identity/authenticity, unchanged), `WIRE_SPEC.md` (0xE1
legacy envelope; 0xE2 ratchet envelope shipped).*

---

## 1. Goals / non-goals

**Goals**

- G1 — **Forward secrecy**: after both parties advance past a message, its
  key is erased; device-key compromise cannot decrypt it (breach recovery).
- G2 — **Post-compromise security (healing)**: after compromise ends, the
  ratchet self-heals via new DH inputs.
- G3 — **Asynchronous, no server**: fits spore's shape — the "server" is the
  recipient's mailbox (holds prekeys) and the chain (carries pointers).
- G4 — **Preserves the spore model**: E2E envelope, CID-addressed bodies,
  rot/deadlines, sender authentication via derived sig keys (SENDER_AUTH.md),
  strict receive, pinning.
- G5 — **Per-message rot**: erased message keys make old ciphertext bodies
  unrecoverable even if the ciphertext itself survives somewhere.

**Non-goals (deferred, explicitly)**

- N1 — Group ratcheting (MLS-class). Unicast first; groups stay fan-out.
- N2 — Metadata hiding (mixnets). Chain-visible timing stays visible.
- N3 — Deniability of participation. X3DH+DR gives weaker deniability than
  the current anonymous envelope; this is a real trade — see §9.
- N4 — Multi-device *sync* (only per-device keys; see §8).

## 2. Why envelope v2 fails FS

Envelope v2 derives `aead_key = HKDF(X25519(eph_priv, recipient_static))`.
The ephemeral protects the sender's past, but the RECIPIENT's static scalar
is a permanent decryptor for every envelope ever addressed to them: whoever
holds Bob's device key at time T decrypts all captured envelopes, all
fetched-and-archived bodies, and (until TTL) everything on Bob's disk.
"Gates the past" must therefore come from rotating Bob's side — that is the
ratchet.

## 3. Key model

Per identity (chain address + derived sig key, unchanged from SENDER_AUTH):

| Key | Lifetime | Location | Purpose |
|---|---|---|---|
| IK (identity X25519) | long-term | device (rotates w/ KEYROTATE) | authentication, X3DH |
| SPK (signed prekey) | ~1 week, 2 grace | device + mailbox | X3DH responder side |
| OPK (one-time prekeys) | one use | mailbox, refilled in batches | offline resilience: init without responder online |
| RK (root key) | per session | memory only | ratchet root |
| CKs (chain keys) | per direction | memory only | message-key derivation |
| MK (message key) | one message | memory only, erased after use | AEAD |

**Prekey publication.** The recipient's mailbox already holds their X25519
prekey and is the natural prekey server: `GET /bundle` returns
`{IK_pub, SPK_pub, SPK_sig, OPK_refs[]}` where `SPK_sig = Sig(IK, SPK_pub)`
(chain-provable ownership, same primitive as SENDER_AUTH §3). OPK public
keys are uploaded in batches of ~100; the mailbox hands each out ONCE
(tracking usage locally is fine — the mailbox is the recipient's own node).
Trust: the bundle's SPK is verified against the pinned `sig` key; OPKs are
covered transitively (hash-chain each OPK to the signed SPK: include
`SHA256(OPK_pub)` list inside the signed SPK blob — no per-OPK signature).

## 4. X3DH initiation (session setup)

Alice→Bob, Alice has fetched Bob's bundle (IK_B, SPK_B, SPK_sig, OPK_Bⁱ):

1. Verify `SPK_sig` against Bob's pinned sig key. Reject on failure.
2. Generate ephemeral EK_A (fresh).
3. `DH1 = X25519(IK_A, SPK_B)`
4. `DH2 = X25519(EK_A, IK_B)`
5. `DH3 = X25519(EK_A, SPK_B)`
6. `DH4 = X25519(EK_A, OPK_Bⁱ)` (when an OPK is available)
7. `SK = HKDF(F || DH1 || DH2 || DH3 || DH4, info="spore/x3dh/v1/sk")`
   where `F = 0xFF…` (32 bytes, domain separation, per Signal).
8. Initial sending ratchet state from SK; first message carries the header
   bundle so Bob can reconstruct: `{IK_A, EK_A, opk_ref, spk_id}`.

Bob consumes `DH1' = X25519(SPK_b, IK_A)`, `DH2' = X25519(IK_b, EK_A)`,
`DH3' = X25519(SPK_b, EK_A)`, `DH4' = X25519(OPK_bⁱ, EK_A)` → same SK,
deletes SPK/OPK private halves after first use (SPK grace window: keep
current + previous for in-flight).

**What rides the chain** is UNCHANGED: the pointer/whisper still carries
`{eph_pub or session handle, CID, deadline}`. X3DH inputs ride inside the
first ratcheted body (or its envelope), not the 111-byte DERO payload.

## 5. Double ratchet

Standard Signal construction (Poe/Gatewood/Marlinspike), adapted:

- `KDF_RK(rk, dh_out) = HKDF-SHA256(salt=rk, ikm=dh_out,
  info="spore/dr/v1/rk") → (rk', ck_s)`
- `KDF_CK(ck) = HMAC-SHA256(ck, 0x01) → mk;  HMAC(ck, 0x02) → ck'`
- Message key → AEAD key via
  `HKDF(mk, info="spore/dr/v1/mk"||header_bytes)`; header authenticated as
  AAD (never trusted separately).
- DH ratchet step on every direction change: each side sends a fresh
  ratchet pubkey `DH_r` in its header; on receipt, receiver performs
  DH_ratchet (new receiving chain), then advances the message chain.

**Header (v3, inside the encrypted body or as envelope extension):**

    dh_pub(32) || prev_chain_len(u32 LE) || msg_num(u32 LE) = 40 bytes

**Skipped-key policy (rot-adapted, this is where spore differs from
Signal):** out-of-order messages may require storing skipped message keys.
Bounds, strictly enforced:

- max 64 skipped keys per chain, 1024 per session;
- every skipped key inherits the message's burn deadline: at Trim/Reap time
  the session drops all skipped keys older than the TTL — an offline gap
  cannot become a permanent key archive;
- a session with exceeded bounds fails closed (sender resends; receiver
  requests re-key), never silently over-keeps.

## 6. Wire mapping — envelope v3 (kind 0xE2), honest about DERO limits

- **Long bodies / ratcheted content**: new envelope kind `0xE2 =
  ratchet_envelope`. Layout: v3 header inside the sealed area
  (`dh_pub || pn || n || session_id(8)`), AEAD key from the ratchet; the
  outer 0xE1-style sig is REPLACED by the ratchet's own authentication
  (the chain of DH handshakes authenticates both ends — X3DH verifies via
  SPK_sig, so a 64-byte per-message sig is redundant). Sender attribution
  stays: the session's X3DH bound both pinned identities.
- **Short DERO whispers** (111-byte payload0): a full ratchet header does
  not fit alongside routing args. Decision: DERO short command names use the
  0xE2 pointer/body path too; the native wallet payload carries only the
  opaque pointer. There is no new plaintext short-whisper format. The ratchet
  carries both short and long content while the DERO transaction remains the
  carrier.
- **Body storage**: ciphertexts under MK-encryption are stored by CID as
  today; because MK is erased after decryption, an archived body becomes
  inert after first read even if the store leaks. `messages.log` must NOT
  be used by ratcheted sessions (see §7).

## 7. Compost integration (the rot story, completed)

- Plaintext never touches the mailbox log for 0xE2 sessions: the mailbox
  stores only ciphertext it cannot decrypt (no endpoint key on the mailbox
  host for ratchet sessions — the phone/desktop holds session state).
- Session state (RK/CKs/skipped keys) lives in a protected store, erased on
  TTL exactly like bodies: `session_expiry = max(message TTL)`.
- Deleting a conversation = erase session + skipped keys + bodies. This is
  finally the "unrecoverable by anyone, including participants" promise the
  original README claimed.

## 8. Multi-device

One session per device-pair. Each device publishes its own SPK/OPK set under
the same IK/signature domain; senders open one session per target device.
No cross-device message sync in v1 (out of scope, N4) — devices are
independent endpoints. This is weaker than Signal's linked devices but
honest, simple, and matches spore's "phone dials home node" architecture:
the home node is a delivery point, not a key holder, for ratcheted sessions.

## 9. Threat model delta

| Adversary | v2 today | with ratchet |
|---|---|---|
| Steal device key at time T | decrypts ALL captured history | decrypts only in-flight/unread windows; past is gone |
| Compromise then heal | permanent | self-heals on next DH step |
| Steal mailbox (no device keys) | decrypts bodies (key co-located!) | nothing: mailbox holds only prekeys (one-time) + ciphertext |
| Forge messages | impossible (v2 sigs) | impossible (X3DH binds pinned identities) |
| Replay old envelope | blocked (recipient binding) | blocked + sequence numbers |
| Deny having said X | weak deniability | WEAKER (ratchet transcript is publicly consistent) — accepted, N3 |

The mailbox colocation point in row 3 is worth emphasizing: today the
mailbox's key decrypts everything it stores; under ratcheting the mailbox
becomes genuinely blind, which was always the README's claim.

## 10. Crypto notes (do-this-exactly)

- Curve: X25519 / Ed25519 (identity) / XChaCha20-Poly1305 — existing libs.
- All HKDF/HMAC labels carry the `spore/` prefix and a version; every KDF
  call's info includes the session_id.
- DH ratchet uses X25519; reject all-zero shared secrets (small-subway
  hygiene: `crypto/ecdh` already errors).
- Header is AAD. `prev_chain_len` enables skipped-key indexing.
- Session id = `SHA256(X3DH transcript)[:8]` — collision-safe for the
  bounded session count, binds all handshakes to the session.
- Never derive a message key twice: chain-key advance is unconditional once
  a message key is released, even if AEAD sealing later fails.
- OPK exhaustion: fall back to DH1–DH3 (2-DH variant) — acceptable,
  signal the degraded mode in the header flags.

## 11. Implementation status and remaining wire work

1. **Shipped:** `internal/ratchet` contains X3DH, Double Ratchet, bounded
   skipped-key storage, compromise simulation, post-compromise healing,
   header-AAD authentication, export/import, and deterministic vectors.
2. **Shipped integration:** the CLI has `send-e2`/`recv-e2`, prekey-bundle
   publication and consumption, durable encrypted endpoint state, TTL-bound
   body storage, chain-agnostic pointer carriers, restart/replay/out-of-order
   tests, and the `e2-device` encrypted state-sync commands.
3. **Still gated:** real-chain coverage remains carrier-specific. DERO is
   mainnet-verified; Solana's mailbox is live on mainnet again (redeployed 2026-12-29); EVM MyceliumMailbox is live on Base; two-party proof
   is in LIVE_NODES.md §3. XMR remains mock-verified and is
   refused for E2 pointers because its native seam is only eight bytes.
4. **Feature boundary:** old 0xE1/native whisper records remain
   receive-only compatibility data and are not forward-private. The DERO
   command names `whisper send`, `whisper send-long`, `msg send -chain dero`,
   and `msg send-long` now enter the canonical E2 pointer/body path. A chain
   carrier MUST be treated as an opaque record; it never gets a ratchet key.
5. **Golden invariant:** skipping message keys then receiving 2,3,1 must
   deliver 2,3,1 with 1's key from the skipped store; after delivery + TTL the
   store must contain zero skipped keys. The current test matrix covers this
   at the ratchet/wire boundary; real-carrier repetition remains open.

## 11.1 Operator status: pending and confirmed message gaps

`spore status` inspects local E2 session state and reports message gaps under
`message-gaps`. For automation, use:

```sh
spore status -json
# Validate a built CLI's output against the published schema (Python + jsonschema):
python scripts/verify-status-schema.py
# Custom paths, when not set in config:
spore status -config ~/.spore/config.json -state-dir ~/.spore/state \
  -state-key ~/.spore/state.key -json
```

With no explicit flags, status uses `~/.spore/config.json` (or
`$SPORE_CONFIG`) and its configured state paths; `-state-dir` and `-state-key`
override those values. The output is a JSON object with the versioned schema `spore/status/v1`,
published at [`docs/status-v1.schema.json`](status-v1.schema.json). The
verification script builds the current CLI and validates its live JSON output
against that schema; install the Python `jsonschema` package if it is not
already available:

- `schema` identifies the report contract; `read_only` is `true`.
- `generated_at` is the UTC generation time in RFC 3339 format.
- `summary` contains the overall `status`, total `checks`, and counts of
  `errors`, `warnings`, and `skipped` checks.
- `checks` is an array of `{id, status, detail, next_action?}` entries.
  `next_action` is omitted when there is no suggested operator action. Check
  IDs are the stable way to select a report item; `detail` and `next_action`
  are human-readable guidance.

The message-gap check distinguishes three states:

| Report | Meaning | Operator action |
|---|---|---|
| `message-gaps: ok` | No recoverable or confirmed gaps are recorded. | No gap recovery is needed. |
| `message-gaps: warning` with recoverable gaps | A skipped message key is still retained and its message deadline has not passed. The ciphertext may still arrive and decrypt. | Keep `spore msg recv-e2` running and allow delivery until the deadline. |
| `message-gaps: warning` with expired, unclassified gaps | The deadline passed while the receiver was stopped. The saved ratchet state still has the skipped key, but it has not yet been swept; status does not call it confirmed loss. | Start `spore msg recv-e2`; its expiry sweep classifies and records the loss. |
| `message-gaps: warning` with confirmed losses | The receiver swept the skipped key after its deadline. Forward secrecy means that message can no longer be decrypted. | Treat those messages as permanently unavailable; do not retry them as recoverable. |
| `message-gaps: error` | The configured state directory/key could not be read or authenticated, or confirmed loss could not be persisted to it. | Check the configured paths/key and preserve a backup before recovery; repair a named write failure before shutdown. |
| `message-gaps: skipped` | No key path was available to the report, so encrypted gap state could not be inspected. | Configure `-state-key` (or its config default) and rerun status. |

A gap check may include `next_action`. If the bounded loss identity list has
reached its cap, the `message-gaps` check itself reports that the published
loss count is a lower bound. The persistent ledger is `<state-dir>/message-gaps.enc`;
it is authenticated and encrypted with the E2 state key and records at most
256 loss identities. When truncated, `LostTotal` is a lower bound (capped at
256), not an exact lifetime total.

Status is diagnostic, not a recovery command: inspecting gap state reads and
authenticates the encrypted session snapshots and loss ledger without creating
state files, taking a state lock, sweeping skipped keys, or rewriting state.
It classifies expired-but-unswept keys as unclassified so an operator can tell
that a receiver sweep is still needed. When expired-but-unswept gaps coexist
with recoverable or already-confirmed gaps, the current report prioritizes the
expired-but-unswept warning; run the receiver's expiry sweep, then check status
again to see the remaining pending/lost summary. The report does not fetch
ciphertext or prove that a carrier/body store is reachable; `body-store` is
explicitly reported as `skipped` unless a separate controlled end-to-end test
is run.

Example of one check entry from a JSON report:

```json
{
  "id": "message-gaps",
  "status": "warning",
  "detail": "2 recoverable gap(s), 1 confirmed lost message(s).",
  "next_action": "Keep the receiver running until pending gaps arrive or expire; confirmed losses cannot be decrypted again."
}
```

The overall summary is `error` if any check is an error, `warning` if there
are warnings and no errors, `incomplete` when the report has skipped checks
but no warnings/errors, and `ok` when all checks complete cleanly. The process
returns exit code 1 when a check reports an error; warnings and skipped checks
remain visible in the report but do not by themselves cause a failing exit.
A missing key file with an existing state directory, a wrong key, or malformed
state is reported as an error; investigate and restore the protected key/state
rather than reinitializing over existing encrypted data. If the state directory
itself does not exist, status reports that no E2 session state is present.

## 12. Open questions

- Q1: Should SPK rotation be chain-anchored (KEYROTATE anchor carries
  SPK_sig) for mailboxes the user doesn't control? Leans yes for Model-B.
- Q2: Skipped-key TTL inheritance vs. hard cap — interacts with the
  "offline for 3 weeks" case; needs a product decision.
- Q3: Sealed-sender for the pointer (hide recipient on-chain) — separate
  design; ratchet does not depend on it.
- Q4: **Resolved** — 0xE2 (X3DH + Double Ratchet) has shipped and is the
  forward-private path. New DERO sends, including the historical whisper and
  long-body command names, enter E2. Old native/0xE1 records remain
  receive-only compatibility data and are not forward-private.
