# Network expansion — which chains come next, and why in that order

> **Mission board** — this document is the standing mission; each session
> chips at the first unchecked item below. Status labels: `[x]` shipped and
> verified, `[~]` partially shipped, `[ ]` open, `(blocked: …)` needs a person
> or a key.
>
> | ID | Item | Status |
> |---|---|---|
> | A1 | Base mainnet mailbox | `[x]` Deployed, CLI delivery and auto-burn verified. [Receipts](LIVE_NODES.md) |
> | A2a | Base web send and receive | `[x]` Unsigned delivery, Phantom submission and mainnet receive verified. |
> | A2b | Browser wallet round trip through the Base mailbox | `[x]` Phantom sent on Base and approved the reply burn after the DERO round trip. |
> | A2c | Automatic extension burn request | `[~]` Verify one unsolicited approval prompt for a fresh, decrypted reply with auto-burn enabled. No prompt on replay. |
> | A3 | Solana second-party confirmation receipt | `[ ]` blocked: a second person's wallet on their own machine |
> | A4 | Extension panel EVM send flow | `[x]` panel takes `{unsigned}`, queries the wallet's live chain id, refuses on mismatch (banner names both chains, no bubble), submits `eth_sendTransaction` (from = wallet, to = mailbox, data = calldata, value 0x0) and records the wallet txid (`via: evm`, bubble labelled `evm tx`); no-wallet refusal; verified against the mock EIP-6963 provider page (28/28 mock E2E). Real browser wallet round trip tracked in A2b |
> | A5 | Extension panel EVM receive rendering | `[x]` Recipient reported the message in the Chrome side panel. Base block 77,785,715 delivered slot 0. Block 77,802,564 cleared it through a separate manual wallet page. |
> | R1 | [Base ↔ DERO pilot](#any-network-to-any-network) | `[x]` Single-operator mainnet round trip and Base reply burn verified. |
> | R2 | Independent Base and DERO users | `[ ]` Next, repeat with separate devices and independently controlled wallets. |
> | B1 | Zcash shielded memo carrier — feasibility | `[x]` findings below: feasible as a **Zallet wallet-RPC carrier** (like DERO's wallet RPC), not as a pure-Go light client (building the shielded tx needs librustzcash; a light mode would be a Rust sidecar) |
> | B1a | Zcash E2 carrier | `[x]` Verified Ironwood delivery and body expiry on testnet, blocked-contact handling in local E2 tests and wallet privacy policy with unsigned controls. Testnet only. |
> | B2 | Namada shielded memo carrier | `[~]` Shielded local v1 and v2 delivery, extension UI, history sync and expiry verified. Public testnet pending. |
> | B3 | Zano wallet comment carrier | `[x]` Testnet scope complete. Native Go v2 send and receive, extension UI, history sync, blocking, expiry and pagination verified. Mainnet disabled. |
> | B4a | Penumbra shielded transaction memo | `[x]` Lab milestone verified. Structured pclientd history, cross-host v2 retrieval and Chromium Messenger delivery. Public network support remains open. |
> | B4b | Aleo / Aztec | `[~]` Testnet wallets prepared. Leo proof tests and Aztec sponsored account simulation passed. Delivery remains open. |
> | C1 | EVM chains beyond Base (same contract, one deploy per chain id) | `[ ]` after A1 |
> | D1 | `derohe-rs` `wasm-light-client` address/key check in the extension | `[ ]` optional |
> | D2 | Multi-device E2 over the EVM backend | `[ ]` after A2b |

## Any network to any network

**Goal:** pick a verified friend and pay from your own network. Your friend
receives on theirs. Track each direction separately. Adding a chain to the
[carrier matrix](CARRIER_MATRIX.md) does not make every pair operational.

| Stage | Work | Evidence needed |
|---|---|---|
| R1 · single-operator pilot | Base ↔ DERO, one fixed recipient per direction, explicit forwarding per delivery | Local simulation verified plaintext and duplicate protection. Mainnet testing verified Base delivery, pinned DERO decryption, an outgoing Engram reply and matching Base mailbox delivery. The two kits shared a body store. |
| R2 · next | Two-person Base → DERO pilot and DERO → Base replies | Independent keys and devices, funded postage on each outbound leg, pinned peer, both receipts, restart and expiry checks. Test an offline recipient and a wrong pin. |
| R3 | Signed, expiring contact routes and a unified inbox | Verify the intended network, address, relay and fee limit before sending. Support rotation, blocking, cancellation and replay-safe retries. Show source, relay, destination and read status separately. |
| R4 | Add Solana in both directions with Base and DERO, then additional EVM deployments | Prove all six directed pairs in the first three-network set. Check chain IDs, program or contract identity, finality and independent burns. |
| R5 | Zcash, Zano, Penumbra, Namada, Aleo and Aztec as each becomes eligible | Keep testnet and mainnet separate. Measure metadata leakage, memo limits and wallet scan behavior before enabling either direction. Require explicit consent before leaving a shielded network. |
| R6 | Nostr, Bitcoin, Cosmos, TON, Tron and other compatible transports, including LoRa | Generate a directed compatibility matrix from tested read/write adapters. Enforce size and expiry limits. Keep unsupported routes disabled. Monero remains settlement-only unless it gains a viable message transport. |

Every pair needs a source reader, a lossless pointer translation and a
destination writer. Test both directions independently, including malformed
and expired input, duplicate delivery, ambiguous submission and relay outage.
Require live receipts before marking a direction live. Never imply that a
burn on one chain deletes the other chain's history.

### Mainnet results

One operator ran two pinned Spore identities with a shared encrypted body
store. The Base delivery finalized before forwarding. Alice decrypted the
message on DERO and replied through Engram. The operator verified the reply
in the sender's outgoing history after six additional topoheights. The Base
mailbox received the matching pointer. Each DERO transfer cost one atomic
unit of postage and 181 atomic units in fees.

The recipient approved the Base burn in Phantom. Reads immediately before
and after the burn block showed 164 bytes and zero bytes in the reply slot.
The receipt proves the burn but cannot show what triggered the prompt.
The original relay slot, transaction history and any saved copies are
separate. Independent operators and devices remain untested.

### Base → DERO operator pilot

Build from this revision. The published v0.19.0 binary predates `spore route`.
The sender needs Base gas. The operator supplies a dedicated Base inbox and
a funded DERO wallet. The friend needs a standard DERO address and a scanning
wallet, with no Base account. The operator and sender must agree privately on
one inbox per destination and verify the address mapping out of band. The
current pointer does not authenticate that mapping. A misconfigured relay can
misdeliver the pointer, waste postage or withhold it.

1. Create separate kits with `spore init -chain evm` and `spore init -chain dero`.
   Exchange signed invites, verify fingerprints independently with
   `spore invite verify -invite "$INVITE" -expect "$FINGERPRINT"`, and import
   each other with `spore msg mail -db "$KIT/mail.json" add -invite "$INVITE"`.
   Use a fresh recipient prekey for each new session. Restart the daemons after
   editing contacts. Both users must reach the same encrypted body store.
2. Start the friend's normal DERO receiver with their pinned contacts before
   sending. On the sender's existing Base web command add
   `-base-dero-route "$FRIEND_DERO=$RELAY_INBOX"`. Send to the friend's
   **pinned nickname**. The wallet signs a zero-value Base delivery to the
   mailbox contract. Only the outer address changes. Keep the Base slot intact
   until forwarding completes.
3. Give the operator the delivery hash. Use the independently agreed sender,
   relay inbox and recipient values. The operator previews the exact transfer
   without a wallet. Both finalized and latest reads must match the receipt.

```bash
spore route -base-rpc "$BASE_RPC" -base-sender "$SENDER" \
  -base-inbox "$RELAY_INBOX" -tx "$DELIVERY_TX" -dero-to "$FRIEND_DERO"
```

4. After checking the destination and expiry, repeat the same command with
   `-submit -wallet-rpc "$LOCAL_DERO_RPC" -journal "$PRIVATE_JOURNAL"`.
   Use a loopback HTTP wallet and set `SPORE_ROUTE_LOGIN` locally if required.
   This spends one atomic DERO plus wallet fees. Keep one persistent journal
   per operator. The journal reserves the body ID before submitting. An
   interrupted call can leave a reservation without a transaction ID. Check
   wallet history and reconcile manually. Never reset the journal to retry.
5. Verify the DERO transaction and ask the recipient to confirm decryption.
   Wallet acceptance alone is insufficient. Only the Base inbox owner can
   clear the original slot.

The relay handles an opaque pointer only. Both chains share its content ID
and expiry, so observers may correlate the legs. The relay knows both
addresses. Use test identities and non-sensitive text. V1 pointers only in
this pilot. Compact DERO V2 drops a field and is refused. The relay trusts
its configured Base RPC and never retrieves the encrypted body.

Run `go test ./internal/ratchetwire ./cmd/spore -run 'TestBaseDero|TestRoute'`
for the offline checks. These cover encrypted delivery, recipient policy,
receipt validation, preview, replay and ambiguous wallet failure.

### DERO → Base reply

Keep the same pinned contacts and shared store. This pilot starts a fresh
session for the reply. On the DERO user's loopback web daemon configure
`-dero-base-route "$BASE_FRIEND=$DERO_RELAY"` alongside `-e2-dir`, `-wallet-rpc`,
`-token` and `-allow-browser-spend`. Send to the Base friend's pinned nickname.
Share the resulting DERO transaction ID with the operator privately.

The operator checks the receiving wallet's history after six additional
topoheights. The wallet must report the agreed sender and one atomic DERO.
If the wallet omits the sender, forwarding stops. Preview with

```bash
spore route -wallet-rpc "$LOCAL_DERO_RPC" -dero-inbox "$DERO_RELAY" \
  -dero-sender "$DERO_FRIEND" -tx "$DERO_TX" -base-rpc "$BASE_RPC" \
  -base-from "$GAS_PAYER" -base-to "$BASE_FRIEND"
```

Engram can report the receiving wallet itself as the incoming sender. In
that case the relay check fails. An operator who controls the original
sender's wallet can instead use `-dero-outgoing` with that wallet's loopback
RPC. This checks its address, outgoing sender and destination, amount, unique
transaction and six-height wait. Never share wallet access with a relay.
Use the same journal in both modes to prevent duplicate forwarding.

Check the destination and expiry. To forward, use a trusted loopback HTTP
signing RPC for `-base-rpc` and add `-submit -journal "$PRIVATE_JOURNAL"`.
The operator pays Base gas for a zero-value mailbox delivery. Keep the journal
and reconcile ambiguous submissions against wallet history before proceeding.
Verify the receipt and ask the recipient to confirm the plaintext.

For the [extension inbox](../extension/README.md#base-inbox-burns), connect the
Base recipient and enable automatic requests **before** forwarding. The local
Chromium run decrypted the reply, requested one burn through a simulated
wallet, verified its receipt and independently read an empty slot on Anvil.
This clears the reply slot only. The initial Base relay slot, DERO history,
Base transaction data and any retained copies remain separate. Verify live
Phantom approval independently of the mailbox delivery receipt.

### Browser wallet coverage

Track browser support separately from chain delivery. The same Chrome and
Brave extension uses local wallet RPC for DERO and a provider picker for EVM.
Test discovery, account changes, network mismatch, rejected approvals and
receipt checks for each wallet. A simulated provider exercises the connector.
Record live wallet approvals separately.

1. Confirm a live DERO wallet RPC round trip with Base and Phantom.
2. Repeat the Base approval and burn with Brave Wallet, MetaMask and Rabby.
3. Add Solana Wallet Standard discovery and signing with a devnet rehearsal.
4. Add a network selector backed by the daemon's enabled routes and verified
   deployments. Keep unsupported combinations disabled.

### Carrier selection

Each candidate answers three questions:

1. **Does a Spore E2 pointer fit?** The pointer is 74 bytes
   (`docs/WIRE_SPEC.md`: the `PointerPayload` verbatim). A chain needs ~74
   bytes of arbitrary per-message data. Any 512-byte memo qualifies; a chain
   with 64-byte `OP_RETURN` does not.
2. **Is the pointer hidden or public?** A public pointer + a public fee is
   metadata. A memo inside a shielded pool hides the pointer from everyone but
   the recipient.
3. **What does it cost in engineering?** A pure-Go carrier that keeps the
   static single binary (HTTP/JSON-RPC or a simple SDK) is cheap. A chain that
   needs a Rust/JS SDK or a light client sidecar is an architecture decision.

## 1. What shipped (status at v0.19.0)

| Carrier | How the pointer travels | Chain data | Status |
|---|---|---|---|
| DERO | wallet RPC transfer payload | public | live (mainnet), default |
| EVM (Base) | `MyceliumMailbox.deliver(to, payload)` calldata | public | Live on Base, delivery and burn verified ([receipts](LIVE_NODES.md)) |
| Solana | `MyceliumMailbox` program instruction data | public | live, mainnet (2026-12-29, SBPF v3) |
| Nostr | `kind` event content | public | live |
| Bitcoin | Esplora / tx calldata | public | live |
| Cosmos | tx memo | public | live |
| TON | tx comment | public | live |
| Tron | tx memo (74-byte limit) | public | live |
| LoRa | pager payload | public (RF) | live |
| Monero | **not an E2 carrier** (`xmr unsupported`) | — | settlement only |

The MV3 side panel uses the local `spore web` daemon. Open the dedicated
wallet bridge for Phantom and close competing chat tabs. The extension's
automatic burn request remains a separate live test.

## 2. Phase A — finish what is already wired (no new chain code)

| # | Item | Why it is first | Exit criterion |
|---|---|---|---|
| A1 | Base mainnet `MyceliumMailbox` deploy | The EVM carrier and extension bridge are useless for messages without a deployed mailbox. Cheapest real transaction in the set (≈ $0.01/tx on Base). | Preflight GO, deploy tx mined at the predicted address, `KnownMailboxDeployments["8453"]` entry with the receipt ref, two-party round trip |
| A2 | `spore web` EVM mode: `/e2/send` returns an unsigned `deliver()` tx, EVM inbox scan for receive | Unlocks the Phantom/EVM bridge already in the extension: the wallet signs only the fee tx. | `POST /e2/send` in EVM mode returns `{unsigned: {chainId, to, data, value, from}}`; E2 receive lists inbox logs; E2E: mock wallet signs, tx accepted by an anvil node, recipient decrypts |
| A3 | Solana second-party confirmation | Current receipts are one operator. Removes the last "same-host" caveat in `docs/LIVE_CHAIN_WALKTHROUGH.md`. | Delivery + burn signed by a second person's wallet on their own machine |
| A4 | Extension panel: EVM send/receive UI once A1–A2 land | Turns the bridge into a usable product surface | Panel send in EVM mode passes the unsigned tx to the connected wallet, shows the txid, renders the reply |

## 3. Phase B — chains whose memo is *private* (the real privacy step)

For every chain here the pointer fits (512 bytes ≥ 74), and the chain, not
spore, hides who paid whom.

| Candidate | Room | What hides the pointer | Cost | Shape | Notes |
|---|---|---|---|---|---|
| **Zcash** (shielded memo) | 512 bytes | Orchard/Sapling shielded pool | **M** | Pure-Go possible (lightwalletd gRPC or a Go ZIP-302 lib; no CGO) | `zcashd`/lightwalletd JSON-RPC is gRPC (HTTP/2). A pure-Go client is feasible but adds a dependency tree. Most mature shielded memo in the set. |
| **Namada** | 512-byte `memo` field on a shielded transfer | MASP shielded transfers | **M** | Tendermint/CometBFT JSON-RPC + a transparent/shielded tx builder — Namada tx building is not JSON-only; needs a Rust SDK or a shielded sidecar | Requires a custom shielded output. The regular memo is public. |
| **Penumbra** | encrypted transaction memo | Shielded notes (authority + nullifiers) | **L** | pclientd view service and local pcli signing verified | Good privacy; heavy operational footprint. |
| **Aleo** | encrypted record payload | Encrypted records (snarkVM) | **L** | snarkVM is Rust; records are decrypted client-side | Record-oriented, not a memo; a very different integration. |
| **Aztec** | private logs / private events | Private state in the Aztec network | **L+** | Noir + PXE (TypeScript) sidecar; testnet-era | Noir payload tested. Private event delivery still needs a PXE integration. |
| **Zano** | wallet comment | Encrypted transaction extra | **M** | Small C++ wallet RPC; an HTTP daemon like DERO's wallet RPC | Easiest to reuse the DERO wallet-RPC pattern; small ecosystem. |

Recommended order inside Phase B: **Zcash → Namada → Zano**, then re-evaluate
Aleo and Aztec after validating the Penumbra wallet interface.

### B1 findings — Zcash shielded memo (desk pass, no live run)

Checked against the Zallet Book, the Zcash RPC docs and the lightwallet-protocol
proto (2026-12-30):

- **Memo room:** the encrypted memo is always 512 bytes, zero-padded, hex on
  the RPC (`z_sendmany` `amounts[].memo`, up to 1024 hex chars). The 74-byte
  spore pointer fits with room to spare; the pool hides sender, amount and
  memo from everyone but the recipient.
- **Wallet daemon changed:** zcashd reached its End-of-Support halt on
  18 July 2026; the wallet side is **Zallet** (JSON-RPC, same `z_sendmany`
  style), the node side Zebra.
- **Send path fits the spore pattern:** `z_sendmany` takes a `memo` hex string
  and is asynchronous — it returns an `opid-…`; poll
  `z_getoperationstatus`/`z_getoperationresult` for `result.txid`. That is the
  same shape as the DERO wallet-RPC carrier (daemon holds the key, spore only
  speaks HTTP JSON). Available in wallet builds of Zallet.
- **Pure-Go light client is not available:** lightwalletd / Zaino expose
  `SendTransaction` (it only relays raw transaction bytes) plus compact blocks;
  building and proving the shielded transaction needs librustzcash (Rust) — the
  public Go/Rust hybrids all ship a Rust bridge sidecar. spore stays a static
  pure-Go binary only if it talks to Zallet, not if it builds transactions.
- **Experimental testnet path.** Add `-chain zec -zec-unverified -rpc <wallet-url> -from <shielded-testnet-address> -zec-account <account-uuid>` to E2 commands. Use a dedicated test account and a local authenticated wallet. The account UUID selects the entire receiving account, including diversified addresses. The wallet validates addresses and ownership. Use `-min-height` on receive to bound history scans below 10,000 transactions.
- Each pointer post requests one testnet zatoshi plus wallet fees via `z_sendmany` with `FullPrivacy`. Only shielded testnet prefixes are accepted. No automatic paid replies or unpinned receive. If polling fails, check the wallet operation before resending.
- The memo starts with byte `ff`, ASCII `SPORE`, a one-byte pointer length and a canonical V1 or V2 pointer, then zero padding to 512 bytes. This preserves trailing zeros. The [Zallet history implementation](https://github.com/zcash/zallet/blob/main/zallet-core/src/components/json_rpc/methods/list_transactions.rs) renders arbitrary binary memos as full hex. Spore checks mined, non-change Sapling, Orchard and Ironwood outputs for the selected account. The local pinned bundle identifies the peer because shielded memos have no sender address. Body expiry cannot erase the chain memo.
- **Testnet delivery verified 2026-12-30.** Two wallets on one host used Zebra 8.0.1 and Zallet 0.1.0-beta.5. Both recorded [the same Ironwood transaction](https://testnet.zcashexplorer.app/transactions/d6718f11f0209e4f60df627b26e95ad306003920dc4a0c126c027fa700b588ae) at height 4,803,856. The pinned receiver decrypted the exact challenge.
- **Off-chain expiry verified.** An authenticated GET for the encrypted body returned HTTP 200 before the 30-minute deadline at 13:36:25 UTC. The same request returned HTTP 404 at 13:36:30 UTC. This confirms the test store stopped serving the body. The shielded memo persists on-chain, and the check cannot establish whether anyone retained a copy.
- **Blocked contacts (local regression).** `TestZecBlockedPinnedContact` passes senderless frames through the shielded E2 receiver with a pinned, blocked contact. Neither the first message nor a continuation appears in the inbox. The first message creates no session. Unblocking and replaying each identical frame succeeds under the pinned identity, demonstrating that rejection preserved the message keys. This test uses a local body store and no additional chain transaction.
- **Privacy check (testnet wallet and node).** Zebra reported zero transparent inputs and outputs, no Sapling, JoinSplit or Orchard activity, and five Ironwood actions. The 5,000-zatoshi public pool balance matched the wallet fee. The recipient saw one zatoshi. The public transaction still exposes timing, size, pool and action count. This observation does not establish anonymity.
- **Policy control.** Zallet accepted an unsigned shielded proposal with `FullPrivacy`. For a synthetic transparent testnet recipient and 10,000 zatoshis, `pczt_create` rejected `FullPrivacy` with an explicit disclosure warning and accepted the same proposal under `AllowRevealedRecipients`. No control was signed or broadcast. This exercises the wallet proposal policy separately from the successful live `z_sendmany` path.

Verdict: **go** for a Zallet wallet-RPC carrier (`internal/zec`: `z_sendmany`
with the pointer as memo hex, opid polling, memo scan from history), designed
exactly like the DERO wallet RPC carrier; **no-go** for a self-contained
light-client carrier without a sidecar decision. B1a covers testnet only. Mainnet remains disabled.

### B2. Namada shielded notes

The [standard transaction memo](https://github.com/namada-net/namada/blob/eaeaeb77e52cebe8501bd462270159720970c825/crates/tx/src/types.rs#L820-L829) goes into an extra data section. Never use it for private pointers. The [shielded wallet builder](https://github.com/namada-net/namada/blob/eaeaeb77e52cebe8501bd462270159720970c825/crates/shielded_token/src/masp/shielded_wallet.rs#L2218-L2234) passes an empty memo to recipient outputs. A shielded transfer alone does not solve delivery.

Offline check on 2026-12-30. The shared Go note encoder produced 81-byte V1 and 113-byte V2 frames. The unmodified [masp_primitives 3.2.0 memo module](https://docs.rs/crate/masp_primitives/3.2.0/source/src/memo.rs) parsed both as arbitrary data. Go recovered both original pointers from the padded 512-byte fields. This exercised serialization only.

The offline Rust library in `tools/namada-carrier` starts a MASP testnet builder for one recipient and optional shielded change. Only the recipient gets the pointer. A separate encryption fixture round-trips both versions with the recipient viewing key and rejects a different key. Run `cargo test --locked --manifest-path tools/namada-carrier/Cargo.toml`. The fixture contains no valid proof and cannot be broadcast.

Local rehearsal (2026-12-30). No tested Housefire endpoint returned a verifiable chain ID. On a separate single-validator local chain, Namada v201.0.12 and CometBFT 0.37.16 produced blocks with verified MASP parameters. Two encrypted wallets joined and independently completed shielded synchronization by viewing key. Both fee accounts started empty. Keep the public fixture validator keys confined to the isolated lab.

**Local shielded transfer receipts.** The fixture funded each fee address with 50 local NAM and shielded 10 NAM to Alice. Both native transfers below paid fees from the shielded pool. The batch IDs matched CometBFT block results with code zero on local chain `spore-lab.ce94eb72d2c0ebe3451a`.

| Height | Local transfer | Shielded fee (NAM) | Namada batch ID |
| --- | --- | ---: | --- |
| 33 | Alice to Bob, 3 NAM | 5 | `804B9D61F9BA4682AD8EC9B8CA32A0F31A7ADBC44909C5C1A0838F2B6CDF13B3` |
| 36 | Bob to Alice, 1 NAM | 1 | `2660700A8A43FAB0D041936373078A76F11FF309AB95F78370E7FB829C758672` |

After shielded sync, Alice held 3 NAM and Bob held 1 NAM. Both transparent accounts still held 50 NAM. The gas limits were 500,000 and 100,000 respectively. These local fees are specific to this configuration. Neither transaction carried a Spore pointer. A local probe replayed both confirmed MASP sections through `scan_outputs`. Each wallet decrypted one note per transaction and neither detected a Spore pointer. The scanner deduplicates matching pointers within a transaction. The caller must verify chain inclusion, sender pins, replay state and expiry.

**Proof-backed offline test.** Set `MASP_PARAMS_DIR` to a directory containing the verified MASP spend, output and convert parameter files. Run `cargo test --locked --manifest-path tools/namada-carrier/Cargo.toml --features proof-test -- --include-ignored`. The opt-in test uses a synthetic transparent input, builds a MASP transaction, serializes and parses it, and checks each output proof. Only the recipient recovers the v2 pointer. Change carries no pointer and an unrelated wallet decrypts nothing. This fixture has no Namada wrapper and was never broadcast.

**Local Spore delivery, 2026-12-30.** Batch `EC13BE8924E0132AA89A66E7DF9154E714D9F061FF91ED953C3508E0E32473B1` succeeded at height 129 on the isolated chain. The public fixture account Albert paid the wrapper fee and shielded 1 local NAM to Bob. Alice was the Spore sender. The transfer used a fresh shielding template and a rebuilt MASP output containing a 74-byte v1 pointer. No public memo was set. An earlier template failed asset decoding during simulation. Check the inner transaction result even when the dry-run command exits zero.

The lab reader checked the batch against block results and scanned the MASP output from the block. Bob recovered one pointer and Alice's viewing key recovered none. Neither the literal pointer nor the Spore memo prefix appeared in the raw transaction. Bob's Spore endpoint checked the preconfigured Alice identity pin and recovered the expected plaintext. After explicit deletion, the local disk store returned `ErrNotFound` for the 270-byte encrypted body. The encrypted note remains on chain.

The first harness used a shared store and a visible transparent source. A follow-up on the same lab chain at height 392 used a shielded source and MASP fee payment. Batch `01468D2828727BEB709137E54128F98A602445331518A6048B8F507703274E21` moved 0.2 NAM to Bob with a 1 NAM fee. Alice's shielded balance fell from 3 to 1.8 and Bob's rose from 2 to 2.2. Both transparent balances stayed at 50. Bob recovered one pointer from two outputs. No Housefire or mainnet claim is implied.

### B4a. Penumbra local shielded memo

The [official testnet guide](https://guide.penumbra.zone/dev/testnet) lists two public endpoints. Neither hostname resolved on the lab rig. The [isolated walkthrough](../tools/test-wallet/README.md#penumbra-isolated-lab) used digest-checked [v2.0.6 binaries](https://github.com/penumbra-zone/penumbra/releases/tag/v2.0.6), CometBFT 0.37.16 and fresh disposable wallets. The Go codec supports v1 and v2 canonical text pointers. Use a dedicated transfer to a single recipient. The wallet memo is transaction-wide and the return address is not a Spore identity pin.

Each of two independent one-validator networks confirmed one 1-penumbra transfer of genesis-allocated lab funds. The first receipt at height 34 was `f38e0298f6a216698fa73257cbbce122dd28ca60182a1583b1c2d9fbeea7180d`. An unrelated wallet scanned through height 62 without receiving the memo. The repeat using the checked-in bridge confirmed at height 2 with `1c49c96e84db47f9ad41040d531a3dfeef4c0dc303131e90e2ac107f667c25f9`. Both wallet hashes matched the raw block transactions and neither transaction contained the literal Spore prefix. This limited check cannot establish metadata privacy.

Bob recovered a v1 pointer from the wallet, checked the sender identity and decrypted the matching random message. The two Go endpoints shared a memory store. Expiry was checked by supplying the deadline to the reader. These were lab tests only.

**Cross-host v2 receipt (2026-12-31 UTC).** On the isolated `spore-penumbra-lab-x9799d2af` chain, block 112 included `446bf692daaa8cdaac99ad68e2fbe18f080387a6394f24deb585b671a6e6708d`. The Chromium extension composer submitted one transfer of 1 lab penumbra. The receiving panel displayed the expected plaintext through a separate Spore daemon on the other machine. Both profiles loaded the unpacked extension and opened its side-panel page directly. The wallets and validator stayed on the first host. The receiving daemon queried Bob's view-only pclientd via SSH and fetched the encrypted body directly from Alice's Iroh provider over private LAN UDP. It had a separate identity, store and out-of-band sender pin.

The [structured adapter](../tools/test-wallet/README.md#penumbra-messenger) recovered a 151-character pointer. A separate block check matched the wallet transaction ID to the SHA-256 digest of the 2,453-byte raw transaction. Neither the literal prefix nor the test plaintext appeared in those bytes. Alice's wallet returned zero incoming messages. Bob's repeat poll and cold restart produced zero duplicates. An independent wallet scanned through height 117 without finding the memo. These checks do not establish anonymity, deletion of cached bodies or safety for public funds.

The optional [SQLite inbox](../tools/test-wallet/README.md#penumbra-scan-recovery) checkpoints complete pages. A simulated interruption during a 1,500-block scan verified rollback, replay and wallet isolation. On the original isolated chain, Bob's first cached list requested height 100 onward and returned only the v2 receipt at 112. Fresh adapter processes then requested height 1 onward and recovered both original transaction IDs at 34 and 112. The checkpoint advanced from 126 to 129 with exactly two stored rows throughout. This read-only replay did not fetch bodies or submit another transfer. Public testnet availability remains open. Keep the lab-only chain restriction.

### B4b. Aleo and Aztec testnet preparation

Both use the [Go carrier codec](../internal/ratchetwire/private_carrier.go) and the same 106-byte input. A v1 pointer occupies the first 74 bytes with a zero tail. A v2 pointer fills the buffer. The version, reserved byte, nonzero deadline and padding are checked. Only the receiving Spore client can enforce clock expiry, contact pins and body integrity.

- **Aleo.** The [Leo program](../tools/test-wallet/spore_mailbox/src/main.leo) takes private recipient and pointer inputs and returns a recipient-owned [record](https://docs.aleo.org/learn/core-concepts/public-and-private-state/index.html). All six Leo 4.5.0 tests passed with proof generation. The public testnet returned no existing program and no public credits for Alice. The full non-broadcast certificate estimate was 4.379571 credits plus 0.002874 for one execution. Allow 5 public test credits and recheck fees and name availability before deployment. Next, fund Alice on testnet, deliver once, scan and decrypt as Bob, check an unrelated wallet and inspect public transaction data.
- **Aztec.** The [Noir library](../tools/test-wallet/aztec_wire/src/lib.nr) packs four big-endian fields of 27, 27, 27 and 25 bytes. Six tests passed, including the Go boundary vector. Packing provides no confidentiality. The [private event contract](../tools/test-wallet/aztec_mailbox/src/main.nr) uses [constrained on-chain delivery](https://docs.aztec.network/developers/testnet/docs/aztec-nr/framework-description/events_and_logs). Aztec 6.2.0 generated a verification key for the private function. The compiler also printed six Brillig constraint diagnostics in upstream Aztec library code. The [strict reproducer](../tools/test-wallet/aztec_diagnostics.py) returned exit 1 for both the mailbox and a one-field event without Spore code on bundled Nargo 1.0.0. The same control on standalone Nargo 1.1.0 reproduced all six locations including the repeated private context report. In a separate comparison without event delivery, a pointer packing check and a scalar equality check each produced two identical private context reports. The diagnostics reproduce independently of the Spore codec. This does not establish that they are false positives. Keep deployment on hold pending upstream resolution. Verify PXE discovery and check public logs in a sandbox before a testnet send.

**Compiler comparison (2026-12-31 UTC).** Noir nightly `eee6d930` reproduced six strict diagnostics in both the mailbox and the standalone event with Aztec.nr 6.2.0. With Aztec.nr `v7.0.0-nightly.20261230`, the pair still matched at six, but the source locations changed. The bundled 6.2.0 Counter template separately produced 19 strict diagnostics after substituting its package name and version. These comparisons do not classify the reports as false positives. The testnet pin remains 6.2.0. Use the [standalone export](../tools/test-wallet/README.md#aleo-and-aztec-testnet-preparation) for upstream reproduction.

**Testnet setup (2026-12-31 UTC).** Both public endpoints returned advancing heights. Each network has separate disposable Alice, Bob and observer profiles. On Aztec the three accounts are registered locally only. Bob registered Alice for discovery. A sponsored account deployment simulation estimated 916 DA gas and 549,670 L2 gas for Alice. This does not guarantee fee sponsorship at submission. No faucet request, account deployment, program deployment or message broadcast was made.

**Local delivery checks (2026-12-31 UTC).** Leo produced a saved execution without broadcasting. Bob decrypted the exact 106-byte v2 test vector from the output record. Alice and the observer both received explicit decryption errors for that record. In Aztec TXE, Bob discovered one private event with the expected four fields and the observer discovered none. The six compiler diagnostics persist. These [local checks](../tools/test-wallet/README.md#local-carrier-delivery-checks) establish neither public testnet inclusion nor a live Spore receive.

Neither prototype registers a wallet route. Before enabling one, verify pinned receive, unknown and blocked sender rejection, replay after restart, off-chain expiry and the metadata visible to observers. [Testnet preparation](../tools/test-wallet/README.md#aleo-and-aztec-testnet-preparation).

### B3. Zano wallet comments

The [wallet transfer handler](https://github.com/hyle-team/zano/blob/63dc5b2915f8783911735ce0be66d70d91068a7d/src/wallet/wallet_rpc_server.cpp#L749-L754) adds a comment to transaction extra. The [payload visitor](https://github.com/hyle-team/zano/blob/63dc5b2915f8783911735ce0be66d70d91068a7d/src/currency_core/currency_format_utils.cpp#L1950-L1955) encrypts that field. Use a single recipient and no payment ID. The [wallet RPC map](https://github.com/hyle-team/zano/blob/63dc5b2915f8783911735ce0be66d70d91068a7d/src/wallet/wallet_rpc_server.h#L133-L135) flags older history methods as legacy or incompatible with some post-HF6 transactions.

The offline decoder consumes one `get_recent_txs_and_info3` result. The comment is `spore:e2:` plus unpadded base64url of the canonical pointer (108 or 151 ASCII bytes). It requires a mined, non-service, non-mining transfer with one positive incoming subtransfer. It ignores wallet-provided remote addresses for authentication. The [native Zano testnet client](../tools/test-wallet/README.md#native-zano-testnet) reads directly from simplewallet and enables fixed test payments only with an explicit recipient. The external wallet adapter remains available.

The Go client requires a literal loopback address and a JWT secret. It signs each request using the [wallet authentication format](https://docs.zano.org/docs/build/exchange-guidelines/jwt-guide/), refuses redirects and scans up to 10,000 history entries in pages of 50. A stub verifies the signature and body hash, fresh salts, pagination past irrelevant transfers and refusal of incomplete history. Run `go test -race ./internal/zano`.

**Native testnet receipt (2026-12-31 UTC).** The authenticated web endpoints used Go directly with two independent simplewallet accounts, separate identity kits and a shared local Iroh store. The sender paid 0.1 tZANO plus 0.01 in fees. Block 5794 included `e6a020f4ededa1c238491a292c5c40f86ce38b280a578b2d44d47a84ee6f6d82`. The receiver matched the plaintext and transaction ID once. Immediate re-poll and a cold restart returned no duplicates. Recipient history showed a 151-character comment, no remote addresses and `show_sender=false`. The 3,462-byte transaction contained neither the literal prefix nor the test plaintext. These checks do not rule out traffic or payment metadata.

The native reader also fetched the earlier v2 frame from block 5684 and rejected it at its supplied deadline. In a separate six-second wall-clock check with a new body, both Spore and the local Iroh index refused retrieval after expiry. Neither test demonstrates physical deletion of ciphertext. The earlier extension and cross-host tests used the external adapter. Mainnet and a native cross-host UI run remain outside this testnet milestone.

Testnet rehearsal (2026-12-30). Zano v2.2.3.614 testnet reached the peer tip at height 5449. Spore authenticated to two fresh wallets over loopback and read zero messages from each. The v3 response omitted the transfers array with zero total and last index. The client accepts this case and still rejects incomplete nonempty pages. The temporary wallet servers used JWT with browser extension ID checking disabled for CLI access and were stopped after the probe. Keep this exception confined to isolated test wallets.

Funding check (2026-12-30). The [official faucet](https://docs.zano.org/docs/build/testnet-resources/testnet-faucet/) returned HTTP 500 on one request. Its asset status reported 0.0000 tZANO. Both wallets still reported zero balance and zero transfers on recheck. Check balances and pending transfers before requesting more.

**Testnet mining (2026-12-30).** Two CPU workers on the testnet daemon mined block 5451 (`1426244654f5c07217d079d8935ddcc1cc429ef2acee887b819230fdd42582ab`). After wallet refresh Alice reported 1 tZANO and zero unlocked. The history reader correctly ignored the reward. Mining stopped after the first reward.

**Public testnet delivery (2026-12-30).** A second bounded mining run produced blocks 5457 and 5460. After the first reward unlocked, Alice sent 0.1 tZANO to Bob with a 0.01 tZANO fee and a 108-byte v1 comment. Transaction `e358862646b9b635fcf7d90b9c6e2d0a9141a017f814f1638fb9280f5d4f5a4e` appeared in daemon block details at height 5462. Both CPU workers and temporary wallet RPCs stopped.

Bob's wallet showed the comment while pending. Spore ignored it until confirmation, then returned one matching message. The wallet reported `show_sender=false` and no remote addresses. The 3,418-byte raw transaction contained neither the literal comment, its prefix nor the binary pointer. This checks literal disclosure only. The lab endpoint verified the pinned Alice identity and decrypted the expected body from a shared local disk store. Explicit deletion of the 268-byte encrypted body returned `ErrNotFound` on the next read. The encrypted on-chain comment persists.

The second testnet send at block 5669 used another 0.1 tZANO plus a 0.01 fee. Bob's wallet showed the expected comment, no remote addresses and `show_sender=false` for `b18231d174f6bfd08bd4a84d94810a5335804467d41b7393489d7b2abbeb3f1d`. After the Firefox send below, three one-row pages from the live recipient wallet RPC matched the full query in order, with distinct transaction IDs and correct zero-based indices. This checked pagination with a reduced page size. All three comments carried v1 pointers. See the later v2 test below.

### Cross-host checks and wallet integration

On 2026-12-30 both follow-up tests used distinct Spore identities and disk stores on two machines. Each chain's wallets stayed on its own node host. The harness moved public bundles, pins, the wallet-recovered pointer and encrypted body over SSH. The receiver refused the blocked contact before installing a session. Unblocking and replaying the same frame delivered one message with the expected plaintext digest. Five minutes after creation all four disk stores rejected the bodies with zero bytes and `ErrExpired`. Running the reaper removed one file set per store. The next reads returned `ErrNotFound`. This establishes expiry enforcement and cleanup on these hosts only.

The [test wallet adapter](../tools/test-wallet/README.md) adds CLI and Messenger routes. Tests covered v1 and v2 with wallet fixtures. Authenticated Messenger status and receive were checked against the real histories after expiry. The initial broadcasts used the lab harness.

### Firefox client and automatic peer retrieval (2026-12-30)

Fresh Firefox profiles ran the extension's `SporeClient` module against authenticated `spore web` endpoints on separate hosts. A temporary same-origin test page called the module directly. This exercised browser API delivery. Extension installation and side-panel clicks were outside this test.

| Network | Confirmed height | Transaction or batch | Receiver |
| --- | ---: | --- | --- |
| Namada isolated lab | 493 | `A84EE7AD0533B319D34E943C7251E39709B6D170FA40D2A187F05D15E592501F` | One matching plaintext |
| Zano public testnet | 5678 | `c6dd3c4aa7c090d8406b6735e35fb8a085059d244d758b6960ea220a7be236d1` | One matching plaintext |

The Namada block contained a MASP fee event. A byte search found no literal pointer in the Namada transaction and no literal `spore:e2:` prefix in the Zano transaction. These checks do not establish metadata privacy.

Each wallet pair stayed on its chain host. The harness copied the confirmed recipient wallet record to a read-only inbox adapter on the other machine. The encrypted body stayed in the sender's disk store and was fetched automatically by the receiver via `peer://` over an SSH tunnel. The receiver used independent keys and a pinned contact. After restarting the receiving daemons and Firefox, the same records produced zero additional messages. No duplicate payments were made. The regression test `TestBrowserTestWalletPeerDelivery` uses wallet fixtures with real peer transport and checks blocking, unblocking and duplicate suppression.

### Chromium extension and Iroh v2 (2026-12-30)

Unpacked the MV3 extension into fresh headless Chromium profiles. The test saved the daemon settings in the options page, opened the extension’s side-panel HTML directly, submitted the composer and matched the text in the receiving thread. This exercised the extension service worker and controls. Browser toolbar activation and store installation remain untested.

| Network | Height | Confirmed transaction or batch |
| --- | ---: | --- |
| Zano public testnet | 5684 | `8c7a33879e71507860920cb4dd85cdd76c804daf9267925a144cefd5f3a386b9` |
| Namada isolated lab | 586 | `623D4DA32178D3A7AC91A5C9391D27E044D27A40A7AE81A16C29C4E757CA3544` |

Both receivers fetched ciphertext from the other machine with independent Iroh stores and out-of-band provider tickets. Direct LAN UDP required temporary rules limited to the other rig and the provider port. The Zano comment was 151 characters with a v2 pointer. The Namada shielded memo contained a 106-byte v2 pointer. The first local payment exceeded the available balance. After confirming no inclusion, a fresh sender used 0.05 lab NAM with a 50,000 gas limit. Simulation and execution both used 39,152 units.

The UI test used a filtered confirmed record for each wallet. A separate [read-only SSH sync](../tools/test-wallet/README.md) retrieved four confirmed Zano records and two Namada notes, including both matching v2 records. No continuous job was left running. Earlier expiry checks do not prove Iroh blob deletion or removal from other caches.

The [Housefire chain ID](https://docs.namada.net/networks/testnets) is `housefire-alpaca.cc0d3e0c033be`. Neither rig obtained a verifiable status from the 17 HTTPS URL entries in the [chain registry](https://github.com/namada-net/namada-chain-registry/blob/main/_testnets/namadahousefire/chain.json) and [ecosystem list](https://github.com/luminara-hub/namada-ecosystem/blob/main/user-and-dev-tools/testnet/housefire/rpc.json). A later check found 16 distinct HTTPS URLs after trimming trailing slashes. Neither rig received a usable status from any of them. On 2026-12-30 both rigs reported 13 DNS failures, one refused connection, one TLS error and one timeout (HTTP 403 on an earlier request). Independent DNS checks also found no A records for those 13 names. The two reachable explorer pages failed to supply block data through their backends. One rig could not connect to any of the 13 distinct published [peer](https://github.com/luminara-hub/namada-ecosystem/blob/main/user-and-dev-tools/testnet/housefire/peers.json) and [seed](https://github.com/luminara-hub/namada-ecosystem/blob/main/user-and-dev-tools/testnet/housefire/seeds.json) addresses. This leaves current block production unknown.

Public Namada delivery remains open. Use the [read-only preflight](../tools/test-wallet/README.md#housefire-preflight) for replacement endpoints. Require a matching chain ID, fresh advancing blocks and a separate testnet wallet before attempting a public send. Keep the local fixture client restricted to its lab.

## 4. Phase C — cheap seams on chains we already carry

These do not add privacy; they add reach. Only worth it when someone asks.

- **Cosmos memo**: already a carrier. A cleaner tx builder for the memo path
  (no CosmWasm) is small.
- **TON comment / Tron memo**: already carriers (Tron's 74-byte limit is the
  pointer size exactly — no slack). No work needed unless the encoding breaks.
- **EVM beyond Base**: the same mailbox contract on any EVM chain (Arbitrum,
  Optimism, Gnosis). `KnownMailboxDeployments` is keyed by chain id. Cost is
  one deploy per chain.

## 5. Phase D — wallets, light clients, and devices

| Item | What it is | Effort | Value |
|---|---|---|---|
| DERO light wallet | **Does not exist upstream.** DERO's own docs list CLI, Engram GUI and browser wallets, no official mobile wallet. DERO HE's "light" model is a registry lookup against a node. | — | Nothing to adopt |
| `derohe-rs` `wasm-light-client` | Our crate: address parse, key derivation, tx/block deserialise, bulletproof verify | S–M | Could validate addresses/keys in the extension without a daemon, not a wallet |
| Phantom/EVM signing | Built at v0.18.0 (bridge); A2 wires it to messages | — | Already owned |
| Multi-device E2 | Second-device capability needs an EVM backend + configured mailbox today (`cmd/spore/e2cmd.go`) | M | Real user ask; unblocked by A2 |
| Self-contained WASM mode | Compile the pure-Go crypto core to WASM in an offscreen document, keys encrypted in IndexedDB | L | Removes the "daemon must hold keys" limit; not needed until people use the panel |

## 6. Evaluation rules (for every new candidate)

- **Fits 74 bytes or it is not a carrier.** No "pointer in two transactions."
- **Public pointer is allowed, never advertised as private.** It goes in
  `docs/CHAIN_PRIVACY.md` with what the chain reveals.
- **Keep the static pure-Go binary while possible.** A candidate that needs a
  Rust/JS sidecar is an architecture decision: write the sidecar boundary
  (process, port, auth) before writing code.
- **No custody, no wrapped coins, no token.** The carrier only carries; money
  stays on its native chain.
- **One live receipt per carrier before it is called live.** Anvil/regtest
  counts are labelled as local; only a real mainnet delivery + decrypt counts
  as live.
- **Failed chains stay failed.** If the pointer room, fee, or SDK is wrong,
  the row says "no-go" with the reason — it is not quietly retried.

## 7. Original carrier ranking (historical)

The [routing mission](#any-network-to-any-network) now takes priority.

| Rank | Item | Work | Value |
|---|---|---|---|
| 1 | A1 Base mailbox deploy | S | Unblocks EVM entirely |
| 2 | A2 `spore web` EVM mode | M | Makes the built wallet bridge useful |
| 3 | A4 panel EVM UI | S (after A2) | First wallet-signed message |
| 4 | Zcash shielded memo | M | First private-pointer carrier |
| 5 | A3 Solana second-party receipt | S | Removes the last caveat |
| 6 | Namada memo | M | Second private-pointer carrier |
| 7 | Zano wallet comments | M | Reuses DERO wallet-RPC pattern |
| 8 | Penumbra / Aleo / Aztec | L+ | Penumbra lab verified. Aleo and Aztec testnet wallets prepared. |
| 9 | Cosmos/TON/Tron polish | S | Reach only, no privacy |
