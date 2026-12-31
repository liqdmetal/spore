# What survives a Spore message?

**Use DERO for the current mainnet messaging path.** If revealing contact between two wallets would put you at risk, treat even an encrypted transfer as observable. Reusing the same wallet or relay identity across chains can link conversations.

Spore E2 puts a pointer on the carrier and an encrypted message body in a separate store. Expiring that body cannot remove an explorer’s record, a relay copy or a recipient’s screenshot.

| Carrier | What an observer can learn and what remains |
|---|---|
| DERO | Live on mainnet. The native payload encrypts the pointer. Transaction timing remains visible and observers may infer the participants. The transaction persists. |
| Solana | Live on mainnet since December 29, 2026 (redeployed after the November 9 closure). Wallets, inbox activity and instruction data are public. A successful burn clears the current slot’s payload. Transaction history survives. |
| EVM | Base mainnet delivery and recipient auto-burn are [verified](LIVE_NODES.md). Addresses, fees and calldata are public. A mailbox burn clears current storage. Direct calldata persists. |
| Bitcoin | The OP_RETURN pointer and the transaction’s inputs and outputs are public and permanent. Indexers can see lookup patterns. |
| Cosmos | Treat configured memo and message fields as public. Retention depends on the chain and its indexers. |
| TON | Addresses and comment or payload fields can be indexed. Spore offers no general deletion mechanism. |
| Tron | Transfer memos, addresses, amounts and timing are public. The memo survives expiry. |
| Nostr | Relays see the signed event, public key, recipient tag and timing. Each relay decides whether to honor deletion requests. Copies can survive. |
| LoRa | Nearby listeners can observe radio timing and addressing. The bridge handles pointers. Recorded transmissions cannot be recalled. |
| Monero | Payment settlement only. Spore refuses E2 pointers on this route. Payment privacy does not extend to a separate messaging carrier. |

## Before sending

1. Verify the contact’s invite fingerprint over an independent trusted channel. Keep the default refusal of unknown senders. A pin authenticates a key. Anyone controlling the device may still use it.
2. Choose who sees requests. An RPC provider can associate your IP with lookups. A hosted store sees ciphertext size, access times and potentially both endpoints. A spore-peer holder serves ciphertext and sees requests. The client checks the content ID and authenticates the message. Self-hosting changes who operates the store. Tor can mask the connecting IP on supported routes. Neither removes public transaction metadata.
3. Choose retention. Store expiry depends on the operator. Local search snippets, terminal history, notifications and exported files can outlive the body. The default `-out-dir` retention is indefinite. Use `-out-dir-ttl` for cleanup while the receiver runs.
4. Check what actually happened. A decrypted message proves receipt. For a mailbox burn, verify a successful transaction and read the same slot again. Anyone can keep a prior copy.

[Onboarding](ONBOARDING.md) · [Carrier capabilities](CARRIER_MATRIX.md) · [Sender authentication](SENDER_AUTH.md) · [Solana status](../solana-program/README.md)
