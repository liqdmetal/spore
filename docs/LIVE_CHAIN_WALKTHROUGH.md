# Live-chain walkthrough: Solana mainnet

> **Paused.** The Solana program closed on 2026-11-09. Do not fund or run this procedure until the [replacement](../solana-program/README.md) is verified.

This two-person exercise requires a new Solana mainnet
inbox program. It requires real wallets and SOL for transaction fees. Use
fresh identities and wallets with only the SOL needed for this run. Do not use
production keys or put wallet secrets in the receipt.

## What is already verified

The Solana v3 inbox program and Go backend were live-verified on mainnet on
2026-09-05. A sender delivered to a second, independently generated wallet,
which received using its own keys. The retired program ID was
`4a3DB9nd5q37nCJbgTSDaNML8Vn5nCJNAuJUHpMNmXpa`, matching
`internal/solana.DefaultProgramID`.

That historical record verifies deployment and cross-wallet delivery. It
does not include a current E2 receive and burn receipt. Until the receipt at
the end of this guide is filled from a new run, the full E2 → receive → burn
path remains **in progress**. Tests and local-chain rehearsals do not fill
that gap.

A read-only `getAccountInfo` against finalized mainnet state on 2026-12-29
found the executable flag set. A subsequent finalized read at slot `487640023`
found no corresponding ProgramData. The old address cannot process messages.

## 1. Prepare two independent endpoints

On both machines, install the same Spore build and record `spore version`.
Then initialize independent Spore and Solana keys (use the corresponding
PowerShell syntax on Windows):

```sh
spore init -dir ./alice-spore -chain solana
solana-keygen new -o ./alice-solana.json
solana address -k ./alice-solana.json
```

Bob repeats these commands with his own directory and keypair. Fund each
Solana address with a small amount of mainnet SOL for delivery, inbox rent and burn fees.
Use a trusted mainnet RPC. The historic verification used
`https://api.mainnet-beta.solana.com`; a provider may impose access limits.

Both endpoints need a reachable HTTP body store for encrypted E2 bodies. Use
one store that both can access for this walkthrough. Its bearer token is not
part of an invite; exchange it separately. Put `store` and `store_token` in
each endpoint's init-generated `config.json` using a private editor, and keep
the file mode at `0600`. This avoids putting the token in shell history or
process arguments. The body store and the Solana chain are separate services.

## 2. Exchange and verify contact invites

Each person issues an invite containing their Solana address and public E2
material. Replace the address with the output of `solana address` and use the
local files created by `spore init`:

```sh
spore invite issue -identity ./alice-spore/identity.key \
  -spk ./alice-spore/spk.key -address <ALICE_SOLANA_ADDRESS> \
  -chain solana -name alice
```

Bob issues his own invite the same way. Exchange the complete invite lines
over an out-of-band channel. Compare each invite fingerprint on a second,
independent channel. Verify before importing, then add the other person:

```sh
spore invite verify -invite '<BOB_INVITE>' -expect <FINGERPRINT_CONFIRMED_OUT_OF_BAND>
spore msg mail -db ./alice-spore/mail.json add -invite '<BOB_INVITE>' -nick bob
```

Bob verifies and imports Alice's invite into Bob's mail store too. Do not use
`-allow-unpinned-e2`; the normal receive path requires a verified pinned
contact. For this compact walkthrough the invite carries the signed prekey
bundle. If you instead use hosted prekey URLs, publish them first and keep
the invite's pinned identity/fingerprint check intact.

## 3. Start Alice's receiver

Alice runs this in a foreground terminal and leaves it running. Replace the
RPC and store placeholders with the values agreed by both participants. The
keypair address must match `-from`; the program ID must match the verified replacement.

```sh
spore msg recv-e2 -config ./alice-spore/config.json \
  -chain solana -rpc <SOLANA_MAINNET_RPC> \
  -from <ALICE_SOLANA_ADDRESS> -keyfile ./alice-solana.json \
  -program <VERIFIED_NEW_PROGRAM_ID> \
  -store <SHARED_BODY_STORE_URL> \
  -maildb ./alice-spore/mail.json -auto-burn
```

The receiver prints decrypted plaintext to the terminal by default. Avoid
`-out-dir` for this test: it deliberately saves decrypted plaintext to disk.
Keep Alice's terminal private.

## 4. Send one harmless challenge

Bob sends a unique non-secret string. The plaintext comes from stdin, never a
command-line argument. `-to alice` resolves the pinned address and invite
bundle from Bob's mail store:

```sh
printf '%s' 'spore-live-<UTC_DATE>-<RANDOM_NONSECRET_SUFFIX>' | spore msg send-e2 \
  -config ./bob-spore/config.json \
  -chain solana -to alice \
  -rpc <SOLANA_MAINNET_RPC> -from <BOB_SOLANA_ADDRESS> \
  -keyfile ./bob-solana.json \
  -program <VERIFIED_NEW_PROGRAM_ID> \
  -store <SHARED_BODY_STORE_URL>
```

Alice confirms the exact challenge arrived and that the output identifies a
pinned sender. A missing-pin refusal is a setup failure; do not bypass it.
Record the delivery transaction signature printed by the send command.

## 5. Verify burn independently

`-auto-burn` is on by default for Solana; it submits a recipient-signed burn
after successful delivery. Do not stop at the receiver's success text. Verify
both facts against mainnet using an independent RPC or explorer:

1. Find the Solana transaction that invokes this program's `burn(idx)` for
   Alice's inbox and record its transaction signature. The receiver's normal
   output does not print every burn signature.
2. Derive Alice's inbox PDA using the program's `mycelium` seed and Alice's
   public key (the derivation is in `internal/solana/solana.go`). Read that
   account after the burn confirms and verify the delivered slot's payload
   data is empty. Preserve the RPC response or explorer link as evidence.
3. Ask Bob to confirm the delivery signature and Alice to confirm the burn
   signature and empty-slot read. Repeat in the opposite direction only if
   claiming bidirectional operation.

## Run receipt

Fill this only from a real mainnet run. An empty field means the full path is
not live-verified.

| Field | Receipt |
|---|---|
| Date (UTC) | `<fill>` |
| Spore version / commit | `<fill>` |
| Program ID | `<VERIFIED_NEW_PROGRAM_ID>` |
| Delivery transaction signature | `<fill>` |
| Burn transaction signature | `<fill>` |
| Empty-slot RPC/explorer evidence | `<fill>` |
| Second-party confirmation | `<fill>` |

Do not mark P1-3 complete until the receipt is recorded. This run proves one
two-party E2 delivery and burn path on Solana mainnet. It does not prove
anonymity, metadata privacy, independent cryptographic review, or behavior on
other chains.

## Privacy limits

- Solana wallet addresses, transaction timing, fees, and inbox activity are
  public. The E2 body is encrypted off chain; the on-chain pointer is not a
  privacy layer.
- The RPC provider sees requests and transaction submissions. Use a trusted
  provider or your own node if that observation matters to your threat model.
- The body store sees ciphertext, size, timing, and access patterns. Its TTL
  is an operator policy and cannot erase Solana transaction history.
- Sender authentication depends on out-of-band invite fingerprint checking
  and the stored pin. A compromised endpoint can still act as its owner.
- Ratchet key erasure protects past message keys after advancement; it does
  not hide transaction existence or timing.

See [the carrier matrix](CARRIER_MATRIX.md),
[sender authentication](SENDER_AUTH.md), and [onboarding](ONBOARDING.md).
