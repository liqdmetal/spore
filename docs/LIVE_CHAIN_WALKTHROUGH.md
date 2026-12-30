# Live-chain walkthrough: Solana mainnet

> **Live.** The replacement mailbox is deployed on mainnet at
> `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf` (2026-12-29). Two
> delivery → decryption → burn runs are recorded below: a same-host run
> (2026-12-29) and a two-machine Linux → Windows run (2026-12-30) with the
> published v0.17.0 binaries.

This two-person exercise requires real wallets and SOL for transaction fees.
Use fresh identities and wallets with only the SOL needed for this run. Do
not use production keys or put wallet secrets in the receipt.

## What is already verified

The Solana inbox program and Go backend were live-verified on mainnet on
2026-09-05 on the retired v3 program
`4a3DB9nd5q37nCJbgTSDaNML8Vn5nCJNAuJUHpMNmXpa`. That deployment closed on
2026-11-09; its data was removed, so the executable flag alone is a false
positive.

The repair was completed on 2026-12-29: a fresh program keypair deployed the
rebuilt SBPF v3 mailbox (83,312 bytes, SHA-256 `c12f2b30…`) at
`7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf`, and a real mainnet
delivery, recipient decryption and burn were captured (receipt below). On
2026-12-30 the same program was exercised from two separate machines (Linux
sender host → Windows recipient host) using the published `v0.17.0` release
binaries; that run is the second receipt below.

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

Filled from the real mainnet run on 2026-12-29 (MDT; 2026-12-30 UTC).

| Field | Receipt |
|---|---|
| Date (UTC) | 2026-12-30 (delivery blockTime 04:20:50Z) |
| Spore version / commit | `spore dev`, built from commit `37c6f6e` (SBPF v3 mailbox `c12f2b30…`) |
| Program ID | `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf` |
| Delivery transaction signature | `38ai2RymiJGm9JVMupAdoygQBZ6vpgg1gYQJAaiqbxh2sbGdFBx8zWxg8tvNnc5Nvh6YTkJjapEg6jA9zkL5cYuC` (slot 487658842, finalized, no error) |
| Burn transaction signature | `Bg2jRu4j3vYZScG1qWSFJXRMgFfChm5mbcNmwuBYRefEVGNjoHNei1t7maum8XCCn6x4G6qR4UQwYi2BkhxXKoo` (slot 487658851, finalized, no error; instruction `burn(0)`) |
| Empty-slot RPC/explorer evidence | Alice's inbox PDA `41wppvcC7aUiqc8FstqEeiuq3VEdrjMiSqmanYT2L4PC`, finalized read after the burn: 48 bytes, vec length 1, `msg[0]` sender = Bob's key, data length 0, seq 0 |
| Second-party confirmation | Recipient receiver printed `msg sol-inbox-0: spore-live-2026-12-29-b85b7d8143d8`; sender's send command returned the delivery txid. Both endpoints ran on one host with separate identities and wallets — no independent second person or machine (the 2026-12-30 run below adds two separate machines; still one operator). |

Run details: RPC `https://solana-rpc.publicnode.com`; shared body store was a
local token-gated HTTP store (spore's own `internal/store` server); invites
carried signed prekeys without a one-time prekey (degraded 3-DH). The
recipient's `-auto-burn` submitted the burn. No direction was claimed beyond
Bob → Alice.

This first run proves one two-party E2 delivery and burn path on Solana
mainnet, with the recipient on the same host as the sender. It does not prove
anonymity, metadata privacy, independent cryptographic review, or behavior on
other chains; the two-machine receipt below covers machine separation.

## Run receipt — two-machine mainnet run (2026-12-30)

Filled from a real mainnet run with the sender on a separate Linux host and
the recipient on Windows (2026-12-30 UTC; one operator, not an independent
second person).

| Field | Receipt |
|---|---|
| Date (UTC) | 2026-12-30 (delivery blockTime 04:53:45Z; burn blockTime 04:53:49Z) |
| Spore version / commit | Published `v0.17.0` release binaries on both hosts (`spore v0.17.0`; sender `spore-linux-amd64`, recipient `spore-windows-amd64.exe`) |
| Hosts | Sender: Linux x86_64 lab host, working dir `/tmp/spore-2m`; recipient: Windows 10 host (5080, `DESKTOP-V52NF2O`). Two separate machines, same operator. |
| Program ID | `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf` |
| Delivery transaction signature | `yJbjGRvo5a2ixGRDqTuWhcgvJY3MiZpMSWkDnXHpyWeoAnhBeC6MyneWug1AJN2TCDNzp8ZqfhLJLVLqSmPDHWy` (slot 487667976, finalized, no error, fee 5000 lamports; sender `G9BLvCj1NdQdFnJY1dBd3NSJas97RSczkPDVLimmQSE4` → inbox PDA `41wppvcC7aUiqc8FstqEeiuq3VEdrjMiSqmanYT2L4PC`) |
| Burn transaction signature | `4Dfk4P4mSLMugD5CsrGiDAEJwXrk2QA2MVuSahCfwtJQTX2HGo4ZftUtasKmjro2aRb623fLorADERxL8o8nAU8F` (slot 487667995, finalized, no error, fee 5000 lamports; instruction `burn(1)`, signer `7CqogyLSoWXddNF6iagu2atJGe5czmmvky4WQmCgoGqS`) |
| Empty-slot RPC evidence | Finalized read of inbox PDA `41wppvcC7aUiqc8FstqEeiuq3VEdrjMiSqmanYT2L4PC` after the burn: 92 bytes, vec length 2; `msg[0]` data length 0, seq 0; `msg[1]` sender `e0f7a54b…5711` (Bob's inbox pubkey), data length 0, seq 1 |
| Second-party confirmation | Bob's `send-e2` on the Linux host printed the delivery txid; Alice's `recv-e2` on Windows printed `msg sol-inbox-1: spore-2m-2026-12-30-782cfe7d790b`. Same operator on both hosts. |

Run details: the sender used `https://solana-rpc.publicnode.com` directly from
the Linux host. The recipient used the local failover RPC proxy
(`127.0.0.1:18899`) as in the first run. The shared body store was the same
token-gated HTTP store (`spore`'s own `internal/store` server) on the Windows
host, reached from the Linux host through an SSH reverse tunnel to
`127.0.0.1:19200`; the token lived only in `config.json` (mode `0600`). Identities,
signed-prekey invites, pins and ratchet state were those established for the
2026-12-29 run (degraded 3-DH, no one-time prekey). Only Bob → Alice is
claimed.

This run proves the same E2 delivery, decryption and burn path across two
machines with the published release binary. It does not prove anonymity,
metadata privacy, or independent cryptographic review.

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
