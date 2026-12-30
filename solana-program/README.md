# Spore Solana mailbox replacement

**Mainnet offline.** The [November 9 closure](https://explorer.solana.com/tx/2QsnFW2VDCQkMGNVQLCTUkUwdvfuefmEndoEMNC68P68zxZpBo9KKMyRc6hy8MZnGS6TnrmMGqhCiusSikBFCjEF) retired v3. The Go default still points to that ID. The September delivery record applies only to that deployment. A replacement needs a new program keypair and ID.

## Candidate build

From this directory, use cargo-build-sbf 4.6.0 with platform-tools v1.58 and the locked dependencies. The build used the platform Rust compiler on PATH and no rustup override.

```sh
cargo-build-sbf --arch v0 --tools-version v1.58 --no-rustup-override -j 8 -- --locked
wc -c target/deploy/mycelium_mailbox.so
sha256sum target/deploy/mycelium_mailbox.so
```

The candidate built from the Rust source at commit 11aa6b5 is **90,840 bytes**. SHA-256 is `a2d154d24c1c3b9311e4d12951c617ae5e7c641b148fb9484a6883e0fb072979`. Only the binary is packaged. Keep program, payer and upgrade keys outside the repository. A build alone does not verify runtime behavior.

## Mainnet budget

December 29, 2026 estimates using [getMinimumBalanceForRentExemption](https://solana.com/docs/rpc/http/getminimumbalanceforrentexemption) on mainnet-beta. Requote before funding. The upgradeable loader uses 36 bytes for Program and 45 bytes plus maximum code capacity for ProgramData.

| Allocation | Program | ProgramData | Combined SOL before fees |
|---|---:|---:|---:|
| 90,840 bytes | 0.000422300 | 0.234358475 | 0.234780775 |
| 181,680 bytes | 0.000422300 | 0.468271475 | 0.468693775 |

Plan **0.25 SOL** in a dedicated deploy payer for exact size or **0.49 SOL** for double capacity. A larger upgrade may require additional rent. Check cluster support for automatic resizing before reserving extra space. The standard [loader](https://github.com/anza-xyz/agave/blob/master/programs/bpf_loader/src/lib.rs) credits the upload buffer back to the payer before funding ProgramData. Do not add a second full deposit for a single fresh deploy. Interrupted uploads can leave funds in a buffer. Check existing buffers before retrying.

At [5,000 lamports per signature](https://solana.com/docs/core/fees), 100 single-signature writes cost 0.0005 SOL. Actual write count, creation and deploy signatures, retries and priority fees vary. The account balances remain committed while deployed. Fees are spent. Separate delivery wallets pay for inbox rent and message transactions.

## Deployment procedure

1. Rehearse with the same binary on a local validator first. Use two independent signers. Confirm a nonempty slot, recipient decryption, successful burn, and the same sequence with zero data length. Deliver another message and check the sequence advances. Keep this rehearsal separate from mainnet evidence.
2. Choose a fresh program keypair under operator control. Confirm payer, upgrade authority, target cluster, hash, byte count and allocation. The following [deployment](https://solana.com/docs/programs/deploying) spends mainnet SOL. Set the three file variables to private local paths first.

```sh
solana program deploy --url mainnet-beta --keypair "${PAYER:?}" \
  --program-id "${PROGRAM_KEYPAIR:?}" --upgrade-authority "${AUTHORITY:?}" \
  --max-len 90840 ./mycelium_mailbox.so
```

3. Record the deployment signature and new ID. Run `solana program show --url mainnet-beta "$PROGRAM_ID"`. Check the upgrade authority, loader owner and linked ProgramData account at finalized commitment. Dump the program and compare its bytes with the candidate for this exact allocation. An executable flag alone missed the previous closure.
4. Use the new ID explicitly on both endpoints for the [mainnet walkthrough](../docs/LIVE_CHAIN_WALKTHROUGH.md). Only after the receipts pass, update the Go default, public status, and release notes.

## Wire behavior

The inbox PDA uses seeds `["mycelium", recipient_pubkey]`. Tag 0 carries the E2 pointer with accounts sender (signer), recipient, writable inbox, payer (signer), system program. Tag 1 takes a little-endian u64 index, recipient signer and writable inbox. Burn clears that entry's data and shrinks the serialized account before copying. The sender, sequence, rent balance and original transaction remain. Anyone can read public account data.
