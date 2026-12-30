# Spore Solana mailbox

**Live on mainnet** since 2026-12-29 (MDT), at program ID
`7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf` — also
`internal/solana.DefaultProgramID`.

| Field | Value |
|---|---|
| Program account | `7Qnb44A6Uatp5H9ZbyykyCkFKtcFgqDbMYbhLNxTLqxf` |
| ProgramData account | `TFToMvcvjmhhvaZh6aidjhSGeTbA25wFrU4Bo7oxD2E` |
| Upgrade authority | separate key held outside this repository |
| Deploy transaction | `5kQduWWb9YBUss4JVtbSb9PNTxkApHCVv3dkFxRQFYbAZEU5cwx5LDskis8uKsuehPD1BqjLx9GQBPMkb5eeLPoS` |
| Deploy slot | 487657172 |
| Program bytes | 83,312 (SHA-256 `c12f2b301fa40a7213cd5469c575d83201893bed18324d3bf1ec5f671bfbefa5`) |
| Rent locked | 0.000422300 SOL (Program) + 0.214973875 SOL (ProgramData) |

The [November 9 closure](https://explorer.solana.com/tx/2QsnFW2VDCQkMGNVQLCTUkUwdvfuefmEndoEMNC68P68zxZpBo9KKMyRc6hy8MZnGS6TnrmMGqhCiusSikBFCjEF)
retired v3 `4a3DB9nd5q37nCJbgTSDaNML8Vn5nCJNAuJUHpMNmXpa`. History: v1
`28c7UyzaevLfatrTtzX2pgTcgKDgsRuiQ22UPWC4gEhL` created its inbox under-sized;
v2 `GbNWrvkTgRgPp8n1BPoh9Erp47fVFDNtoX6f1FKBraAs` fixed inbox rent; v3 is the
email-semantics delivery program. Anyone can read the public inbox, and only
the recipient can authorize a burn.

## Build

The mainnet CLI (agave 4.5.2) no longer enables SBPF v0, so the program is
built for **SBPF v3**. From this directory, use cargo-build-sbf 4.6.0 with
platform-tools v1.58 and the locked dependencies, with the platform-tools
Rust compiler (`platform-tools/rust/bin`) on PATH and no rustup override:

```sh
cargo-build-sbf --arch v3 --tools-version v1.58 --no-rustup-override -j 8 -- --locked
wc -c target/deploy/mycelium_mailbox.so
sha256sum target/deploy/mycelium_mailbox.so
```

The checked-in binary is **83,312 bytes**, SHA-256
`c12f2b301fa40a7213cd5469c575d83201893bed18324d3bf1ec5f671bfbefa5`, rebuilt
from the current `src/lib.rs` to the same hash. Only the binary is packaged.
Keep program, payer and upgrade keys outside the repository. A build alone
does not verify runtime behavior.

## Mainnet cost

The upgradeable loader uses 36 bytes for the Program account and 45 bytes
plus code capacity for ProgramData. At the actual 83,312-byte allocation:

| Account | SOL |
|---|---:|
| Program | 0.000422300 |
| ProgramData (83,357 bytes) | 0.214973875 |
| **Locked while deployed** | **0.215396175** |

The deploy payer was funded with 0.30 SOL. Upload writes, the deploy
transaction and retries spent about 0.0014 SOL in fees; the upload buffer's
rent was credited back to the payer by the loader during the deploy
transaction. Those balances stay committed while deployed. A larger upgrade
may require additional rent. Check cluster support for automatic resizing
before reserving extra space. Interrupted uploads can leave funds in a
buffer; reuse the existing buffer (`--buffer <KEYPAIR>`) instead of paying a
second deposit.

Free public RPCs can rate-limit or reject the CLI's upload traffic. The
2026-12-29 deploy was resumed against the existing buffer through a paced
local proxy. Its first (interrupted) upload used the same buffer keypair.

## Deployment procedure

1. Rehearse with the same binary on a local validator first. Use two
   independent signers. Confirm a nonempty slot, recipient decryption,
   successful burn, and the same sequence with zero data length. Deliver
   another message and check the sequence advances. Keep this rehearsal
   separate from mainnet evidence.
2. Choose a fresh program keypair under operator control. Confirm payer,
   upgrade authority, target cluster, hash, byte count and allocation. The
   following [deployment](https://solana.com/docs/programs/deploying) spends
   mainnet SOL. Set the three file variables to private local paths first.

```sh
solana program deploy --url mainnet-beta --keypair "${PAYER:?}" \
  --program-id "${PROGRAM_KEYPAIR:?}" --upgrade-authority "${AUTHORITY:?}" \
  --max-len 83312 ./mycelium_mailbox.so
```

3. Record the deployment signature and new ID. Run `solana program show
   --url mainnet-beta "$PROGRAM_ID"`. Check the upgrade authority, loader
   owner and linked ProgramData account at finalized commitment. Dump the
   program and compare its bytes with the candidate for this exact
   allocation. An executable flag alone missed the previous closure.
4. Follow the [mainnet walkthrough](../docs/LIVE_CHAIN_WALKTHROUGH.md) and
   record its receipt. The 2026-12-29 deployment has one (delivery, burn and
   finalized empty-slot read) in that walkthrough.

## Wire behavior

The inbox PDA uses seeds `["mycelium", recipient_pubkey]`. Tag 0 carries the E2 pointer with accounts sender (signer), recipient, writable inbox, payer (signer), system program. Tag 1 takes a little-endian u64 index, recipient signer and writable inbox. Burn clears that entry's data and shrinks the serialized account before copying. The sender, sequence, rent balance and original transaction remain. Anyone can read public account data.
