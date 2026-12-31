# Test wallet adapter for Spore

Use disposable identities, a local Namada lab or Zano testnet and Python 3.11+. The adapter runs with the daemon's permissions. Review it and restrict write access to its executable and configuration. It never needs the Spore identity key. Both wallet processes and the local node must be trusted and on the same test network.

Add the following flags to the usual pinned E2 commands. Set `SPORE_TEST_NETWORK` to `namada` or `zano` and `SPORE_TEST_ADDRESS` to the local wallet's receiving address. Set `SPORE_TEST_RECIPIENT` to exactly one allowed test address for sends only. Each post costs a fixed test payment plus a fee. After an ambiguous result, inspect wallet history before trying again.

| Command | Additional flags |
| --- | --- |
| `spore msg send-e2` or `recv-e2` | `-chain "$SPORE_TEST_NETWORK" -test-wallet "$adapter"` |
| `spore web` with an E2 identity kit | `-e2-chain "$SPORE_TEST_NETWORK" -test-wallet "$adapter" -listen 127.0.0.1:8787 -token "$token"` |

Use the absolute path to the executable `wallet.py` for `adapter`. Supply the usual body store and out-of-band pinned contacts. The extension uses the authenticated E2 routes. Browser sends additionally require `-allow-browser-spend`. Do not combine this with a DERO wallet proxy. Automatic acknowledgements and unpinned receive are disabled. A wallet adapter transports pointers only.

For automatic body retrieval, run the sender with `-store "disk://$hold"` and serve that same absolute directory with `spore serve -dir "$hold" -listen 127.0.0.1:19507 -reap-every 1m`. Forward a receiver loopback port to the sender's loopback listener over an authenticated connection, for example `ssh -N -L 127.0.0.1:19508:127.0.0.1:19507 "$sender_host"`. On the receiver use `-store peer://127.0.0.1:19508`. Keep the peer listener private. It serves ciphertext by content ID without authenticating callers. The sender must remain available while recipients fetch their bodies.

This pairing is one-way. Use separate send and receive instances for the reverse direction. Each receiver still needs its own wallet history. The browser test used a confirmed wallet snapshot when that wallet ran on another host. The body store never supplies wallet history.

## Native Zano testnet

On Linux, use `-chain zano -zano-config "$config"` on the E2 CLI or `-e2-chain zano -zano-config "$config"` on `spore web`. This replaces `-test-wallet` for Zano. No Python process or SSH snapshot is required when the recipient wallet runs locally. Keep the E2 kit, body store and out-of-band contact pins. Use an absolute path for the JSON config. Replace the placeholders with your test wallet address and the absolute path of its private JWT file.

```json
{
  "wallet_rpc": "127.0.0.1:12119",
  "node_rpc": "127.0.0.1:12111",
  "address": "<own Zx address>",
  "jwt_file": "<private file path>"
}
```

The file containing the wallet RPC secret must be owner-only (mode 0600), with at least 32 bytes of high-entropy secret material. Use a dedicated testnet simplewallet connected to the specified testnet daemon. The client checks the daemon version, synchronized peer count, tip and exact wallet address. It cannot independently attest which daemon the wallet uses. Keep both endpoints on loopback.

Omit `recipient` for receive only. To allow sends, add a single `recipient` field containing the exact destination Zx address. Each send costs **0.1 tZANO plus 0.01 tZANO fee**. Disable automatic acknowledgements. Browser sends also require `-allow-browser-spend`. Bind the web server to loopback and use a separate web token. Check authenticated `/e2/status` for `zano_ready`, `zano_height`, `can_send` and `can_recv`. Readiness checks connectivity and identity. Balance is checked at send time. Never automatically retry an uncertain transfer.

## Zano external adapter

Use the testnet daemon on loopback port 12111 and a dedicated testnet simplewallet on 12119 with JWT enabled. Set `SPORE_ZANO_JWT_FILE` to a private file containing the matching high-entropy JWT secret. Keep wallet RPC isolated from browsers. The adapter checks the daemon testnet version and wallet address. It cannot attest that a separately started wallet connects to that daemon. Only configure test accounts.

Each post transfers 0.1 tZANO with a 0.01 fee and a wallet comment. History uses confirmed v3 pages of 50 and stops on inconsistent counts or more than 10,000 records. No payment ID is sent.

## Namada

Use only an isolated single-validator `spore-lab` chain with CometBFT RPC on loopback port 27657. Apply `namada-lab.patch` to Namada v201.0.12 with `git apply` in a separate checkout. Build `cargo build --locked -p namada_apps --bin namadac` there. The patch places the memo on recipient outputs, leaving change alone. Keep this client separate from normal wallet binaries. Never pass a pointer to the public transaction memo.

Build the local reader in Spore with `cargo build --locked --manifest-path tools/namada-carrier/Cargo.toml --example scan_lab`. Configure the following variables in the wallet user's environment.

| Variable | Value |
| --- | --- |
| `SPORE_LAB_CHAIN` | Exact local chain ID including the 20-character hex suffix |
| `NAMADA_BASE_DIR` | Local wallet base directory |
| `NAMADA_WALLET_PASSWORD_FILE` | Private password file for sending |
| `SPORE_LAB_CLIENT` | Absolute path to the patched namadac |
| `SPORE_LAB_SOURCE` | Shielded key alias in that wallet |
| `SPORE_LAB_SCANNER` | Absolute path to the built scan_lab executable |
| `SPORE_LAB_START` | First relevant block height |

The default transfer spends 0.2 local NAM plus a shielded fee with a gas limit of 100,000. For the smaller lab payment set `SPORE_LAB_PAYMENT=small` (0.05 NAM and 50,000 gas). Simulate first. There is no automatic fallback or retry. The lab reader is deliberately narrow. It reads the wallet's own viewing key, checks application results and recognizes a single MASPv5 section in a single transaction per block. Use a window of at most 1,024 blocks. This fixture parser does not support general public chain traffic. A production client needs a full transaction decoder and durable scan progress.

## Housefire preflight

Run `python3 housefire.py "$RPC_URL"` with Python 3.11+ and one or more public HTTPS RPC base URLs, without credentials. The output numbers endpoints in input order after removing duplicates. Exit 0 means at least one endpoint reported the documented Housefire chain ID, a synced node and two fresh blocks with increasing heights and timestamps and different hashes 30 seconds apart. A slow chain may need another check. The probe only reads `/status` and does not follow redirects. It cannot establish consensus or authorize a transaction. Cross-check against another operator before relying on an endpoint. The lab wallet remains restricted to the isolated chain.

## Read-only SSH sync

Use a private directory on each receiving host. Install executable `inbox.py` there and point the receiving daemon’s `-test-wallet` at it with `SPORE_TEST_NETWORK` set. Keep browser spending disabled. The inbox only handles list requests. Go validates pointer contents, applies its height cursor and checks pinned contacts.

On the wallet host, provide a trusted executable wrapper that sets the test wallet environment and runs `wallet.py --list-only` as the recipient. Use a restricted SSH command for that account. On the receiver, run the import as the inbox owner. Configure verified SSH aliases and least-privilege accounts before running this on the operator machine with Node.js.

```sh
node sync.mjs zano wallet-host /path/to/list-wrapper receiver-host /path/to/inbox.py 3
```

Use `namada` for the isolated lab. The optional count defaults to one and is capped at 60, with 30 seconds between runs. Each run replaces the previous snapshot with the complete configured scan window. Keep that window wide enough to cover unread messages. Import checks the network, page shape, positive heights and size before atomic replacement. Treat snapshots as sensitive wallet metadata. SSH carries the pointer records, while ciphertext retrieval still requires a reachable store. For v2 use `-store iroh://` and exchange [provider tickets](../iroh-carrier/README.md) privately.

## Local protocol

Spore starts the adapter once per request with JSON on stdin and expects a single JSON reply of at most 1 MiB. Every reply echoes `network`. Actions are `status` (address and height), `post` (recipient and either a base64 shielded memo or comment, returning a txid), and `list` (optional min_height, returning decrypted notes or a v3 history object). No shell command is interpolated. Keep stdout free of logs.

## Penumbra isolated lab

The Go memo tests run offline by default. The optional bridge runs one shielded transfer of **1 locally generated penumbra**. Use a fresh private lab directory, two disposable wallets and a dedicated loopback-only node. Never point this harness at public infrastructure. The bridge parses the v2.0.6 CLI table for this experiment. A maintained adapter should use structured wallet data.

1. Put the verified v2.0.6 `pd` and `pcli` binaries in the lab directory. Set `SPORE_PENUMBRA_LAB` to its absolute path. From that directory, initialize each of `alice` and `bob` with `./pcli --home "$PWD/$wallet" init --grpc-url http://127.0.0.1:28680 soft-kms generate`. Protect the generated recovery material.
2. Generate the validator with `./pd network --network-dir "$PWD/local" generate --chain-id spore-penumbra-lab --allocation-address "$(./pcli --home "$PWD/alice" view address 0)"`. Set `SPORE_PENUMBRA_CHAIN` to the full generated ID from `local/node0/cometbft/config/genesis.json`.
3. In the generated CometBFT config set RPC, P2P and proxy_app to loopback ports 28657, 28656 and 28658 respectively. Disable Prometheus and leave seeds and persistent peers empty. Run `./pd start --home "$PWD/local/node0/pd" -g 127.0.0.1:28680 -m 127.0.0.1:28681 -a 127.0.0.1:28658 -c http://127.0.0.1:28657` alongside `cometbft start --home "$PWD/local/node0/cometbft"` (tested with CometBFT 0.37.16).
4. Export both variables and wait for the first commit. From the Spore checkout set `SPORE_PENUMBRA_LAB_BRIDGE="$PWD/tools/test-wallet/penumbra_lab.py"` for `go test -count=1 -run '^TestEncryptedDelivery$' ./internal/penumbra`. The bridge requires Python 3.11+. It records an exclusive attempt marker before sending. A failure after that point requires checking wallet history. To verify an existing memo without payment, supply it on stdin without a newline to `penumbra_lab.py --verify`.

Stop the lab processes after the run. The lab uses one in-memory encrypted body store with independent Spore endpoints. Only the pointer crosses the chain.

## Penumbra Messenger

Use `penumbra_view.py` for Messenger and E2 CLI work on the isolated network above. It reads [pclientd](https://guide.penumbra.zone/network/node/pclientd) gRPC responses with grpcurl and uses pcli only for the local signing wallet. The older single-use bridge remains an independent v1 smoke test.

1. Start the local validator and two disposable pcli wallets using the lab instructions above. Use v2.0.6 of pd, pcli and pclientd. The lab used grpcurl v1.9.3.
2. Initialize a separate view-only pclientd for each wallet. Run `pclientd --home "$view_dir" init --view --grpc-url http://127.0.0.1:28680 --bind-addr "127.0.0.1:$port"` and supply that wallet's full viewing key privately. Then run `pclientd --home "$view_dir" start`. Use separate loopback ports (Alice 28683, Bob 28682). Never expose these unauthenticated services to the network. For a remote receiver use an authenticated SSH tunnel restricted to the receiver's loopback interface.
3. Export the following settings for each Spore daemon. Keep secrets, address mappings and store tickets outside the checkout.

| Setting | Value |
| --- | --- |
| `SPORE_PENUMBRA_CHAIN` | Exact generated ID starting with `spore-penumbra-lab-` |
| `SPORE_GRPCURL` | Absolute path to grpcurl |
| `SPORE_PENUMBRA_VIEW_PORT` | Local loopback port for this wallet's view service |
| `SPORE_PENUMBRA_VIEW_ADDRESS` | Base64 address from `pcli --home "$wallet" view address --base64 0`, not the viewing key |
| `SPORE_TEST_ADDRESS` | Wallet's default Bech32 address from `pcli --home "$wallet" view address 0` |
| `SPORE_LAB_START` | Earliest required height (1 on a fresh lab). At most 1,024 blocks and 4 MiB of structured history per call |
| `SPORE_PENUMBRA_CACHE` | Optional absolute path to a private Linux directory for one receiving wallet. Keep outside the checkout. |
| `SPORE_PENUMBRA_LAB` | Sender only. Absolute lab directory containing pcli and Alice's wallet |
| `SPORE_TEST_RECIPIENT` | Sender only. Exact allowed destination from Bob's wallet |

Create independent kits with `spore init -chain penumbra`. Exchange pins and single-use bundles out of band. Use the regular authenticated web command with `-e2-chain penumbra -test-wallet "$adapter" -store iroh://` and the absolute path of the executable adapter. Add `-allow-browser-spend` only on Alice's side. For CLI use `-chain penumbra -test-wallet "$adapter"` and disable automatic acknowledgements. Exchange the [Iroh provider ticket](../iroh-carrier/README.md) privately. Use separate stores and indices. The provider must be reachable over UDP.

**One attempt per lab.** The adapter creates `spore-post.attempt` before asking pcli to spend 1 lab penumbra plus fees. It checks the configured chain through both services and matches Alice's wallet to the view address. It obtains the receipt from structured outgoing history. After any timeout inspect the wallet before considering another trial. Do not delete the guard to trigger a retry.

Incoming records must contain opaque spends and exactly one visible output addressed to the configured wallet. The adapter allows one additional opaque output, which could be change or another recipient. It cannot prove exclusive memo visibility. Use a single recipient. Spore validates the pointer and contact pin independently. The Go adapter accepts `memo_text` on inbound notes and sends the encrypted-memo pointer through the request's `comment` field.

### Penumbra scan recovery

With `SPORE_PENUMBRA_CACHE` set, list requests scan up to four 256-block pages. Each page commits the filtered incoming rows and the next height together. A timeout or invalid page leaves that range pending. While more pages remain the adapter fails the list request instead of returning a partial inbox. Repeat **list only** to continue. A higher requested minimum filters the reply without discarding earlier messages. Without caching the entire requested range must fit in one call.

The directory must be owner-only (0700). Treat `inbox.sqlite` (0600) as sensitive. It stores readable pointers, transaction IDs, heights, the chain ID, a wallet address digest and scan progress. Body expiry does not erase these records. Use a new directory for a different wallet, chain or start height. A rollback below the checkpoint fails closed. After a chain reset or wallet restore, rebuild from a fresh directory because same-height replacements cannot be detected. Each history RPC has a 4 MiB limit. Replies must fit below 1 MiB. For a large inbox, request a narrower height range after processing older messages.

### Aleo and Aztec offline tests

Run from the repository root with Leo 4.5.0 and Nargo 1.1.0. Use disposable local profiles. These tests require no funded accounts, deployment or broadcast.

```sh
go test ./internal/ratchetwire -run TestPrivateCarrier
(cd tools/test-wallet/spore_mailbox && leo test --offline)
(cd tools/test-wallet/aztec_wire && nargo test)
```

The Leo tests run without proof generation. The Noir library tests payload encoding only. Never publish the raw fields in a public log.

### Local carrier delivery checks

Run `python3 aztec_txe.py` here with Aztec 6.2.0. It builds a fresh temporary workspace, calls the private mailbox as Alice and queries the test environment's private event oracle for Bob and an unrelated account. The event type is exported so tests can read its selector. Delivery remains private. The test expects one exact four-field event for Bob and none for the observer. This is a local simulation. The strict compiler gate below still applies to deployment.

For Aleo use only disposable Leo 4.5.0 testnet profiles on Linux. Keep each profile's public address in `address` alongside its private `.env`. Use a private copy of the Leo program outside the checkout. Set `LAB` to the absolute directory containing `alice`, `bob` and `observer`, and `TOOLS` to this directory. Run from the program directory. The vector is synthetic. Never substitute a real message or use a broadcast flag. Treat the saved transaction and console output as sensitive.

```sh
set -eu
umask 077
trial=$(mktemp -d)
vector=$(python3 -c 'print("[" + ",".join(str(x)+"u8" for x in [2,0]+list(range(1,65))+[255]*8+list(range(1,33))) + "]")')
(
  set -a
  . "$LAB/alice/.env"
  set +a
  leo execute deliver "$(cat "$LAB/bob/address")" "$vector" --network testnet \
    --endpoint https://api.explorer.provable.com/v1 --save "$trial" --yes
) >"$trial.log" 2>&1
python3 "$TOOLS/aleo_record_check.py" "$LAB" "$trial"/*
```

The verifier extracts only the encrypted record, passes each key to Leo through an anonymous file descriptor and checks Bob's address and every byte. It requires explicit decryption failures for both other profiles. Alice still knows the input and can see local execution output. This test does not establish a funded balance or chain inclusion.

### Aleo and Aztec testnet preparation

Use disposable testnet profiles in separate owner-only directories outside the checkout. Keep the wallet CLI output private. Account creation can print private keys. Never reuse a local devnode key on a public network.

From this directory, run the checks below. The preflight reads public state only. It rejects an unexpected network, a changed Aztec rollup or an existing Aleo program. A program name can be taken between checks. After deployment switch to verifying the deployed program instead of retrying. The optional `--aleo-address` query discloses that address to the RPC operator and reports only public credits.

```sh
python3 -B test_carrier_preflight.py
python3 carrier_preflight.py
(cd spore_mailbox && leo test --prove)
(cd aztec_wire && aztec-nargo test)
python3 aztec_diagnostics.py && (cd aztec_mailbox && aztec compile --force --deny-warnings)
python3 check_carrier_builds.py \
  spore_mailbox/build/spore_mailbox/spore_mailbox.aleo \
  aztec_mailbox/target/spore_mailbox-SporeMailbox.json
```

**Aleo.** Use Leo 4.5.0. Create Alice, Bob and an unrelated observer once with `leo account new --network testnet --write` from three separate private directories. Load Alice's environment only for the sender. Use a private copy of the program for the estimate. Run `leo deploy --network testnet --endpoint https://api.explorer.provable.com/v1 --skip-deploy-certificate` without a broadcast flag. This estimate skips certificate generation. Repeat without `--skip-deploy-certificate` to include certificate generation. Leave `--broadcast` off. The build check verifies interface declarations only. It cannot establish end-to-end privacy. Only Alice needs fee credits for the first trial. The [official faucet](https://docs.aleo.org/participate/funding/faucet/index.html) supplies test credits. Check the existing balance and request history first.

**Aleo private funding check.** For a fresh, never-spent Linux test profile, run `python3 aleo_funding.py "$LAB/alice" "$START_HEIGHT"` from this directory. Start just before wallet creation. The scan covers up to 2,000 blocks through the current tip, checks block continuity and tries local Leo decryption of accepted private credit outputs. It prints only counts and heights. The profile format matches the local record check above. The RPC sees the block range. A match indicates receipt only. This tool does not track spent records or calculate a spendable balance. Check the public account mapping separately. Do not repeat a faucet request based solely on these counts.

**Aztec compiler diagnostics.** Run `python3 aztec_diagnostics.py` from this directory with the pinned Aztec toolchain on PATH. It builds temporary copies of the mailbox and a one-field private event with no Spore dependency. Each compile uses `--force --deny-warnings` so cached artifacts cannot hide diagnostics. The script exits nonzero if either build fails, even when the reports match. A prior verification key or a passing interface check cannot clear this gate. Pass `--export-control NEW_DIRECTORY` to save only the one-field source and pinned manifest before the checks run. In that directory reproduce with `aztec-nargo compile --force --deny-warnings`. Recheck both builds after an upstream fix, then rerun discovery and privacy tests before using the public testnet.

**Aztec.** Use the [testnet toolchain](https://docs.aztec.network/developers/getting_started_on_testnet) at 6.2.0, including its own Nargo 1.0.0. The standalone library also passes on Nargo 1.1.0. Use a fresh wallet directory for each role. Pass the testnet URL explicitly. These commands prepare Alice once and simulate her deployment. They do not send a transaction.

```sh
NODE_URL=https://aztec-testnet.drpc.org
aztec-wallet -n "$NODE_URL" -d "${ALICE_DIR:?}" create-account --register-only -a alice
aztec-wallet -n "$NODE_URL" -d "$ALICE_DIR" register-contract --alias sponsoredfpc contracts:SponsoredFPC SponsoredFPC --salt 0
aztec-wallet -n "$NODE_URL" -d "$ALICE_DIR" deploy-account accounts:alice --payment method=fpc-sponsored,fpc=contracts:SponsoredFPC --estimate-gas-only
```

Register Bob and the observer with distinct aliases using only the first command and their own directories. In Bob's profile run `aztec-wallet -n "$NODE_URL" -d "${BOB_DIR:?}" register-sender "${ALICE_ADDRESS:?}" -a alice` for discovery. Configure Spore contact pins separately. Keep the observer independent. Do not deploy this prototype while the compiler diagnostics recorded in the [roadmap](../../docs/NETWORK_EXPANSION.md#b4b-aleo-and-aztec-testnet-preparation) remain unresolved.

Before a live send, use a fresh test-only pointer, record a single attempt and inspect history after ambiguous timeouts. Check recipient discovery, observer exclusion, public transaction data, sender pin enforcement and body expiry. Never put message text into either carrier.
