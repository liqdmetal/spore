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

## Zano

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
