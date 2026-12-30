# Spore Messaging — browser extension (MV3 side panel)

A Chrome/Edge/Brave **Manifest V3 side panel** for forward-private Spore E2
messaging. The extension is a UI: every message goes to the user's own local
[`spore web`](../cmd/spore/main.go) daemon over loopback, and that daemon holds
the ratchet state, the identity kit and the DERO wallet RPC connection. **The
extension never holds a spore key or a wallet key.**

> Status: v0.3.0, single-reviewer and unaudited — see
> [docs/SECURITY_STATUS.md](../docs/SECURITY_STATUS.md).

## What it does

- **EVM wallet bridge (Phantom, MetaMask, Rabby — EIP-1193 / EIP-6963)**:
  content scripts injected into loopback tabs discover page-provided wallets;
  the options page connects (address + chain, `Base` for `0x2105`) and can
  submit an `eth_sendTransaction` through the wallet. The wallet extension
  signs inside its own process and returns only an address or tx hash — the
  extension never sees a private key, and a wallet key is never used as a
  spore message identity.
- **DERO wallet strip**: balance + address from the daemon's wallet RPC
  (`GET /wallet/status`, read-only) and a plain payment form
  (`POST /wallet/send`, destination + whole DERO amount, 5-decimal precision).
  The strip only appears when the daemon was started with `-wallet-rpc` and
  `-allow-browser-spend`; the extension never asks for or stores the wallet
  password — the daemon holds the wallet login.
- Header status chip showing the daemon state: `connected`, `E2 off`
  (`spore web` started without `-e2-dir`), `send off` (E2 loaded but browser
  routes gated behind `-wallet-rpc` + `-allow-browser-spend`), or `offline`.
- Recipient box with saved-contact suggestions (nickname → address) plus a
  `+ Save` shortcut. Recipients must already exist in the daemon's address book
  (`spore msg mail add -invite …`); the extension contact list is only a
  convenience for the recipient field.
- Thread view: outgoing/incoming bubbles, txid per message, and **typed
  envelopes rendered as cards** (receipt / payment / escrow / dex) — the raw
  JSON plaintext is never shown when the daemon classifies a card.
- Background poll loop so mail is collected while the panel is closed; the
  toolbar badge shows unread count while no panel is open.
- Onboarding card with the exact daemon command and per-step copy buttons.
- Settings page: daemon URL, bearer token, Test connection (read-only),
  contacts, clear local history.

## Requirements

- Desktop Chromium 116+ (Chrome, Edge, Brave). Firefox is not supported — it
  uses a different sidebar API and background model, which would need a
  separate manifest variant.
- A `spore` binary built from this repo. The extension probes
  `GET /e2/status`, which was added alongside this extension (`cmd/spore/main.go`);
  older binaries answer 404 to the probe.
- A DERO wallet RPC reachable by the daemon. The current `spore web` E2 routes
  are DERO-only; the Solana/EVM mailboxes are CLI/backend carriers today.

## Install (developer mode)

1. Build the daemon from this repo: `go build -o spore.exe ./cmd/spore`
   (or use a release once one contains `/e2/status`).
2. Start it:

   ```bash
   spore web -listen 127.0.0.1:19192 \
     -e2-dir ~/.spore \
     -store https://YOUR-MAILBOX \
     -wallet-rpc http://127.0.0.1:10102 \
     -allow-browser-spend \
     -token YOUR_TOKEN        # optional on loopback; add it for shared machines
   ```

   `-store` is required by `-e2-dir` (bodies never live in an implicit local
   store). `-wallet-rpc` is the wallet RPC that holds the DERO key; browser
   routes stay gated until both `-wallet-rpc` and `-allow-browser-spend` are
   passed, which is what the header chip reports as `send off`.
3. Open `chrome://extensions`, enable **Developer mode**, **Load unpacked**,
   select this `extension/` directory.
4. Pin **Spore Messaging** to the toolbar and click its icon — the side panel
   opens (`chrome.sidePanel.setPanelBehavior({openPanelOnActionClick:true})`).
5. Settings (⚙): leave the URL at `http://127.0.0.1:19192` unless you changed
   `-listen`; enter the token if you started the daemon with `-token`;
   **Test connection** should report `OK — connected (spore web · chain dero)`.

## Architecture

```
sidepanel.html/js  ──(chrome.runtime messages)──▶  background.js (service worker)
options.html/js    ──(chrome.runtime messages)──▶        │
                                                          │ fetch (host_permissions: 127.0.0.1 / localhost)
                                                          ▼
                                      local `spore web -e2-dir <kit>`
                                                          │
                               ┌──────────────────────────┼───────────────────────────┐
                               ▼                          ▼                           ▼
                      identity kit + ratchet        DERO wallet RPC             body store
                      (~/.spore)                    (tx postage)                (ciphertext only)
```

- **One consumer of `/e2/recv`.** The daemon's receive call advances a
  persisted cursor, so every call to it consumes mail. Only the service worker
  performs it: the side panel opens a `chrome.runtime.connect` port and the
  worker polls every 4 s while the port is connected; a 30 s `chrome.alarms`
  backstop polls when no panel is open so the badge can count unread mail. All
  results are merged into `chrome.storage.local` (capped 500) with txid dedupe
  before being rendered.
- **`/e2/status` is read-only.** Test connection and the header chip use it; it
  never calls the wallet or touches the recv cursor. Covering test:
  `cmd/spore/web_e2_status_test.go` (asserts no `recv-cursor` file is written).
- **Wallet routes live in the daemon.** `GET /wallet/status` (read-only:
  address + balance, never drains mail) and `POST /wallet/send` (plain
  payload-less `transfer`, ringsize 0 = wallet default, 0-amount refused,
  body capped at 4 KiB, 413 over cap) are built by `cmd/spore/webwallet.go`,
  mounted only with `-wallet-rpc` + `-allow-browser-spend`, and sit behind the
  same bearer check. Covering tests: `cmd/spore/web_wallet_test.go`
  (5 tests) plus the real-daemon E2E below, which shows the daemon calling
  `transfer` with the exact atomic amount (0.25 DERO → `amount: 25000`) and
  no `payload_rpc`.
- **Storage keys** (`chrome.storage.local`, not synced): `baseUrl`, `token`,
  `contacts`, `history`, `unread`.
- **Permissions:** `sidePanel`, `storage`, `alarms`; host permissions are
  `http://127.0.0.1/*` and `http://localhost/*` only. A daemon on another
  (LAN/Tailscale) host requires the optional permission requested from the
  options page on Save.
- **CSP:** default MV3 (`script-src 'self'`); no inline scripts, no eval, no
  remote code.
- **Token:** stored in `chrome.storage.local` and sent as
  `Authorization: Bearer`. It protects a daemon that listens on loopback or a
  shared machine; HTTPS is not available on plain-HTTP loopback, so treat the
  browser profile as trusted.

## What the mock and real-daemon tests cover

```bash
cd extension
node --test tests/                                  # API client + state helpers (18 tests)
node tests/e2e-cdp.mjs                              # headless Chromium + mock spore web (22 checks)
SPORE_BIN=/path/to/spore.exe node tests/e2e-real-daemon.mjs   # headless Chromium + real spore web + wallet stub (11 checks)
```

- `tests/spore-api.test.mjs` — URL normalization, bearer auth, 401 mapping,
  send/recv shapes, server `{error}` in a 200, offline/timeout classification,
  status descriptions, daemon start command, wallet status/send routes.
- `tests/state.test.mjs` — contact sanitization/dedupe, history sort + cap,
  incoming dedupe by txid (and by text when absent), nickname resolution, card
  formatting.
- `tests/e2e-cdp.mjs` — drives the real extension in headless Chromium via
  CDP: status chip connected, send posts resolved contact address + text,
  outgoing bubble, composer clear, incoming poll render, receipt card without
  raw JSON, txid replay dedupe, wrong-token auth banner, options Test
  connection, wallet strip balance + address, wallet send posts destination +
  amount, tx confirmation, balance refresh after send, and the EVM wallet
  bridge against a mock EIP-6963 provider page: no-bridge-tab message,
  relay hello, provider discovery, Connect wallet → address + Base, and
  `eth_sendTransaction` echoing its calldata through the page provider.
- `tests/e2e-real-daemon.mjs` — the real Go `spore web` binary behind the
  extension: `/e2/status` gating, 401 without token, poll loop hits
  `get_transfers` on the wallet RPC, unpinned-recipient refusal text reaches
  the panel, a refused send adds no outgoing bubble, `/wallet/status` reports
  address + balance, `/wallet/send` drives a plain `transfer` with the exact
  atomic amount, panel shows the send confirmation.

The headless tests load the extension through the CDP
`Extensions.loadUnpacked` command (needs `--enable-unsafe-extension-debugging`,
already passed by the harness). A Playwright-shipped unbranded Chromium is used
when present because branded Chrome 137+ ignores `--load-extension`; set
`CHROME_PATH` to override.

## Honest limits / roadmap

- **Not self-contained.** The extension is a UI over a local daemon, not a
  key-holding client: the daemon holds the identity kit and ratchet state and
  performs `/e2/send` on its own wallet RPC. That is the same trust boundary as
  `spore web` today ("your own server as a convenience surface").
- **DERO only for now.** `spore web`'s E2 routes call the DERO backend; the
  status probe reports `chain: "dero"`.
- **EVM wallet signing: bridge only so far.** The EIP-1193/EIP-6963 bridge is
  built and E2E-tested with a mock provider; wiring `spore web` in EVM mode
  (unsigned `deliver()` transaction out, signed tx back) and a Base
  `MyceliumMailbox` deployment are the remaining pieces before the panel's
  message send can be signed by Phantom.
- **No self-contained wallet mode yet.** A future self-contained mode would
  compile the pure-Go crypto core to WASM in an offscreen document with keys
  encrypted at rest in IndexedDB.
- **Wallet strip is DERO-only and daemon-custodied today.** It reads the
  daemon's `-wallet-rpc`; no Solana/EVM wallet signing exists yet (EVM carrier
  wiring lands in a later phase, with the mailbox deployment listed in
  `docs/ROADMAP-PRODUCTION.md`).
