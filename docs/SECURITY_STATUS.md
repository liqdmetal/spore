# Security status — single-reviewer, unaudited

**Status (2026-12-30): single-reviewer, unaudited.**

- **Who reviewed it:** one person — the author. There has been no independent
  or external security review of the protocol, the Go implementation, the
  Solana mailbox program, the carrier backends, or the relay/body-store
  services. There is no published external review record and no bug bounty or
  paid disclosure program.
- **Why not:** this is an unfunded single-author project and an external audit
  costs money the project does not have. `P2-3` in
  [`../ROADMAP-PRODUCTION.md`](../ROADMAP-PRODUCTION.md) asks for either an
  external review with a published record or this statement; this is the
  statement.
- **What exists instead (internal only — not a substitute):** fail-closed
  sender authentication by default (pinned contacts; unpinned first contact
  needs an explicit flag), bounded reads and fuzzed framing/body-fetch paths,
  the passing local gate suite, and the live mainnet receipts in
  [`LIVE_CHAIN_WALKTHROUGH.md`](LIVE_CHAIN_WALKTHROUGH.md). The two audit
  documents in the tree cover historical components only:
  [`../AUDIT-SPOREPEER.md`](../AUDIT-SPOREPEER.md) (the retired Rust
  `spore-peer` transport) and [`../AUDIT-RELAYFABRIC.md`](../AUDIT-RELAYFABRIC.md)
  (the relay-fabric slices). Neither is a review of the current tree.
- **What this means for use:** treat Spore as research-grade software. Use
  fresh keys and small amounts, and do not depend on it where a defect could
  hurt, jail, expose or fire someone. **Not for people at risk** — if exposure
  could get someone hurt, use an audited messenger.
- **If you rely on it or ship it:** read the code, run the tests and gates
  yourself, and get your own review. Known limits are written down in
  [`CARRIER_MATRIX.md`](CARRIER_MATRIX.md),
  [`CHAIN_PRIVACY.md`](CHAIN_PRIVACY.md), and the privacy-limits section of
  [`LIVE_CHAIN_WALKTHROUGH.md`](LIVE_CHAIN_WALKTHROUGH.md).
