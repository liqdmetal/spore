package routing

import "time"

// Default returns a Router pre-populated with the carrier profiles from
// docs/CARRIER_MATRIX.md and docs/CLOSE-FREE-ROUTING.md §2.1.
//
// Cost values are relative ordering bands, not real currency.  The exact
// numbers are chosen so the router picks the cheapest viable carrier; the
// caller should not treat them as fee estimates.
//
// All statuses reflect what is actually implemented in the repo:
//   - StatusLive    = backend exists and is tested
//   - StatusPlanned = documented but no backend yet (Tron)
//   - StatusRefused = explicitly rejected for this transport (XMR)
func Default() *Router {
	r := NewRouter()
	// Free tier — zero marginal cost per message.
	r.MustAdd(CarrierProfile{
		Name:         "dero",
		Tier:         TierFree,
		Status:       StatusLive,
		CostLow:      0,
		CostHigh:     0,
		Finality:     2 * time.Second, // DERO block time ~2s
		PointerBytes: 111,             // DERO payload-0 limit
		HasBurn:      false,           // native message field is immutable
	})
	r.MustAdd(CarrierProfile{
		Name:         "nostr",
		Tier:         TierFree,
		Status:       StatusLive,
		CostLow:      0,
		CostHigh:     0,
		Finality:     100 * time.Millisecond, // relay publish, near-instant
		PointerBytes: 256 * 1024,             // 256 KiB NIP-01 event cap
		HasBurn:      false,                  // NIP-09 is best-effort, not a real burn
	})
	// Cheap tier — sub-cent per message, fast.
	r.MustAdd(CarrierProfile{
		Name:         "solana",
		Tier:         TierCheap,
		Status:       StatusLive,
		CostLow:      100,
		CostHigh:     200,
		Finality:     13 * time.Second, // 32 confirmations
		PointerBytes: 1024,             // mailbox program payload
		HasBurn:      true,             // burn(idx) on mailbox
	})
	r.MustAdd(CarrierProfile{
		Name:         "evm-l2",
		Tier:         TierCheap,
		Status:       StatusLive,
		CostLow:      10,
		CostHigh:     1000,
		Finality:     2 * time.Minute, // L2-dependent
		PointerBytes: 2048,            // calldata / mailbox
		HasBurn:      true,            // burn(to, seq) on mailbox
	})
	r.MustAdd(CarrierProfile{
		Name:         "ton",
		Tier:         TierCheap,
		Status:       StatusLive,
		CostLow:      10,
		CostHigh:     100,
		Finality:     5 * time.Second,
		PointerBytes: 74, // V1 only; V2 not wired
		HasBurn:      false,
	})
	r.MustAdd(CarrierProfile{
		Name:         "cosmos",
		Tier:         TierCheap,
		Status:       StatusLive,
		CostLow:      10,
		CostHigh:     500,
		Finality:     7 * time.Second, // tendermint final
		PointerBytes: 512,             // typical memo field
		HasBurn:      false,           // chain-specific; no generic claim
	})
	r.MustAdd(CarrierProfile{
		Name:         "tron",
		Tier:         TierCheap,
		Status:       StatusPlanned,
		CostLow:      0,
		CostHigh:     300,
		Finality:     57 * time.Second, // 19 confirmations ~57s
		PointerBytes: 106,              // V2 fits in 200 B memo
		HasBurn:      false,            // no memo erasure primitive
	})
	// Anchor tier — durable, highest cost, slowest final.
	r.MustAdd(CarrierProfile{
		Name:         "bitcoin",
		Tier:         TierAnchor,
		Status:       StatusLive,
		CostLow:      2000,
		CostHigh:     200000,
		Finality:     60 * time.Minute, // 6 confirmations
		PointerBytes: 74,               // V1 only; 80 B OP_RETURN cap
		HasBurn:      false,            // immutable tx
	})
	r.MustAdd(CarrierProfile{
		Name:         "evm-l1",
		Tier:         TierAnchor,
		Status:       StatusLive,
		CostLow:      100000,
		CostHigh:     1000000,
		Finality:     2 * time.Minute,
		PointerBytes: 2048,
		HasBurn:      true,
	})
	// Refused — explicitly not supported for E2 pointers.
	r.MustAdd(CarrierProfile{
		Name:    "xmr",
		Tier:    TierUnknown,
		Status:  StatusRefused,
		HasBurn: false,
	})
	return r
}
