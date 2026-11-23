package routing

import (
	"errors"
	"testing"
	"time"
)

func TestDefaultTableIsValid(t *testing.T) {
	r := Default()
	names := r.Supported()
	if len(names) == 0 {
		t.Fatal("no live carriers in default table")
	}
	// Every named carrier must be valid.
	for _, name := range names {
		p, ok := r.Profile(name)
		if !ok {
			t.Fatalf("supported carrier %q not in profile map", name)
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("default carrier %q invalid: %v", name, err)
		}
	}
}

func TestDefaultTiers(t *testing.T) {
	r := Default()
	// Free tier: dero, nostr
	free := r.ByTier(TierFree)
	if len(free) != 2 {
		t.Fatalf("free tier: got %d want 2: %v", len(free), free)
	}
	// Anchor tier: bitcoin, evm-l1
	anchor := r.ByTier(TierAnchor)
	if len(anchor) != 2 {
		t.Fatalf("anchor tier: got %d want 2: %v", len(anchor), anchor)
	}
	// Cheap tier: solana, evm-l2, ton, cosmos (tron is planned, not live)
	cheapLive := 0
	for _, name := range r.ByTier(TierCheap) {
		p, _ := r.Profile(name)
		if p.Status == StatusLive {
			cheapLive++
		}
	}
	if cheapLive != 4 {
		t.Fatalf("cheap tier live: got %d want 4", cheapLive)
	}
}

func TestSelectPicksCheapestLiveFree(t *testing.T) {
	r := Default()
	name, p, err := r.Select(SelectOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Tier != TierFree {
		t.Fatalf("default select picked tier %s, expected free", p.Tier)
	}
	if p.Status != StatusLive {
		t.Fatal("picked non-live carrier")
	}
	if name == "" {
		t.Fatal("empty name")
	}
}

func TestSelectHonorsLatencyBudget(t *testing.T) {
	r := Default()
	// 1 second budget: only nostr qualifies (100ms)
	_, p, err := r.Select(SelectOpts{LatencyBudget: 1 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "nostr" {
		t.Fatalf("1s budget: got %q, want nostr", p.Name)
	}
	// 5 second budget: nostr (100ms) and ton (5s) qualify in cheap tier;
	// free tier picks nostr or dero.  Let's check ton qualifies at all.
	_, err = r.SelectNamed("ton", SelectOpts{LatencyBudget: 5 * time.Second})
	if err != nil {
		t.Fatalf("ton should fit 5s budget: %v", err)
	}
	// 50 ms budget: nothing qualifies (nostr is 100ms, dero is 2s)
	_, _, err = r.Select(SelectOpts{LatencyBudget: 50 * time.Millisecond})
	if !errors.Is(err, ErrNoCarrier) {
		t.Fatalf("50ms budget: got err=%v, want ErrNoCarrier", err)
	}
}

func TestSelectHonorsAnchorRequirement(t *testing.T) {
	r := Default()
	name, p, err := r.Select(SelectOpts{RequireAnchor: true})
	if err != nil {
		t.Fatal(err)
	}
	if p.Tier != TierAnchor {
		t.Fatalf("anchor select returned tier %s (%q)", p.Tier, name)
	}
}

func TestSelectHonorsPointerSize(t *testing.T) {
	r := Default()
	// 1000 bytes needed: ton (74) and bitcoin (74) drop out
	_, p, err := r.Select(SelectOpts{MinPointerBytes: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if p.PointerBytes < 1000 {
		t.Fatalf("selected carrier %q has %d bytes, need >= 1000", p.Name, p.PointerBytes)
	}
}

func TestSelectNamedRefused(t *testing.T) {
	r := Default()
	_, err := r.SelectNamed("xmr", SelectOpts{})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("xmr: got err=%v, want ErrRefused", err)
	}
}

func TestSelectNamedUnknown(t *testing.T) {
	r := Default()
	_, err := r.SelectNamed("nonsense", SelectOpts{})
	if err == nil {
		t.Fatal("unknown carrier: expected error")
	}
	if errors.Is(err, ErrRefused) {
		t.Fatal("unknown carrier should not be ErrRefused")
	}
}

func TestSelectNamedPlannedNotLive(t *testing.T) {
	r := Default()
	_, err := r.SelectNamed("tron", SelectOpts{})
	if !errors.Is(err, ErrNoCarrier) {
		t.Fatalf("tron (planned): got err=%v, want ErrNoCarrier", err)
	}
}

func TestNoDowngradeWhenNothingFits(t *testing.T) {
	r := Default()
	// Require anchor + need 10KB pointer + 1s finality: nothing fits.
	_, _, err := r.Select(SelectOpts{
		RequireAnchor:   true,
		MinPointerBytes: 10000,
		LatencyBudget:   1 * time.Second,
	})
	if !errors.Is(err, ErrNoCarrier) {
		t.Fatalf("impossible constraints: got err=%v, want ErrNoCarrier", err)
	}
}

func TestAddRejectsInvalidProfile(t *testing.T) {
	r := NewRouter()
	err := r.Add(CarrierProfile{Name: "bad", Tier: TierUnknown})
	if err == nil {
		t.Fatal("accepted invalid profile")
	}
}

func TestSupportedSortedByCost(t *testing.T) {
	r := Default()
	names := r.Supported()
	for i := 1; i < len(names); i++ {
		a, _ := r.Profile(names[i-1])
		b, _ := r.Profile(names[i])
		if a.CostLow > b.CostLow {
			t.Fatalf("supported not sorted: %s(%d) before %s(%d)",
				names[i-1], a.CostLow, names[i], b.CostLow)
		}
	}
}

func TestInvariantsBurnOnlyWhereClaimed(t *testing.T) {
	r := Default()
	// Free tier must not claim burn (native immutable / best-effort relay).
	for _, name := range r.ByTier(TierFree) {
		p, _ := r.Profile(name)
		if p.HasBurn {
			t.Fatalf("free-tier carrier %q claims burn, but no real primitive exists", name)
		}
	}
	// Bitcoin must NOT claim burn (immutable tx).
	p, _ := r.Profile("bitcoin")
	if p.HasBurn {
		t.Fatal("bitcoin claims burn — OP_RETURN is immutable")
	}
	// EVM and Solana DO have burn (mailbox).
	for _, name := range []string{"solana", "evm-l1", "evm-l2"} {
		p, ok := r.Profile(name)
		if !ok {
			continue
		}
		if !p.HasBurn {
			t.Fatalf("%s should claim burn (mailbox primitive)", name)
		}
	}
}

func TestInvariantsRefusedCarriersNeverSelected(t *testing.T) {
	r := Default()
	// A refused carrier must never appear in Supported or any tier's live set.
	for _, name := range r.Supported() {
		if name == "xmr" {
			t.Fatal("xmr (refused) appears in Supported()")
		}
	}
	// And Select must never return it no matter how loose the opts.
	name, _, err := r.Select(SelectOpts{LatencyBudget: 10 * time.Hour, MinPointerBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	if name == "xmr" {
		t.Fatal("Select returned refused carrier")
	}
}

func TestProfileExistence(t *testing.T) {
	r := Default()
	_, ok := r.Profile("dero")
	if !ok {
		t.Fatal("dero not in default table")
	}
	_, ok = r.Profile("nonexistent")
	if ok {
		t.Fatal("nonexistent carrier returned ok=true")
	}
}
