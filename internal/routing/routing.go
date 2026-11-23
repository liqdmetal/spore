// Package routing selects the cheapest LIVE carrier that meets a sender's
// latency, anchor, and size constraints.  It is the policy layer that sits
// above the chain seam — the sender calls Select, gets back a carrier name
// and its profile, and dispatches through the matching backend.
//
// Tiers map to CLOSE-FREE-ROUTING §2.2:
//
//	Free    → zero marginal cost per message (DERO native, Nostr relays)
//	Cheap   → sub-cent per message (Solana, EVM L2, TON, Tron, Cosmos)
//	Anchor  → durable, highest cost, slowest final (Bitcoin, EVM L1)
//
// Invariants preserved:
//  1. Pointer-only on chain — the router never sees message content.
//  2. Strict parsing — profiles must be well-formed or Add rejects them.
//  3. Unsupported carriers REFUSE — Select returns an explicit error, never
//     a downgrade to a legacy envelope or a cheaper-but-insufficient carrier.
//  4. Burn/erase is only claimed where the profile sets HasBurn = true.
package routing

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

// Tier classifies a carrier by its cost band.
type Tier int

const (
	TierUnknown Tier = iota
	TierFree
	TierCheap
	TierAnchor
)

func (t Tier) String() string {
	switch t {
	case TierFree:
		return "free"
	case TierCheap:
		return "cheap"
	case TierAnchor:
		return "anchor"
	default:
		return "unknown"
	}
}

// Status reflects whether a carrier is ready for use.
type Status int

const (
	StatusUnknown Status = iota
	StatusLive
	StatusPlanned
	StatusRefused
)

func (s Status) String() string {
	switch s {
	case StatusLive:
		return "live"
	case StatusPlanned:
		return "planned"
	case StatusRefused:
		return "refused"
	default:
		return "unknown"
	}
}

// CarrierProfile describes one carrier's properties for routing decisions.
// Cost is a relative ordering value (lower = cheaper); exact currency units
// are up to the caller — the router only compares CostLow/CostHigh as a band.
// Finality is the time to irreversible delivery (best-effort input figure).
// PointerBytes is the maximum canonical pointer size the carrier can hold.
// HasBurn is true only when the carrier has a real on-chain erase primitive
// (e.g. EVM/Solana mailbox burn); best-effort relay deletion does NOT count.
type CarrierProfile struct {
	Name         string
	Tier         Tier
	Status       Status
	CostLow      uint64 // relative cost band, lower bound
	CostHigh     uint64 // relative cost band, upper bound
	Finality     time.Duration
	PointerBytes int
	HasBurn      bool
}

// Validate returns an error if the profile is not well-formed.
// Refused carriers only need a non-empty name; all other fields are
// irrelevant (they are never selected).
func (c CarrierProfile) Validate() error {
	if c.Name == "" {
		return errors.New("routing: carrier name is empty")
	}
	if c.Status == StatusRefused {
		return nil
	}
	if c.Tier == TierUnknown {
		return fmt.Errorf("routing: carrier %q has unknown tier", c.Name)
	}
	if c.Status == StatusUnknown {
		return fmt.Errorf("routing: carrier %q has unknown status", c.Name)
	}
	if c.PointerBytes <= 0 {
		return fmt.Errorf("routing: carrier %q has non-positive pointer capacity", c.Name)
	}
	if c.CostHigh < c.CostLow {
		return fmt.Errorf("routing: carrier %q cost band is inverted", c.Name)
	}
	return nil
}

// SelectOpts constrains what Select may return.
// Zero values are "no constraint" except MinPointerBytes (zero = any size).
type SelectOpts struct {
	// LatencyBudget is the maximum acceptable time to irreversible delivery.
	// Zero means no latency constraint.
	LatencyBudget time.Duration
	// RequireAnchor forces Select to return only anchor-tier carriers.
	RequireAnchor bool
	// MinPointerBytes is the minimum pointer capacity the carrier must hold.
	MinPointerBytes int
	// Tiers, when non-empty, restricts selection to these tiers.
	Tiers []Tier
}

// ErrNoCarrier is returned by Select when no LIVE carrier satisfies the opts.
var ErrNoCarrier = errors.New("routing: no live carrier satisfies the requested constraints")

// ErrRefused is returned when the caller asks about a carrier that has been
// explicitly refused (e.g. XMR for direct E2 pointers).
var ErrRefused = errors.New("routing: carrier is explicitly refused for this transport")

// Router holds a set of carrier profiles and selects the cheapest LIVE one
// that meets the caller's constraints.
type Router struct {
	profiles map[string]CarrierProfile
}

// NewRouter returns an empty router.  Call Add to register carriers.
func NewRouter() *Router {
	return &Router{profiles: map[string]CarrierProfile{}}
}

// Add registers a carrier profile.  Returns an error if the profile is
// malformed.  Adding a duplicate name replaces the previous entry.
func (r *Router) Add(p CarrierProfile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	r.profiles[p.Name] = p
	return nil
}

// MustAdd is like Add but panics on error — for static table construction.
func (r *Router) MustAdd(p CarrierProfile) {
	if err := r.Add(p); err != nil {
		panic(err)
	}
}

// Profile returns the carrier profile and whether it exists.
func (r *Router) Profile(name string) (CarrierProfile, bool) {
	p, ok := r.profiles[name]
	return p, ok
}

// Supported returns the names of all LIVE carriers, sorted by cost (low to high).
func (r *Router) Supported() []string {
	var names []string
	for _, p := range r.profiles {
		if p.Status == StatusLive {
			names = append(names, p.Name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := r.profiles[names[i]], r.profiles[names[j]]
		if a.CostLow != b.CostLow {
			return a.CostLow < b.CostLow
		}
		return a.Name < b.Name
	})
	return names
}

// ByTier returns carrier names in the given tier (any status), sorted by cost.
func (r *Router) ByTier(t Tier) []string {
	var names []string
	for _, p := range r.profiles {
		if p.Tier == t {
			names = append(names, p.Name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := r.profiles[names[i]], r.profiles[names[j]]
		if a.CostLow != b.CostLow {
			return a.CostLow < b.CostLow
		}
		return a.Name < b.Name
	})
	return names
}

// Select returns the cheapest LIVE carrier that satisfies opts.
// Returns ErrNoCarrier if none qualifies — never a downgrade or fallback.
// If the caller has already named a carrier and wants to check it is viable,
// use SelectNamed instead.
func (r *Router) Select(opts SelectOpts) (string, CarrierProfile, error) {
	candidates := r.candidates(opts)
	if len(candidates) == 0 {
		return "", CarrierProfile{}, ErrNoCarrier
	}
	// Cheapest by cost-low, tie-break by name for determinism.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CostLow != candidates[j].CostLow {
			return candidates[i].CostLow < candidates[j].CostLow
		}
		return candidates[i].Name < candidates[j].Name
	})
	return candidates[0].Name, candidates[0], nil
}

// SelectNamed checks whether a specific carrier is viable under opts.
// Returns ErrRefused if the carrier is StatusRefused.
// Returns ErrNoCarrier if the carrier does not exist or fails constraints.
func (r *Router) SelectNamed(name string, opts SelectOpts) (CarrierProfile, error) {
	p, ok := r.profiles[name]
	if !ok {
		return CarrierProfile{}, fmt.Errorf("routing: unknown carrier %q", name)
	}
	if p.Status == StatusRefused {
		return CarrierProfile{}, fmt.Errorf("%w: %s", ErrRefused, name)
	}
	if p.Status != StatusLive {
		return CarrierProfile{}, fmt.Errorf("%w: carrier %q is %s, not live", ErrNoCarrier, name, p.Status)
	}
	if !meets(p, opts) {
		return CarrierProfile{}, fmt.Errorf("%w: carrier %q does not satisfy constraints", ErrNoCarrier, name)
	}
	return p, nil
}

func (r *Router) candidates(opts SelectOpts) []CarrierProfile {
	var out []CarrierProfile
	for _, p := range r.profiles {
		if p.Status != StatusLive {
			continue
		}
		if !meets(p, opts) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func meets(p CarrierProfile, opts SelectOpts) bool {
	if opts.RequireAnchor && p.Tier != TierAnchor {
		return false
	}
	if len(opts.Tiers) > 0 {
		found := false
		for _, t := range opts.Tiers {
			if p.Tier == t {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if opts.LatencyBudget > 0 && p.Finality > opts.LatencyBudget {
		return false
	}
	if opts.MinPointerBytes > 0 && p.PointerBytes < opts.MinPointerBytes {
		return false
	}
	return true
}
