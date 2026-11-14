package main

// doctor — network diagnostics lane (live only).
//
// These checks probe the NETWORK a deployment depends on. The standing
// redaction rule for doctor output is absolute: check notes never contain
// IP addresses, key material, tokens, or file paths from a user's config —
// only counts, latencies, versions, classifications, and magnitudes. A
// doctor report must be safe to paste into an issue.
//
// The LoRa bridge check lives in doctorlora.go (same package, shared
// netProbeOpts); runNetDoctorChecks below is the diagnostics runner.

import (
	"context"
	"net/http"
	"time"
)

// netProbeOpts configures runNetDoctorChecks. Every network input arrives
// via hooks so the logic is unit-testable without the internet.
type netProbeOpts struct {
	Host      string // host[:port] target for dns/tls/quic/latency ("" = skip)
	RelayBase string // relay base URL for the scorecard fetch ("" = skip)
	RelayPin  string // hex Ed25519 pubkey the scorecard must carry ("" = self-attested only)
	Dir       string // body-store dir for the storage integrity scan ("" = skip)
	EgressURL string // public egress echo (default https://ifconfig.me/ip)
	Timeout   time.Duration
	Chain     string // selected carrier chain ("lora" enables the bridge check)
	RPC       string // carrier RPC/bridge URL (the LoRa modem bridge for -chain lora)
	Network   string // carrier network/region profile (LoRa: EU868|US915|AU868)

	lookupIP func(ctx context.Context, host string) ([]string, error)
	httpGet  func(ctx context.Context, url string) (*http.Response, error)
	now      func() time.Time
}
