// STATUS — SCAFFOLDING (D3, resolved by characterisation): this file is
// untracked reference/test scaffolding, not the production bridge.
// Real bridge requirements (radio ownership, seq persistence) are in
// docs/LORA_BRIDGE.md §11. See §10/D3 for the scaffolding-vs-real split.
// Command lorabridge runs the reference LoRa modem bridge
// (internal/lora.Bridge) — the documented example for docs/LORA_BRIDGE.md.
//
// It is a stand-in for a real SX126x / Helium-like hotspot bridge: it
// implements /send, /recv and /status with the same duty-cycle and
// payload-size refusals, but owns no radio. Run it next to `spore e2`
// (or `spore doctor -live -chain lora`) to exercise the pager-tier
// carrier end to end without hardware. It makes no live-radio or
// token-earning claim.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/liqdmetal/spore/internal/lora"
	"github.com/liqdmetal/spore/internal/safehttp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:19191", "bridge listen address")
	region := flag.String("region", "EU868", "LoRa regional plan (EU868|US915|AU868)")
	sf := flag.Int("sf", 10, "spreading factor (7-12)")
	state := flag.String("state", "", "persist frame log + seq to this JSON file (a restart resumes cursors; empty = in-memory only)")
	maxFrames := flag.Int("max-frames", 10000, "retention cap: newest frames kept in memory and on disk (non-positive = default 10000)")
	frameTTL := flag.Duration("frame-ttl", 24*time.Hour, "frame age expiry on a quiet bridge (0 = default 24h, negative = never expires)")
	allowRemote := flag.Bool("allow-remote", false, "acknowledge that a non-loopback bind exposes an UNAUTHENTICATED bridge to anyone who can reach the port")
	flag.Parse()

	if err := safehttp.CheckUnauthenticatedBind(
		*addr, *allowRemote, "spore lorabridge", "-allow-remote",
		"anyone who can reach the port can inject and read LoRa bridge frames, "+
			"and can spend the modem's duty-cycle budget"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	bridge, err := lora.NewBridgeE(lora.BridgeConfig{Region: *region, SpreadingFactor: *sf, StateFile: *state, MaxRetainedFrames: *maxFrames, FrameTTL: *frameTTL})
	if err != nil {
		fmt.Fprintln(os.Stderr, "lorabridge:", err)
		os.Exit(2)
	}
	log.Printf("spore lorabridge (reference, no radio) on %s region=%s sf=%d", *addr, *region, *sf)
	log.Fatal(http.ListenAndServe(*addr, bridge.Handler()))
}
