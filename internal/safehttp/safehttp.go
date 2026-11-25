// Package safehttp centralizes the listener-safety policy for every network
// surface spore exposes (audit C1/C2/C3, ROADMAP-PRODUCTION T3 "least
// exposure"):
//
//   - all listeners default to a LOOPBACK bind;
//   - a NON-loopback bind is refused unless the operator explicitly supplies a
//     shared-secret Bearer token — erroring out, not warning, so a home node
//     can never come up as an open plaintext archive on a public interface;
//   - callers additionally log a warning when the surface carries plaintext
//     and no TLS is configured.
//
// Every CLI command that calls ListenAndServe must route its -listen value
// through CheckBind before serving.
package safehttp

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// HostIsLoopback reports whether the host part of addr (host[:port], or a
// :port-only value meaning "all interfaces") binds to loopback only. A bare
// ":port" or "0.0.0.0:port" binds ALL interfaces and is NOT loopback.
func HostIsLoopback(addr string) bool {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		if h == "" {
			return false // ":port" = all interfaces
		}
		return isLoopbackHost(h)
	}
	// No port suffix: the whole string is a host (e.g. "::1" — which
	// SplitHostPort rejects for too many colons).
	return isLoopbackHost(addr)
}

func isLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CheckBind validates a listen address against the exposure policy:
// a non-loopback bind requires a non-empty auth token. surface names the
// component (for the error message). Returns nil when the bind may proceed.
func CheckBind(addr, token, surface string) error {
	if HostIsLoopback(addr) {
		return nil
	}
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf(
			"%s: refusing to listen on %s — a non-loopback bind exposes this surface to the network and requires an auth token (-token SECRET). Default is loopback-only; see docs/HOME_NODE.md",
			surface, addr,
		)
	}
	return nil
}

// CheckUnauthenticatedBind validates a listen address for a surface that CANNOT
// enforce a bearer token at all.
//
// CheckBind requires a token for any non-loopback bind, which is right for the
// HTTP surfaces. It is not usable here: the spore-peer JSON subset (WIRE_SPEC
// §5) carries no credential field, so a token would be advertised and enforced
// by nothing -- the same defect shape as a halt flag nothing consults. Refusing
// every non-loopback bind instead would break a documented workflow (PEER_SETUP
// and CARRIER_MATRIX both instruct `-store-serve 0.0.0.0:8099`), and per this
// repo's rule an argued restriction that outlaws the stated product is not an
// improvement.
//
// So the gate is explicit consent plus a stated limit: a non-loopback bind is
// refused unless the operator passes the acknowledgement flag, and the refusal
// names both the flag and what the exposure actually is. honestLimit is quoted
// in the refusal so the operator is told what they are accepting at the moment
// they are asked, not in a doc they did not open.
func CheckUnauthenticatedBind(addr string, acknowledged bool, surface, ackFlag, honestLimit string) error {
	// An EMPTY address is not a bind: it is the caller saying "do not start this
	// listener". peerstore.NewSporePeerStore only calls serve() when Listen is
	// non-empty, so there is no port to expose and nothing to consent to. This is
	// distinct from `:0` or `0.0.0.0:0` below, which DO bind (all interfaces) and
	// are refused -- collapsing the two is how a fail-open gets written.
	if strings.TrimSpace(addr) == "" {
		return nil
	}
	if HostIsLoopback(addr) {
		return nil
	}
	if acknowledged {
		return nil
	}
	return fmt.Errorf(
		"%s: refusing to listen on %s — a non-loopback bind here is reachable by "+
			"anyone on that network and this transport has NO authentication (%s). "+
			"Default is loopback-only; pass %s to accept that exposure deliberately, "+
			"or keep the bind on 127.0.0.1 and reach it over a trusted VPN/tunnel",
		surface, addr, honestLimit, ackFlag,
	)
}

// RequireBearer wraps h so every request must present the shared secret as
// `Authorization: Bearer <token>`. CheckBind decides whether a token is
// REQUIRED; this decides what happens once one is configured, so a surface that
// opts into a token actually enforces it on every route rather than only
// advertising the flag.
//
// The comparison is constant-time: a token check that returns as soon as a byte
// differs leaks the correct prefix, and this value is a shared secret.
//
// An empty secret is a programming error at the call site (CheckBind already
// requires one for a non-loopback bind), so it is refused rather than treated as
// "no auth" — the fail-open reading of an empty string is the same defect shape
// as a corrupt store read as an empty one.
func RequireBearer(h http.Handler, token string) http.Handler {
	if strings.TrimSpace(token) == "" {
		panic("safehttp: RequireBearer called with an empty token; " +
			"use the unwrapped handler for an open loopback surface")
	}
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(header, prefix) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := []byte(strings.TrimPrefix(header, prefix))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}
