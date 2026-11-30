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

// TokenUsable reports whether a configured secret counts as a credential at
// all.
//
// The rule is "non-empty after trimming", and it is the rule this package
// already applies everywhere: CheckBind refuses a non-loopback bind whose
// token is blank after TrimSpace, and RequireBearer panics on the same
// condition rather than reading an empty secret as "no auth". A caller that
// re-implements the test as `token == ""` gets a THIRD behaviour -- a
// whitespace-only value is present-but-blank, which is neither "no credential"
// nor a secret.
func TokenUsable(token string) bool {
	return strings.TrimSpace(token) != ""
}

// HostTokenDecision decides what ONE user's entry in a hosted mail node's
// -tokens map means for the listener that user shares with every other user.
//
// MEASURED 2026-12-03 at acab108: cmd/spore/mailboxhost.go decided this inline
// with `tok == ""`, so `-tokens {"alice": "   "}` was read as a CREDENTIAL --
// gated, with the bearer gate then demanding exactly three spaces. The shared
// gate here reads the same value as absent and refuses the bind outright. One
// listen address and one tokens file were being judged by two policies, and
// the drifted one was on the only hosted, multi-user surface in the tree.
//
// The verdict REFUSES rather than coerces, because both readings of a blank
// secret are wrong: read as absent it silently opens a mailbox its operator
// tried to lock, and read as present it ships a secret of three spaces. A
// blank entry is a configuration error and is reported as one.
//
// gated is meaningful only when err is nil.
func HostTokenDecision(token, listen string) (gated bool, err error) {
	if !TokenUsable(token) {
		if token != "" {
			return false, fmt.Errorf(
				"a token in -tokens is blank after trimming whitespace; a blank " +
					"secret is neither a credential nor its absence -- remove the " +
					"entry to leave this mailbox open on loopback, or set a real one")
		}
		if !HostIsLoopback(listen) {
			return false, fmt.Errorf(
				"no token for this user and -listen %s is not loopback; refusing "+
					"to expose an unauthenticated mailbox to the network (set one "+
					"in -tokens, or bind 127.0.0.1)", listen)
		}
		return false, nil
	}
	return true, nil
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

// CheckPlaintextBind refuses to serve cleartext HTTP on a non-loopback bind
// unless the operator acknowledges it explicitly.
//
// BAR 5'S LAST OPEN HALF. MEASURED 2026-12-08: every non-loopback bind guard in
// this tree REFUSES on an unsafe condition -- CheckBind demands a token,
// CheckUnauthenticatedBind demands an acknowledgement flag -- but the two
// mailbox surfaces that can serve user bodies emitted a WARNING and then served
// anyway. A warning is not a control: the process starts, the listener opens,
// and every request crosses the wire readable.
//
// That matters PRECISELY BECAUSE the token gate works. A bearer token is sent on
// every request; over plaintext HTTP it is sent in the clear, so an on-path
// observer reads the credential and then every message it protects. The two
// halves of bar 5 are not independent: closing the token gate on a plaintext
// transport moves the exposure rather than removing it.
//
// WHY AN ACKNOWLEDGEMENT FLAG AND NOT AN OUTRIGHT REFUSAL. A non-loopback bind
// behind a TLS-terminating proxy or a trusted VPN/tunnel is a legitimate
// deployment, and both PEER_SETUP and CARRIER_MATRIX document one. Per this
// repo's rule an argued restriction that outlaws a documented workflow is not an
// improvement. So the gate is explicit consent plus a stated limit, matching
// CheckUnauthenticatedBind: refuse by default, name the flag and what is being
// accepted at the moment the operator is asked.
//
// `tlsConfigured` is passed rather than derived so a caller that sets only one of
// -cert/-key is not silently treated as "TLS on"; those call sites already make a
// half-configured pair fatal, and this function must not paper over a bug there.
func CheckPlaintextBind(addr string, tlsConfigured, acknowledged bool,
	surface, ackFlag string) error {
	// An empty address is not a bind: the caller is saying "do not start this
	// listener". Same distinction CheckUnauthenticatedBind draws, for the same
	// reason -- `:0` and `0.0.0.0:0` DO bind and are refused below.
	if strings.TrimSpace(addr) == "" {
		return nil
	}
	if HostIsLoopback(addr) {
		return nil
	}
	if tlsConfigured {
		return nil
	}
	if acknowledged {
		return nil
	}
	return fmt.Errorf(
		"%s: refusing to serve cleartext HTTP on %s — this bind is reachable by "+
			"anyone on that network and every request, including the bearer token "+
			"that authorizes it, crosses the wire readable. Pass -cert/-key to serve "+
			"TLS, keep the bind on 127.0.0.1 and reach it over a trusted VPN/tunnel, "+
			"or pass %s to accept that exposure deliberately",
		surface, addr, ackFlag,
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
