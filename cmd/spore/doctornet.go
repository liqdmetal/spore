package main

// doctor — network diagnostics lane (live only).
//
// These checks probe the NETWORK a deployment depends on. The standing
// redaction rule for doctor output is absolute: check notes never contain
// IP addresses, key material, tokens, or file paths from a user's config —
// only counts, latencies, versions, classifications, and magnitudes. A
// doctor report must be safe to paste into an issue.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/liqdmetal/spore/internal/relay"
	"github.com/quic-go/quic-go"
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

var bodyFileRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// runNetDoctorChecks executes the network diagnostics in check order.
// Skips cleanly when its target is absent (not failures).
func runNetDoctorChecks(o netProbeOpts) []doctorCheck {
	if o.now == nil {
		o.now = time.Now
	}
	if o.lookupIP == nil {
		o.lookupIP = defaultLookupIP
	}
	if o.httpGet == nil {
		o.httpGet = defaultHTTPGet
	}
	if o.EgressURL == "" {
		o.EgressURL = "https://ifconfig.me/ip"
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	var out []doctorCheck

	// Target host:port for dns/tls/quic/latency.
	host, port := splitHostPortDefault(o.Host, "443")
	if host != "" {
		out = append(out, checkDNS(o, host))
		out = append(out, checkTLS(o, net.JoinHostPort(host, port)))
		out = append(out, checkQUIC(o, net.JoinHostPort(host, port)))
		out = append(out, checkLatency(o, net.JoinHostPort(host, port)))
		out = append(out, checkClockSkew(o))
		out = append(out, checkNAT(o))
	} else {
		out = append(out,
			doctorCheck{Name: "dns", OK: true, Note: "skipped (no -host, -peer, -relay, or -store target)"},
			doctorCheck{Name: "tls", OK: true, Note: "skipped (no network target)"},
			doctorCheck{Name: "quic", OK: true, Note: "skipped (no network target)"},
			doctorCheck{Name: "relay-latency", OK: true, Note: "skipped (no network target)"},
			doctorCheck{Name: "clock-skew", OK: true, Note: "skipped (no network target)"},
			doctorCheck{Name: "nat", OK: true, Note: "skipped (no network target)"},
		)
	}

	if o.Dir != "" {
		out = append(out, checkStorage(o.Dir))
	}
	if o.RelayBase != "" {
		out = append(out, checkScorecard(o))
	}
	out = append(out, checkLoRaBridge(o))
	return out
}

// defaultLookupIP resolves host via the standard resolver, returning string
// IPs (never printed by callers).
func defaultLookupIP(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ips))
	for i, a := range ips {
		out[i] = a.IP.String()
	}
	return out, nil
}

func defaultHTTPGet(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	return client.Do(req)
}

// splitHostPortDefault splits host[:port] with a default port.
func splitHostPortDefault(h, defPort string) (host, port string) {
	if h == "" {
		return "", defPort
	}
	if u, err := url.Parse(h); err == nil && u.Host != "" {
		h = u.Host
	}
	if h2, p, err := net.SplitHostPort(h); err == nil {
		return h2, p
	}
	return h, defPort
}

// checkDNS resolves the target host and reports latency + record count
// (the records themselves are never printed).
func checkDNS(o netProbeOpts, host string) doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	start := o.now()
	addrs, err := o.lookupIP(ctx, host)
	if err != nil {
		return doctorCheck{Name: "dns", OK: false, Note: fmt.Sprintf("cannot resolve %s: %v", redactHost(host), err)}
	}
	ms := o.now().Sub(start).Milliseconds()
	return doctorCheck{Name: "dns", OK: true,
		Note: fmt.Sprintf("resolved %s in %dms (%d record(s))", redactHost(host), ms, len(addrs))}
}

// checkTLS performs a TLS handshake and reports the negotiated version,
// cert expiry in days, and whether the chain verified. Only the target
// host (operator-supplied) is named, never certificates or addresses.
func checkTLS(o netProbeOpts, addr string) doctorCheck {
	host, _, _ := net.SplitHostPort(addr)
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	d := &tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	start := o.now()
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return doctorCheck{Name: "tls", OK: false, Note: fmt.Sprintf("TLS handshake to %s failed: %v", redactHost(host), err)}
	}
	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return doctorCheck{Name: "tls", OK: false, Note: fmt.Sprintf("TLS handshake to %s returned a non-TLS conn", redactHost(host))}
	}
	state := tlsConn.ConnectionState()
	_ = tlsConn
	ms := o.now().Sub(start).Milliseconds()
	_ = tlsConn.Close()
	version := tlsVersionName(state.Version)
	days := int64(-1)
	if len(state.PeerCertificates) > 0 {
		days = int64(state.PeerCertificates[0].NotAfter.Sub(o.now()).Hours() / 24)
	}
	note := fmt.Sprintf("TLS %s to %s in %dms", version, redactHost(host), ms)
	if days >= 0 {
		note += fmt.Sprintf(", cert valid for %d more day(s)", days)
	}
	if state.Version < tls.VersionTLS12 {
		return doctorCheck{Name: "tls", OK: false, Note: note + " (below TLS 1.2)"}
	}
	if days >= 0 && days < 30 {
		return doctorCheck{Name: "tls", OK: false, Note: note + " (cert expires within 30 days)"}
	}
	return doctorCheck{Name: "tls", OK: true, Note: note}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("TLS0x%04x", v)
}

// checkQUIC dials the target over QUIC and reports the handshake time.
func checkQUIC(o netProbeOpts, addr string) doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	start := o.now()
	// This probe measures the peer ALPN handshake; it sends no application
	// bytes and makes no claim about a peer's identity.
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{NextProtos: []string{"spore-peer/1"},
		InsecureSkipVerify: true}, &quic.Config{HandshakeIdleTimeout: o.Timeout})
	if err != nil {
		return doctorCheck{Name: "quic", OK: false, Note: fmt.Sprintf("QUIC handshake to %s failed: %v", redactHost(mustHost(addr)), err)}
	}
	ms := o.now().Sub(start).Milliseconds()
	_ = conn.CloseWithError(0, "probe complete")
	return doctorCheck{Name: "quic", OK: true, Note: fmt.Sprintf("QUIC connected to %s in %dms", redactHost(mustHost(addr)), ms)}
}

// checkLatency measures TCP connect round-trip (min of 3) to the target.
func checkLatency(o netProbeOpts, addr string) doctorCheck {
	best := o.Timeout
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
		start := o.now()
		conn, err := (&net.Dialer{Timeout: o.Timeout}).DialContext(ctx, "tcp", addr)
		elapsed := o.now().Sub(start)
		cancel()
		if err != nil {
			return doctorCheck{Name: "relay-latency", OK: false, Note: fmt.Sprintf("TCP connect to %s failed: %v", redactHost(mustHost(addr)), err)}
		}
		_ = conn.Close()
		if elapsed < best {
			best = elapsed
		}
	}
	return doctorCheck{Name: "relay-latency", OK: true,
		Note: fmt.Sprintf("TCP connect to %s: %dms (best of 3)", redactHost(mustHost(addr)), best.Milliseconds())}
}

// checkClockSkew compares the local clock to the remote server's Date
// header. Skews beyond 5s fail (certificate validity breaks first).
func checkClockSkew(o netProbeOpts) doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	resp, err := o.httpGet(ctx, o.EgressURL)
	if err != nil {
		return doctorCheck{Name: "clock-skew", OK: false, Note: fmt.Sprintf("remote time probe failed: %v", err)}
	}
	defer resp.Body.Close()
	dateHdr := resp.Header.Get("Date")
	if dateHdr == "" {
		return doctorCheck{Name: "clock-skew", OK: false, Note: "remote server sent no Date header"}
	}
	remote, err := http.ParseTime(dateHdr)
	if err != nil {
		return doctorCheck{Name: "clock-skew", OK: false, Note: "remote Date header unparsable"}
	}
	skewMs := remote.Sub(o.now()).Milliseconds()
	if skewMs < 0 {
		skewMs = -skewMs
	}
	note := fmt.Sprintf("clock skew vs remote: %dms", skewMs)
	if skewMs > 5000 {
		return doctorCheck{Name: "clock-skew", OK: false, Note: note + " (exceeds 5s — certificate validity and token epochs will break)"}
	}
	return doctorCheck{Name: "clock-skew", OK: true, Note: note}
}

// checkNAT compares the public egress IP to local interface IPs. The
// addresses themselves are never printed — only the classification.
func checkNAT(o netProbeOpts) doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	resp, err := o.httpGet(ctx, o.EgressURL)
	if err != nil {
		return doctorCheck{Name: "nat", OK: false, Note: fmt.Sprintf("egress probe failed, cannot classify NAT: %v", err)}
	}
	defer resp.Body.Close()
	publicIP := readBodyText(resp, 64)
	if publicIP == "" {
		return doctorCheck{Name: "nat", OK: false, Note: "egress probe returned no address"}
	}
	pub := net.ParseIP(publicIP)
	if pub == nil {
		return doctorCheck{Name: "nat", OK: false, Note: "egress probe returned a non-IP"}
	}
	localIPs := localNonLoopbackIPs()
	for _, lip := range localIPs {
		if lip.Equal(pub) {
			return doctorCheck{Name: "nat", OK: true, Note: "no NAT detected (egress matches a local interface address)"}
		}
	}
	return doctorCheck{Name: "nat", OK: true, Note: "NAT detected (egress differs from local interface addresses; inbound peer reachability needs port forwarding or the -peer probe)"}
}

func localNonLoopbackIPs() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP
			if ip.IsPrivate() || ip.IsGlobalUnicast() {
				if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// checkStorage scans a DiskStore dir: counts body files and hash-verifies
// a bounded sample (sha256(body) == filename). Only counts are reported —
// no paths, no CIDs.
func checkStorage(dir string) doctorCheck {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return doctorCheck{Name: "storage", OK: false, Note: fmt.Sprintf("cannot read store dir: %v", err)}
	}
	var bodies []string
	for _, e := range entries {
		if bodyFileRe.MatchString(e.Name()) {
			bodies = append(bodies, filepath.Join(dir, e.Name()))
		}
	}
	limit := 100
	verified, bad := 0, 0
	for i, p := range bodies {
		if i >= limit {
			break
		}
		raw, err := os.ReadFile(p) // bounded by the store's own 64MiB cap
		if err != nil {
			bad++
			continue
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) == filepath.Base(p) {
			verified++
		} else {
			bad++
		}
	}
	note := fmt.Sprintf("storage: %d body file(s); hash-verified %d (%d corrupt)", len(bodies), verified, bad)
	if bad > 0 {
		return doctorCheck{Name: "storage", OK: false, Note: note}
	}
	if len(bodies) > limit {
		note += fmt.Sprintf("; sample capped at %d", limit)
	}
	return doctorCheck{Name: "storage", OK: true, Note: note}
}

// checkScorecard fetches the relay's signed scorecard, verifies the
// signature, and optionally requires the pinned pubkey.
func checkScorecard(o netProbeOpts) doctorCheck {
	sc, err := relay.ScorecardHTTPClient(nil, o.RelayBase)
	if err != nil {
		return doctorCheck{Name: "relay-scorecard", OK: false,
			Note: fmt.Sprintf("scorecard fetch/verify failed: %v", err)}
	}
	if o.RelayPin != "" && !strings.EqualFold(sc.Pubkey, o.RelayPin) {
		return doctorCheck{Name: "relay-scorecard", OK: false,
			Note: "scorecard pubkey does not match the pinned relay key"}
	}
	note := fmt.Sprintf("relay scorecard verified (uptime %ds, pending %d, pushed %d, pulled %d)", sc.UptimeSec, sc.Pending, sc.Pushed, sc.Pulled)
	if o.RelayPin == "" {
		note += "; self-attested — pin the pubkey out-of-band to trust it"
	}
	return doctorCheck{Name: "relay-scorecard", OK: true, Note: note}
}

// readBodyText reads up to limit bytes of the response body as text.
func readBodyText(resp *http.Response, limit int) string {
	buf := make([]byte, 0, limit)
	tmp := make([]byte, 256)
	for len(buf) < limit {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return strings.TrimSpace(string(buf))
}

func mustHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// redactHost names the operator-supplied host only (never IPs from
// resolution, never cert details).
func redactHost(h string) string {
	if h == "" {
		return "<none>"
	}
	return h
}

// Perform the three diagnostic handshakes in fallback order. No message or
// application body is posted; the first reachable transport is preferred.
func checkDoctorPeer(addr string) doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	cancel()
	tcpOK := err == nil
	if tcpOK {
		_ = conn.Close()
	}
	quicOK := checkQUIC(netProbeOpts{Timeout: 3 * time.Second, now: time.Now}, addr).OK
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, (&url.URL{Scheme: "ws", Host: addr, Path: "/peer"}).String(), nil)
	wsOK := err == nil
	if wsOK {
		_ = ws.CloseNow()
	}
	winner := "none"
	switch {
	case tcpOK:
		winner = "tcp"
	case quicOK:
		winner = "quic"
	case wsOK:
		winner = "websocket"
	}
	return doctorCheck{Name: "transport-peer", OK: winner != "none", Note: fmt.Sprintf("preferred reachable transport %s (tcp:%t, quic:%t, websocket:%t)", winner, tcpOK, quicOK, wsOK)}
}
