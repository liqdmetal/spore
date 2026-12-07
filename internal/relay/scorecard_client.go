package relay

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ScorecardSchema is the versioned body of a signed relay scorecard.
const ScorecardSchema = "spore/relay-scorecard/v1"

// Scorecard is the payload every signed relay scorecard body carries (no
// secrets: metrics + the relay's attesting pubkey only).
type Scorecard struct {
	Schema       string `json:"schema"`
	Pubkey       string `json:"pubkey"` // hex Ed25519 pubkey that signed it
	UptimeSec    int64  `json:"uptime_seconds"`
	Pending      int    `json:"pending"`
	HeldBytes    int64  `json:"held_bytes"`
	Pushed       int64  `json:"pushed"`
	Pulled       int64  `json:"pulled"`
	Dropped      int64  `json:"dropped"`
	Forwarded    int64  `json:"forwarded"`
	TimestampSec int64  `json:"ts"`
}

// signedScorecard is the on-the-wire envelope: the payload verbatim plus
// its signature, so verification never re-serializes anything.
type signedScorecard struct {
	Payload json.RawMessage `json:"payload"`
	Sig     string          `json:"sig"`
}

// VerifyScorecard parses a signed scorecard body and verifies its
// signature against the pubkey the scorecard itself publishes. Callers
// SHOULD additionally compare the returned pubkey against an out-of-band
// pin — this helper proves the body is internally consistent, not trusted.
func VerifyScorecard(raw []byte) (Scorecard, error) {
	var env signedScorecard
	if err := json.Unmarshal(raw, &env); err != nil {
		return Scorecard{}, fmt.Errorf("scorecard: %w", err)
	}
	if len(env.Payload) == 0 || env.Sig == "" {
		return Scorecard{}, errors.New("scorecard: missing payload or signature")
	}
	var sc Scorecard
	if err := json.Unmarshal(env.Payload, &sc); err != nil {
		return Scorecard{}, fmt.Errorf("scorecard payload: %w", err)
	}
	if sc.Schema != ScorecardSchema {
		return Scorecard{}, fmt.Errorf("scorecard: unknown schema %q", sc.Schema)
	}
	pub, err := hex.DecodeString(sc.Pubkey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return Scorecard{}, errors.New("scorecard: bad pubkey")
	}
	sig, err := hex.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Scorecard{}, errors.New("scorecard: bad signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), env.Payload, sig) {
		return Scorecard{}, errors.New("scorecard: signature does not verify")
	}
	return sc, nil
}

// ScorecardHTTPClient fetches and verifies a relay's scorecard. The
// returned Scorecard should be checked against a pubkey the caller trusts
// (see VerifyScorecard's doc).
func ScorecardHTTPClient(client *http.Client, relayBase string) (Scorecard, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Get(relayBase + "/relay/scorecard")
	if err != nil {
		return Scorecard{}, fmt.Errorf("scorecard fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Scorecard{}, fmt.Errorf("scorecard: status %d (endpoint disabled or relay old)", resp.StatusCode)
	}
	raw, err := readLimitedBody(resp)
	if err != nil {
		return Scorecard{}, err
	}
	return VerifyScorecard(raw)
}

// readLimitedBody reads at most 64 KiB from resp (scorecards are small).
func readLimitedBody(resp *http.Response) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if len(buf) > 64<<10 {
			return nil, errors.New("scorecard: body too large")
		}
		if err != nil {
			break
		}
	}
	return buf, nil
}
