package swarm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The vectors are written by mycelium (relay_substrate/spore_holder_vectors.py)
// with mycelium's own signing code. Agreement on every case, valid and not,
// is what lets a record announced by mycelium be checked by spore.
func TestMyceliumHolderVectorsAgreeCaseForCase(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "swarm-holder-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Spec  string `json:"spec"`
		Topic string `json:"topic"`
		Now   int64  `json:"now"`
		Cases []struct {
			Title  string          `json:"title"`
			Valid  bool            `json:"valid"`
			Record json.RawMessage `json:"record"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Spec != "spore/swarm-holder-vectors/v1" || len(doc.Cases) < 10 {
		t.Fatalf("spec %q, %d cases", doc.Spec, len(doc.Cases))
	}
	valid := 0
	for _, c := range doc.Cases {
		rec, err := VerifyHolderRecord(c.Record, doc.Topic, doc.Now)
		switch {
		case c.Valid && err != nil:
			t.Errorf("%s: mycelium accepts it, spore refuses: %v", c.Title, err)
		case !c.Valid && err == nil:
			t.Errorf("%s: mycelium refuses it, spore accepts it", c.Title)
		case !c.Valid && !errors.Is(err, ErrHolderRecord):
			t.Errorf("%s: refused with %v, want ErrHolderRecord", c.Title, err)
		}
		if err == nil {
			valid++
			if rec.Endpoint == "" || rec.Issuer == "" {
				t.Errorf("%s: empty fields in %+v", c.Title, rec)
			}
		}
	}
	if valid != 2 {
		t.Fatalf("%d valid records, the vectors have 2", valid)
	}
}

// signRecord signs with SignHolderRecord, failing the test on a refusal. For
// shapes SignHolderRecord refuses on purpose, rawRecord bypasses its checks.
func signRecord(t *testing.T, priv ed25519.PrivateKey, topic, endpoint, op, asn string, created, expires int64) []byte {
	t.Helper()
	if b, err := SignHolderRecord(priv, topic, endpoint, op, asn, created, expires); err == nil {
		return b
	}
	return rawRecord(priv, topic, endpoint, op, asn, created, expires)
}

func rawRecord(priv ed25519.PrivateKey, topic, endpoint, op, asn string, created, expires int64) []byte {
	p := holderPayload{Topic: topic, Endpoint: endpoint, OperatorID: op, ASN: asn, Transports: []string{"sporepeer"}}
	ph := sha256.Sum256(canonicalHolderPayload(p))
	issuer := holderIssuerPrefix + base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	core := fmt.Sprintf(`{"created_at":%d,"expires_at":%d,"issuer":"%s","kind":"%s","payload_hash":"%s","schema":"%s"}`,
		created, expires, issuer, holderKind, hex.EncodeToString(ph[:]), holderSchema)
	id := sha256.Sum256([]byte(core))
	oid := hex.EncodeToString(id[:])
	out, _ := json.Marshal(portableRecord{Schema: holderSchema, Kind: holderKind, ObjectID: oid, CreatedAt: &created,
		ExpiresAt: &expires, Issuer: issuer, PayloadHash: hex.EncodeToString(ph[:]), Payload: p,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(holderSigDomain+oid)))})
	return out
}

func TestSignHolderRecordRefusesWhatAVerifierWould(t *testing.T) {
	topic := hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for name, args := range map[string][]any{
		"uppercase topic": {"AB" + topic[2:], "h:1", "op", "AS1", int64(0), int64(60)},
		"no port":         {topic, "h", "op", "AS1", int64(0), int64(60)},
		"quote":           {topic, "h:1", `o"p`, "AS1", int64(0), int64(60)},
		"too long":        {topic, "h:1", "op", "AS1", int64(0), int64(HolderMaxLifetime + 1)},
		"backwards":       {topic, "h:1", "op", "AS1", int64(60), int64(0)},
	} {
		_, err := SignHolderRecord(key(1), args[0].(string), args[1].(string), args[2].(string), args[3].(string), args[4].(int64), args[5].(int64))
		if !errors.Is(err, ErrHolderRecord) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func key(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }

func TestHolderRecordsAreRefusedForEveryLooseField(t *testing.T) {
	topic := hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	const now = 1_800_000_000
	good := signRecord(t, key(1), topic, "198.51.100.7:8099", "op", "AS1", now-10, now+600)
	if _, err := VerifyHolderRecord(good, topic, now); err != nil {
		t.Fatalf("a record signed here does not verify: %v", err)
	}
	mutate := func(f func(m map[string]any)) []byte {
		var m map[string]any
		json.Unmarshal(good, &m)
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, raw := range map[string][]byte{
		"unknown top-level field": mutate(func(m map[string]any) { m["extra"] = 1 }),
		"unknown payload field":   mutate(func(m map[string]any) { m["payload"].(map[string]any)["price"] = 1 }),
		"object_id not matching":  mutate(func(m map[string]any) { m["object_id"] = hex.EncodeToString(make([]byte, 32)) }),
		"payload_hash not matching": mutate(func(m map[string]any) {
			m["payload_hash"] = hex.EncodeToString(make([]byte, 32))
		}),
		"uppercase object_id": mutate(func(m map[string]any) {
			m["object_id"] = fmt.Sprintf("%X", m["object_id"])
		}),
		"non-canonical issuer base64": mutate(func(m map[string]any) {
			m["issuer"] = m["issuer"].(string)[:len(m["issuer"].(string))-1] // drop '=' padding
		}),
		"short signature":   mutate(func(m map[string]any) { m["signature"] = "AAAA" }),
		"missing expires":   mutate(func(m map[string]any) { delete(m, "expires_at") }),
		"null created":      mutate(func(m map[string]any) { m["created_at"] = nil }),
		"trailing data":     append(append([]byte(nil), good...), []byte(" {}")...),
		"not JSON":          []byte("nope"),
		"another topic":     signRecord(t, key(1), hex.EncodeToString(bytes.Repeat([]byte{8}, 32)), "198.51.100.7:8099", "op", "AS1", now-10, now+600),
		"expired":           signRecord(t, key(1), topic, "198.51.100.7:8099", "op", "AS1", now-700, now-1),
		"expires at now":    signRecord(t, key(1), topic, "198.51.100.7:8099", "op", "AS1", now-700, now),
		"future":            signRecord(t, key(1), topic, "198.51.100.7:8099", "op", "AS1", now+HolderMaxSkew+1, now+HolderMaxSkew+60),
		"too long-lived":    signRecord(t, key(1), topic, "198.51.100.7:8099", "op", "AS1", now-10, now-10+HolderMaxLifetime+1),
		"port zero":         signRecord(t, key(1), topic, "198.51.100.7:0", "op", "AS1", now-10, now+60),
		"port too high":     signRecord(t, key(1), topic, "198.51.100.7:65536", "op", "AS1", now-10, now+60),
		"path in endpoint":  signRecord(t, key(1), topic, "host/x:80", "op", "AS1", now-10, now+60),
		"space in operator": signRecord(t, key(1), topic, "h:80", "o p", "AS1", now-10, now+60),
		"quote in asn":      signRecord(t, key(1), topic, "h:80", "op", `A"S`, now-10, now+60),
	} {
		if _, err := VerifyHolderRecord(raw, topic, now); !errors.Is(err, ErrHolderRecord) {
			t.Errorf("%s: got %v, want ErrHolderRecord", name, err)
		}
	}
	// Exactly at the edges: accepted.
	for name, raw := range map[string][]byte{
		"skew exactly at the limit": signRecord(t, key(1), topic, "h:1", "op", "AS1", now+HolderMaxSkew, now+HolderMaxSkew+60),
		"lifetime exactly 30 min":   signRecord(t, key(1), topic, "h:65535", "op", "AS1", now-10, now-10+HolderMaxLifetime),
		"ipv6 endpoint":             signRecord(t, key(1), topic, "[2001:db8::1]:8099", "op", "AS1", now-10, now+60),
	} {
		if _, err := VerifyHolderRecord(raw, topic, now); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestSelectHoldersPrefersIndependentHolders(t *testing.T) {
	recs := []HolderRecord{
		{Endpoint: "a:1", OperatorID: "opA", ASN: "AS1", Issuer: "k1", CreatedAt: 10},
		{Endpoint: "a:2", OperatorID: "opA", ASN: "AS1", Issuer: "k1", CreatedAt: 20}, // same holder, newer
		{Endpoint: "b:1", OperatorID: "opA", ASN: "AS2", Issuer: "k2", CreatedAt: 19}, // same operator
		{Endpoint: "c:1", OperatorID: "opC", ASN: "AS1", Issuer: "k3", CreatedAt: 18}, // same ASN
		{Endpoint: "d:1", OperatorID: "opD", ASN: "AS4", Issuer: "k4", CreatedAt: 5},  // independent
		{Endpoint: "d:1", OperatorID: "opE", ASN: "AS5", Issuer: "k5", CreatedAt: 4},  // reuses an endpoint
	}
	got := SelectHolders(recs, 0)
	var eps []string
	for _, r := range got {
		eps = append(eps, r.Endpoint)
	}
	want := []string{"a:2", "d:1", "b:1", "c:1"}
	if fmt.Sprint(eps) != fmt.Sprint(want) {
		t.Fatalf("order %v, want %v", eps, want)
	}
	if n := len(SelectHolders(recs, 2)); n != 2 {
		t.Fatalf("max 2 returned %d", n)
	}
}

func TestParseHolderRecordsKeepsTheGoodAndNamesTheBad(t *testing.T) {
	topic := hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	const now = 1_800_000_000
	good := signRecord(t, key(1), topic, "h:1", "op", "AS1", now-10, now+60)
	bad := signRecord(t, key(2), topic, "h:2", "op", "AS1", now-700, now-1)
	raw := []byte("[" + string(good) + "," + string(bad) + "]")
	ok, refused, err := ParseHolderRecords(raw, topic, now)
	if err != nil || len(ok) != 1 || len(refused) != 1 || ok[0].Endpoint != "h:1" {
		t.Fatalf("ok %v refused %v err %v", ok, refused, err)
	}
	if _, _, err := ParseHolderRecords([]byte(`{"not":"an array"}`), topic, now); err == nil {
		t.Fatal("an object was accepted as a record list")
	}
}

func TestTopicDependsOnTheWholeTicket(t *testing.T) {
	var a Ticket
	b := a
	b.Key[0] = 1
	c := a
	c.SwarmID[31] = 1
	if Topic(a) == Topic(b) || Topic(a) == Topic(c) || len(Topic(a)) != 64 {
		t.Fatal("topic does not depend on both halves of the ticket")
	}
}

func FuzzVerifyHolderRecord(f *testing.F) {
	raw, _ := os.ReadFile(filepath.Join("..", "..", "docs", "swarm-holder-vectors.json"))
	var doc struct {
		Topic string `json:"topic"`
		Now   int64  `json:"now"`
		Cases []struct {
			Record json.RawMessage `json:"record"`
		} `json:"cases"`
	}
	json.Unmarshal(raw, &doc)
	for _, c := range doc.Cases {
		f.Add([]byte(c.Record))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		rec, err := VerifyHolderRecord(b, doc.Topic, doc.Now)
		if err == nil && (rec.Endpoint == "" || rec.Issuer == "") {
			t.Fatal("accepted a record with empty fields")
		}
	})
}

// Records signed here must pass mycelium's own verify_record. Runs only where a
// mycelium checkout is named (SPORE_MYCELIUM_DIR, its relay-substrate-fabric
// directory) and python3 can import it; skipped otherwise.
func TestGoSignedRecordsVerifyInMycelium(t *testing.T) {
	dir := os.Getenv("SPORE_MYCELIUM_DIR")
	if dir == "" {
		t.Skip("SPORE_MYCELIUM_DIR not set")
	}
	topic := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	now := time.Now().Unix()
	var recs []json.RawMessage
	for i, ep := range []string{"198.51.100.7:8099", "[2001:db8::7]:443", "relay.example.org:65535"} {
		b, err := SignHolderRecord(key(byte(10+i)), topic, ep, fmt.Sprintf("op-%d", i), fmt.Sprintf("AS%d", 64500+i), now-30, now+900)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, b)
	}
	in, _ := json.Marshal(recs)
	path := filepath.Join(t.TempDir(), "recs.json")
	os.WriteFile(path, in, 0o600)
	script := `
import json, sys
from relay_substrate.codec import decode_envelope
from relay_substrate import spore_swarm as ss
recs = json.load(open(sys.argv[1]))
for r in recs:
    env = decode_envelope(json.dumps(r).encode())
    assert env.object_id == r["object_id"], "object_id differs"
    ss.verify_record(env, topic=sys.argv[2])
print(len(recs))
`
	cmd := exec.Command("python3", "-c", script, path, topic)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "3" {
		t.Fatalf("mycelium refused Go-signed records: %v\n%s", err, out)
	}
}

// The newest record of an issuer wins whatever order the records arrive in.
func TestTheNewestRecordPerIssuerWinsInAnyOrder(t *testing.T) {
	older := HolderRecord{Endpoint: "old:1", OperatorID: "op", ASN: "AS1", Issuer: "k", CreatedAt: 10}
	newer := HolderRecord{Endpoint: "new:1", OperatorID: "op", ASN: "AS1", Issuer: "k", CreatedAt: 20}
	for _, recs := range [][]HolderRecord{{older, newer}, {newer, older}} {
		got := SelectHolders(recs, 0)
		if len(got) != 1 || got[0].Endpoint != "new:1" {
			t.Fatalf("from %v got %v, want only new:1", recs, got)
		}
	}
}
