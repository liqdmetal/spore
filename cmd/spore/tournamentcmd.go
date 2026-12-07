package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/bounds"
	"github.com/liqdmetal/spore/internal/dero"
)

const tournamentSchema = "sap.tournament.refund-ready.v1"

var tournamentFields = []string{"schema", "network", "genesis", "scid", "round", "registration", "amount_atomic", "open_height", "refund_height", "wallet", "event_id"}
var tournamentHash = regexp.MustCompile("^[0-9a-f]{64}$")

// All card fields are strings. Preserve exact keys and reject duplicate keys,
// including case variants, before comparing any untrusted message.
func tournamentObject(raw []byte, fields []string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("expected one JSON object")
	}
	out := make(map[string]json.RawMessage, len(fields))
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !slices.Contains(fields, key) || out[key] != nil {
			return nil, errors.New("unexpected or duplicate field")
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || len(out) != len(fields) {
		return nil, errors.New("incomplete object")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON")
	}
	return out, nil
}

func tournamentStrings(obj map[string]json.RawMessage) (map[string]string, error) {
	values := make(map[string]string, len(obj))
	for k, raw := range obj {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || s == "" {
			return nil, fmt.Errorf("%s must be a nonempty string", k)
		}
		values[k] = s
	}
	return values, nil
}

func tournamentOrigin(values map[string]string, policy map[string]string) error {
	for _, key := range []string{"network", "genesis", "scid", "wallet"} {
		if values[key] != policy[key] {
			return fmt.Errorf("%s differs from the local watch policy", key)
		}
	}
	return nil
}

func tournamentPolicy(file string) (map[string]string, error) {
	raw, err := bounds.ReadBound(file, 4096)
	if err != nil {
		return nil, err
	}
	obj, err := tournamentObject(raw, []string{"source", "network", "genesis", "scid", "wallet"})
	if err != nil {
		return nil, err
	}
	p, err := tournamentStrings(obj)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(p["source"])
	if err != nil || u.Scheme != "http" || u.User != nil || !net.ParseIP(u.Hostname()).IsLoopback() ||
		u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, "/api/table/") || !strings.HasSuffix(u.Path, "/tournament-inbox") ||
		len(strings.Split(strings.Trim(u.Path, "/"), "/")) != 4 {
		return nil, errors.New("source must be a literal loopback HTTP SapTable tournament-inbox endpoint")
	}
	if (p["network"] != "mainnet" && p["network"] != "testnet") || !tournamentHash.MatchString(p["genesis"]) || !tournamentHash.MatchString(p["scid"]) {
		return nil, errors.New("invalid watch network, genesis or SCID")
	}
	if err := dero.ValidatePrimaryAddress(p["wallet"], p["network"] == "testnet"); err != nil {
		return nil, err
	}
	return p, nil
}

func tournamentCard(raw []byte, policy map[string]string) (map[string]string, error) {
	obj, err := tournamentObject(raw, tournamentFields)
	if err != nil {
		return nil, err
	}
	card, err := tournamentStrings(obj)
	if err != nil {
		return nil, err
	}
	if err := tournamentOrigin(card, policy); err != nil {
		return nil, err
	}
	if card["schema"] != tournamentSchema {
		return nil, errors.New("unknown tournament card schema")
	}
	numbers := make(map[string]uint64)
	for _, k := range []string{"round", "registration", "amount_atomic", "open_height", "refund_height"} {
		n, err := strconv.ParseUint(card[k], 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != card[k] {
			return nil, fmt.Errorf("%s must be a canonical unsigned decimal", k)
		}
		numbers[k] = n
	}
	if numbers["amount_atomic"] == 0 || numbers["round"] == 0 || numbers["open_height"] > math.MaxUint64-201 || numbers["refund_height"] != numbers["open_height"]+201 {
		return nil, errors.New("invalid amount, round or refund height")
	}
	var parts []string
	for _, field := range tournamentFields[:len(tournamentFields)-1] {
		parts = append(parts, card[field])
	}
	hash := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	if card["event_id"] != hex.EncodeToString(hash[:]) {
		return nil, errors.New("card event ID mismatch")
	}
	return card, nil
}

func tournamentReady(ctx context.Context, client *http.Client, p map[string]string) ([]map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", p["source"], nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SapTable returned HTTP %d", resp.StatusCode)
	}
	const max = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(raw) > max {
		return nil, errors.New("cannot read bounded SapTable snapshot")
	}
	obj, err := tournamentObject(raw, []string{"cards", "network", "genesis", "scid", "wallet"})
	if err != nil {
		return nil, err
	}
	cardData := obj["cards"]
	delete(obj, "cards")
	origin, err := tournamentStrings(obj)
	if err != nil {
		return nil, err
	}
	if err := tournamentOrigin(origin, p); err != nil {
		return nil, err
	}
	var msgs []json.RawMessage
	if json.Unmarshal(cardData, &msgs) != nil || msgs == nil {
		return nil, errors.New("cards must be an array")
	}
	var cards []map[string]string
	seen := make(map[string]bool)
	for _, data := range msgs {
		card, err := tournamentCard(data, p)
		if err != nil {
			return nil, err
		}
		if seen[card["event_id"]] {
			return nil, errors.New("duplicate source card")
		}
		seen[card["event_id"]] = true
		cards = append(cards, card)
	}
	return cards, nil
}

// Publish a complete immutable record once, including across concurrent processes.
// The private temporary and target files share a filesystem.
func keepTournamentCard(dir string, card map[string]string) (bool, error) {
	if err := ensurePrivateParent(dir); err != nil {
		return false, err
	}
	raw, err := json.Marshal(card)
	if err != nil {
		return false, err
	}
	raw = append(raw, '\n')
	target := filepath.Join(dir, card["event_id"]+".json")
	checkExisting := func() error {
		old, err := bounds.ReadBound(target, 4096)
		if err == nil && !bytes.Equal(old, raw) {
			return errors.New("existing private card conflicts with verified content")
		}
		return err
	}
	if err := checkExisting(); !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	if err := os.Link(tmp.Name(), target); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return false, err
		}
		return false, checkExisting()
	}
	return true, nil
}

const tournamentHelp = "spore tournament watch -policy FILE -dir PRIVATE_DIR [-interval 30s]\nspore tournament inbox -policy FILE -dir PRIVATE_DIR -file RECEIVED.msg\n"

func tournamentCmd(ctx context.Context, args []string, out, log io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(out, tournamentHelp)
		return nil
	}
	mode := args[0]
	if mode != "watch" && mode != "inbox" {
		return errors.New(tournamentHelp)
	}
	fs := flag.NewFlagSet("tournament "+mode, flag.ContinueOnError)
	fs.SetOutput(log)
	policyFile := fs.String("policy", "", "recipient-controlled local endpoint and origin pins")
	dir := fs.String("dir", "", "private directory for exported reminders or historical inbox reviews")
	file := fs.String("file", "", "decrypted E2 card to review")
	interval := fs.Duration("interval", 0, "watch polling interval; zero checks once")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *policyFile == "" || *dir == "" || (*file != "") != (mode == "inbox") ||
		(*interval != 0 && (mode != "watch" || *interval < time.Second)) {
		return errors.New(tournamentHelp)
	}
	p, err := tournamentPolicy(*policyFile)
	if err != nil {
		return err
	}
	var incoming map[string]string
	if mode == "inbox" {
		raw, err := bounds.ReadBound(*file, 4096)
		if err != nil {
			return err
		}
		incoming, err = tournamentCard(raw, p)
		if err != nil {
			return err
		}
	}
	client := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for {
		cards, err := tournamentReady(ctx, client, p)
		if err == nil {
			if incoming != nil {
				idx := slices.IndexFunc(cards, func(c map[string]string) bool { return c["event_id"] == incoming["event_id"] })
				if idx < 0 {
					return errors.New("refund is not ready on the current local snapshot")
				}
				cards = cards[idx : idx+1]
			}
			for _, card := range cards {
				added, err := keepTournamentCard(filepath.Join(*dir, mode), card)
				if err != nil {
					return err
				}
				if added || mode == "inbox" {
					fmt.Fprintf(out, "%s %s new=%t\n", mode, card["event_id"], added)
				}
			}
		} else if *interval == 0 {
			return err
		} else {
			fmt.Fprintln(log, "Tournament source unavailable; will retry:", err)
		}
		if *interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*interval):
		}
	}
}
