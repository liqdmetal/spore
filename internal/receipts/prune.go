package receipts

// Retention for the local money ledger.
//
// ROADMAP-PRODUCTION.md P0-5: "If you ship a feature that persists anything
// message-related, it either has a retention policy the user controls or it is
// not a compostable messenger."
//
// MEASURED 2026-12-10 at blob b3a7263e: the receipts ledger is a JSONL file that
// records session, peer, txid, invoice id, amounts and a free-text note, is
// APPEND-ONLY, and has exactly two exported functions -- Append and List. No
// cap, no TTL, no trim, no purge: 1 grep hit for the whole retention vocabulary
// and it is strings.TrimSpace. Meanwhile `-receipts` DEFAULTS to "receipts.json"
// on every surface that writes it (msg recv-e2, money invoice/pay, dex, escrow),
// so every user of the money path grows an unbounded file of message metadata
// that nothing ever bounds. The sibling store already answers this: internal/
// maildb has Purge plus a `spore mail purge -older-than` surface. The money
// ledger had the write path and not the bound.
//
// WHY PRUNE REPORTS THREE NUMBERS, NOT ONE. List deliberately swallows an
// unparseable line (`continue // never let one bad line break the ledger`). That
// is right for reading and wrong for pruning, because a malformed line belongs to
// NEITHER population a naive prune counts: it is not kept (it is not a record you
// can hand back) and it is not "removed" (nothing about it was aged out). A
// single "removed N" over a ledger holding garbage reports work it did not do and
// hides bytes it did not account for -- the standing defect, where a count that
// cannot fail reads exactly like a clean run.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PruneResult states every population the prune actually met, so "0 removed"
// cannot be confused with "nothing was there" or "nothing could be read".
type PruneResult struct {
	// Existed is false when there was no ledger at the path at all. That is not
	// evidence the ledger holds nothing worth removing: Open/Append create the
	// file lazily, so a wrong -receipts path reads exactly like a tidy one.
	Existed bool
	// Removed counts records strictly older than the cutoff that were dropped.
	Removed int
	// Kept counts records at or after the cutoff that survive.
	Kept int
	// Unparseable counts lines that are neither: not a record, not aged out.
	Unparseable int
	// Rewritten reports whether the file was replaced. False when nothing was
	// dropped, so a no-op prune leaves the ledger byte-identical rather than
	// churning its mtime.
	Rewritten bool
}

// Prune drops every record older than `before` from the ledger at path, and is
// the user-controlled retention policy P0-5 requires. A record with At == cutoff
// is KEPT (strictly-older-only), which is the same rule maildb.Purge uses, so the
// two surfaces cannot disagree about a boundary record.
//
// The rewrite is atomic: the surviving lines go to a temp file in the same
// directory, are fsynced, and are then renamed over the ledger. A crash mid-prune
// therefore leaves the original ledger intact rather than truncated -- an
// append-only file that a failed maintenance pass emptied would destroy the one
// thing it exists to keep.
//
// Unparseable lines are discarded by the rewrite, and counted. Keeping them would
// mean a ledger that can never be pruned to a clean state; dropping them silently
// would be the counting defect above.
func Prune(path string, before time.Time) (PruneResult, error) {
	var res PruneResult

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil // Existed stays false: no ledger, nothing measured
		}
		return res, err
	}
	res.Existed = true

	cutoff := before.Unix()
	var keep []string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			// Neither kept nor aged out. Counted so it cannot vanish.
			res.Unparseable++
			continue
		}
		if r.At < cutoff {
			res.Removed++
			continue
		}
		res.Kept++
		keep = append(keep, line)
	}
	if err := sc.Err(); err != nil {
		// A read that failed part-way through must not be followed by a rewrite:
		// the surviving set would be a prefix of the ledger, and renaming it over
		// the original would silently delete every record past the read error.
		return res, fmt.Errorf("receipts: read %s: %w", path, err)
	}

	if res.Removed == 0 && res.Unparseable == 0 {
		// Nothing to do. Leave the bytes exactly as they were.
		return res, nil
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".receipts-prune-*")
	if err != nil {
		return res, err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	for _, line := range keep {
		if _, err := fmt.Fprintf(tmp, "%s\n", line); err != nil {
			cleanup()
			return res, err
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return res, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return res, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = os.Remove(tmpName)
		return res, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return res, err
	}
	res.Rewritten = true
	return res, nil
}
