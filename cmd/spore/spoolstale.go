package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// STALE SPOOL DRAFTS -- plaintext at rest with no upper bound on its lifetime.
//
// `spore msg compose` captures the plaintext of a message into the spool
// directory at compose time (spoolcmd.go: "Capture plaintext into the spool dir
// at compose time so stdin-composed messages survive until flush"). The draft is
// removed in exactly one place: the SUCCESS branch of `msg flush`, which deletes
// the entry and its .plain together. Every other outcome keeps both files:
//
//   - the send fails and the loop prints "will retry next flush" -- correct,
//     retry needs the plaintext, and it keeps it;
//   - compose succeeds and the operator never runs `msg flush` at all.
//
// There is no age check anywhere. MEASURED on this tree: `grep -n
// 'TTLSeconds' cmd/spore/*.go` outside tests returns three hits, and none of
// them compares it to a clock -- compose writes it, spoolEntry carries it, and
// flushLine forwards it to sendE2Core as FRAME retention. So the number that
// looks like a lifetime is never used as one, and a draft composed once and
// never flushed sits on disk in plaintext forever, under a name the operator
// has no list command to see.
//
// This is the same class as the two plaintext-at-rest fixes that landed
// immediately before it (cf29c40 bounded the money ledger, 95cded4 gave the
// -out-dir bodies a retention window). The spool was the one plaintext writer
// neither of them touched.
//
// WHAT THIS DOES NOT DO. It never deletes anything unless the caller asks. The
// standing rule in this tree is that destroying records must never be the
// default (-prune defaults false on the ledger), so expiry is opt-in via
// `msg flush -expire` and the default run only REPORTS the population. A
// silent reaper on the one store that holds pre-encryption plaintext would be
// worse than the defect: it would turn "I lost a draft" into an unexplained
// absence, which is the shape this tree keeps closing.

// staleDraft is one undelivered draft whose own recorded lifetime has passed.
type staleDraft struct {
	Path    string        // the send-*.json entry
	MsgFile string        // the .plain it points at
	Age     time.Duration // now - the timestamp in the entry's own filename
	TTL     time.Duration // the entry's recorded ttl_seconds
	Bytes   int64         // size of the .plain, 0 when it is already gone
}

// draftComposedAt reads the compose time out of a spool entry's filename.
//
// compose names entries "send-<UnixNano>.json", so the age is recoverable with
// no schema change and no new field to keep in sync. A name that does not carry
// a timestamp returns ok=false rather than an invented time: an unknown age is
// not an old age, and a draft we cannot date must never be expired.
func draftComposedAt(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, "send-") || !strings.HasSuffix(name, ".json") {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(name, "send-"), ".json"), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(0, n), true
}

// scanStaleDrafts walks a spool directory and classifies its entries.
//
// Returns every draft it could parse (drafts), the subset whose recorded
// lifetime has elapsed (stale), and how many entries it could NOT parse
// (unreadable). Those three numbers are separate on purpose: a caller that gets
// stale==0 can only conclude "nothing is old" if drafts>0, and a tree of
// unparseable entries must not read as an empty spool.
func scanStaleDrafts(dir string, now time.Time) (drafts int, stale []staleDraft, unreadable int, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, 0, err
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, "send-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			unreadable++
			continue
		}
		var e spoolEntry
		if jerr := json.Unmarshal(raw, &e); jerr != nil {
			unreadable++
			continue
		}
		drafts++
		composedAt, ok := draftComposedAt(name)
		if !ok {
			continue // undated: never expire
		}
		// ttl_seconds <= 0 means the draft records no lifetime, so there is
		// nothing to have elapsed. Treating a zero as "expired immediately"
		// would delete every draft written by an older compose.
		if e.TTLSeconds <= 0 {
			continue
		}
		ttl := time.Duration(e.TTLSeconds) * time.Second
		age := now.Sub(composedAt)
		if age <= ttl {
			continue
		}
		msgPath := ""
		if e.MsgFile != "" && spoolPathSafe(dir, e.MsgFile) {
			msgPath = e.MsgFile
			if !filepath.IsAbs(msgPath) {
				msgPath = filepath.Join(dir, msgPath)
			}
		}
		var bytes int64
		if msgPath != "" {
			if st, serr := os.Stat(msgPath); serr == nil {
				bytes = st.Size()
			}
		}
		stale = append(stale, staleDraft{Path: path, MsgFile: msgPath, Age: age, TTL: ttl, Bytes: bytes})
	}
	return drafts, stale, unreadable, nil
}

// renderSpoolReport is the line `msg flush` prints about drafts at rest. It is
// a function so the command and its pin render the SAME string: a test that
// re-implements the format would agree with itself and prove nothing.
//
// It states both numbers on every run, including a zero one. A line that only
// prints when it has something to complain about cannot be told from a scan
// that never ran.
func renderSpoolReport(drafts, stale int, bytes int64, expire bool, removed int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "spool: %d draft(s) on disk, %d past their recorded lifetime", drafts, stale)
	if stale > 0 {
		fmt.Fprintf(&b, " (%d bytes of plaintext)", bytes)
		if expire {
			fmt.Fprintf(&b, "; removed %d", removed)
		} else {
			b.WriteString("; kept -- pass -expire to remove")
		}
	}
	return b.String()
}

// expireStaleDrafts is the one place that removes an expired draft, so the
// destructive path is a function a test can call rather than a branch inside a
// command. remove=false measures the population and touches nothing.
func expireStaleDrafts(dir string, now time.Time, remove bool) (drafts int, stale int, removed int, bytes int64, err error) {
	drafts, found, _, err := scanStaleDrafts(dir, now)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	for _, d := range found {
		bytes += d.Bytes
	}
	if !remove {
		return drafts, len(found), 0, bytes, nil
	}
	for _, d := range found {
		if rmErr := os.Remove(d.Path); rmErr != nil {
			continue
		}
		// Only the entry's removal authorises removing its plaintext: the
		// .plain is gone from disk the moment the draft that names it goes,
		// and a message whose entry survived must keep its body for retry.
		if d.MsgFile != "" {
			_ = os.Remove(d.MsgFile)
		}
		removed++
	}
	return drafts, len(found), removed, bytes, nil
}
