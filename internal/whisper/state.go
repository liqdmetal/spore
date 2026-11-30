package whisper

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// RecvState persists the receive cursor and the set of delivered entry
// identities. Without it, whisper recv re-delivers the wallet's ENTIRE
// transfer history on every restart: minHeight starts at 0 and the dedup map
// is in-memory only.
//
// Cursor keeps the poll efficient (scan resumes near the last delivered
// height), while Seen makes delivery exactly-once across restarts: R153
// get_transfers min_height is inclusive, so the boundary height re-matches
// on the next poll and only the delivered-identity set prevents a duplicate.
type RecvState struct {
	// Cursor is the block height committed after the last fully delivered
	// batch.
	Cursor uint64 `json:"cursor"`
	// Seen holds the EntryIdentity digests of every delivered message.
	Seen []string `json:"seen,omitempty"`
	// SeenAt records the block height each Seen digest was delivered at, so
	// the set can be PRUNED rather than only appended to.
	//
	// WHY THIS FIELD HAS TO EXIST. Cursor is committed at or above every
	// delivered height, and R153 get_transfers filters on MinHeight, so once
	// the cursor has passed a height that height can never be re-polled --
	// its digest can never be needed for dedup again. Without a height beside
	// the digest that reasoning is unavailable: an entry's age is unknown, so
	// no entry can be proven dead and the set can only grow. MEASURED
	// 2026-12-08 on the marshalled struct: 1,000,000 delivered messages make
	// a 65,429.7 KB state file, and SaveRecvState rewrites the WHOLE file after
	// every batch, so the steady-state cost of receiving is quadratic in
	// lifetime message count. That is the "messages rot" claim (P0-5) being
	// false about a file this program writes for convenience, and the same
	// class the release already fixed for other on-disk artifacts.
	//
	// ABSENT means UNKNOWN, never zero: an entry with no recorded height is
	// kept, because "I did not record when this arrived" is not evidence that
	// it is old. A state file written before this field existed therefore
	// keeps every digest it already had (safe, unchanged behaviour) and gains
	// pruning only for messages delivered from now on.
	SeenAt map[string]uint64 `json:"seen_at,omitempty"`
}

// LoadRecvState reads a previously saved state file. A missing file is not an
// error: it returns an empty state so the first run starts from the beginning.
// A corrupt file IS an error: silently ignoring it would re-deliver history
// (data missing) or skip it (data taken on faith), so the operator must
// delete the file explicitly to start fresh.
func LoadRecvState(path string) (*RecvState, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &RecvState{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("whisper: read recv state: %w", err)
	}
	var st RecvState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("whisper: corrupt recv state %s (delete it to start fresh): %w", path, err)
	}
	for i, hexID := range st.Seen {
		if len(hexID) != recvSeenHexLen {
			return nil, fmt.Errorf("whisper: corrupt recv state %s (delete it to start fresh): seen entry %d is %d chars, want %d", path, i, len(hexID), recvSeenHexLen)
		}
		if _, err := hex.DecodeString(hexID); err != nil {
			return nil, fmt.Errorf("whisper: corrupt recv state %s (delete it to start fresh): seen entry %d is not hex", path, i)
		}
	}
	return &st, nil
}

// SaveRecvState writes the state atomically (temp file + rename) so a crash
// mid-write can never leave a truncated JSON file that fails the next load.
func SaveRecvState(path string, st *RecvState) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EntryIdentity digests are raw binary, but the state file must survive JSON:
// encoding/json replaces invalid UTF-8 bytes with U+FFFD, which silently
// corrupts a raw-digest Seen list and breaks the next run's dedup. So the file
// stores hex and the maps work on raw bytes.
const recvSeenHexLen = 64 // sha256 digest as hex

// recvSeenPruneThreshold is the size above which the delivered-identity set is
// pruned back to entries the cursor has not passed.
//
// It exists so the fix is not a behaviour change for ordinary inboxes: a state
// file with fewer entries than this is written exactly as it was before heights
// were recorded. 4096 digests is ~270 KB marshalled, which is large enough that
// no realistic hand-used mailbox reaches it and small enough that a long-lived
// one never carries a 65 MB file.
//
// It is a VAR, not a const, so a test can lower it instead of building 4097
// wallet entries: dero.Client caps a single RPC response body at 64 KiB, so a
// fixture large enough to cross the real threshold cannot be delivered through
// the wallet path at all. A test that lowered nothing would have to assert on a
// set the loop never pruned, which is the vacuous guard this file exists to
// avoid.
var recvSeenPruneThreshold = 4096

func (st *RecvState) seenSet() map[string]bool {
	m := make(map[string]bool, len(st.Seen))
	for _, hexID := range st.Seen {
		raw, err := hex.DecodeString(hexID)
		if err != nil {
			continue // LoadRecvState already rejected bad entries; be defensive anyway
		}
		m[string(raw)] = true
	}
	return m
}

// addSeen records one delivered identity AT the height it was delivered, so a
// later prune can prove it can never be needed again.
func (st *RecvState) addSeen(rawID string, height uint64) {
	hexID := hex.EncodeToString([]byte(rawID))
	st.Seen = append(st.Seen, hexID)
	if st.SeenAt == nil {
		st.SeenAt = make(map[string]uint64, 16)
	}
	st.SeenAt[hexID] = height
}

// pruneBelow drops every digest delivered STRICTLY BELOW the given height, and
// returns how many entries it removed.
//
// STRICTLY BELOW is not a detail. Cursor is committed to the batch's maximum
// height and the next poll asks for MinHeight=cursor INCLUSIVE, so a message at
// exactly the cursor height re-matches on the next poll and its digest is the
// only thing preventing a duplicate delivery. Pruning AT the cursor would
// re-deliver the boundary message on every restart -- the precise replay this
// state file exists to prevent.
//
// An entry whose height is unknown is NEVER pruned: absent is not old.
func (st *RecvState) pruneBelow(minHeight uint64) int {
	if len(st.Seen) == 0 || len(st.SeenAt) == 0 {
		return 0
	}
	kept := make([]string, 0, len(st.Seen))
	removed := 0
	for _, hexID := range st.Seen {
		h, known := st.SeenAt[hexID]
		if known && h < minHeight {
			delete(st.SeenAt, hexID)
			removed++
			continue
		}
		kept = append(kept, hexID)
	}
	st.Seen = kept
	return removed
}
