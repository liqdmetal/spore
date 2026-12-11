package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// bodyFileName names the file `msg recv-e2 -out-dir` writes a decrypted body
// to.
//
// WHY THIS IS A FUNCTION AND NOT AN EXPRESSION. The call site used to read
//
//	filepath.Join(g.outDir, shortTx(inc.TxID)+".msg")
//
// and `shortTx` is a SCREEN helper: it returns the first 16 characters plus a
// literal ellipsis. Two defects fell out of using it as a filename:
//
// (1) A DISPLAY TRUNCATION IS NOT AN IDENTITY. Every txid longer than 16
// characters sharing its first 16 produced the same filename, so the second
// body silently replaced the first while the operator was told both were saved.
// MEASURED 2026-12-11 on the shipped pipeline:
//
//	0x0123456789abcdefAAAA  ->  0x0123456789abcdef….msg
//	0x0123456789abcdefBBBB  ->  0x0123456789abcdef….msg   SAME FILE
//
// The fabric path made it worse: `ingestPointer` mints its own txid as
// "fabric-" + cidHex[:16], and shortTx then kept only NINE hex characters of
// the CID -- 36 bits, a 50% collision at roughly 2^18 deliveries.
//
// (2) A TXID IS REMOTE-INFLUENCED AND WAS USED AS A PATH. shortTx returns its
// input verbatim when it is 16 characters or shorter, so a chain-supplied txid
// containing "../" reached filepath.Join intact and the decrypted body landed
// OUTSIDE the directory the operator chose for plaintext. -out-dir is the one
// surface whose entire purpose is to be where plaintext goes, so a name that
// can leave it is a containment failure.
//
// THE RULE. The name keeps the WHOLE txid -- safe characters verbatim, anything
// else percent-encoded -- so two distinct txids can never collide on one name,
// and no name can carry a separator or a drive colon. An empty txid has no name
// at all rather than ".msg", because a body under a hidden name that identifies
// nothing is the absent-as-zero shape this tree keeps closing.
//
// A txid long enough to exceed a filesystem's name limit is hashed instead of
// truncated: truncation is exactly the defect being removed, so the long case
// states the digest of the full value and says so, rather than keeping a prefix
// that cannot distinguish two messages.
const (
	// maxBodyNameBytes leaves room for the ".msg" suffix inside the 255-byte
	// limit that common filesystems impose on one name component.
	maxBodyNameBytes = 200
	bodyNameSuffix   = ".msg"
)

// bodyFileName returns the filename (including suffix) a received body with
// this txid is saved under, or "" when the txid cannot name a file at all.
func bodyFileName(txid string) string {
	if txid == "" {
		return ""
	}
	safe := make([]byte, 0, len(txid))
	for i := 0; i < len(txid); i++ {
		c := txid[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
			safe = append(safe, c)
		default:
			// Percent-encode with an explicit escape so the encoding is
			// reversible and cannot itself introduce a separator.
			const hexdigits = "0123456789ABCDEF"
			safe = append(safe, '%', hexdigits[c>>4], hexdigits[c&0xf])
		}
	}
	// "." and ".." name directories, not files, so neither can be a body name.
	if string(safe) == "." || string(safe) == ".." {
		return ""
	}
	if len(safe)+len(bodyNameSuffix) > maxBodyNameBytes {
		// Hashing rather than truncating: a prefix is what caused the
		// collision in the first place.
		sum := sha256.Sum256([]byte(txid))
		return "sha256-" + hex.EncodeToString(sum[:]) + bodyNameSuffix
	}
	return string(safe) + bodyNameSuffix
}

// outDirTrimResult reports what one retention pass over -out-dir did.
//
// WHY EVERY FIELD EXISTS. The receipts ledger's prune (cf29c40) had to learn
// this the hard way: a bare "pruned 0" is four different situations -- nothing
// old, nothing there, nothing readable, or the pass never ran -- and an operator
// reading it cannot tell which. So a pass that removed nothing still says how
// many bodies it LOOKED at, and one it could not read is not counted as kept.
type outDirTrimResult struct {
	Existed    int // *.msg files found in the directory
	Removed    int // strictly older than the cutoff, and deleted
	Kept       int // at or after the cutoff
	Unreadable int // stat or remove failed; left in place, never counted as kept
}

// trimOutDir runs one retention pass for the receive loop and states what it
// did on stderr. It is a no-op when the operator left -out-dir-ttl at zero, and
// that silence is correct: an unset window means "keep", so there is no ageing
// event to announce.
//
// A pass that REMOVED nothing still speaks when it had something to look at,
// because "checked 12, removed 0" and "there is nothing here" are different
// facts and the operator holding a directory of plaintext deserves to know
// which one applies. A failure to even read the directory is reported as a
// failure, never as an empty pass.
func trimOutDir(dir string, ttl time.Duration) {
	if ttl <= 0 || dir == "" {
		return
	}
	res, err := trimOutDirBodies(dir, time.Now().Add(-ttl))
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2 out-dir retention: could not read %s: %v\n", dir, err)
		return
	}
	if res.Removed == 0 && res.Existed == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "e2 out-dir retention: %d saved, %d removed past %s, %d kept, %d unreadable\n",
		res.Existed, res.Removed, ttl, res.Kept, res.Unreadable)
}

// trimOutDirBodies deletes saved decrypted bodies under dir that are strictly
// older than `before`, matching maildb.Purge and receipts.Prune on the
// strict-inequality rule so "exactly at the cutoff" is kept, not deleted.
//
// THE GAP THIS CLOSES. -out-dir is the one surface whose whole purpose is to be
// where decrypted plaintext goes, and until now it had no retention at all: a
// body written there stayed for ever, while the on-chain copy was burned by
// auto-burn and messages.log was AEAD-sealed and trimmed on the reap cadence.
// Bar 4 of ROADMAP-PRODUCTION.md asks the data-at-rest story to match the
// data-on-chain story, and plaintext that outlives the chain copy by
// indefinitely is the mismatch.
//
// WHAT THIS DELIBERATELY DOES NOT DO. It does not delete anything unless the
// operator sets -out-dir-ttl, because this mode is the one they chose in order
// to KEEP copies; silently expiring a user's saved attachments would be a worse
// defect than the one being fixed. The default is therefore stated loudly rather
// than changed.
//
// Only *.msg files are considered. The directory may hold whatever else the
// operator put there, and a retention pass on plaintext bodies has no business
// removing it.
func trimOutDirBodies(dir string, before time.Time) (outDirTrimResult, error) {
	var r outDirTrimResult
	entries, err := os.ReadDir(dir)
	if err != nil {
		return r, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), bodyNameSuffix) {
			continue
		}
		r.Existed++
		info, statErr := e.Info()
		if statErr != nil {
			r.Unreadable++
			continue
		}
		if !info.ModTime().Before(before) {
			r.Kept++
			continue
		}
		if rmErr := os.Remove(filepath.Join(dir, e.Name())); rmErr != nil {
			r.Unreadable++
			continue
		}
		r.Removed++
	}
	return r, nil
}
