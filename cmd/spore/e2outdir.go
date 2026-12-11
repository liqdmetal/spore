package main

import (
	"crypto/sha256"
	"encoding/hex"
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
