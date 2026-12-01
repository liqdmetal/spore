package mailbox

// Durable refusal counts. recordRefusal() counts WHY a payload was dropped, but
// the counter lives in the serving process's MEMORY, and the surface an operator
// actually checks -- `spore mailbox list` -- opens its OWN Mailbox, in a
// different process. So the cause was recorded and then thrown away twice: gone
// on exit, and unreadable by the command that prints an empty inbox.
//
// MEASURED at b619ae5 (probe, then a real mailbox dir): a mailbox whose armed
// codec refused an UNPINNED signer reported RefusalCounts() -> {sender_not_pinned:1}
// in the process that scanned the payload, while `mailbox list -dir <same dir>`
// printed "no messages" and nothing about the refusal. After any restart the
// in-memory map is {} again, which reads identically to "nothing was refused".
//
// Only the counts are stored -- no key, no message material, no sender identity.
// The cause strings are already public vocabulary from internal/whisper.
//
// The file is small and bounded: there are seven causes, and each is stored as
// its own string key.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/liqdmetal/spore/internal/whisper"
)

// refusalsFile is the durable refusal-count record inside the mailbox dir.
const refusalsFile = "refusals.json"

// loadRefusals reads the durable counts into m.refusals and returns a non-nil
// error ONLY when a record exists but is unusable. A missing file means no
// refusal has ever been recorded, which is not an error.
func (m *Mailbox) loadRefusals() error {
	data, err := os.ReadFile(filepath.Join(m.dir, refusalsFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var raw map[string]int
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("decode %s: %w", refusalsFile, err)
	}
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	m.refusals = make(map[whisper.RefusalCause]int, len(raw))
	for k, v := range raw {
		if v > 0 {
			m.refusals[whisper.RefusalCause(k)] = v
		}
	}
	return nil
}

// writeRefusals atomically replaces the durable record. A temp file is written
// and synced in the mailbox dir, then renamed over the destination, so a crash
// mid-write cannot leave a truncated record that later reads as corrupt.
func (m *Mailbox) writeRefusals(counts map[whisper.RefusalCause]int) error {
	raw := make(map[string]int, len(counts))
	for k, v := range counts {
		raw[string(k)] = v
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.dir, refusalsFile+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(m.dir, refusalsFile)); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// RefusalRecordError reports why the durable refusal record could not be read,
// or nil when it was absent or readable. A caller must not read an empty
// RefusalCounts() as "nothing was refused" while this is non-nil.
func (m *Mailbox) RefusalRecordError() error {
	m.refusalMu.Lock()
	defer m.refusalMu.Unlock()
	return m.refusalErr
}
