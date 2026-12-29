// mailbox — the always-on, cross-chain long-body recipient command.
//
//	spore mailbox run  -dir DIR [-chain CHAIN ...] [-listen :ADDR] [-peer-addr HOST:PORT]
//	spore mailbox list -dir DIR
//	spore mailbox get  -dir DIR <cid-or-txid>
//
// A mailbox holds the recipient's long-term spore X25519 key + a durable
// store in -dir (key generated on first run and printed). It runs a body
// server (so senders whose node isn't publicly reachable can HTTP-PUSH the
// body by CID to /put/<cid>) plus a chain scanner over ANY backend
// (dero/evm/xmr/solana) that, on each pointer-whisper, fetches + verifies +
// decrypts the body and stores the plaintext. list/get read what arrived
// while it ran headless.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/peer"
	"github.com/liqdmetal/spore/internal/safehttp"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
	"github.com/liqdmetal/spore/internal/whisper"
)

// addChainFlags registers the chain backend selection flags (shared by the
// mailbox run subcommand).
func addChainFlags(fs *flag.FlagSet) {
	fs.String("chain", "dero", "chain backend: dero|evm|xmr|solana")
	fs.String("rpc", "", "wallet/daemon JSON-RPC endpoint")
	fs.String("rpc-login", "", "RPC basic auth user:pass")
	fs.String("from", "", "our address (evm / chain)")
	fs.String("address", "", "carrier wallet/address")
	fs.String("network", "", "carrier network/region profile (tron|nile|shasta|testnet, lora region EU868|US915|AU868)")
	fs.String("keyfile", "", "solana signer keypair JSON path")
	fs.String("program", "", "solana mailbox program id (default mainnet)")
	fs.String("mailbox", "", "evm: MyceliumMailbox contract address (log-based delivery)")
	fs.Bool("xmr-unverified", false, "allow the NOT live-verified XMR backend (experimental; results unreliable)")
}

func mailboxcmd(args []string) {
	if len(args) == 0 {
		mailboxUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "run":
		mailboxRun(args[1:])
	case "host":
		mailboxHost(args[1:])
	case "list":
		mailboxList(args[1:])
	case "get":
		mailboxGet(args[1:])
	case "-h", "--help":
		mailboxUsage()
	default:
		fmt.Fprintf(os.Stderr, "mailbox: unknown subcommand %q (want run|host|list|get)\n", args[0])
		os.Exit(2)
	}
}

func mailboxUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  spore mailbox run -dir DIR [-chain dero|evm|xmr|solana] [-listen :ADDR]
             [-rpc URL] [-rpc-login u:p] [-from ADDR] [-keyfile SOL] [-program PID]
             [-peer-addr host:port] [-peer-bin B] [-interval 3s] [-reap 30s]
             [-min-height N]          (serve + scan + decrypt long bodies, always-on)
             [-cert CERT] [-key KEY]  (serve HTTPS when both set)
             [-token SECRET]          (require Authorization: Bearer SECRET on every route)
  spore mailbox host -users DIR [-listen :ADDR] [-tokens FILE]
             [-cert CERT] [-key KEY] [-interval 3s] [-reap 30s] [-privacy]
             [-log-ttl 168h] [-min-height N] [-auto-burn]
                                      (HOSTED multi-user service: every
                                       subdirectory of -users is one mailbox,
                                       all served from ONE listener at
                                       /u/<name>/... behind ONE shared chain
                                       watcher, so chain RPC load does not grow
                                       with user count)
  spore mailbox list -dir DIR      (show decrypted messages)
  spore mailbox get -dir DIR <cid-or-txid>   (print one decrypted message)`)
}

// repeatedPins collects -pin flags. A recipient has more than one contact, so
// the flag repeats; a comma-separated single value is accepted too, which is
// also what makes this flag readable through Lookup("pin").Value.String() by
// any caller that registered a plain string flag under the same name.
type repeatedPins []string

func (p *repeatedPins) String() string { return strings.Join(*p, ",") }

func (p *repeatedPins) Set(v string) error {
	// A RAW 32-BYTE KEY IS BINARY, NOT TEXT, AND MUST NOT BE TRIMMED.
	//
	// This is the rule canonicalPin states one layer down, and it has to hold
	// here too because this runs FIRST. canonicalPin's raw-byte check can only
	// protect a key that still has all 32 bytes when it arrives; bytes.TrimSpace
	// strips leading and trailing whitespace BYTE VALUES, and an Ed25519 public
	// key is 32 arbitrary bytes. A key whose first or last byte is 0x09-0x0d,
	// 0x20, or (as UTF-8) 0x85/0xa0 was therefore shortened to 30 or 31 bytes
	// and then refused -- and armPins treats that refusal as FATAL, so the
	// operator who pasted a real key was told it was "not a usable sender key"
	// with nothing naming the trimmer. That is the same defect canonicalPin
	// records, on the same bytes, one layer earlier.
	//
	// Length is checked BEFORE any trimming, exactly as canonicalPin does. A
	// 32-byte value cannot be a hex pin (hex is 64 characters), so treating it
	// as one opaque key never reinterprets a legitimate text argument.
	if len(v) == senderSigPubBytes {
		*p = append(*p, v)
		return nil
	}
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*p = append(*p, part)
		}
	}
	return nil
}

// pinsFromFlags reads the -pin values out of a parsed FlagSet, whichever kind of
// flag was registered under that name. Absent means "no pins", which is the
// documented unpinned behaviour and not an error.
func pinsFromFlags(fs *flag.FlagSet) []string {
	if fs == nil {
		return nil
	}
	f := fs.Lookup("pin")
	if f == nil || f.Value == nil {
		return nil
	}
	raw := f.Value.String()
	// THE SAME RAW-KEY RULE AS repeatedPins.Set, because this reader runs on a
	// value that may never have passed through that Set: a plain string flag
	// under the same name, or a Set that stored the key verbatim. Trimming here
	// would re-damage the key after Set had preserved it.
	if len(raw) == senderSigPubBytes {
		return []string{raw}
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// mailboxPinsFile is the per-mailbox sender allowlist.
//
// WHY A FILE AND NOT A FLAG. `spore mailbox run` arms secure.Codec.Pin from its
// -pin flag, and that is the right shape for one operator with one mailbox.
// `spore mailbox host` serves N mailboxes from ONE process behind ONE listener,
// and it registered no -pin flag at all -- so pinsFromFlags always returned nil
// there and the ONLY mode that serves remote users could never arm sender
// authentication. Measured before this change: 0 occurrences of "pin" as a flag
// registration in mailboxhost.go, and mailboxCodec reads pins solely from
// fs.Lookup("pin").
//
// A host-level flag would be the wrong fix: it would arm ONE operator's contact
// list on EVERY tenant's inbox, so alice pinning her friend would silently
// refuse bob's mail. The allowlist is per-recipient data, so it lives in the
// recipient's own directory, and both subcommands reach it through the one
// codec constructor they already share.
const mailboxPinsFile = "pins.json"

// pinsFromFile reads a mailbox's own sender allowlist: {"pins":["<hex>",...]}.
//
// ABSENT IS NOT MALFORMED. A mailbox with no pins.json is the documented
// un-pinned mode (secure.Codec.Pin's own contract: an unarmed list accepts any
// VALID signature), so absence returns nil silently. A file that exists but
// cannot be read or parsed is FATAL, for the same reason armPins treats a bad
// pin as fatal: continuing would run the mailbox unpinned while the operator
// believes a trust anchor is armed.
func pinsFromFile(dir string) []string {
	pins, _ := pinsFromFileWithState(dir)
	return pins
}

// pinFileState records what a pins file turned out to BE on disk, because
// "there is no file here" and "a file stating nobody" yield the same EMPTY pin
// list while being opposite facts about the operator's intent.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O by driving the shipping armPins twice,
// once per directory:
//
//	dir with no pins.json            -> "sender pinning NOT ARMED — no -pin and no pins.json, ..."
//	dir with pins.json = {"pins":[]} -> "sender pinning NOT ARMED — no -pin and no pins.json, ..."
//
// BYTE-IDENTICAL, and the second sentence names a file that sits right there on
// disk. `mailbox list` (reportArmState) already separates the two — it prints
// "stated EMPTY in pins.json" for the second — so the startup surface and the
// list surface disagreed about the same file, and the operator who wrote that
// file reads "no pins.json" as "my file was not found".
//
// The remedy both sentences name (pin a contact's sig key) is right either way.
// The CAUSE was false for one of them, and a false cause sends the operator to
// create a file that already exists.
type pinFileState int

const (
	// pins.json is absent, or this path reads no pins file at all.
	pinFileAbsent pinFileState = iota
	// pins.json exists, parses, and states an allowlist of zero keys.
	pinFileStatedEmpty
	// pins.json exists and armed at least one key.
	pinFileArmed
)

// pinsFromFileWithState is pinsFromFile plus what the file turned out to BE, so
// the start-up warning can name the cause it actually observed instead of the
// cause its sentence always names.
func pinsFromFileWithState(dir string) ([]string, pinFileState) {
	if dir == "" {
		return nil, pinFileAbsent
	}
	p := filepath.Join(dir, mailboxPinsFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, pinFileAbsent
		}
		check(fmt.Errorf("mailbox: reading sender pin file %s: %w", p, err))
	}
	// A FILE THAT PARSES BUT STATES NO ALLOWLIST IS THE SAME DEFECT, and it
	// was silent. Measured on the tree before this: {"pin":[...]} (the key
	// name one character short of the documented one), {} and {"pins":null}
	// all unmarshalled into a nil slice and returned nil, so the mailbox
	// started in the documented UN-PINNED mode while the operator had written
	// a file they believed armed a trust anchor. Absence of the FILE is the
	// un-pinned mode; a file that IS there has to say what it means.
	//
	// An explicitly EMPTY list stays the un-pinned mode, because that is an
	// allowlist being stated ("I pinned nobody") rather than a failed attempt
	// to state one. That distinction is the whole point: it is decidable from
	// the bytes, so it is not a judgement call.
	pins, err := parsePinFile(p, raw)
	if err != nil {
		check(err)
	}
	if len(pins) == 0 {
		return pins, pinFileStatedEmpty
	}
	return pins, pinFileArmed
}

// parsePinFile is the one place that decides what a pins.json MEANS. It exists
// so the three shapes that are not a stated allowlist each get their own
// refusal naming what was actually found, instead of collapsing into "no pins"
// and starting an unauthenticated mailbox.
func parsePinFile(path string, raw []byte) ([]string, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("mailbox: %s is not valid JSON of the form {\"pins\":[\"<hex>\",...]}: %w", path, err)
	}
	body, ok := doc["pins"]
	if !ok || len(body) == 0 || string(body) == "null" {
		found := make([]string, 0, len(doc))
		for k := range doc {
			found = append(found, fmt.Sprintf("%q", k))
		}
		sort.Strings(found)
		keys := "none"
		if len(found) > 0 {
			keys = strings.Join(found, ", ")
		}
		return nil, fmt.Errorf("mailbox: %s exists but states no \"pins\" list (keys found: %s). "+
			"This file is a sender allowlist, so a mailbox that has one must state it; "+
			"a file that parses but arms nothing would run this mailbox UN-PINNED while "+
			"the operator believes a trust anchor is armed. Write {\"pins\":[\"<hex>\",...]} "+
			"or delete the file to run in the documented un-pinned mode", path, keys)
	}
	var pins []string
	if err := json.Unmarshal(body, &pins); err != nil {
		return nil, fmt.Errorf("mailbox: %s has a \"pins\" entry that is not a list of hex keys: %w", path, err)
	}
	// A SECOND KEY IS AMBIGUOUS, and the ambiguous case is the dangerous one:
	// {"pins":["<alice>"],"pn":["<bob>"]} would arm alice while the operator
	// reading their own file believes bob is pinned too.
	unknown := make([]string, 0, len(doc))
	for k := range doc {
		if k != "pins" {
			unknown = append(unknown, fmt.Sprintf("%q", k))
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("mailbox: %s carries key(s) %s alongside \"pins\"; only \"pins\" arms a sender "+
			"allowlist, so those entries would be silently unenforced", path, strings.Join(unknown, ", "))
	}
	return pins, nil
}

// mailboxKeyPath is where mailbox.Open persists the long-term scalar.
func mailboxCodec(fs *flag.FlagSet, m *mailbox.Mailbox, where string) whisper.Codec {
	base := whisper.Codec(whisper.CanonicalCodec{})
	chainType := fs.Lookup("chain").Value.String()
	// One allowlist, two sources: the operator's -pin flags and the
	// mailbox's own pins.json. Both feed the SAME slice so the dero
	// warning below covers whichever armed it.
	filePins, fileState := pinsFromFileWithState(m.Dir())
	pins := append(pinsFromFlags(fs), filePins...)
	src := pinSourcesFor(fs, mailboxPinsFile).withFileState(fileState)
	if strings.EqualFold(chainType, "dero") {
		// THE MAILBOX'S DERO LANE THREW THE PIN AWAY *AND* REFUSED EVERY SIGNED
		// ENVELOPE. Both halves of the old comment were false.
		//
		// WHAT THE OLD BRANCH CLAIMED: "DERO encrypts the whisper payload to the
		// wallet natively, so there is no envelope and therefore no sender
		// SIGNATURE to pin against", emitted as a WARNING over a pin it then
		// discarded by returning the bare whisper.DeroCodec{}.
		//
		// MEASURED 2026-12-10 through mailboxCodec, the function both shipped
		// daemons call, on a mailbox holding an armed pin for alice:
		//
		//   alice (pinned)   signed envelope -> NOT DELIVERED, cause_unreported
		//   mallory (unpinned) signed envelope -> NOT DELIVERED, cause_unreported
		//   native DERO whisper -> DELIVERED
		//
		// So the only DERO mail this lane could ever accept was the native whisper
		// that carries no signer at all — exactly the one shape no pin can police.
		// And `msg send -chain dero -key ... -peer-pub ...` mints SIGNED envelopes,
		// so the documented DERO send path produced mail this inbox refused, and
		// counted it under a cause that names nothing. A user who pinned a contact,
		// sent to them on this chain, and watched the message never arrive was told
		// the pin was IGNORED and could not have concluded that the mail itself was
		// being thrown away.
		//
		// The mechanism exists and is chain-agnostic: secure.Codec's pin check runs
		// on the unwrapped envelope, after Open, so a pin enforces on DERO envelopes
		// the moment this branch arms one. This is the same fix `msg recv -chain
		// dero` already carries, applied to the surface that had not been measured.
		//
		// WHAT IS STILL TRUE, and is why this is the LEGACY codec and not the strict
		// one: a DERO-native whisper is not an envelope at all, so no signer exists
		// to check and a pin cannot cover it. Switching to NewRecvCodec would
		// refuse that mail outright and brick the one path that works on this chain.
		// The residual is ONE STATE, named below, not the whole chain.
		sc, err := secure.NewRecvCodecLegacy(whisper.DeroCodec{}, m.Key())
		check(err)
		armPins(sc, pins, where, src)
		if !fsFlagBool(fs, "allow-unauthenticated-dero") {
			sc.RequireSignedSender()
			log.Printf("%s: DERO native unsigned whispers are refused; signed envelopes require an out-of-band sender pin", where)
		} else {
			log.Printf("%s: explicit -allow-unauthenticated-dero enabled; native DERO whispers may decode without a signer", where)
		}
		return sc
	}
	// Public chains (evm/xmr/solana): pointer-whispers are wrapped E2E to our
	// pubkey, so decrypt the envelope with the same mailbox key that decrypts
	// the body. Plaintext (unwrapped) canonical pointers still pass through.
	sc, err := secure.NewRecvCodec(base, m.Key())
	check(err)
	armPins(sc, pins, where, src)
	return sc
}

func fsFlagBool(fs *flag.FlagSet, name string) bool {
	if fs == nil {
		return false
	}
	f := fs.Lookup(name)
	return f != nil && f.Value != nil && f.Value.String() == "true"
}

// armPins turns the recipient's pinned sender keys from a displayed fact into
// enforcement.
//
// secure.Codec.Pin has existed since envelope v2 and its own doc states the
// contract this function is the missing caller for: "Once at least one key is
// pinned, unpinned senders are refused." Measured before this wiring, every
// shipped binary had ZERO call sites — 0 in production, 5 in tests — so the
// accept list could only ever be armed by a test. docs/SENDER_AUTH.md:31 told
// the user "once the recipient pins their contacts' sig keys, unpinned senders'
// mail never decodes", which was true of the library and false of the product.
//
// A BAD PIN IS FATAL, not a warning. The codec leaves its list UNCHANGED on a
// malformed pin and returns ErrBadPin, and an unarmed list accepts any valid
// signature. So continuing past this error would run the mailbox in the
// documented unpinned mode while the operator believes they pinned a contact —
// every "from X" display then honest-looking and unenforced. Refusing to start
// is the only safe reading, which is what the codec's own comment asks for.
// pinSources names the allowlists a call site can ACTUALLY read.
//
// WHY TWO FIELDS AND NOT ONE STRING. There are two independent sources -- the
// operator's -pin flags and a per-mailbox pins.json -- and the three call sites
// do not share them:
//
//	mailbox run   -pin flag YES, pins.json YES
//	mailbox host  -pin flag NO,  pins.json YES
//	msg recv      -pin flag YES, pins.json NO
//
// The host case became reachable once host started arming from pins.json, and a
// single pinFile argument cannot express "no flag". MEASURED 2026-12-01 by
// driving the built binary: `mailbox host -pin 00ff` exits with "flag provided
// but not defined: -pin" and prints the full host flag list, which registers no
// -pin at all. So the host's disarmed sentence told the operator "no -pin and no
// pins.json" and offered a flag that command rejects -- the same
// one-sentence-two-causes defect the pinFile argument was added to fix for
// msg recv, arriving from the other side.
//
// flags is derived from the FlagSet at the call site rather than passed as a
// literal, so it measures the tree: register -pin on host later and the sentence
// corrects itself without an edit here.
type pinSources struct {
	flags bool   // this path registers a -pin flag it reads
	file  string // pins file this path reads, "" for none
	// fileState is what that file turned out to be, so a warning can say "there
	// is no file" and "the file states nobody" in different words. Zero value
	// is absent, which is what every call site that reads no file means.
	fileState pinFileState
}

// withFileState attaches what the file was to the descriptor derived from the
// FlagSet. Separate from pinSourcesFor because that constructor is called from
// tests with a synthetic FlagSet and no directory to probe.
func (s pinSources) withFileState(st pinFileState) pinSources {
	s.fileState = st
	return s
}

// pinSourcesFor derives the descriptor from the FlagSet the command actually
// parsed, so "does this path take -pin" is read from the code, never asserted.
func pinSourcesFor(fs *flag.FlagSet, pinFile string) pinSources {
	return pinSources{flags: fs != nil && fs.Lookup("pin") != nil, file: pinFile}
}

// sourceName says where this path's keys come from, so a message about keys it
// cannot supply is never written for a command that has no way to supply them.
func (s pinSources) sourceName() string {
	switch {
	case s.flags && s.file != "":
		return "-pin and " + s.file
	case s.flags:
		return "-pin"
	case s.file != "":
		return s.file + " (this command registers no -pin flag)"
	default:
		return "none"
	}
}

// cause names only what this path can read, and names the remedy for THAT gap.
func (s pinSources) cause() string {
	switch {
	case s.flags && s.file != "":
		// A FILE THAT STATES NOBODY IS NOT AN ABSENT FILE. Saying "no pins.json"
		// over a pins.json holding {"pins":[]} sent the operator to create a
		// file that was already there, and `mailbox list` was already saying
		// "stated EMPTY in pins.json" about the same bytes.
		if s.fileState == pinFileStatedEmpty {
			return "no -pin, and " + s.file + " states an EMPTY allowlist (nobody pinned)"
		}
		return "no -pin and no " + s.file
	case s.flags:
		return "no -pin, and this path reads no pins file"
	case s.file != "":
		// Naming -pin here would name a flag this command refuses to parse.
		//
		// THE SAME COLLISION EXISTS ON THIS BRANCH, and it is the one `mailbox
		// host` takes: it registers no -pin flag, so it never reaches the branch
		// above, and a pins.json holding {"pins":[]} produced the identical
		// sentence as a directory with no pins.json at all. MEASURED 2026-12-22
		// by driving mailboxCodec for a host tenant in both directories.
		if s.fileState == pinFileStatedEmpty {
			return "no keys pinned in " + s.file +
				", which exists and states an EMPTY allowlist (nobody pinned), and " +
				"this command registers no -pin flag at all"
		}
		return "no keys in " + s.file +
			", and this command registers no -pin flag at all"
	default:
		return "no pin source on this path"
	}
}

func armPins(sc *secure.Codec, pins []string, where string, src pinSources) {
	// Product receive paths refuse every signed sender until at least one
	// out-of-band contact key is pinned.
	sc.RequirePinnedSender()
	for _, pin := range pins {
		if err := sc.Pin([]byte(pin)); err != nil {
			check(fmt.Errorf("%s: -pin %q is not a usable sender key: %w", where, pin, err))
		}
	}
	if len(pins) > 0 {
		log.Printf("%s: sender pinning ARMED — %d key(s); mail signed by any "+
			"other key will not decode", where, sc.PinnedKeyCount())
		return
	}
	// THE UNPINNED DEFAULT ANNOUNCES ITSELF, AND NAMES ONLY THE SOURCE THIS
	// PATH ACTUALLY READS.
	//
	// An armed list logs ARMED; an empty one logged NOTHING, so a receiver running
	// the documented default said not one word about sender authentication while
	// still accepting any validly-signed envelope and displaying its signer.
	// Attribution without enforcement is a real state, and it was the only state
	// that never named itself: the operator who pinned got a line, the operator
	// who did not got silence.
	//
	// MEASURED 2026-12-07 through secureRecvCodec, with a key and NO pin:
	//   evm / xmr / solana -> log is the EMPTY STRING, and the word "pinning"
	//   never appears. That is the ROADMAP-PRODUCTION.md bar-5 shape -- "an
	//   ordinary user cannot configure it into an unsafe state by default" --
	//   where the unsafe state is the DEFAULT and the product never says so.
	//
	// This is a log line, not a policy change: the codec still accepts any valid
	// signature when nothing is pinned (the documented behaviour, and the reason
	// an unpinned contact still arrives). Refusing to start would break every
	// existing receiver; saying nothing is what leaves the operator unable to
	// tell attribution apart from enforcement.
	//
	// ONE SENTENCE FOR TWO CALLERS NAMED A SOURCE HALF OF THEM CANNOT READ.
	//
	// The two callers do not share a pin source: `mailbox` really does read
	// pins.json beside its data dir, and `msg recv` reads flags only -- it has no
	// pins file on any run, present or not (0 occurrences in cmd/spore/main.go).
	// Before this argument, both logged the identical sentence naming pins.json,
	// so the `msg recv` operator was told their silence was BECAUSE A FILE WAS
	// ABSENT -- a file that command never opens. The remedy in the sentence was
	// right; the cause offered for it was false for that path, and an operator
	// who took it literally would create a pins.json, run again, see the same
	// warning, and have no way to learn the file is not read here at all.
	//
	// "Your file is missing" and "this command takes no file" have opposite
	// remedies, so they must not be one sentence.
	cause := src.cause()
	log.Printf("%s: sender pinning REQUIRED but NOT ARMED — %s; signed mail is refused until an out-of-band contact sig key is pinned", where, cause)
}

func mailboxRun(args []string) {
	fs := flag.NewFlagSet("mailbox run", flag.ExitOnError)
	dir := fs.String("dir", "", "data dir (persists key, bodies, and messages)")
	listen := fs.String("listen", "127.0.0.1:19292", "mailbox HTTP listen (push + serve + list/get; default loopback-only)")
	interval := fs.Duration("interval", 3*time.Second, "chain poll interval")
	reap := fs.Duration("reap", 30*time.Second, "expired-body reaper interval")
	minHeight := fs.Uint64("min-height", 0, "scan the chain from this height")
	peerAddr := fs.String("peer-addr", "", "reachable sender peer (host:port) to pull bodies not pushed here")
	peerBin := fs.String("peer-bin", "spore-peer", "path to the spore-peer binary")
	privacy := fs.Bool("privacy", false, "hosted/privacy mode: don't record the sender in the message log")
	logTTL := fs.Duration("log-ttl", mailbox.DefaultLogTTL, "decrypted-message log retention (rot); 0 disables trimming")
	reclaim := fs.Bool("reclaim-unreadable", false, "DESTRUCTIVE: during log rotation, drop lines that are shaped like sealed records but will not open under the current -log-key, instead of preserving them for ever. Default off, because a rotated key looks exactly like damage and reclaiming makes those bytes unrecoverable")
	var pins repeatedPins
	fs.Var(&pins, "pin", "pin a sender's Ed25519 signing key (hex; repeatable, comma-separated also accepted). "+
		"At least one out-of-band key is required for signed mail; all other signers are refused. "+
		"A malformed pin is fatal rather than silently unenforced.")
	allowDeroNative := fs.Bool("allow-unauthenticated-dero", false, "DERO only: allow native unsigned whispers; signed envelopes still require a pinned sender")
	cert := fs.String("cert", "", "TLS cert PEM path (serve HTTPS when set with -key)")
	key := fs.String("key", "", "TLS key PEM path (serve HTTPS when set with -cert)")
	allowPlaintext := fs.Bool("allow-plaintext", false,
		"DESTRUCTIVE TO CONFIDENTIALITY: serve cleartext HTTP on a NON-loopback bind. "+
			"By default such a bind is REFUSED without -cert/-key, because every request "+
			"— including the bearer token that authorizes it — crosses the wire readable. "+
			"Pass this only when TLS terminates in front of this process (a proxy, or a "+
			"trusted VPN/tunnel) and you accept that exposure deliberately.")
	token := fs.String("token", "", "shared secret; require `Authorization: Bearer <token>` on every HTTP route")
	addChainFlags(fs)
	_ = fs.Parse(args)
	if *allowDeroNative && fs.Lookup("chain").Value.String() != "dero" {
		check(errors.New("-allow-unauthenticated-dero is only valid with -chain dero"))
	}

	if *dir == "" {
		fmt.Fprintln(os.Stderr, "mailbox run: -dir required")
		fs.Usage()
		os.Exit(2)
	}
	// Exposure policy (audit C2): /list serves every DECRYPTED message — a
	// non-loopback bind without a token is a plaintext archive open to the
	// network, so it is refused outright.
	if err := safehttp.CheckBind(*listen, *token, "mailbox run"); err != nil {
		fmt.Fprintln(os.Stderr, "mailbox run:", err)
		os.Exit(2)
	}
	// BAR 5'S LAST OPEN HALF. This used to log a warning and serve anyway, while
	// every other non-loopback bind guard in this tree refuses. A warning is not a
	// control: the listener opens and the traffic is readable. MEASURED 2026-12-08
	// at a8830e0, the two mailbox surfaces warned while eight CheckBind /
	// CheckUnauthenticatedBind surfaces refused.
	if err := safehttp.CheckPlaintextBind(*listen, *cert != "" && *key != "",
		*allowPlaintext, "mailbox run", "-allow-plaintext"); err != nil {
		fmt.Fprintln(os.Stderr, "mailbox run:", err)
		os.Exit(2)
	}
	// THE TICKER THAT IS NOT ONLY A REAPER. This goroutine reaps burned bodies
	// AND runs TrimLog, the message-log retention pass, so a -reap of 0 does not
	// mean "no background work" here -- it means no message ever ages out of
	// messages.log again, under a startup line still describing a 720h window.
	// Refused before the listener opens, not after (see reapcadence.go).
	if err := checkReapCadence(*reap, "mailbox run",
		"the same timer runs the message-log retention pass, so no message "+
			"would ever age out of messages.log"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	m, err := mailbox.Open(*dir, nil)
	check(err)
	m.SetLogTTL(*logTTL)
	// Reclaim is opt-in and destructive, so it is wired here rather than defaulted
	// on: the whole point of preserving unreadable lines is that a rotated key
	// can still open them.
	m.SetReclaimUnreadable(*reclaim)
	if *reclaim {
		log.Printf("mailbox: WARNING - reclaim-unreadable is ON; sealed-shaped lines that will not open under the current key will be DESTROYED at rotation, not preserved")
	}
	if *privacy {
		m.SetNoSenderLog(true)
		log.Printf("mailbox: privacy mode — sender not recorded in the message log")
	}
	// THE ANNOUNCEMENT NOW STATES THE RECLAIM SETTING, because retention has a
	// fourth consequence and this line named three. A sealed-shaped line that
	// will not open is KEPT FOR EVER by default (no TTL can ever reach it) and
	// DESTROYED at every pass when -reclaim-unreadable is on. Both daemons
	// print this line at startup and it read identically either way, so the one
	// surface that announces the policy could not say which log it was
	// describing. m.ReclaimsUnreadable() answers it and had no production
	// caller before this change.
	log.Printf("mailbox: message log is ENCRYPTED; retention %s",
		mailbox.RetentionTextFor(*logTTL, m.ReclaimsUnreadable()))

	c := msgBackend(fs) // build the named chain.Chain backend
	codec := mailboxCodec(fs, m, "mailbox")

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// HTTP surface: senders HTTP-push bodies to /put/<cid>; list/get read the
	// mailbox while it runs; /body/<cid> serves stored bodies for peer pull.
	// When a shared -token is set the surface is gated behind it so a hosted
	// mailbox isn't open to the internet; when -cert/-key are both set the
	// surface is served over HTTPS (else plain HTTP, backward compatible).
	var handler http.Handler = m.Handler()
	if *token != "" {
		handler = m.HandlerToken(*token)
		log.Printf("mailbox: HTTP auth enabled — every route requires `Authorization: Bearer <token>`")
	}
	// BAR 2 ON THE SURFACE A PROGRAM READS, for `mailbox run`. armPins above
	// announces ARMED or NOT ARMED to this process's log; a client polling /list
	// heard neither, so an armed allowlist and the documented unpinned default
	// served byte-identical responses over the same inbox. The count comes from
	// the CODEC that enforces it, never from the flag list (PinnedSendersOf).
	handler = statePinning(handler, pinnedSendersIn(codec))
	hsrv := &http.Server{Addr: *listen, Handler: handler}
	serve := hsrv.ListenAndServe
	scheme := "http"
	if *cert != "" && *key != "" {
		serve = func() error { return hsrv.ListenAndServeTLS(*cert, *key) }
		scheme = "https"
	} else if (*cert == "") != (*key == "") {
		log.Fatalf("mailbox run: -cert and -key must both be set to serve TLS (got cert=%q key=%q)", *cert, *key)
	}
	go func() {
		log.Printf("mailbox: serving on %s://%s (dir %s)", scheme, *listen, *dir)
		if err := serve(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}() // Reap expired (burned) bodies and trim the message log (rot) in the
	// background.
	go func() {
		t := time.NewTicker(*reap)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if n := m.Reap(time.Now()); n > 0 {
					log.Printf("mailbox: reaped %d burned body(ies)", n)
				}
				if rep, err := m.TrimLog(time.Now()); err != nil {
					log.Printf("mailbox: log trim: %v", err)
				} else if line := trimAlertLine("mailbox:", rep); line != "" {
					log.Print(line)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	log.Printf("mailbox: pubkey %s", hex.EncodeToString(m.PublicKey()))
	log.Printf("mailbox: senders encrypt bodies to that pub; push the body to %s://<this-host>%s/put/<cid>", scheme, *listen)
	log.Printf("mailbox: scanning %s for pointer-whispers", c.Name())

	// Fetch: the mailbox's own store first (HTTP-pushed bodies); fall back to
	// the sender's reachable peer only when the body wasn't pushed here.
	fetch := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		b, err := m.LocalFetch(ctx, cid)
		if err == nil {
			return b, nil
		}
		if *peerAddr != "" && (errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrExpired)) {
			log.Printf("mailbox: body %x not local; pulling from peer %s", cid[:8], *peerAddr)
			return peer.Fetch(ctx, *peerBin, *peerAddr, cid)
		}
		return nil, err
	}

	on := func(msg mailbox.Message) {
		printMessage(">>", msg)
	}
	errc := make(chan error)
	go m.RunScanner(ctx, c, codec, chain.WatchOpts{
		MinHeight: *minHeight, Interval: *interval,
	}, fetch, on, errc)

	for {
		select {
		case err := <-errc:
			log.Printf("mailbox: scan: %v", err)
		case <-ctx.Done():
			hsrv.Close()
			return
		}
	}
}

// dirExistedBeforeOpen answers whether a mailbox DIRECTORY was already there,
// which is not a question mailbox.Open can answer for anyone: Open calls
// os.MkdirAll, so after it returns the directory always exists.
//
// It has to be asked BEFORE Open and by a caller that distinguishes the two
// situations, because the same Open serves both writers (where creating the
// mailbox is the whole point) and readers (where it is a side effect the
// operator did not ask for).
func dirExistedBeforeOpen(dir string) bool {
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

// stateAbsentMailbox names the case where a READ created the thing it read.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O with the built binary, two runs
// differing only in whether the directory was already there:
//
//	spore mailbox list -dir <never created>  ->  "no messages"  rc 0
//	spore mailbox list -dir <exists, empty>  ->  "no messages"  rc 0
//	files under the never-created path       ->  key
//	sha256 of the two renderings             7972823adaaf888e  (IDENTICAL)
//
// The two situations have opposite remedies and this command was giving one
// answer for both. An empty mailbox needs nothing. A path that held no mailbox
// means the mail the operator is looking for is somewhere else -- and the key
// minted here cannot open it, so leaving it behind silently is worse than the
// wrong words, because it is a real key at a path the operator may later
// mistake for the mailbox they meant.
//
// Said on READ, and only when the read is what created the directory. Nothing
// is refused and nothing is deleted: mailbox run on a fresh path is legitimate,
// and removing the directory a caller just made would be a worse surprise than
// stating it. Open's MkdirAll is untouched, so every writer keeps first-write
// semantics exactly as before.
func stateAbsentMailbox(dir string, existed bool, verb string) {
	if existed {
		return
	}
	fmt.Printf("no mailbox existed at %s before this command; %s CREATED "+
		"one, with a freshly minted key\n", dir, verb)
	fmt.Println("(that key did not exist before this read, so it cannot open mail sent to a " +
		"different mailbox -- if you expected mail here, check the -dir path)")
}

func mailboxList(args []string) {
	fs := flag.NewFlagSet("mailbox list", flag.ExitOnError)
	dir := fs.String("dir", "", "mailbox data dir")
	_ = fs.Parse(args)
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "mailbox list: -dir required")
		fs.Usage()
		os.Exit(2)
	}
	existed := dirExistedBeforeOpen(*dir)
	m, err := mailbox.Open(*dir, nil)
	check(err)
	stateAbsentMailbox(*dir, existed, "listing")
	msgs, err := m.List()
	check(err)
	// ARM STATE IS REPORTED BEFORE THE INBOX, because "is my trust anchor
	// armed?" is a question about this directory that survives restarts and
	// is exactly what the operator came here to check.
	reportArmState(*dir)
	// REFUSALS ARE STATED BEFORE THE INBOX, AND BEFORE THE CORRUPTION
	// BRANCH IN PARTICULAR.
	//
	// MEASURED 2026-12-09: a mailbox dir holding a durable refusals.json of
	// {"sender_not_pinned":3} AND two unopenable log lines printed only
	//   "no readable messages, but 2 log line(s) could not be decrypted or
	//    parsed and were skipped"
	// and said nothing about the three dropped payloads. The corrupt branch
	// returned before this call, so a mailbox that had refused mail AND could
	// not read its log reported only the second fact. Both are true and their
	// remedies are opposite: a refusal is ENFORCEMENT (pin that signer if you
	// trust it, or ignore it -- it was never yours), while a corrupt line is a
	// key or partial-write problem. Letting the louder one swallow the other is
	// the same ABSENT != ZERO collapse one layer down, and this file already
	// states that rule for each fact on its own.
	reportRefusals(m)
	if len(msgs) == 0 {
		// AN EMPTY INBOX IS NOT THE SAME FACT AS A LOG WE COULD NOT READ.
		// `List()` tolerates corruption by SKIPPING every undecryptable line
		// (a crash mid-write must not brick the mailbox), and CorruptLines()
		// counts them -- but nothing in the tree ever read that counter, so a
		// log whose lines are ALL unreadable rendered exactly like a mailbox
		// that had never received anything. MEASURED with three garbage lines
		// in messages.log: All() -> 0 messages, CorruptLines() -> 3, and this
		// command printed "no messages". A recipient told they have no mail
		// when they in fact have mail a key cannot open has been told the
		// opposite of the truth by the surface they check first.
		if n := m.CorruptLogLines(); n > 0 {
			fmt.Printf("no readable messages, but %d log line(s) could not "+
				"be decrypted or parsed and were skipped\n", n)
			fmt.Println("(the log is intact on disk; a wrong or rotated " +
				"mailbox key produces this, and so does a partial write)")
			printCorruptBreakdown(m)
			return
		}
		fmt.Println("no messages")
		return
	}
	fmt.Printf("%-3s %-5s %-18s %-10s %-18s %6s  %s\n", "#", "kind", "received(utc)", "topo", "cid/txid", "bytes", "preview")
	for i, msg := range msgs {
		id := msg.CID
		if id == "" {
			id = msg.TxID
		}
		if len(id) > 18 {
			id = id[:18]
		}
		preview := strings.ReplaceAll(msg.Text, "\n", " ")
		if len(preview) > 44 {
			preview = preview[:44] + "…"
		}
		fmt.Printf("%-3d %-5s %-18s %-10d %-18s %6d  %s\n",
			i, msg.Kind, receivedStamp(msg.ReceivedAt, "2006-01-02 15:04"), msg.TopoHeight, id, msg.Size, preview)
	}
	// A ROW THAT IS GUARANTEED TO BE DESTROYED IS NOT ORDINARY MAIL.
	//
	// Trim drops every record whose age it cannot prove, so an undated row in
	// the list above is on its way out and the recipient was told nothing. The
	// count is stated beside the rows so the loss is not discovered afterwards
	// by its absence -- the same shape as the corrupt clause below, which states
	// what the rows are NOT rather than warning after the fact.
	undated := 0
	futureStamped := 0
	now := time.Now()
	for _, msg := range msgs {
		if msg.ReceivedAt <= 0 {
			undated++
			continue
		}
		if mailbox.FutureStamped(msg.ReceivedAt, now) {
			futureStamped++
		}
	}
	if note := undatedRetentionNote(undated); note != "" {
		fmt.Print("\n" + note)
	}
	if note := futureStampNote(futureStamped); note != "" {
		fmt.Print("\n" + note)
	}
	// SAME SHAPE AS THE UNDATED NOTE ABOVE, for the same reason: a fact about
	// the rows that the rows themselves do not show. MEASURED 2026-12-13 with
	// one signed and two unsigned records in one dir -- the list printed three
	// identical rows and the word "unsigned" never appeared.
	if _, withheld, unattributed := attributionTally(msgs); unattributed > 0 || withheld > 0 {
		if note := unattributedDeliveryNote(unattributed, withheld); note != "" {
			fmt.Print("\n" + note)
		}
	}
	// A LIST OF SURVIVORS IS NOT A LIST OF THE LOG.
	//
	// readAll() skips every line it can neither decrypt nor parse, by
	// design (a partial write must not brick the mailbox). The empty case
	// above already says so. The NON-empty case said nothing, so a reader
	// holding two readable messages and three unopenable ones saw a
	// complete-looking inbox of two. MEASURED 2026-12-03 at 8f00a13 by
	// driving this command over a mailbox whose log held 2 real messages
	// plus 3 garbage lines: List() returned 2, CorruptLogLines() returned
	// 3, and the output was the header plus two rows with no mention of
	// the three skipped lines.
	//
	// The count is stated as NOT-THE-WHOLE-LOG rather than as a warning
	// after the fact: the rows above are real mail, and the honest claim
	// is about what they are not.
	if n := m.CorruptLogLines(); n > 0 {
		fmt.Printf("\n%d log line(s) could not be decrypted or parsed and "+
			"were skipped; this list shows %d message(s), which is not the "+
			"whole log\n", n, len(msgs))
		fmt.Println("(the log is intact on disk; a wrong or rotated mailbox " +
			"key produces this, and so does a partial write)")
		printCorruptBreakdown(m)
	}
}

func mailboxGet(args []string) {
	fs := flag.NewFlagSet("mailbox get", flag.ExitOnError)
	dir := fs.String("dir", "", "mailbox data dir")
	_ = fs.Parse(args)
	if *dir == "" || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "mailbox get: -dir and <cid-or-txid> required")
		fs.Usage()
		os.Exit(2)
	}
	// A LOOKUP IS ALSO A READ, AND THIS ONE CREATED THE MAILBOX TOO.
	//
	// `mailbox list` was taught to state this; `mailbox get` reaches the same
	// `mailbox.Open`, which calls os.MkdirAll and mints a long-term key when the
	// directory is absent. MEASURED 2026-12-22 on DESKTOP-V52NF2O with the built
	// binary, two runs differing only in whether the directory existed:
	//
	//   get -dir <never created>   stderr: no message with id "deadbeef"  rc 1
	//   get -dir <exists, empty>   stderr: no message with id "deadbeef"  rc 1
	//   sha256 of the two combined renderings        108fc7c8258a9916  IDENTICAL
	//   files under the never-created path           key   (freshly minted)
	//
	// So a mistyped -dir produced the identical output to a correct one and left
	// a real key at a path the operator never meant to populate. The absence
	// sentence stays exactly as it is -- the id really is absent from the
	// readable log, and this still exits 1 -- because what was wrong is that the
	// answer silently spoke for a mailbox this command had just invented.
	//
	// Stated BEFORE the lookup, like the listing does: the fact is about the
	// directory, not about the id, and it holds whether or not the id is found.
	existed := dirExistedBeforeOpen(*dir)
	m, err := mailbox.Open(*dir, nil)
	check(err)
	stateAbsentMailbox(*dir, existed, "this lookup")
	msg, err := m.Get(fs.Arg(0))
	if errors.Is(err, store.ErrNotFound) {
		// AN ABSENCE FROM THE READABLE LOG IS NOT PROOF THE MESSAGE NEVER
		// ARRIVED, and this command used to say it was.
		//
		// Get walks `MessageLog.All()`, which tolerates corruption by
		// SKIPPING every line this key can neither open nor parse -- that is
		// deliberate, because a partial write must not brick the mailbox. The
		// consequence is that a miss here has two populations with OPPOSITE
		// remedies, and the pre-fix output named neither:
		//
		//      not in the log at all   ask the sender to resend; nothing here
		//                              can change it
		//      on disk, unreadable     it IS here -- the remedy is the RIGHT KEY
		//                              (wrong or rotated) or the READER, and a
		//                              trim preserves those bytes for both
		//
		// MEASURED 2026-12-13 on DESKTOP-V52NF2O over a mailbox holding two
		// readable messages and one line sealed under a DIFFERENT key: Get ->
		// store.ErrNotFound, CorruptLogLines() -> 1, and the command printed
		// `no message with id "<id>"` alone. The recipient was told the mail
		// never came when the bytes were sitting on disk.
		//
		// THE VERDICT DOES NOT MOVE. The id is still absent from the readable
		// log, so this still exits 1 with the same sentence; what changes is
		// that the absence stops claiming to speak for the whole mailbox.
		// `mailbox list` was taught this twice (empty case, then non-empty);
		// this is the third surface reading the same filtered slice, rendered
		// through the SAME breakdown helper so two surfaces cannot describe
		// one log two ways.
		fmt.Fprintf(os.Stderr, "no message with id %q\n", fs.Arg(0))
		if n := m.CorruptLogLines(); n > 0 {
			fmt.Fprintf(os.Stderr, "but %d log line(s) could not be read, so this "+
				"lookup covered only the readable ones -- the message may be on "+
				"disk\n", n)
			printCorruptBreakdown(m)
		}
		os.Exit(1)
	}
	check(err)
	// THE TRUST ANCHOR IS A PROPERTY OF THIS DIRECTORY, AND THIS SURFACE NEVER
	// STATED IT.
	//
	// printMessage renders "signed by <key>" for a signature the codec verified,
	// which is a claim about the ENVELOPE. Whether that key was also CHECKED
	// AGAINST A PIN is a property of the MAILBOX DIRECTORY: secure.Codec.Pin's
	// own contract is that an unarmed list accepts ANY validly-signed envelope.
	// So "signed by <key>" means "enforcement passed" in one directory and
	// "nobody checked at all" in the other, and this command rendered both
	// byte-identically.
	//
	// MEASURED 2026-12-10 on DESKTOP-V52NF2O by driving the binary built from
	// HEAD ac7968b9, two mailbox dirs holding the SAME signed record and
	// differing ONLY in whether pins.json exists:
	//
	//   mailbox get -dir <no pins.json>            "signed by abab...ab"
	//   mailbox get -dir <{"pins":["0000...01"]}>  "signed by abab...ab"
	//
	// Byte-identical. `mailbox list` was taught to answer this question and this
	// surface was not, so the PER-RECORD answer -- which this file's own comment
	// designates as the one that states attribution per record -- could not tell
	// an operator whether the attribution it prints was authenticated or merely
	// recorded.
	//
	// reportArmState is the ONE implementation, shared with `mailbox list` rather
	// than restated here: two renderings of one directory fact is the
	// two-parsers shape, and the day they disagree the operator believes
	// whichever surface they happened to run. It stays SILENT when pins.json is
	// absent -- the documented un-pinned default -- so an unarmed mailbox still
	// renders exactly as before and `mailbox list`'s byte-exact controls are
	// untouched.
	reportArmState(*dir)
	printMessage("", *msg)
}

// printCorruptBreakdown says WHICH of the three corrupt classes the log holds.
//
// The total these surfaces print is a SUM OVER THREE POPULATIONS whose remedies
// are opposite, so a reader given only the sum has no next step:
//
//	destroyed   nothing can recover these bytes; a trim REMOVES them. A LOSS.
//	unreadable  sealed-shaped, the key in force will not open them. Remedy: the
//	            RIGHT KEY (wrong or rotated). A trim PRESERVES them.
//	unparsed    the key in force DECRYPTED them and the plaintext is not a
//	            message. Remedy: the READER. The bytes are recoverable NOW and a
//	            trim PRESERVES them verbatim.
//
// MEASURED 2026-12-10 on one log holding all three plus one live message,
// reopened under the right key: `mailbox list` printed "3 log line(s) could not
// be decrypted or parsed and were skipped" over a destroyed line, a line a
// rotated key can still open, and a line whose plaintext was available at that
// instant. TrimReport had already learned to separate them (dropped 1 /
// unreadable 1 / unparsed 1) -- the surface an operator actually reads had not.
//
// A SPLIT THAT DOES NOT RECONCILE IS NAMED, NOT PRINTED. Three counts that do
// not sum to the total are worse than the bare total, because they look
// authoritative; the class of every line is then published as UNSTATED.
func printCorruptBreakdown(m *mailbox.Mailbox) {
	destroyed, unreadable, unparsed, total := m.CorruptLogBreakdown()
	if total == 0 {
		return
	}
	if destroyed+unreadable+unparsed != total {
		fmt.Printf("  the %d line(s) split as %d destroyed + %d unreadable + %d unparsed, which does not add up, so the class of every line is UNSTATED\n",
			total, destroyed, unreadable, unparsed)
		return
	}
	if destroyed > 0 {
		fmt.Printf("  of those, %d are neither a sealed record nor a legacy plaintext line: nothing can recover those bytes and a trim REMOVES them (the only class here that is a loss)\n",
			destroyed)
	}
	if unreadable > 0 {
		fmt.Printf("  of those, %d are shaped like sealed records and will not open under the key in force: the remedy is the RIGHT KEY (wrong or rotated), and a trim PRESERVES the bytes for it\n",
			unreadable)
	}
	if unparsed > 0 {
		fmt.Printf("  of those, %d DECRYPTED under the key in force and their plaintext is not a message: those bytes are recoverable NOW, the remedy is the READER, and a trim PRESERVES them verbatim\n",
			unparsed)
	}
}

// validSenderSigPub reports whether a Message.SenderSigPub value is a 32-byte
// Ed25519 public key rendered as hex -- the shape mailbox.encodeSigPub produces
// (lowercase) and the only shape any tool produces for that field.
//
// WHY AN EXACT SHAPE AND NOT A LENGTH FLOOR. The renderer's job is to say which
// messages carry a signature and which do not. The producer has exactly two
// outputs -- "" for "no verified signer was available" and 64 hex characters --
// so any other value in the field is something no verified signature produced.
// The earlier rule was `len(msg.SenderSigPub) >= 16`, which is a floor on a
// string nobody validated at this point: MessageLog.readAll accepts a legacy
// plaintext JSON line by unmarshalling it straight into Message, so a
// sender_sig_pub that no codec ever checked can reach this function, and any
// 16-character string would then render as "signed by <text>".
//
// CASE IS NOT THE PROPERTY. An uppercase spelling of a real key is still that
// key, so hex decoding accepts either case; refusing it would be cosmetic
// strictness that hides a genuine key rather than a forged one.
//
// WHAT THIS DOES NOT CLAIM. It cannot re-verify the signature -- the transcript
// binds the recipient's key and is checked once, at delivery, and the stored
// record does not carry what a re-check needs. So this is a shape gate, not
// authentication: it stops the renderer from asserting "signed" about a value
// the producer could not have written, and leaves the authenticated fact to the
// codec that established it.
func validSenderSigPub(s string) bool {
	if len(s) != ed25519HexLen {
		return false
	}
	key, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	return len(key) == senderSigPubBytes
}

// ed25519HexLen is the hex length of a 32-byte Ed25519 public key.
const ed25519HexLen = 64

// senderSigPubBytes is the byte length of an Ed25519 public key. Spelled as a
// local constant so this file does not import crypto/ed25519 for one number.
const senderSigPubBytes = 32

// receivedStamp renders a message's received-at time for display, and it is the
// ONE rendering of it so two surfaces cannot state one record two ways.
//
// THE DEFECT THIS REMOVES: both renderers called time.Unix(msg.ReceivedAt, 0)
// directly. ReceivedAt == 0 is not a time -- it is the ABSENCE of one -- and
// time.Unix(0, 0) is 1970-01-01T00:00:00Z, so a record with no timestamp was
// printed with a confident date. MEASURED 2026-12-02, a legacy plaintext line
// {"kind":"text","txid":"undated-ancient","text":"no timestamp at all"} served
// by mailbox.Open().List() rendered as:
//
//	>> [1970-01-01 00:00:00/undated-ancient/] text
//
// The same record is dropped by Trim, whose comment says an undated message's
// "age unprovable: a TTL that cannot be applied is not a TTL". So the tool held
// both beliefs at once: the retention path refused to trust the age, and the
// display path published a date. ABSENT is not ZERO, and here the absent value
// is worse than a zero -- it is a specific, wrong instant that a reader has no
// reason to doubt.
//
// The zero is also reachable on the WRITE path, not just from legacy lines:
// Message.ReceivedAt is int64 with no validation, and MessageLog.readAll
// unmarshals a legacy plaintext line straight into Message, so any log written
// by an older build can carry it.
//
// This says "time unrecorded" -- the same words the retention path uses -- and
// never invents a date. A real timestamp 0 (the epoch itself) is not a
// distinguishable case in this format and is not a case a mailbox can produce:
// both Add sites stamp time.Now().
func receivedStamp(receivedAt int64, layout string) string {
	if receivedAt <= 0 {
		return "received-time unrecorded"
	}
	return time.Unix(receivedAt, 0).UTC().Format(layout)
}

// attributionTally counts, over the rows a list is about to print, how many
// carry a signature this mailbox can vouch for.
//
// EMPTY SenderSigPub IS NOT ONE FACT -- see printMessage's four states. A
// withheld signer was VERIFIED at delivery and then de-identified by policy, so
// counting it as unattributed would accuse a record the mailbox actually
// authenticated. Only the plain-empty case is unattributed.
func attributionTally(msgs []mailbox.Message) (signed, withheld, unattributed int) {
	for _, msg := range msgs {
		switch {
		// THE WITHHELD TEST COMES FIRST, AND THE ORDER IS THE WHOLE FIX.
		//
		// `sanitize()` sets SignerWithheld and THEN blanks SenderSigPub, so the
		// honest withheld record has an EMPTY key and this order cannot touch it.
		// A record carrying BOTH the flag and a key value cannot come from that
		// producer: it is MALFORMED, and `printMessage` says exactly that for the
		// same bytes.
		//
		// MEASURED 2026-12-10 on blob `8d2c19d9` by driving the real tally and the
		// real note with one such record (a full 64-hex key beside the flag, which
		// the legacy plaintext path in log.go:1087 can produce because it
		// unmarshals any JSON line straight into Message without verifying a
		// signature):
		//
		//     signed=1  withheld=0  unattributed=0   note=""
		//
		// so the LIST surface counted it as a verified signer and printed no
		// caveat at all, while `mailbox get` called the same bytes "malformed:
		// signer withheld AND a signature value was retained". Two surfaces,
		// opposite claims, and the false one was the one with no warning attached.
		//
		// It also made the withheld clause's own last sentence unreachable for the
		// exact shape it describes: that clause ends "A record that ALSO retains a
		// key value is malformed rather than authenticated", and a VALID retained
		// key could never reach it because the signed case matched first. Only an
		// INVALID retained key ("zz") got there. The disclaimer existed and the
		// dangerous half could not see it.
		case msg.SignerWithheld:
			withheld++
		case validSenderSigPub(msg.SenderSigPub):
			signed++
		default:
			unattributed++
		}
	}
	return signed, withheld, unattributed
}

// unattributedDeliveryNote states how much of the inbox above carries no
// verified signer.
//
// THE COUNT, NOT A ROW MARKER. The list is a survey; a per-row column would
// need 12 more characters of width on a table that already truncates previews,
// and the recipient's question is "how much of this can I trust", which is an
// aggregate. `mailbox get` stays the per-record answer and this sentence points
// at it rather than restating four states in a footer.
//
// A PIN CANNOT COVER THESE. That is bar 1's residual stated where it is
// actionable: sender pinning only polices signed envelopes, so a record with no
// signature is outside the mechanism entirely. Saying "unauthenticated" without
// that would leave an operator believing arming a pin would fix the remainder.
func unattributedDeliveryNote(unattributed, withheld int) string {
	var b strings.Builder
	if unattributed > 0 {
		fmt.Fprintf(&b, "%d of the message(s) above %s NO verified signer: this "+
			"inbox cannot say who sent %s, and sender pinning can never cover %s "+
			"(a pin polices signed envelopes, so it has no signer to check here).\n",
			unattributed, plural(unattributed, "carries", "carry"),
			plural(unattributed, "it", "them"), plural(unattributed, "it", "them"))
		// THIS COUNTER HOLDS TWO POPULATIONS WITH OPPOSITE REMEDIES, so the
		// sentence must name both rather than assert one.
		//
		// MEASURED 2026-12-22 through the real attributionTally: a record with
		// NoEnvelope=true (a DERO native whisper, encrypted by the wallet itself,
		// so no envelope and no signer can exist) and an INJECTED unsigned payload
		// on a public chain both land in `unattributed`. The sentence here used to
		// read "on DERO a native whisper ... which is THIS SHAPE", so an
		// EVM/Solana inbox holding only injected payloads was told its mail was a
		// DERO native whisper. The first needs no action (it is the chain's own
		// format); the second is an attack attempt. A tally that cannot separate
		// them has to say so instead of picking one.
		fmt.Fprintf(&b, "(a signer-less record here is EITHER this chain's own "+
			"native format -- a DERO native whisper carries no envelope signer at "+
			"all -- OR an unsigned payload somebody injected; this tally counts them "+
			"together and cannot tell you which, so `mailbox get` states attribution "+
			"per record)\n")
	}
	if withheld > 0 {
		// THE SAME COLLISION ONE COUNTER OVER, and this clause stated the
		// authenticated half as if it were the only one.
		//
		// sanitize() sets SignerWithheld and THEN blanks SenderSigPub, so the
		// honest shape is an empty key beside a true flag. A record carrying BOTH
		// a retained key value and the flag cannot come from that producer and is
		// MALFORMED -- printMessage says exactly that for the same record -- yet it
		// counts here, where this sentence told the operator it "was authenticated
		// at delivery". MEASURED 2026-12-22: that shape rendered "1 further
		// message(s) was signed ... they were authenticated at delivery" beside
		// `mailbox get`'s "malformed" for the same bytes.
		fmt.Fprintf(&b, "%d further message(s) %s signed but de-identified: this "+
			"mailbox %s the signer withheld under its -privacy policy, which the "+
			"sanitizer sets only after a signature verified at delivery, and %s are "+
			"NOT part of the count above. A record that ALSO retains a key value is "+
			"malformed rather than authenticated, and `mailbox get` names it.\n",
			withheld, plural(withheld, "was", "were"),
			plural(withheld, "keeps", "keep"),
			plural(withheld, "they", "they"))
	}
	return b.String()
}

// undatedRetentionNote states what happens to a record whose received time was
// never recorded, because a row that says "received-time unrecorded" is true
// about the VALUE and silent about the CONSEQUENCE.
//
// THE DEFECT THIS REMOVES. MessageLog.Trim drops every message whose age it
// cannot prove -- correctly, and its own comment says why ("age unprovable: a
// TTL that cannot be applied is not a TTL"). So an undated record is shown to
// the recipient by both read surfaces and is then DESTROYED by the next
// rotation. MEASURED 2026-12-13 against the built binary, over a log holding an
// undated legacy line beside a dated one:
//
//	mailbox list -> two rows, the undated one reading
//	                 "received-time unrecorded",
//	                 and not one word about it being dropped.
//
// The reader therefore sees mail in the inbox that is guaranteed to vanish, and
// loses it with no notice. That is the ABSENT != ZERO collapse one layer up:
// the retention path refused to trust the age, and the display path published
// the record as ordinary inbox contents.
//
// WHAT THIS DELIBERATELY DOES NOT SAY. It does not name a TTL. `mailbox list`
// opens its OWN Mailbox, and the retention the daemon applies comes from its
// -log-ttl flag, which is NOT persisted to the data dir, so m.logTTL in this
// process is a default and would be a guess about another process. Naming it
// would be the same class of error as printing 1970-01-01: a specific,
// confident answer to a question this surface cannot see. So the note states
// the consequence under a retention and separately notes that a ttl of 0 keeps
// them for ever, and says which it is NOT inferring.
//
// n is a COUNT, so one sentence covers the single-record `get` surface and the
// many-record `list` surface. Two surfaces stating one retention fact two ways
// is the reason receivedStamp exists for the timestamp.
func undatedRetentionNote(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(
		"%d of the message(s) above %s no recorded received time, so no retention "+
			"policy can be applied to %s: a mailbox running with a message-log "+
			"retention DROPS %s at its next rotation, and once dropped those bytes "+
			"are unrecoverable. This is the only place %s %s shown.\n"+
			"(a -log-ttl of 0 disables retention entirely and keeps %s for ever; this "+
			"surface cannot see another process's -log-ttl, so it states both "+
			"outcomes rather than guessing which is in force)\n",
		n, plural(n, "has", "have"), plural(n, "it", "them"),
		plural(n, "it", "them"), plural(n, "it", "they"),
		plural(n, "is", "are"), plural(n, "it", "them"))
}

// plural picks the singular or plural verb or pronoun for a count, so a
// one-record `get` does not speak in the plural and a many-record `list` does
// not speak in the singular.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func printMessage(prefix string, msg mailbox.Message) {
	meta := fmt.Sprintf("%s/%s/%s", receivedStamp(msg.ReceivedAt, "2006-01-02 15:04:05"), msg.TxID, msg.Sender)
	kind := msg.Kind
	cidNote := ""
	if msg.Kind == "long" {
		kind = "long body"
		cidNote = fmt.Sprintf(" (cid %s)", msg.CID)
	}
	// ATTRIBUTION. msg.Sender is chain.Incoming.Sender: a string the chain
	// backend supplied that NO signature vouches for. msg.SenderSigPub is the
	// Ed25519 key the envelope was actually signed with, which the secure codec
	// verified before the mailbox recorded it. Printing only the former rendered
	// a genuinely signed message and an injected one IDENTICALLY, so the
	// recipient could not tell them apart -- the fact was known and thrown away
	// at the last step. Both are shown, and as different things: the chain sender
	// is routing, the signer is proof.
	//
	// This is attribution, NOT an allowlist. An unpinned sender's mail still
	// arrives; it now arrives labelled with who signed it (or labelled unsigned),
	// and enforcement stays the separate secure.Codec.Pin decision.
	// Everything on this field that is not the producer's exact shape is
	// treated as NO signer, because that is the only thing the producer can
	// emit. mailbox.encodeSigPub renders a 32-byte key as 64 lowercase hex
	// characters or as "" -- there is no third shape it can produce. A
	// renderer that accepted anything shorter (the earlier rule was "any
	// string of at least 16 characters") displays "signed by <text>" for a
	// value no verified signature could have produced, which is exactly the
	// distinction this whole function exists to make.
	//
	// This is reachable, not theoretical: MessageLog.readAll accepts a legacy
	// plaintext JSON line by unmarshalling it straight into Message, so a
	// sender_sig_pub that no codec ever verified can arrive on the render
	// path. The verification happened at DELIVERY time and is not re-provable
	// from the stored record, so the renderer's shape check is the last thing
	// standing between a stored claim and the word "signed".
	// FOUR states, not two. An empty SenderSigPub has two causes and this
	// branch used to express only one of them:
	//   - no signature was present at all (injected plaintext), and
	//   - a signature WAS verified at delivery and then deliberately withheld
	//     by the hosted/noSenderLog policy (mailbox.sanitize).
	//
	// MEASURED 2026-12-02 at 36feecf: one real signed delivery through
	// mailbox.Deliver rendered as
	//   privacy=false  "signed by f932b32a69f77836..."
	//   privacy=true   "unsigned: no signature vouches for the claimed sender"
	// The second sentence is FALSE -- the signature was verified -- and it is
	// the exact identical rendering between signed and injected mail that the
	// comment above this function says the attribution exists to prevent. It
	// accuses the sender of sending unattributable mail, when all the policy
	// did was decline to RETAIN their key. The operator promise is "cannot
	// tell WHO"; "this was signed" is not who, so the recipient loses the one
	// fact this renderer exists to show and the operator learns nothing.
	signer := "unsigned: no signature vouches for the claimed sender"
	if validSenderSigPub(msg.SenderSigPub) {
		signer = "signed by " + msg.SenderSigPub
	} else if msg.NoEnvelope {
		// NOT AN ENVELOPE, SO NOT AN UNSIGNED SENDER.
		//
		// A DERO native whisper is encrypted to the recipient by the wallet
		// itself: there is no envelope, no signer, and no pin can ever cover
		// it. MEASURED 2026-12-14 through Mailbox.Deliver with the codec the
		// shipped `mailbox run -chain dero` builds, this record was stored as
		//
		//   {"kind":"text","txid":"native-tx","sender":"dero-sender-xyz",
		//    "received_at":1796312540,"size":19,"text":"native dero whisper"}
		//
		// and rendered by the branch below as "unsigned: no signature vouches
		// for the claimed sender". That sentence blames the SENDER for a
		// property of the CHAIN'S FORMAT. On this chain nothing could have
		// signed it, so an operator reading it would demand a signature that
		// does not exist -- and would distrust a correspondent who did nothing
		// wrong, which is the same error this function's OWN comment records
		// being made before against withheld signers, one direction over.
		//
		// The distinction is also bar 1's open half stated exactly: the 'delete'
		// half holds only where inbox records are signed, and this is the one
		// shape on this chain that never can be.
		signer = "no signer can exist on this payload: it is this chain's own "
		signer += "native format, which carries no envelope, so no signature and "
		signer += "no pin can cover it (a fact about the format, not the sender)"
	} else if msg.SignerWithheld {
		// A WITHHELD SIGNER AND A RETAINED SIGNATURE CANNOT BOTH BE TRUE.
		//
		// sanitize() sets this flag and then blanks the key, in that order:
		//
		//     if msg.SenderSigPub != "" { msg.SignerWithheld = true }
		//     msg.SenderSigPub = ""
		//
		// so an honest producer can only ever emit an EMPTY SenderSigPub beside
		// a true SignerWithheld. A record carrying BOTH is internally
		// inconsistent, and MEASURED 2026-12-08 the old code rendered such a
		// record with the sentence "the signature was verified at delivery" --
		// a claim about an event the renderer cannot witness even in principle.
		//
		// The reachable producer is MessageLog.readAll's legacy plaintext path
		// (log.go), which accepts any JSON line into a Message without ever
		// verifying a signature, so `{"sender_sig_pub":"zz","signer_withheld":
		// true}` reached this branch and asserted a verification that never
		// happened.
		//
		// This does NOT touch the honest case: the withheld sentence below is
		// still emitted for the shape sanitize() actually produces.
		if msg.SenderSigPub != "" {
			signer = "malformed: signer withheld AND a signature value was retained"
		} else {
			signer = "signed, signer withheld by this mailbox (the signature was "
			signer += "verified at delivery; the hosted policy does not retain WHO)"
		}
	}
	sep := ""
	if prefix != "" {
		sep = " "
	}
	if prefix != "" {
		fmt.Printf("%s%s[%s] %s%s\n", prefix, sep, meta, kind, cidNote)
	} else {
		fmt.Printf("[%s] %s%s\n", meta, kind, cidNote)
	}
	fmt.Printf("    %s\n", signer)
	fmt.Println(msg.Text)
	// THE FATE, not just the value. `mailbox get` showed the undated record and
	// said nothing about retention destroying it; the shared helper keeps this
	// sentence identical to the one `list` prints.
	undated := 0
	if msg.ReceivedAt <= 0 {
		undated = 1
	}
	if note := undatedRetentionNote(undated); note != "" {
		fmt.Print(note)
	}
	// THE SAME SECOND FACT `list` STATES, from the same helper, because a record
	// whose stamp is a century ahead is repaired by Trim and the recipient was
	// never told either way.
	futureStamped := 0
	if msg.ReceivedAt > 0 && mailbox.FutureStamped(msg.ReceivedAt, time.Now()) {
		futureStamped = 1
	}
	if note := futureStampNote(futureStamped); note != "" {
		fmt.Print(note)
	}
}

// reportRefusals states WHY payloads were dropped, so an operator who armed
// sender pinning can tell enforcement firing from an inbox nobody wrote to.
//
// MEASURED at b619ae5: recordRefusal() counted the cause in the SCANNER's
// memory, and this command opens its OWN Mailbox in a DIFFERENT process. So an
// armed mailbox that had refused an unpinned signer reported
// {sender_not_pinned: 1} in the process that scanned it, while `mailbox list
// -dir <same dir>` printed "no messages" and said nothing about the refusal.
// After any restart the counter is {} again, which reads identically to "none
// were refused". The counts are now durable (refusals.json), so this surface
// can report them; the column is stated with the cause NAME because the
// remedies differ (pin that signer versus ignore it -- it was never yours).
//
// An unreadable record is stated as such and never as "nothing refused".
// reportArmState states whether this mailbox's sender allowlist is ARMED.
//
// MEASURED at ae5cb5c, driving the built binary: a mailbox whose directory
// carried {"pins":["<one key>"]} and a mailbox with no pins.json at all both
// printed exactly "no messages" and nothing else. So the surface an operator
// checks to confirm their trust anchor was identical in the armed and unarmed
// states, and bar 5's residual -- "pinning ships UNARMED by default" -- had no
// way to be answered from this command at all.
//
// An armed list is a CLAIM that needs verifying: every message read here is
// authenticated only if the list is really armed, so printing the count beside
// the mailbox is the difference between "attribution" and "enforcement".
//
// ABSENCE OF THE FILE STAYS SILENT, deliberately. It is the documented default
// (secure.Codec.Pin's own contract: an unarmed list accepts any valid
// signature), `mailbox run`/`host` already announce NOT ARMED at start-up, and
// two existing controls pin an unarmed empty mailbox to the byte-exact line
// "no messages". A file that EXISTS, however, has to say what it means -- that
// is the shape that leaves an operator believing a trust anchor is armed while
// nothing is enforced, and it is the same rule parsePinFile already applies.
//
// THIS IS A FACT ABOUT THE FILE, NOT A CLAIM THAT EVERY MESSAGE IS AUTHENTICATED.
// DERO-native whisper payloads carry no envelope signer, so pins cannot cover
// those messages. Signed envelopes on DERO do honor pins. Saying "ARMED" without
// the native-whisper caveat would overstate what the operator's allowlist proves.
func reportArmState(dir string) {
	if dir == "" {
		return
	}
	p := filepath.Join(dir, mailboxPinsFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			// The documented un-pinned default: announced at run time, not here.
			return
		}
		// UNREADABLE IS NOT UNARMED. Falling through to silence would report a
		// trust anchor the operator has, but that this command cannot read, as
		// one they never had.
		fmt.Printf("sender pin list: UNKNOWN -- %s exists but could not be read: %v\n", mailboxPinsFile, err)
		fmt.Println("(messages below are only ATTRIBUTED to their signer, not authenticated)")
		return
	}
	pins, err := parsePinFile(p, raw)
	if err != nil {
		// parsePinFile names what it actually found. A malformed file arms
		// NOTHING, so the mailbox runs in the documented un-pinned mode.
		fmt.Printf("sender pin list: NOT ARMED -- %v\n", err)
		fmt.Println("(messages below are only ATTRIBUTED to their signer, not authenticated)")
		return
	}
	distinct, cerr := secure.CanonicalPinKeys(pins)
	if cerr != nil {
		// parsePinFile named a malformed file; a canonicalization refusal is the
		// same class, and naming it here keeps the count and the enforcement in
		// agreement: neither arms anything.
		fmt.Printf("sender pin list: NOT ARMED -- %v\n", cerr)
		fmt.Println("(messages below are only ATTRIBUTED to their signer, not authenticated)")
		return
	}
	if len(distinct) == 0 {
		// A stated allowlist of zero is a decision, not a failed attempt.
		fmt.Printf("sender pin list: stated EMPTY in %s -- no sender is pinned, so any "+
			"validly-signed envelope decodes and its signer is only ATTRIBUTED\n", mailboxPinsFile)
		return
	}
	fmt.Printf("sender pin list: ARMED -- %d key(s) from %s; mail signed by any other "+
		"key will not decode\n", len(distinct), mailboxPinsFile)
	// THE OLD LINE SAID "IGNORED on dero" AND THAT WAS FALSE IN BOTH DIRECTIONS.
	//
	// It told an operator their allowlist is unenforceable on DERO, while the
	// mailbox lane in fact armed nothing AND refused every signed DERO envelope
	// (measured 2026-12-10: a mailbox with a pin for alice refused alice's own
	// signed envelope as well as mallory's). A caveat that understates coverage
	// is the same defect class as one that overstates it: both leave the reader
	// unable to tell what the pin does. The state is one shape of mail, not one
	// chain, so it is named as such.
	fmt.Println("(on dero this list covers signed ENVELOPES only: a DERO-native " +
		"whisper carries no envelope signer, so it decodes with or without a pin)")
}

// refusalRemedies is the ONE sentence this command can honestly say about a
// cause, keyed by the cause itself. A cause absent from this map gets no
// sentence rather than a borrowed one -- the promise above is that the trailer
// never describes a cause that did not occur.
//
// Every line is a REMEDY, not a restatement of the cause name: the point of the
// trailer is to tell an operator what to do next, and the causes have opposite
// answers.
var refusalRemedies = map[whisper.RefusalCause]string{
	whisper.RefusalUnpinned: "the signer is not in your -pin list; " +
		"pin it if you trust it, or accept the loss -- this is enforcement working",
	whisper.RefusalUndecryptable: "the payload did not authenticate for this key, and the " +
		"envelope format cannot say which of four situations it was (forged signature, " +
		"built for another recipient, damaged ciphertext, wrong key) -- check the channel " +
		"and the key, not the pin list",
	whisper.RefusalNoKey: "this mailbox holds no receive key, so nothing can be opened -- " +
		"pass -key",
	whisper.RefusalUnsigned: "strict mode refused a legacy UNSIGNED envelope that did " +
		"decrypt -- the sender must sign",
	whisper.RefusalInner: "the envelope opened but the inner codec declined the plaintext -- " +
		"the sender's payload is malformed for this build",
	whisper.RefusalUnreported: "the codec could not explain itself -- this is a bug worth " +
		"reporting, not a configuration problem",
	whisper.RefusalNotEnvelope: "the payload was never a signed envelope (a DERO-native " +
		"whisper, an SC message, or plaintext) -- no remedy, it was never yours to refuse",
}

func reportRefusals(m *mailbox.Mailbox) {
	if err := m.RefusalRecordError(); err != nil {
		fmt.Printf("refusals: UNKNOWN — the durable refusal record could not be read: %v\n", err)
		return
	}
	counts := m.RefusalCounts()
	if len(counts) == 0 {
		return
	}
	// THE TOTAL COUNTS ONLY CAUSES THIS BUILD CAN PRODUCE.
	//
	// MEASURED 2026-12-14 with the shipping binary over a mailbox dir holding
	// refusals.json = {"sender_not_pinned": 2, "totally_invented_cause": 999}:
	//
	//     1001 payload(s) were dropped and never reached this inbox:
	//         sender_not_pinned=2 totally_invented_cause=999
	//
	// Two payloads were refused; 999 was a key this build cannot write and
	// cannot name the meaning of. The total is the number an operator acts on,
	// so summing an unattributable count into it states a figure no code path
	// supports -- and the trailer explained one cause, leaving 999 unexplained
	// on screen.
	//
	// Unknown keys are RENDERED, never dropped: a record written by another
	// build holds real refusals, and hiding them would be the ABSENT-vs-ZERO
	// failure this file exists to fix. They are simply kept OUT of the total and
	// named as unrecognised, because "999 payloads were dropped" and "999 sits
	// under a cause this build does not define" have opposite remedies -- audit
	// the mailbox against a build that writes it, versus trust the record.
	known := make([]string, 0, len(counts))
	unknown := make([]string, 0)
	for c := range counts {
		if whisper.IsKnownRefusalCause(c) {
			known = append(known, string(c))
		} else {
			unknown = append(unknown, string(c))
		}
	}
	sort.Strings(known)
	sort.Strings(unknown)
	total := 0
	parts := make([]string, 0, len(known))
	for _, c := range known {
		total += counts[whisper.RefusalCause(c)]
		parts = append(parts, fmt.Sprintf("%s=%d", c, counts[whisper.RefusalCause(c)]))
	}
	unattributed := 0
	unknownParts := make([]string, 0, len(unknown))
	for _, c := range unknown {
		unattributed += counts[whisper.RefusalCause(c)]
		unknownParts = append(unknownParts, fmt.Sprintf("%s=%d", c, counts[whisper.RefusalCause(c)]))
	}
	if len(parts) > 0 {
		fmt.Printf("%d payload(s) were dropped and never reached this inbox: %s\n",
			total, strings.Join(parts, " "))
	} else if len(unknownParts) > 0 {
		fmt.Println("no payload(s) were refused under a cause this build defines")
	}
	if len(unknownParts) > 0 {
		// Named, counted, and explicitly NOT added to the figure above.
		fmt.Printf("the durable record also holds %d count(s) this build does not "+
			"define (%s), which are NOT included above: another build wrote them, "+
			"and this one cannot say what they mean\n",
			unattributed, strings.Join(unknownParts, " "))
	}
	if len(parts) > 0 {
		// THE TRAILER EXPLAINED ONE CAUSE AND PRINTED UNDER EVERY POPULATION.
		//
		// MEASURED 2026-12-04 with the shipping binary over mailbox dirs that
		// differed only in refusals.json:
		//
		//   {"undecryptable": 3}                        -> trailer said sender_not_pinned
		//   {"no_receive_key": 1}                       -> trailer said sender_not_pinned
		//   {"sender_not_pinned": 5, "undecryptable": 2} -> same trailer
		//
		// Two of those populations contain NO sender_not_pinned count at all, so
		// the one sentence an operator is given describes a cause that did not
		// occur and says nothing about the causes that did. That is this file's
		// own standing defect -- one rendering for different facts -- and it is
		// worst exactly here, on the surface whose stated purpose is telling an
		// operator WHY mail was dropped.
		//
		// The remedies are opposite and only one is ever right:
		//
		//   sender_not_pinned   a human refused a signer the mailbox does not
		//                       trust -> pin it, or accept the loss
		//   undecryptable       the payload did not authenticate, and the format
		//                       cannot say which of four situations it was
		//                       -> check the channel, not the pin list
		//   no_receive_key      the operator did not pass -key -> pass it
		//
		// Naming only the first sends the reader to inspect a pin list when the
		// fix is a flag. So the trailer now states the general fact (true of every
		// refusal) and then explains ONLY the causes present in this record.
		//
		// Nothing is dropped: a cause whose remedy this build cannot state is
		// still listed by NAME with its count above, which is the honest limit of
		// what this command knows. A cause it has no sentence for simply gets no
		// sentence rather than a borrowed one.
		fmt.Println("(a refusal is enforcement, not an outage -- the payload was " +
			"deliberately not admitted to this inbox, which is never the same fact " +
			"as the mailbox being down)")
		for _, c := range known {
			if remedy, ok := refusalRemedies[whisper.RefusalCause(c)]; ok {
				fmt.Printf("  %s: %s\n", c, remedy)
			}
		}
	}
}
