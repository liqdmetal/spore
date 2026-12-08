package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/store"
)

// spore archive — mirror issue bodies across several INDEPENDENT substrates so
// a back-catalogue survives any one of them dying.
//
//	spore archive put   -file BODY [-ipfs URL] [-dir D] [-ttl 0]
//	spore archive get   -cid HEX  -out F [-ipfs URL] [-dir D]
//	spore archive check -cid HEX  [-ipfs URL] [-dir D]
//	spore archive health [-ipfs URL] [-dir D]
//
// WHY NOT JUST IPFS: pinning to ONE node is a single point of failure with
// extra steps. If that node dies and nobody else pinned the CID, the body is
// gone. Durability comes from diversity — the same invariant mycelium's
// substrate fabric is built on: infrastructure may disappear, commitments and
// verifiable evidence must survive.
//
// Integrity is checked LOCALLY on every read: a body is accepted only if
// sha256(body) == the CID asked for. That is what makes it safe to read from
// public infrastructure at all — a lying node is skipped, not trusted.
func archivecmd(args []string) {
	if len(args) == 0 {
		archiveUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "put":
		archivePut(args[1:])
	case "get":
		archiveGet(args[1:])
	case "check":
		archiveCheck(args[1:])
	case "health":
		archiveHealth(args[1:])
	case "-h", "--help":
		archiveUsage()
	default:
		fmt.Fprintf(os.Stderr, "archive: unknown subcommand %q (want put|get|check|health)\n", args[0])
		os.Exit(2)
	}
}

func archiveUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  spore archive put -file BODY [-dir D] [-ipfs http://127.0.0.1:5001] [-iroh IROH_BIN] [-ttl 0]
        (mirror one body to every configured substrate; prints the CID and
         which substrates accepted it)
  spore archive get -cid HEX -out FILE [-dir D] [-ipfs URL] [-iroh IROH_BIN]
        (fetch from the first substrate that serves CID-verified bytes)
  spore archive check -cid HEX [-dir D] [-ipfs URL] [-iroh IROH_BIN]
        (per-substrate availability: how many independent copies exist)
  spore archive health [-dir D] [-ipfs URL] [-iroh IROH_BIN]
        (which substrates are reachable right now)

Substrates are additive: pass -dir for a local mirror, -ipfs for a Kubo
daemon, -iroh for an iroh blob node. Publishing needs at least one; DURABILITY
needs at least two, and
`+"`put`"+` says so plainly when only one accepted.

-ttl 0 means "keep indefinitely" — correct for an archive. Message bodies
that must compost belong on a TTL store, not here: IPFS deletion is
best-effort and any node that fetched a body may keep it forever.`)
}

// buildArchive assembles a MultiStore from the substrate flags.
func buildArchive(dir, ipfsAPI, irohCmd, indexDir string) (*store.MultiStore, error) {
	var subs []store.Substrate

	if dir != "" {
		ds, err := store.NewDiskStore(dir)
		if err != nil {
			return nil, fmt.Errorf("archive: disk substrate: %w", err)
		}
		subs = append(subs, store.Substrate{Name: "disk", Store: ds})
	}
	if ipfsAPI != "" {
		idx := indexDir
		if idx == "" {
			idx = "."
		}
		is, err := store.NewIPFSStore(store.IPFSConfig{
			APIURL:    ipfsAPI,
			IndexPath: strings.TrimRight(idx, "/\\") + "/ipfs-index.json",
			Timeout:   60 * time.Second,
		})
		if err != nil {
			return nil, fmt.Errorf("archive: ipfs substrate: %w", err)
		}
		subs = append(subs, store.Substrate{Name: "ipfs", Store: is})
	}
	if irohCmd != "" {
		idx := indexDir
		if idx == "" {
			idx = "."
		}
		is, err := store.NewIrohStore(store.IrohConfig{
			Cmd:       irohCmd,
			IndexPath: strings.TrimRight(idx, "/\\") + "/iroh-index.json",
		})
		if err != nil {
			return nil, fmt.Errorf("archive: iroh substrate: %w", err)
		}
		subs = append(subs, store.Substrate{Name: "iroh", Store: is})
	}
	if len(subs) == 0 {
		return nil, errors.New("archive: no substrates configured — pass -dir, -ipfs and/or -iroh")
	}
	return store.NewMultiStore(subs...)
}

// archiveFlags declares the substrate flags; the pointers are filled by the
// caller so archivePut/Get/Check/Health all see the same values.
func archiveFlags(fs *flag.FlagSet) (dir, ipfsAPI, iroh, index *string) {
	dir = fs.String("dir", "", "local disk mirror directory")
	ipfsAPI = fs.String("ipfs", "", "Kubo HTTP API URL (e.g. http://127.0.0.1:5001)")
	iroh = fs.String("iroh", "", "Spore Iroh sidecar to use as a substrate (must be on PATH or an absolute path)")
	index = fs.String("index-dir", "", "where to keep the substrate indexes (default: current dir)")
	return
}

func archivePut(args []string) {
	fs := flag.NewFlagSet("archive put", flag.ExitOnError)
	file := fs.String("file", "", "the body file to mirror")
	ttl := fs.Duration("ttl", 0, "retention; 0 = keep indefinitely (archive default)")
	dir, ipfsAPI, irohCmd, index := archiveFlags(fs)
	_ = fs.Parse(args)

	if *file == "" {
		check(errors.New("archive put: -file is required"))
	}
	body, err := os.ReadFile(*file)
	check(err)

	ms, err := buildArchive(*dir, *ipfsAPI, *irohCmd, *index)
	check(err)

	cid := ratchetwire.BodyCID(body)
	// An archive keeps things. A zero TTL must mean "no expiry", not "expired
	// a nanosecond ago", so it is mapped to a far-future deadline explicitly.
	deadline := time.Now().Add(100 * 365 * 24 * time.Hour)
	if *ttl > 0 {
		deadline = time.Now().Add(*ttl)
	}

	rep, err := ms.PutWithReport(cid, body, deadline)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAILED: %v\n", err)
		for name, e := range rep.Failed {
			fmt.Fprintf(os.Stderr, "  %-6s %v\n", name, e)
		}
		os.Exit(1)
	}

	fmt.Printf("cid         %s\n", hex.EncodeToString(cid[:]))
	fmt.Printf("size        %d bytes\n", len(body))
	fmt.Printf("substrates  %s\n", strings.Join(ms.Names(), ", "))
	fmt.Printf("mirrored    %s\n", rep)
	for name, e := range rep.Failed {
		fmt.Printf("  FAILED %-6s %v\n", name, e)
	}
	if !rep.Durable() {
		fmt.Println()
		fmt.Println("WARNING: only ONE substrate holds this body. That is publication,")
		fmt.Println("not durability — add another substrate before relying on it.")
	}
	fmt.Println()
	fmt.Printf("Recover with: spore archive get -cid %s -out FILE ...\n", hex.EncodeToString(cid[:]))
}

func parseCIDFlag(s string) [32]byte {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != 32 {
		check(errors.New("archive: -cid must be 64 hex characters (a 32-byte sha256)"))
	}
	var cid [32]byte
	copy(cid[:], raw)
	return cid
}

func archiveGet(args []string) {
	fs := flag.NewFlagSet("archive get", flag.ExitOnError)
	cidHex := fs.String("cid", "", "the body CID (64 hex)")
	out := fs.String("out", "", "write the body here (default: stdout)")
	dir, ipfsAPI, irohCmd, index := archiveFlags(fs)
	_ = fs.Parse(args)

	if *cidHex == "" {
		check(errors.New("archive get: -cid is required"))
	}
	cid := parseCIDFlag(*cidHex)
	ms, err := buildArchive(*dir, *ipfsAPI, *irohCmd, *index)
	check(err)

	body, err := ms.Get(cid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "UNRECOVERABLE: %v\n", err)
		os.Exit(1)
	}
	if *out == "" {
		os.Stdout.Write(body)
		return
	}
	check(os.WriteFile(*out, body, 0600))
	fmt.Fprintf(os.Stderr, "recovered %d bytes (cid verified) -> %s\n", len(body), *out)
}

func archiveCheck(args []string) {
	fs := flag.NewFlagSet("archive check", flag.ExitOnError)
	cidHex := fs.String("cid", "", "the body CID (64 hex)")
	dir, ipfsAPI, irohCmd, index := archiveFlags(fs)
	_ = fs.Parse(args)

	if *cidHex == "" {
		check(errors.New("archive check: -cid is required"))
	}
	cid := parseCIDFlag(*cidHex)
	ms, err := buildArchive(*dir, *ipfsAPI, *irohCmd, *index)
	check(err)

	avail := ms.Availability(cid)
	states := ms.AvailabilityStates(cid)
	names := make([]string, 0, len(avail))
	for n := range avail {
		names = append(names, n)
	}
	sort.Strings(names)

	copies := 0
	// UNASKED is not MISSING. A substrate that did not answer said NOTHING
	// about whether it holds the body, and reading that silence as absence is
	// how an intact archive gets declared lost.
	unasked := 0
	mismatched := 0
	var unaskedNames []string
	fmt.Printf("cid %s\n\n", *cidHex)
	for _, n := range names {
		mark := "MISSING"
		switch states[n] {
		case store.SubstrateOK:
			mark = "OK"
			copies++
		case store.SubstrateUnasked:
			mark = "UNASKED"
			unasked++
			unaskedNames = append(unaskedNames, n)
		case store.SubstrateMismatch:
			mark = "CORRUPT"
			mismatched++
		}
		fmt.Printf("  %-8s %s\n", n, mark)
	}
	fmt.Printf("\nverified copies: %d\n", copies)
	if unasked > 0 {
		fmt.Printf("%d substrate(s) could not be ASKED (%s), so their copies are "+
			"UNKNOWN rather than absent -- this run does not measure them\n",
			unasked, strings.Join(unaskedNames, ", "))
	}
	if mismatched > 0 {
		fmt.Printf("%d substrate(s) answered with bytes that do NOT hash to this "+
			"cid: purge and mirror that body again\n", mismatched)
	}
	line, code := archiveVerdict(copies, unasked)
	fmt.Println(line)
	if code != 0 {
		os.Exit(code)
	}

}

// archiveVerdict is what `spore archive check` concludes, as a PURE function of
// what the substrates actually said.
//
// IT IS PURE SO THE CONCLUSION CAN BE TESTED, and so the one place that decides
// is one place. The switch it replaces called os.Exit directly, which made the
// verdict unobservable from a test without driving the whole command.
//
// THE VERDICT IT USED TO INVENT. `Availability` mapped EVERY error to false, so
// a substrate that could not be reached was indistinguishable from one that
// answered "not here" -- and this command turned that silence into a claim
// about every substrate: "UNRECOVERABLE: no substrate holds a valid copy",
// exit 1.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O over a three-substrate archive whose
// only copy lived on the substrate that was down:
//
//	Availability = map[down:false good:false missing:false]
//	verified copies 0 | could not be asked 1 | asked and absent 2
//
// The bytes were on that disk the whole time. "How many copies exist" and "how
// many copies could I verify just now" are different questions, and a mirror
// that cannot be reached must not be able to declare an intact archive lost.
//
// EXIT CODES ARE THREE, not two, because the outcomes are three: 0 verified,
// 2 NOT MEASURED (some substrate never answered, so the question was not
// answered), 1 answered-and-absent (a real loss). A caller scripting on this
// must be able to tell "gone" from "I could not look".
func archiveVerdict(copies, unasked int) (string, int) {
	switch {
	case copies == 0 && unasked > 0:
		return "UNVERIFIED: no copy could be verified, but " +
			strconv.Itoa(unasked) + " substrate(s) were never asked -- this " +
			"archive is not shown to be lost, and it is not shown to be safe", 2
	case copies == 0:
		return "UNRECOVERABLE: every substrate answered, and not one holds a " +
			"valid copy.", 1
	case copies == 1:
		return "AT RISK: a single copy is not durable. Mirror it again.", 0
	default:
		return "DURABLE: recoverable from more than one independent substrate.", 0
	}
}

func archiveHealth(args []string) {
	fs := flag.NewFlagSet("archive health", flag.ExitOnError)
	dir, ipfsAPI, irohCmd, index := archiveFlags(fs)
	_ = fs.Parse(args)

	if *ipfsAPI != "" {
		idx := *index
		if idx == "" {
			idx = "."
		}
		is, err := store.NewIPFSStore(store.IPFSConfig{
			APIURL:    *ipfsAPI,
			IndexPath: strings.TrimRight(idx, "/\\") + "/ipfs-index.json",
			Timeout:   15 * time.Second,
		})
		if err != nil {
			fmt.Printf("  ipfs     CONFIG ERROR %v\n", err)
		} else if err := is.Health(); err != nil {
			fmt.Printf("  ipfs     UNREACHABLE  %v\n", err)
		} else {
			fmt.Printf("  ipfs     OK           %d body(ies) indexed\n", is.Len())
		}
	}
	if *irohCmd != "" {
		idx := *index
		if idx == "" {
			idx = "."
		}
		is, err := store.NewIrohStore(store.IrohConfig{
			Cmd:       *irohCmd,
			IndexPath: strings.TrimRight(idx, "/\\") + "/iroh-index.json",
		})
		if err != nil {
			fmt.Printf("  iroh     CONFIG ERROR %v\n", err)
		} else if err := is.Health(); err != nil {
			fmt.Printf("  iroh     UNREACHABLE  %v\n", err)
		} else {
			fmt.Printf("  iroh     OK           %d body(ies) indexed\n", is.Len())
		}
	}
	if *dir != "" {
		ds, err := store.NewDiskStore(*dir)
		if err != nil {
			fmt.Printf("  disk     ERROR        %v\n", err)
		} else {
			fmt.Printf("  disk     OK           %d body(ies)\n", ds.Len())
		}
	}
	if *dir == "" && *ipfsAPI == "" && *irohCmd == "" {
		fmt.Println("no substrates configured (pass -dir, -ipfs and/or -iroh)")
	}
}
