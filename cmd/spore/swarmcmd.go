package main

// swarmcmd implements `spore share` and `spore fetch`: one file of any size,
// split into encrypted content-addressed pieces in any body store, and fetched
// back with every byte verified (internal/swarm, docs/SWARM.md).
//
// The ticket a share produces is the secret: whoever holds it can read the file
// for as long as any store keeps the pieces. So it never touches argv, stdout or
// a log line. `share` writes it to a new 0600 file; `fetch` reads it from a file
// or stdin. Sending it to a contact is the job of the forward-private message
// path (`spore msg send-e2 -msg-file TICKET`), not of this command.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/nostr"
	"github.com/liqdmetal/spore/internal/peerstore"
	"github.com/liqdmetal/spore/internal/store"
	"github.com/liqdmetal/spore/internal/swarm"
)

// storeBodyLimit is the largest body a share may store through a -store URL
// and still have it served back, per carrier. These are the READ caps of each
// backend's Get: a body above one is accepted by some writers and then refused
// on every fetch, which is a share nobody can open.
//
//	disk://, sporepeer://, iroh://   20 MiB  (DiskStore.Get, the peer server, the iroh sidecar)
//	nostr://                         256 KiB (nostr.DefaultMaxBody)
//	http(s)://                       64 KiB  (HTTPStore.Get's per-body read cap)
//
// peer:// is refused: it is a receive-only direct fetch with no put leg a share
// could use.
func storeBodyLimit(url string) (int, error) {
	switch {
	case strings.HasPrefix(url, "disk://"), strings.HasPrefix(url, "sporepeer://"), strings.HasPrefix(url, "iroh://"):
		return 20 << 20, nil
	case strings.HasPrefix(url, "nostr://"):
		return nostr.DefaultMaxBody, nil
	case strings.HasPrefix(url, "peer://"):
		return 0, errors.New("-store peer:// is receive-only: share into the hold your `spore serve -dir` serves (-store disk://<that dir>), and the contact fetches with -store sporepeer://<your-addr>")
	case strings.HasPrefix(url, "http://"), strings.HasPrefix(url, "https://"):
		return 64 << 10, nil
	}
	return 0, fmt.Errorf("-store %q: unknown scheme", url)
}

// defaultPieceSize is the default piece size for a carrier: 4 MiB, or the
// largest multiple of the padding bucket whose sealed piece fits the carrier's
// body limit, whichever is smaller.
func defaultPieceSize(maxBody int) uint32 {
	fit := (maxBody - 16) / swarm.PadBucket * swarm.PadBucket
	return uint32(min(fit, swarm.DefaultPieceSize))
}

func sharecmd(args []string) {
	if err := runShare(args, os.Stdout, time.Now); err != nil {
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprintln(os.Stderr, "spore share:", err)
			shareUsage()
			os.Exit(2)
		}
		logFatal(fmt.Errorf("spore share: %w", err))
	}
}

func fetchcmd(args []string) {
	if err := runFetch(args, os.Stdin, os.Stdout); err != nil {
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprintln(os.Stderr, "spore fetch:", err)
			fetchUsage()
			os.Exit(2)
		}
		logFatal(fmt.Errorf("spore fetch: %w", err))
	}
}

// usageError marks a mistake in how the command was called (exit 2 and the
// usage text), as opposed to a failure while doing the work.
type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func shareUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  spore share -store URL -file F -ticket-out F [-ttl 168h] [-piece-size BYTES] [-name NAME | -no-name]
              [-store-token T] [-store-key F] [-store-dir D]
      encrypt F as content-addressed pieces in the body store and write the
      ticket (the ONLY way to read the file) to a new 0600 file. Send it with
      spore msg send-e2 ... -msg-file TICKET. Pieces compost after -ttl.
      To serve it yourself: run spore serve -dir HOLD and share with
      -store disk://HOLD; your contact fetches with -store sporepeer://<your-addr>.`)
}

func fetchUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  spore fetch [-store URL] [-holders HOST:PORT,...] [-holder-records FILE] -ticket-file F|-
              (-out FILE | -out-dir DIR | -info | -print-topic)
              [-parallel 4] [-cache-dir DIR] [-max-size BYTES] [-store-token T] [-store-key F] [-store-dir D]
      fetch the file a ticket names and verify every byte. The output appears
      only once the whole file verified. -cache-dir keeps the verified pieces:
      a second run resumes from them, and pointing it at your spore serve -dir
      hold serves the file onward to the next contact. -info prints the length
      and name without fetching any piece.
      -holders adds spore serve nodes (sporepeer listeners) that hold some or
      all of the pieces. Pieces are spread across -store and every holder; a
      holder that serves bytes that do not hash to the piece it was asked for
      is dropped for the rest of the fetch. -parallel sets how many pieces are
      in flight (and so how many sit in memory).
      -holder-records reads signed holder records exported by mycelium
      (relay_substrate.spore_swarm.export) and adds every valid one for this
      ticket's topic, independent operators first. -print-topic prints the
      topic a holder announces under (give it to a seed-only holder instead
      of the ticket) and fetches nothing.`)
}

func runShare(args []string, stdout io.Writer, now func() time.Time) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerE2StoreFlags(fs)
	file := fs.String("file", "", "file to share")
	ticketOut := fs.String("ticket-out", "", "new file to write the ticket to (0600; refused if it exists)")
	ttl := fs.Duration("ttl", 7*24*time.Hour, "how long the stores keep the pieces")
	pieceSize := fs.Uint("piece-size", 0, "plaintext bytes per piece, a multiple of 1024 (default: 4 MiB, or less where the -store carrier caps bodies)")
	name := fs.String("name", "", "file name to suggest to the recipient (default: the base name of -file)")
	noName := fs.Bool("no-name", false, "suggest no file name")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	switch {
	case fs.NArg() > 0:
		return usageError{fmt.Sprintf("unexpected argument %q", fs.Arg(0))}
	case *file == "":
		return usageError{"-file is required"}
	case *ticketOut == "":
		return usageError{"-ticket-out is required: the ticket is a secret and is never printed"}
	case *ttl <= 0:
		return usageError{"-ttl must be positive: a share with no deadline is never composted"}
	case *noName && *name != "":
		return usageError{"-name and -no-name contradict each other"}
	case *pieceSize > swarm.MaxPieceSize:
		return usageError{fmt.Sprintf("-piece-size %d is over the %d maximum", *pieceSize, swarm.MaxPieceSize)}
	}
	opts := e2StoreOptionsFromFlags(fs)
	limit, err := storeBodyLimit(opts.URL)
	if err != nil {
		return usageError{err.Error()}
	}
	ps := uint32(*pieceSize)
	if ps == 0 {
		ps = defaultPieceSize(limit)
	}
	suggested := ""
	if !*noName {
		suggested = *name
		if suggested == "" {
			suggested = filepath.Base(*file)
		}
	}
	if err := swarm.ValidName(suggested); err != nil {
		return usageError{fmt.Sprintf("%v (pick another with -name, or -no-name)", err)}
	}

	in, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", *file)
		}
		if most := swarm.MaxFileFor(limit, ps, len(suggested)); uint64(fi.Size()) > most {
			return fmt.Errorf("%s is %d bytes; through %s at %d-byte pieces a share holds at most %d (a larger -piece-size, or a carrier with a larger body limit, raises it)",
				*file, fi.Size(), schemeOf(opts.URL), ps, most)
		}
	}
	// Claim the ticket file before storing anything: a share whose ticket
	// cannot be written is a set of bodies nobody can ever open.
	tf, err := os.OpenFile(*ticketOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("ticket file: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			tf.Close()
			os.Remove(*ticketOut)
		}
	}()

	st, err := newE2BodyStore(opts)
	if err != nil {
		return usageError{err.Error()}
	}
	if c, ok := st.(io.Closer); ok {
		defer c.Close()
	}
	deadline := now().Add(*ttl)
	ticket, m, err := swarm.Share(st, bufio.NewReaderSize(in, 1<<20), swarm.Options{
		PieceSize: ps, Name: suggested, Deadline: deadline, MaxBody: limit,
	})
	if err != nil {
		return err
	}
	if _, err := io.WriteString(tf, ticket.String()+"\n"); err != nil {
		return fmt.Errorf("ticket file: %w", err)
	}
	if err := tf.Sync(); err != nil {
		return fmt.Errorf("ticket file: %w", err)
	}
	if err := tf.Close(); err != nil {
		return fmt.Errorf("ticket file: %w", err)
	}
	keep = true
	fmt.Fprintf(stdout, "shared %d bytes as %d piece(s) of %d bytes in %s\n", m.Length, len(m.Pieces), m.PieceSize, schemeOf(opts.URL))
	fmt.Fprintf(stdout, "swarm id %x\n", ticket.SwarmID)
	fmt.Fprintf(stdout, "pieces compost after %s\n", deadline.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "ticket written to %s (0600). It is the only key to the file: send it with spore msg send-e2 -msg-file, never in plain text\n", *ticketOut)
	return nil
}

func runFetch(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerE2StoreFlags(fs)
	ticketFile := fs.String("ticket-file", "", "file holding the ticket, or - for stdin")
	out := fs.String("out", "", "file to write (refused if it exists)")
	outDir := fs.String("out-dir", "", "directory to write into, under the sender's suggested name")
	info := fs.Bool("info", false, "print the file's length and suggested name, fetch no piece")
	printTopic := fs.Bool("print-topic", false, "print the holder topic for this ticket and stop (contacts no store)")
	recordsFile := fs.String("holder-records", "", "JSON file of signed holder records from mycelium (spore_swarm.export)")
	cacheDir := fs.String("cache-dir", "", "directory that keeps verified pieces, for resume and for serving onward")
	maxSize := fs.Uint64("max-size", 0, "refuse a file longer than this many bytes (0 = no cap)")
	holders := fs.String("holders", "", "comma-separated spore serve addresses (host:port) that also hold the pieces")
	parallel := fs.Int("parallel", 4, "pieces in flight at once, 1 to 32")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	modes := 0
	for _, set := range []bool{*out != "", *outDir != "", *info, *printTopic} {
		if set {
			modes++
		}
	}
	switch {
	case fs.NArg() > 0:
		return usageError{fmt.Sprintf("unexpected argument %q", fs.Arg(0))}
	case *ticketFile == "":
		return usageError{"-ticket-file is required (the ticket is never taken from argv)"}
	case modes != 1:
		return usageError{"exactly one of -out, -out-dir, -info or -print-topic is required"}
	case *parallel < 1 || *parallel > swarm.MaxParallel:
		return usageError{fmt.Sprintf("-parallel must be 1 to %d", swarm.MaxParallel)}
	}
	extra, err := parseHolders(*holders)
	if err != nil {
		return usageError{err.Error()}
	}
	ticket, err := readTicket(*ticketFile, stdin)
	if err != nil {
		return err
	}
	if *printTopic {
		fmt.Fprintln(stdout, swarm.Topic(ticket))
		return nil
	}
	if *recordsFile != "" {
		recs, err := readHolderRecords(stdout, *recordsFile, ticket)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, a := range extra {
			seen[a] = true
		}
		for _, r := range recs {
			if !seen[r.Endpoint] {
				seen[r.Endpoint] = true
				extra = append(extra, r.Endpoint)
			}
		}
	}
	opts := e2StoreOptionsFromFlags(fs)
	var pool []swarm.Holder
	if opts.URL != "" || (len(extra) == 0 && *recordsFile == "") {
		st, err := newE2BodyStore(opts)
		if err != nil {
			return usageError{err.Error()}
		}
		if c, ok := st.(io.Closer); ok {
			defer c.Close()
		}
		pool = append(pool, swarm.Holder{Name: schemeOf(opts.URL) + " store",
			Get: func(_ context.Context, cid [32]byte) ([]byte, error) { return st.Get(cid) }})
	}
	for _, addr := range extra {
		pool = append(pool, swarm.Holder{Name: addr, Get: func(ctx context.Context, cid [32]byte) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			return peerstore.Fetch(ctx, addr, cid)
		}})
	}
	p, err := swarm.NewPool(pool...)
	if err != nil {
		return err
	}
	fo := swarm.FetchOptions{MaxLength: *maxSize, Parallel: *parallel}
	if *cacheDir != "" {
		cache, err := store.NewDiskStore(*cacheDir)
		if err != nil {
			return fmt.Errorf("-cache-dir: %w", err)
		}
		fo.Local = cache
		// Kept bodies compost like any other hold entry. A week matches the
		// default share TTL; the cache is a convenience, not an archive.
		fo.Deadline = time.Now().Add(7 * 24 * time.Hour)
	}
	src := p.Source()
	ctx := context.Background()
	defer reportHolders(stdout, p, len(pool) > 1)

	m, err := swarm.OpenManifest(ctx, src, ticket, fo)
	if err != nil {
		return err
	}
	if *info {
		fmt.Fprintf(stdout, "length %d bytes in %d piece(s) of %d bytes\n", m.Length, len(m.Pieces), m.PieceSize)
		fmt.Fprintf(stdout, "suggested name %q\n", m.Name)
		return nil
	}
	path := *out
	if *outDir != "" {
		name := m.Name
		if name == "" || reservedDeviceName(name) {
			name = fmt.Sprintf("swarm-%x.bin", ticket.SwarmID[:8])
		}
		path = filepath.Join(*outDir, name)
	}
	start := time.Now()
	if _, err := swarm.FetchToFile(ctx, src, ticket, path, fo); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "fetched %d bytes in %d piece(s), every piece verified, in %s\n", m.Length, len(m.Pieces), time.Since(start).Round(time.Millisecond))
	fmt.Fprintf(stdout, "wrote %s\n", path)
	return nil
}

// parseHolders splits -holders into host:port addresses. Each needs a port;
// duplicates are refused, since asking one node twice is not two holders.
func parseHolders(list string) ([]string, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range strings.Split(list, ",") {
		a = strings.TrimSpace(a)
		a = strings.TrimPrefix(a, "sporepeer://")
		if host, port, err := net.SplitHostPort(a); err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("-holders: %q is not host:port", a)
		}
		if seen[a] {
			return nil, fmt.Errorf("-holders: %s is listed twice", a)
		}
		seen[a] = true
		out = append(out, a)
	}
	return out, nil
}

// maxRecordsFile bounds the -holder-records file.
const maxRecordsFile = 4 << 20

// maxRecordHolders is how many record holders one fetch will ask.
const maxRecordHolders = 16

// readHolderRecords verifies a mycelium export against this ticket's topic
// and returns the holders to ask, independent ones first. Refused records are
// counted and the first few named; none is fatal, but a file with no valid
// record for this topic is, since the fetch would have nobody to ask.
func readHolderRecords(w io.Writer, path string, ticket swarm.Ticket) ([]swarm.HolderRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordsFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRecordsFile {
		return nil, fmt.Errorf("-holder-records: file is over %d bytes", maxRecordsFile)
	}
	ok, refused, err := swarm.ParseHolderRecords(raw, swarm.Topic(ticket), time.Now().Unix())
	if err != nil {
		return nil, fmt.Errorf("-holder-records: %w", err)
	}
	sel := swarm.SelectHolders(ok, maxRecordHolders)
	fmt.Fprintf(w, "holder records: %d valid for this ticket, %d refused, asking %d\n", len(ok), len(refused), len(sel))
	for i, e := range refused {
		if i == 3 {
			fmt.Fprintf(w, "  ... and %d more refused\n", len(refused)-3)
			break
		}
		fmt.Fprintf(w, "  refused %v\n", e)
	}
	if len(sel) == 0 {
		return nil, fmt.Errorf("-holder-records: no valid record for this ticket's topic")
	}
	return sel, nil
}

// reportHolders prints what each holder supplied, when there was more than
// one, and always names a holder that was dropped.
func reportHolders(w io.Writer, p *swarm.Pool, many bool) {
	for _, r := range p.Report() {
		switch {
		case r.Dropped != nil:
			fmt.Fprintf(w, "holder %s DROPPED: %v\n", r.Name, r.Dropped)
		case many:
			fmt.Fprintf(w, "holder %s served %d, missed %d\n", r.Name, r.Served, r.Misses)
		}
	}
}

// maxTicketFile bounds what readTicket will read: a ticket is 143 bytes, and a
// file this command did not write may be anything.
const maxTicketFile = 4 << 10

// readTicket reads a ticket from a file or stdin. Surrounding whitespace is
// allowed (a file written by `spore share` ends in a newline); anything else
// around the ticket is refused rather than searched through.
func readTicket(path string, stdin io.Reader) (swarm.Ticket, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return swarm.Ticket{}, err
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxTicketFile+1))
	if err != nil {
		return swarm.Ticket{}, err
	}
	if len(raw) > maxTicketFile {
		return swarm.Ticket{}, fmt.Errorf("%w: input is over %d bytes", swarm.ErrTicket, maxTicketFile)
	}
	return swarm.ParseTicket(strings.TrimSpace(string(raw)))
}

// reservedDeviceName reports a name Windows maps to a device rather than a
// file, in any case and with any extension ("nul.txt" is NUL). swarm.ValidName
// leaves this to the command that creates the file, which is here.
func reservedDeviceName(name string) bool {
	base := strings.ToUpper(name)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '0' && base[3] <= '9'
	}
	return false
}

// schemeOf names a -store URL's carrier without its address or credentials.
func schemeOf(url string) string {
	if i := strings.Index(url, "://"); i > 0 {
		return url[:i+3]
	}
	return "the store"
}
