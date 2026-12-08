package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/invite"
	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/ratchet"
)

// sayEmptyRead states WHY a read subcommand printed no rows.
//
// The store's own shape decides the sentence, never the row count alone: a row
// count of zero is the OUTCOME, and deriving the reason from the outcome is how
// this tree has repeatedly printed the wrong one. state.StoreExisted is the only
// field that separates "wrong path" from "quiet store", so it is stated FIRST --
// a reader who stops at the first clause still has the distinction that matters.
//
// The sentence goes to stdout, not stderr: rc is 0 in every case here, so a
// caller reading only stderr would still see nothing -- and "nothing" is exactly
// what this function exists to stop being ambiguous.
func sayEmptyRead(sub string, state maildb.ReadState, dbPath string) {
	if !state.StoreExisted {
		fmt.Printf("mail %s: no rows, and NO STORE EXISTS at %s -- nothing has ever "+
			"been written there, so this is not evidence the mailbox is quiet\n",
			sub, dbPath)
		return
	}
	if state.StoreIsEmpty() {
		fmt.Printf("mail %s: no rows, and the store at %s exists and holds nothing "+
			"(0 contacts, 0 threads, 0 messages) -- a real answer, not a missing file\n",
			sub, dbPath)
		return
	}
	// The store holds data and this read still matched none of it. The shape is
	// stated so both causes -- a filter too narrow, or data living on an axis
	// this subcommand does not read -- are visible without a second command.
	fmt.Printf("mail %s: no rows matched, and the store at %s is NOT empty "+
		"(%d contacts, %d threads, %d messages) -- the QUERY is empty, not the store\n",
		sub, dbPath, state.Contacts, state.Threads, state.Messages)
}

// sayPurgeResult states WHICH of four situations a purge actually met.
//
// MEASURED 2026-12-22 against mailcmd.go blob 42ac264c, driving the real CLI:
// four distinct store states -- a path that never existed, an existing store
// holding a contact and no messages, an existing empty store, and a store
// holding three messages ALL newer than the cutoff -- each printed the identical
// line
//
//	purged 0 message(s) older than 720h0m0s
//
// byte for byte (ONE sha256 across all four, 65e9be4e). The populations do not
// share a next action, so one sentence cannot serve all four:
//
//	no store at that path   a wrong -db. `Open` MkdirAlls the parent, so the
//	                        operator is left with an empty directory where a
//	                        store should be, and a zero here reads as "already
//	                        tidy" when nothing has ever been written.
//	store holds no messages there was never anything to bound, and the run
//	                        says nothing about the cutoff the user passed.
//	messages, none old     the cutoff is too recent. The retained data is what
//	                        the user asked to keep, and the store was not even
//	                        rewritten (verified byte-identical).
//	removed > 0            the only one of the four that is a measurement of
//	                        this run's own work.
//
// Every count is always stated, zero included, because ABSENT and ZERO are
// different facts and this package keeps closing the places they collapsed into
// one integer.
func sayPurgeResult(removed, eligible int, before maildb.ReadState, dbPath string, olderThan time.Duration) {
	switch {
	case !before.StoreExisted:
		fmt.Printf("purged 0 message(s): NO STORE EXISTS at %s -- nothing has ever "+
			"been written there, so this is not evidence the store holds nothing worth "+
			"removing (its parent directory may have just been created by this run). "+
			"Retained data is NOT bounded by it\n", dbPath)
	case before.Messages == 0:
		fmt.Printf("purged 0 of 0 message(s): the store at %s exists and holds no "+
			"messages at all (%d contact(s), %d thread(s)) -- there was nothing to "+
			"bound, so this says nothing about the %s cutoff\n",
			dbPath, before.Contacts, before.Threads, olderThan)
	case removed == 0:
		fmt.Printf("purged 0 of %d message(s): every message in the store at %s is "+
			"NEWER than the %s cutoff, so the store was left untouched -- the cutoff "+
			"is too recent, and only a wider one reaches the oldest message still on "+
			"disk\n", before.Messages, dbPath, olderThan)
	default:
		fmt.Printf("purged %d of %d message(s) older than %s from %s; %d message(s) "+
			"newer than the cutoff remain\n",
			removed, eligible, olderThan, dbPath, before.Messages-removed)
	}
}

// msgMail groups the local mail-store commands (address book + allowlist,
// conversation/thread view, and local search over indexed decrypted
// messages). Everything is endpoint-local: the maildb JSON lives on your
// machine and never leaves it.
//
// Usage:
//
//	spore msg mail -db PATH add -addr ADDR [-nick NAME] [-pinned HEX]
//	spore msg mail -db PATH list
//	spore msg mail -db PATH block -addr ADDR
//	spore msg mail -db PATH unblock -addr ADDR
//	spore msg mail -db PATH threads
//	spore msg mail -db PATH search QUERY
func msgMail(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: spore msg mail -db PATH add|list|block|unblock|threads|search|purge [flags]")
		return
	}
	// Flags may appear before OR after the subcommand. Walk the args and
	// split off the first bare (non-flag, non-flag-value) token as the
	// subcommand; keep flags and their values intact in `rest`.
	sub := ""
	rest := []string{}
	expectValue := false
	for _, a := range args {
		if sub == "" && !expectValue && !strings.HasPrefix(a, "-") {
			sub = a
			continue
		}
		rest = append(rest, a)
		// A flag that takes a value consumes the next token; the next bare
		// token after that is a candidate subcommand. Track only the flags
		// defined below that take values.
		if !expectValue && strings.HasPrefix(a, "-") && !strings.Contains(a, "=") &&
			(a == "-db" || a == "-addr" || a == "-nick" || a == "-pinned" ||
				a == "-phrase" || a == "-peer" || a == "-thread" || a == "-older-than" ||
				a == "-any" || a == "-not") {
			expectValue = true
			continue
		}
		expectValue = false
	}
	if sub == "" {
		fmt.Fprintln(os.Stderr, "usage: spore msg mail -db PATH add|list|block|unblock|threads|search|purge [flags]")
		return
	}
	fs := flag.NewFlagSet("msg mail "+sub, flag.ExitOnError)
	dbPath := fs.String("db", "", "path to the local mail store (maildb JSON)")
	addr := fs.String("addr", "", "chain address")
	nick := fs.String("nick", "", "contact nickname")
	pinned := fs.String("pinned", "", "out-of-band pinned signing public key hex")
	inviteToken := fs.String("invite", "", "add a contact from a spore invite token (verifies the signature and fills -addr/-nick/-pinned)")
	phrase := fs.String("phrase", "", "exact case-insensitive phrase to search for")
	searchPeer := fs.String("peer", "", "scope search to this sender/peer address (exact)")
	searchThread := fs.String("thread", "", "scope search to this session id hex (exact)")
	searchAny := fs.String("any", "", "comma-separated tokens where ANY one may appear (OR group)")
	searchNot := fs.String("not", "", "comma-separated tokens that must NOT appear")
	olderThan := fs.Duration("older-than", 0, "purge: delete indexed messages older than this duration (e.g. 30d is not supported by Go durations — use 720h)")
	_ = fs.Parse(rest)
	if *dbPath == "" {
		// Fall back to the config's maildb path (onboarding default).
		if cfg, cerr := LoadConfig(configPath("")); cerr == nil && cfg != nil && cfg.Maildb != "" {
			*dbPath = cfg.Maildb
		}
	}
	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, "mail: -db PATH is required (or set maildb in ~/.spore/config.json via `spore init`)")
		os.Exit(2)
	}
	db, err := maildb.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mail:", err)
		os.Exit(2)
	}
	switch sub {
	case "add":
		// Fields supplied by an invite, if one was given. Declared outside the
		// invite branch so the contact write below can use them in both paths.
		var (
			invPrekeyURL    string
			invBundle       *ratchet.SPKBundle
			invFabricSeed   string
			invFabricRelays string
		)
		// An invite fills the contact fields itself, after verifying that the
		// signature is valid and the bundle is bound to the pinned key. The
		// explicit flags remain available for out-of-band pinning without an
		// invite (the original onboarding path).
		if *inviteToken != "" {
			inv, verr := invite.DecodeAndVerify(*inviteToken, time.Now())
			if verr != nil {
				fmt.Fprintf(os.Stderr, "mail add: invite rejected: %v\n", verr)
				os.Exit(2)
			}
			if *addr != "" && *addr != inv.Address {
				fmt.Fprintf(os.Stderr, "mail add: -addr %s conflicts with the invite's address %s\n", *addr, inv.Address)
				os.Exit(2)
			}
			if *pinned != "" && *pinned != inv.PinnedSig {
				fmt.Fprintln(os.Stderr, "mail add: -pinned conflicts with the invite's pinned key")
				os.Exit(2)
			}
			*addr = inv.Address
			*pinned = inv.PinnedSig
			if *nick == "" {
				*nick = inv.Name
			}
			// Record the prekey route so `send-e2 -to <nick>` needs no
			// -bundle/-bundle-url at all. PrekeyURL is preferred at send time
			// (fresh single-use prekey); the embedded bundle is the offline
			// fallback.
			invPrekeyURL = inv.PrekeyURL
			invBundle = &inv.Bundle
			invFabricSeed = inv.FabricSeed
			invFabricRelays = inv.FabricRelays
			fmt.Printf("invite verified (fingerprint %s)\n", inv.Fingerprint())
			if inv.PrekeyURL != "" {
				fmt.Printf("  prekey URL  %s\n", inv.PrekeyURL)
			}
			if inv.Bundle.OPKPub != nil {
				fmt.Println("  prekey      single-use (embedded) — this invite reaches ONE sender")
			}
			if inv.Name == "" {
				fmt.Println("  note        the invite carries no name — add one with -nick if you want")
			}
		}
		if *addr == "" {
			fmt.Fprintln(os.Stderr, "mail add: -addr required (or -invite TOKEN)")
			os.Exit(2)
		}
		if err := db.UpsertContact(maildb.Contact{
			Address:      *addr,
			Nickname:     *nick,
			Pinned:       *pinned,
			PrekeyURL:    invPrekeyURL,
			Bundle:       invBundle,
			FabricSeed:   invFabricSeed,
			FabricRelays: invFabricRelays,
		}); err != nil {
			fmt.Fprintln(os.Stderr, "mail add:", err)
			os.Exit(2)
		}
		fmt.Printf("contact %s added\n", *addr)
	case "list":
		contacts := db.Contacts()
		for _, c := range contacts {
			flag := " "
			if c.Blocked {
				flag = "X"
			}
			fmt.Printf("%s %-40s %s %s\n", flag, c.Address, c.Nickname, c.Pinned)
		}
		if len(contacts) == 0 {
			sayEmptyRead("list", db.ReadState(), *dbPath)
		}
	case "block":
		if *addr == "" {
			fmt.Fprintln(os.Stderr, "mail block: -addr required")
			os.Exit(2)
		}
		c, ok := db.Contact(*addr)
		if !ok {
			c = maildb.Contact{Address: *addr}
		}
		c.Blocked = true
		if err := db.UpsertContact(c); err != nil {
			fmt.Fprintln(os.Stderr, "mail block:", err)
			os.Exit(2)
		}
		fmt.Printf("contact %s blocked\n", *addr)
	case "unblock":
		if *addr == "" {
			fmt.Fprintln(os.Stderr, "mail unblock: -addr required")
			os.Exit(2)
		}
		c, ok := db.Contact(*addr)
		if !ok {
			fmt.Fprintln(os.Stderr, "mail unblock: unknown contact")
			os.Exit(2)
		}
		c.Blocked = false
		if err := db.UpsertContact(c); err != nil {
			fmt.Fprintln(os.Stderr, "mail unblock:", err)
			os.Exit(2)
		}
		fmt.Printf("contact %s unblocked\n", *addr)
	case "threads":
		threads := db.Threads()
		for _, t := range threads {
			fmt.Printf("%s peer=%s msgs=%d last=%d\n", t.SessionID, t.Peer, t.Count, t.LastAt)
		}
		// AN EMPTY LISTING MUST SAY WHICH EMPTINESS IT IS. Printing nothing
		// for both is the absent-vs-zero class on the read axis: a wrong -db
		// path and a store that has simply seen no traffic produced the same
		// rc 0 and the same silent stdout.
		if len(threads) == 0 {
			sayEmptyRead("threads", db.ReadState(), *dbPath)
		}
	case "search":
		// Remaining args (rest) are the query tokens after the subcommand
		// and any flags. Build a SearchQuery: all bare tokens are AND terms;
		// -peer/-thread/-txid scope exactly; -phrase is the exact substring.
		q := maildb.SearchQuery{}
		for _, tok := range fs.Args() {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			q.All = append(q.All, strings.ToLower(tok))
		}
		for _, tok := range strings.Split(*searchAny, ",") {
			if tok = strings.TrimSpace(strings.ToLower(tok)); tok != "" {
				q.AnyOf = append(q.AnyOf, tok)
			}
		}
		for _, tok := range strings.Split(*searchNot, ",") {
			if tok = strings.TrimSpace(strings.ToLower(tok)); tok != "" {
				q.Not = append(q.Not, tok)
			}
		}
		if *phrase != "" {
			q.Phrase = *phrase
		}
		if *searchPeer != "" {
			q.Peer = *searchPeer
		}
		if *searchThread != "" {
			q.Thread = *searchThread
		}
		if len(q.All) == 0 && q.Phrase == "" && q.Peer == "" && q.Thread == "" {
			fmt.Fprintln(os.Stderr, "mail search: query required")
			os.Exit(2)
		}
		terms := q.All
		if q.Phrase != "" {
			terms = append(terms, q.Phrase)
		}
		hits := db.Search(q)
		for _, m := range hits {
			fmt.Printf("%s %s %s: %s\n", m.TxID, m.Peer, m.SessionID, db.Highlight(m.Snippet, terms))
		}
		// "the query matched nothing" and "there is nothing to match
		// against" are different answers with different next moves, and both
		// printed nothing at all.
		if len(hits) == 0 {
			sayEmptyRead("search", db.ReadState(), *dbPath)
		}
	case "purge":
		if *olderThan <= 0 {
			fmt.Fprintln(os.Stderr, "mail purge: -older-than required (e.g. -older-than 720h)")
			os.Exit(2)
		}
		cutoff := time.Now().Add(-*olderThan)
		// The store's own shape decides the sentence, exactly as sayEmptyRead does
		// for the read subcommands. A bare count of zero is the OUTCOME of four
		// situations whose next actions point in four directions.
		before := db.ReadState()
		eligible := 0
		for _, mm := range db.Messages() {
			if mm.At < cutoff.Unix() {
				eligible++
			}
		}
		n, err := db.Purge(cutoff)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mail purge:", err)
			os.Exit(2)
		}
		sayPurgeResult(n, eligible, before, *dbPath, *olderThan)
	default:
		fmt.Fprintf(os.Stderr, "mail: unknown subcommand %q (want add|list|block|unblock|threads|search|purge)\n", sub)
		os.Exit(2)
	}
}
