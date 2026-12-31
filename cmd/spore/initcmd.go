package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/secure"
)

// initcmd — one-shot onboarding. Generates the complete E2 identity kit in
// one directory, writes config.json so every subsequent command is short,
// and prints the two things the user must do next (share bundle+pinned-sig
// out-of-band; run recv-e2). No flags required beyond the optional -dir.
//
//	spore init [-dir ~/.spore] [-opks 50] [-chain dero] [-store URL]
//
// Everything is created 0600 (private) except bundle.json (0644 — it is
// public by design: it contains only public keys + a signature).
func initcmd(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "", "spore home directory (default ~/.spore or $SPORE_HOME)")
	opks := fs.Int("opks", 50, "how many one-time prekeys to pre-generate")
	chainName := fs.String("chain", "dero", "default pointer carrier (evm selects Base mainnet, chain 8453)")
	storeURL := fs.String("store", "", "default off-chain body store URL (your mailbox or a relay you trust; can be set later in config.json)")
	mailboxContract := fs.String("mailbox-contract", "", "EVM: default MyceliumMailbox contract address for -chain evm (stored as evm_mailbox in config.json; default: the shipped per-chain address when one exists for this chain; -mailbox-contract= opts out — also editable later, see docs/LIVE_NODES.md §3)")
	force := fs.Bool("force", false, "re-initialize even if the directory already has an identity (DESTRUCTIVE: regenerates keys; old sessions become undecryptable)")
	_ = fs.Parse(args)

	home := *dir
	if home == "" {
		d, err := DefaultConfigDir()
		check(err)
		home = d
	}
	cfgFile := filepath.Join(home, "config.json")
	identityFile := filepath.Join(home, "identity.key")

	// Refuse to clobber an existing identity without -force: losing the
	// identity key loses every conversation and every contact's pinned
	// trust. This is the one mistake onboarding must make impossible.
	if _, err := os.Stat(identityFile); err == nil && !*force {
		check(fmt.Errorf("%s already exists — refusing to overwrite your identity (use -force ONLY if you understand that old sessions and pinned trust are lost)", identityFile))
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		check(err)
	}

	key := func(name string) []byte {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			check(err)
		}
		writePrivate(filepath.Join(home, name), b)
		return b
	}

	ik := key("identity.key")
	sk := key("spk.key")
	key("state.key")
	// Dedicated body-store signing key for the serverless nostr:// store.
	// SEPARATE from identity/spk/state on purpose: publishing bodies to a
	// public relay commons is linkable by pubkey, so reusing the ratchet
	// identity or a chain key would let a relay tie your storage activity
	// to your messaging identity. `panic` wipes it along with the rest.
	storeKeyFile := filepath.Join(home, "store.key")
	key("store.key")

	// Pinned sig: the PUBLIC half others pin out-of-band to verify our
	// bundles. Derived from the identity key (same identity, one sig key —
	// docs/RATCHET.md §3), so it never has to be shared as a secret.
	sigPub, err := secure.SigPubOf(ik)
	check(err)

	// OPK pool + single-use public batch: pre-generate one-time prekeys so
	// the first N strangers each get a full 4-DH X3DH. PRIVATES go to the
	// local pool (0600, consume-once); PUBLIC pre-signed bundles go to
	// batch.json, ready for `prekeybatch push` so your mailbox can serve
	// one bundle per sender (GET /prekey pops single-use).
	poolPath := filepath.Join(home, "opk-pool.json")
	pool, err := ratchetwire.NewPersistentOPKPool(poolPath)
	check(err)
	batches := make([]ratchet.SPKBundle, 0, *opks)
	for id := uint32(1); id <= uint32(*opks); id++ {
		var opk [32]byte
		if _, err := rand.Read(opk[:]); err != nil {
			check(err)
		}
		b, err := ratchet.BuildBundle(ik, sk, 1, &opk, id)
		check(err)
		if err := pool.Add(id, opk); err != nil {
			check(err)
		}
		batches = append(batches, *b)
	}
	batchPath := filepath.Join(home, "batch.json")
	batchRaw, err := json.MarshalIndent(struct {
		Bundles []ratchet.SPKBundle `json:"bundles"`
	}{batches}, "", "  ")
	check(err)
	if err := os.WriteFile(batchPath, append(batchRaw, '\n'), 0600); err != nil {
		check(err)
	}

	// Public IDENTITY CARD for out-of-band sharing: what a contact pins.
	// Deliberately NOT called bundle.json — `send-e2 -bundle` expects an
	// ratchet.SPKBundle (a different shape), and a same-named file that the
	// wrong flag rejects is a guaranteed onboarding dead end. The shareable
	// prekey bundles live in batch.json (pushed to your mailbox) and are
	// fetched by senders with -bundle-url.
	cardPath := filepath.Join(home, "identity-card.json")
	pub := map[string]string{
		"ik_pub":     hex.EncodeToString(mustPub(ik)),
		"pinned_sig": hex.EncodeToString(sigPub),
	}
	raw, err := json.MarshalIndent(pub, "", "  ")
	check(err)
	if err := os.WriteFile(cardPath, append(raw, '\n'), 0644); err != nil {
		check(err)
	}

	// Per-chain default MyceliumMailbox contract (EVM): once set, every
	// -chain evm E2 command uses contract delivery + Inbox-log discovery
	// without retyping -mailbox. Resolution order (v0.9.0 must-do #3):
	//	//  1. the user's explicit -mailbox-contract value — honored on ANY
	//     chain (the default carrier may be dero while evm commands are
	//     still used later), INCLUDING the explicit-empty opt-out
	//     (-mailbox-contract= ships NO address, so an operator on their
	//     own deployment is never silently pointed at the project's);
	//  2. otherwise — and only when the kit's default carrier is EVM — the
	//     shipped per-chain default from internal/evm's registry,
	//     populated only for chains whose LIVE_NODES §3 deployment
	//     receipt exists (the registry gate test blocks a default without
	//     its receipt);
	//  3. otherwise empty. Non-EVM chains never get a SHIPPED default.
	evmmSetExplicitly := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mailbox-contract" {
			evmmSetExplicitly = true
		}
	})
	evmMailboxDefault := *mailboxContract
	if evmMailboxDefault == "" && !evmmSetExplicitly && strings.EqualFold(*chainName, "evm") {
		evmMailboxDefault = evm.DefaultMailboxContract(chainIDForDefault(*chainName))
	}

	cfg := Config{
		Dir:       home,
		Identity:  identityFile,
		SPK:       filepath.Join(home, "spk.key"),
		OpkPool:   poolPath,
		StoreKey:  storeKeyFile,
		StateDir:  filepath.Join(home, "state"),
		StateKey:  filepath.Join(home, "state.key"),
		PinnedSig: hex.EncodeToString(sigPub),
		Chain:     *chainName,
		Store:     *storeURL,
		Maildb:    filepath.Join(home, "mail.json"),

		EVMMailbox: evmMailboxDefault,
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		check(err)
	}
	cfgRaw, err := json.MarshalIndent(cfg, "", "  ")
	check(err)
	if err := os.WriteFile(cfgFile, append(cfgRaw, '\n'), 0600); err != nil {
		check(err)
	}

	fmt.Printf("spore initialized in %s\n", home)
	fmt.Printf("  identity   %s\n", identityFile)
	fmt.Printf("  spk        %s\n", filepath.Join(home, "spk.key"))
	fmt.Printf("  opk pool   %s (%d private keys)\n", poolPath, *opks)
	fmt.Printf("  batch      %s (%d single-use PUBLIC bundles, ready to push)\n", batchPath, *opks)
	fmt.Printf("  state key  %s\n", filepath.Join(home, "state.key"))
	fmt.Printf("  config     %s\n", cfgFile)
	fmt.Println()
	fmt.Printf("your public identity card (share OUT-OF-BAND so contacts can pin you):\n")
	fmt.Printf("  pinned-sig: %s\n", hex.EncodeToString(sigPub))
	fmt.Printf("  card:       %s\n", cardPath)
	fmt.Println()
	if strings.EqualFold(*chainName, "evm") && !evmmSetExplicitly && evmMailboxDefault != "" {
		fmt.Printf("Base mainnet (8453) mailbox: %s\n", evmMailboxDefault)
		fmt.Println("Use a Base RPC and a loopback spore evm-proxy. Both wallets need ETH for gas.")
		fmt.Println("Delivery metadata is public. Burn clears the slot, but transaction history remains.")
	}
	fmt.Println("next steps:")
	fmt.Println("  1. self-host or use the hosted mailbox; the device keeps the keys:")
	fmt.Printf("       spore prekeybatch push -in %s -mailbox https://HOST/u/USER -token TOKEN\n", batchPath)
	fmt.Println("  2. add a contact from THEIR identity card, so you can message them by name:")
	fmt.Println("       spore msg mail add -addr THEIR_ADDR -nick alice -pinned THEIR_PINNED_SIG")
	fmt.Println("  3. receive locally (foreground; Ctrl-C stops):")
	fmt.Println("       spore msg recv-e2 -store https://HOST/u/USER -store-token TOKEN")
	fmt.Println("  4. send — by nickname (address + pinned sig come from your address book):")
	fmt.Println("       spore msg send-e2 -to alice -bundle-url https://THEIR-HOST/u/alice/prekey")
	fmt.Println("     (plaintext via -msg-file or stdin — never argv)")
	fmt.Println("  5. optional arrival alert: see docs/NOTIFICATIONS.md")
	fmt.Println()
	fmt.Println("no mailbox? use the serverless body store instead:")
	fmt.Printf("       spore msg send-e2 -to alice -bundle FILE -store nostr://relay.damus.io,nos.lol\n")
	fmt.Printf("       (uses the dedicated store key at %s)\n", storeKeyFile)
}

// chainIDForDefault resolves the chain selector for the shipped
// default-mailbox registry. Today "evm" means Base mainnet (LIVE_NODES §3's
// documented first target); a future per-chain network selector can replace
// this mapping without touching callers.
func chainIDForDefault(chainName string) uint64 {
	if strings.EqualFold(chainName, "evm") {
		return 8453 // Base mainnet
	}
	return 0
}

func writePrivate(path string, secret []byte) {
	if err := os.WriteFile(path, []byte(hex.EncodeToString(secret)+"\n"), 0600); err != nil {
		check(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		check(err)
	}
}

func mustPub(priv []byte) []byte {
	kp, err := crypto.KeyPairFromPriv(priv)
	check(err)
	return kp.Pub
}
