// Command spore is the CLI for the compostable messenger on DERO.
//
// Subcommands:
//
//	demo        in-process send→receive→burn lifecycle (no node)
//	keygen      print a fresh medium-term key (pub + priv hex)
//	daemon      recipient mailbox: durable inbox + chain scanner + decrypt
//	send        encrypt a message, push body to recipient inbox, post anchor
//
// Model A (mailbox): each endpoint runs its own `spore daemon`. Senders push
// the encrypted body straight to the recipient's daemon (the inbox); no shared
// or third-party store ever holds ciphertext for more than one conversation.
// The daemon keeps bodies on disk, reaps them at TTL, and only decrypts a body
// once its anchor appears on-chain.
package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/liqdmetal/spore/internal/anchor"
	"github.com/liqdmetal/spore/internal/backend"
	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/channel"
	"github.com/liqdmetal/spore/internal/crypto"
	derodaemon "github.com/liqdmetal/spore/internal/daemon"
	"github.com/liqdmetal/spore/internal/dero"
	"github.com/liqdmetal/spore/internal/donate"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/longmsg"
	"github.com/liqdmetal/spore/internal/peer"
	"github.com/liqdmetal/spore/internal/safehttp"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/session"
	"github.com/liqdmetal/spore/internal/store"
	"github.com/liqdmetal/spore/internal/whisper"
)

//go:embed web/chat.html
var chatHTML []byte

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if os.Args[1] == "-version" || os.Args[1] == "version" {
		fmt.Printf("spore %s\n", version)
		return
	}
	switch os.Args[1] {
	case "demo":
		demo()
	case "keygen":
		keygen()
	case "provision":
		provisioncmd(os.Args[2:])
	case "daemon":
		daemon(os.Args[2:])
	case "send":
		send(os.Args[2:])
	case "channel":
		channelserve(os.Args[2:])
	case "archive":
		archivecmd(os.Args[2:])
	case "chat":
		chat(os.Args[2:])
	case "web":
		webchat(os.Args[2:])
	case "route":
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		err := routeCommand(ctx, os.Args[2:], os.Stdout)
		cancel()
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "route:", err)
			os.Exit(1)
		}
	case "whisper":
		whispercmd(os.Args[2:])
	case "donate":
		donatecmd(os.Args[2:])
	case "incident":
		incidentCmd(os.Args[2:])
	case "msg":
		if len(os.Args) > 2 && (os.Args[2] == "send-e2" || os.Args[2] == "recv-e2" || os.Args[2] == "reply-e2" || os.Args[2] == "forward-e2" || os.Args[2] == "sessions" || os.Args[2] == "prekeygen" || os.Args[2] == "compose" || os.Args[2] == "flush" || os.Args[2] == "mail" || os.Args[2] == "invoice" || os.Args[2] == "pay" || os.Args[2] == "checkin" || os.Args[2] == "escrow" || os.Args[2] == "dex" || os.Args[2] == "approve" || os.Args[2] == "inspect-approval" || os.Args[2] == "list-approvals" || os.Args[2] == "approval-metrics" || os.Args[2] == "receipts") {
			msgE2(os.Args[2:])
		} else {
			msgcmd(os.Args[2:])
		}
	case "mailbox":
		mailboxcmd(os.Args[2:])
	case "panic":
		paniccmd(os.Args[2:])
	case "continuity":
		continuitycmd(os.Args[2:])
	case "e2-device":
		e2DeviceCmd(os.Args[2:])
	case "sign":
		signcmd(os.Args[2:])
	case "publish":
		publishcmd(os.Args[2:])
	case "credit":
		creditcmd(os.Args[2:])
	case "sub":
		subcmd(os.Args[2:])
	case "dao-review":
		if err := daoReviewCmd(context.Background(), os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "dao-review:", err)
			os.Exit(1)
		}
	case "tournament":
		if err := tournamentCmd(context.Background(), os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "tournament:", err)
			os.Exit(1)
		}
	case "work-order":
		if err := workordercmd(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "work-order:", err)
			os.Exit(1)
		}
	case "settle":
		fmt.Fprintln(os.Stderr, "settle is retired: RelayOS work execution and completion verification are unavailable; use `spore work-order register` for registration only")
		os.Exit(1)
	case "contract":
		contractcmd(os.Args[2:])
	case "evm-proxy":
		evmProxyCmd(os.Args[2:])
	case "derosim":
		derosimcmd(os.Args[2:])
	case "bill":
		billcmd(os.Args[2:])
	case "totp":
		totpcmd(os.Args[2:])
	case "stripe":
		stripecmd(os.Args[2:])
	case "init":
		initcmd(os.Args[2:])
	case "prekeybatch":
		prekeybatchcmd(os.Args[2:])
	case "relay":
		relaycmd(os.Args[2:])
	case "fabric":
		fabricCmd(os.Args[2:])
	case "status":
		statuscmd(os.Args[2:])
	case "doctor":
		doctorcmd(os.Args[2:])
	case "invite":
		invitecmd(os.Args[2:])
	case "serve":
		servecmd(os.Args[2:])
	case "store":
		storecmd(os.Args[2:])
	case "share":
		sharecmd(os.Args[2:])
	case "fetch":
		fetchcmd(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  spore demo
  spore tournament watch|inbox -policy FILE -dir DIR  (private Sap refund reminders; see tournament help)
  spore keygen
  spore provision -users DIR -name USER -tokens FILE -batch PUBLIC_BATCH.json [-notify-file FILE] [-email ADDRESS] [-sms E164] [-mailbox-url HTTPS_URL]
             (operator: provision blind mailbox, token, notification route, and public prekeys)
  spore daemon -listen :PORT -dir DIR -priv HEX -rpc URL [-rpc-login u:p]
  spore send -to ADDR -peer-pub HEX -peer-inbox URL -msg TEXT [-rpc URL] [-rpc-login u:p] [-ttl 1h]   (LEGACY compatibility sender — NOT forward-private E2; use msg send-e2)
  spore channel -listen :PORT [-linettl 7d] [-presencettl 1m] [-dir D]   (run an IRC box; rooms rot after linettl)
  spore chat -box URL -channel NAME -nick X [-key HEX] [-interval 3s]
             [-say "text"] [-online]
  spore route -h  (preview or forward one pointer between Base and DERO)
  spore web -listen :PORT [-wallet-rpc URL -wallet-login u:p] [-e2-dir DIR] [-store URL] [-ringsize 8|16] [-dir D]  (browser chat; -e2-dir enables forward-private E2 send/recv)
  spore whisper send -to ADDR -identity F (-bundle F | -bundle-url URL) -pinned-sig HEX [-ringsize 8|16] [-msg-file F|-] ...   (DERO carrier; canonical forward-private E2; default ring 16)
  spore whisper send-long -to ADDR -identity F (-bundle F | -bundle-url URL) -pinned-sig HEX -file F [-ringsize 8|16] ...   (DERO carrier; canonical forward-private E2 long body; default ring 16)
  spore whisper recv -rpc URL -identity F -spk F -store URL -state-dir D -state-key F ...  (DERO E2 receiver; omit E2 flags only to read old native mail)
  spore whisper keygen [-key KFILE]
  spore donate [chain] | --all                          (per-chain donation rail)
  spore incident create|invite|reply|list|show|resolve|flush ...  (private E2 incident pager; see docs/INCIDENT_PAGER.md)
  spore msg send -chain dero -to ADDR -identity F (-bundle F | -bundle-url URL) -pinned-sig HEX [-ringsize 8|16] [-msg-file F|-] ...   (DERO alias for canonical forward-private E2; default ring 16)
  spore msg send -chain evm|xmr|solana ...                         (REFUSED — use msg send-e2 explicitly)
  spore msg recv -chain dero -identity F -spk F -store URL -state-dir D -state-key F ...  (DERO E2 receiver; bare form reads old native mail)
  spore share -store URL -file F -ticket-out F [-ttl 168h] [-piece-size BYTES] [-name NAME|-no-name]   (one file as encrypted pieces in any body store; see docs/SWARM.md)
  spore fetch [-store URL] [-holders H:P,...] [-holder-records F] -ticket-file F|- (-out FILE|-out-dir DIR|-info|-print-topic) [-parallel 4] [-cache-dir DIR] [-max-size BYTES]   (fetch a shared file from one or many holders, verifying every byte)
  spore serve -dir HOLD_DIR [-listen :ADDR] [-reap-every 10m]   (always-on spore-peer body store; sporepeer:// counterpart: your contact points -store sporepeer://<your-addr>:<port> at it)
  spore fabric handle -seed HEX [-session HEX | -state-dir D] [-epoch N]   (derive fabric handles for -route-fabric)
  spore msg recv -chain evm|xmr|solana ...                              (legacy receive compatibility)
  spore msg prekeygen -identity-out F -spk-out F -bundle-out F [-opk-out F]   (E2 key material)
  spore msg send-e2 -to ADDR -identity F (-bundle F | -bundle-url URL) -pinned-sig HEX
             [-require-approval PUBKEY [-approval-request FILE | -approval-file SIGNED.json]]
             [-chain dero|evm|solana|nostr|bitcoin|cosmos|ton ...] [-ringsize 8|16] -store URL
             -state-dir D -state-key F [-msg-file F|-]   (forward-private E2 send; plaintext NEVER on argv)
  spore msg recv-e2 -identity F -spk F [-opk-pool F] -store URL -state-dir D -state-key F
             [-auto-ack] [-maildb F] [-out-dir D] [-continuity-vault F] [-ntfy URL] [-notify-email ADDRESS|-notify-sms E164]   (metadata-only arrival notifications)
  spore msg reply-e2 -to ADDR -session HEX -state-dir D -state-key F [-msg-file F|-]   (continue a thread)
  spore msg forward-e2 -to ADDR -identity F -file F (-bundle F | -bundle-url URL) -pinned-sig HEX ...   (new session, same body)
  spore msg sessions [-store URL] -state-dir D -state-key F   (list thread/session ids)
  spore fabric subscribe -identity F -spk F -store URL -state-dir D -state-key F
             [-fabric-seed HEX|-fabric-seed-file F|-maildb F] [-fabric-relay HOST:PORT ...]
             [-fabric-epoch N] [-once] [-fabric-interval 5s]   (drain relay-fabric pointers into E2 ingestion; pairs with -route-fabric on send)
  spore msg compose -out DIR [-msg-file F|-] ...   (offline: queue a send for later)
  spore msg flush -dir DIR   (drain the compose queue through the real send path)
  spore msg mail -db F add|list|block|unblock|threads|search|purge [flags]   (local contacts/threads/search)
  spore msg invoice -to ADDR -session HEX -amount 25dero [-for TEXT] [-due 72h] ...   (request payment in-thread)
  spore msg pay -to ADDR -session HEX -amount 25dero [-invoice ID] ...   (settle: money + proof ride ONE atomic tx)
  spore msg checkin -to ADDR -session HEX -checkins ENVELOPE ...   (send owner-signed continuity check-ins in-thread; holders adopt with recv-e2 -continuity-vault)
  spore msg approve -request FILE -identity FILE -out FILE [-confirm]      (review and sign a typed capability approval)
  spore msg approve (-request A.json,B.json | -request-dir DIR) -identity FILE -out-dir DIR [-confirm] [-json] [-state-dir D]   (batch-sign approval requests; skips signed/invalid/expired/spent/other-approver)
  spore msg approve -request-dir QUEUE -identity FILE -out-dir DIR -watch [-every 30s] [-metrics-every 10m] [-metrics-json] [-state-dir D]   (always-on approver: rescan the queue, sign new requests, self-report metrics; until SIGINT/SIGTERM)
  spore msg inspect-approval -file FILE [-state-dir D]                     (inspect capability envelope, signatures, and replay ledger)
  spore msg list-approvals [-dir D] [-state-dir D] [-status pending|signed|spent|expired|all] [-json]   (list and summarize capability envelopes)
  spore msg list-approvals [-dir D] [-state-dir D] -print-commands [-identity F] [-pinned-sig HEX]   (print ready-to-run requester send commands for SIGNED approvals)
  spore msg approval-metrics [-dir QUEUE[=NAME]]... [-out-dir OUTBOX] [-state-dir D] [-json|-envelope|-prometheus]   (operator summary: volumes, skip reasons, approval/post latency; -envelope one compact watch heartbeat line; -prometheus text exposition, repeated -dir for one per-queue-labeled multi-queue textfile, =NAME for friendly queue labels)
  spore msg escrow claim -hash HEX -preimage HEX -to ADDR -session HEX ...   (close a funded HTLC with the preimage; announces in-thread)
  spore msg escrow refund -hash HEX -to ADDR -session HEX ...                (refund an expired HTLC; announces in-thread)
  spore msg dex swap|wrap|unwrap [-ta T -tb T -min-out N | -amount Ndero] -to ADDR -session HEX ...  (relay-dex settlement; announces in-thread; SPORE_SAP_* env)
  spore panic [-home ~/.spore] [-state-dir D] [-maildb F] [-spool D] [-out-dir D] [-confirm]   (verifiable local wipe; dry-run without -confirm)
  spore continuity create|check-in|merge|status|release|verify|observe|quorum|anchor ... (encrypted continuity vault; signed N-of-M release; explicit optional chain commitment)
  spore e2-device id|status|export|import|backup|restore [-state-dir D] [-state-key F]   (multi-device ratchet state sync; backup/restore seal identity+state under a passphrase file)
  spore sign doc -identity FILE -file DOC -statement "I agree" [-out SIG]   (detached, third-party-verifiable document signature)
  spore sign verify -file DOC -sig SIG [-pinned-sig HEX]                    (verify; -pinned-sig binds it to a known signer)
  spore sign sheet -file DOC -sigs A.sig,B.sig [-required HEX,HEX]          (multi-party contract: who signed, who has not)
  spore sign anchor -sig SIG                                                (digest to publish on-chain for a real timestamp)
  spore sign receipt create -out F -service-category C -service-summary S -provider-pub HEX [-client-pub HEX | -provider-only] -started-at T -finished-at T -settlement K=V,... [-deliverable K=V,...]   (emit the canonical job receipt; its SHA-256 is the receipt id)
  spore sign receipt sign -role client|provider -identity F -file F [-out SIG]   (sign with the role's fixed statement; refuses a key that is not that role)
  spore sign receipt spend -out F -identity F -service-category C -service-summary S -settlement K=V,... [-provider-pub HEX -salt-out FILE]   (emit+sign the provider-blind accounting record; no txid on a line makes it self-declared)
  spore sign receipt export -dir D [-format csv|jsonl] [-out F] [-allow-unsigned]   (§9 accounting rows: one per settlement line, evidence per row, sorted by settlement time then txid)
  spore sign receipt tally -dir D [-provider-pub HEX] [-verified-txids FILE] [-json]   (§8 view: dual-signed only, one count per client/provider pair, mean over rated pairs, no weighting)
  spore sign receipt verify -file F -sigs A.sig,B.sig [-required both|client|provider] [-provider-pub HEX -salt FILE]   (signatures AND the role statement each one must carry; a spend receipt is verified by protocol)
  spore publish issue -identity F -channel C -seq N -file BODY [-title T]   (sender-key newsletter: encrypt ONCE, fan out tiny notices)
  spore publish open -notice F -body F -publisher HEX [-last-seq N]         (verify publisher signature + decrypt an issue)
  spore publish cost -body-bytes N -subscribers N                           (sender-key vs pairwise byte cost)
  spore credit request -denom msg | finalize -credit F -secret F            (buyer: prepaid anonymous credits)
  spore credit issue -identity F -request F | redeem -credit F -issuer HEX -ledger L | revenue -ledger L   (operator: no per-user meter)
  spore sub add -roster F -channel C -addr A -pinned-sig HEX [-issues N|-unlimited]   (publisher: subscriber roster, local file, no platform)
  spore sub paid -roster F -channel C -addr A -pinned-sig HEX -credit F -issuer HEX -ledger L   (crypto-paid subscription, no account/invoice)
  spore sub list|remove|send -roster F -channel C [-notice F] [-commit]     (who is entitled; print per-subscriber send commands)
  spore sub follow -state F -channel C -publisher HEX | status -state F [-accept N]   (subscriber: pin publisher, track replay floor)
  spore archive put -file BODY [-dir D] [-ipfs URL] | get -cid HEX -out F | check -cid HEX | health   (mirror an issue archive across INDEPENDENT substrates; 2+ = durable)
  spore init [-dir ~/.spore] [-opks 50] [-chain dero] [-store URL]   (one-shot onboarding: generates identity kit + config.json; afterwards ALL e2 commands pick up defaults automatically)
  spore prekeybatch gen -out F.json [-n 50] [-start-id 1]   (offline: sign N single-use PUBLIC bundles; OPK privates -> your opk pool)
  spore prekeybatch push -in F.json -mailbox URL [-token SECRET]   (upload batch so GET /prekey can serve single-use bundles)
  spore prekeybatch status -mailbox URL   (is the mailbox serving prekey material? consumes one bundle)
  spore derosim serve
  spore contract estimate -rpc URL [-from ADDR] [-mailbox ADDR] [-payload-bytes N] [-rounds N] [-gas-price WEI]
             (answer "what does this deployment cost": live gas price × live estimates for deploy + deliver, labeled conservative fallback for burn — docs/LIVE_NODES.md §3)
  spore contract deploy-mycelium -rpc URL -private-key HEX|-bin FILE [-gas-price WEI] [-wait 2m]
             (deploy contracts/MyceliumMailbox.sol from a funded local key; prints the address for -mailbox)
  spore evm-proxy -rpc URL [-private-key HEX] [-listen 127.0.0.1:8555]
             (loopback signing proxy: local EIP-155 signing for eth_sendTransaction in front of a read-only public RPC)
  spore dao-review create|decide|status|certificate|verify|show|export|flush|recover|prune
             (private pinned-reviewer quorum evidence; immutable manifest; no execution/spending)
  spore work-order identity -actor-key FILE
             (print only the public Relay actor identity derived from a local key)
  spore work-order prepare -actor-key FILE -issuer FILE -grant FILE -objective-id ID
             -owner-pseudonym ID -description-commitment HASH -policy-hash HASH -out FILE
             (locally actor-sign with a RelayOS-issued grant; does not submit)
  spore work-order register -command FILE [-relay-url URL] [-out NEW_FILE]
             (register with RelayOS; optionally export a local observation, not a signed receipt)
  spore work-order handoff commitments|brief|deliver|decide|export|list|show|status|flush|prune|recover
             (private E2 work handoff and human accept/reject decisions; no execution/settlement)
  spore status [-json] [-config FILE] [-state-dir DIR] [-state-key FILE] [-timeout 5s]  (actionable local and carrier status)
  spore doctor [-priv HEX] [-dir DIR] [-listen ADDR] [-chain ...] [-json] [-tor]   (pre-flight; -json emits a read-only local JSON report)
  spore msg send-long -chain dero -to ADDR -identity F (-bundle F | -bundle-url URL) -pinned-sig HEX -file F ...   (DERO alias for canonical forward-private E2 long body; XMR tagging removed)
  spore msg keygen [-out FILE]           (identity keypair for E2E encryption)
  spore msg send ... -key HEX -peer-pub HEX    (encrypt E2E to peer pub)
  spore msg recv ... -key HEX                   (decrypt E2E with our priv)
  spore mailbox run -dir DIR [-chain dero|evm|xmr|solana] [-listen :ADDR] [-peer-addr H:P] [-rpc URL] [-from ADDR] [-keyfile SOL] [-program PID]   (always-on long-body serve+scan+decrypt)
  spore mailbox host -users DIR [-listen :ADDR] [-tokens FILE] [-cert C -key K] [-interval 3s]   (HOSTED multi-user: N mailboxes, ONE shared chain watcher, one listener at /u/<name>/...)
  spore mailbox list -dir DIR                   (show decrypted messages)
  spore mailbox get -dir DIR <cid-or-txid>      (print one decrypted message)
  spore relay run -listen :ADDR [-dir DIR] [-token SECRET] [-interval 10s] [-reap 30s]
             (store-and-forward hop for opaque bodies: push via X-Relay-Dest, forward to the mailbox)
  spore serve -dir HOLD_DIR [-listen :ADDR] [-reap-every 10m]   (always-on spore-peer body store: your node IS the store — drop-in Go replacement for spore-peer serve --dir)
  spore store sweep -dir HOLD_DIR [-min-age 24h] [-dry-run]   (bodies with no deadline record are invisible to reap and served forever; list them and reclaim the ones past the age guard)
  spore relay -h, --help                         (relay help)`)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// writeJSON writes v as a JSON response.
func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func parseLogin(login string) (u, p string) {
	if login == "" {
		return "", ""
	}
	for i := 0; i < len(login); i++ {
		if login[i] == ':' {
			return login[:i], login[i+1:]
		}
	}
	return login, ""
}

func makeClient(fs *flag.FlagSet) *dero.Client {
	u, p := parseLogin(fs.Lookup("rpc-login").Value.String())
	return dero.NewClient(fs.Lookup("rpc").Value.String(), u, p)
}

func addRPCFlags(fs *flag.FlagSet) {
	fs.String("rpc", "http://127.0.0.1:20209/json_rpc", "wallet RPC /json_rpc endpoint")
	fs.String("rpc-login", "", "wallet RPC basic auth user:pass")
}

// keygen prints a fresh medium-term key as pub:priv hex. The pub half goes to
// senders; the priv half is what the recipient's daemon runs with.
func keygen() {
	e, err := session.New(store.NewMemStore())
	check(err)
	sigPub, err := secure.SigPubOf(e.PrivKey())
	check(err)
	fmt.Printf("pub:  %s\n", hex.EncodeToString(e.PublicKey()))
	fmt.Printf("sig:  %s\n", hex.EncodeToString(sigPub))
	fmt.Printf("priv: %s\n", hex.EncodeToString(e.PrivKey()))
	fmt.Println("give 'pub' AND 'sig' to senders; run your daemon with 'priv'.")
}

// daemon runs a recipient's mailbox: an HTTP inbox that accepts pushed bodies
// (stored durably on disk), plus a scanner that polls the chain for anchors
// and decrypts the matching body. One process; nothing is ever handed to a
// third party. Bodies are reaped once their TTL passes.
func daemon(args []string) {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:19191", "mailbox listen address (sender inbox; default loopback-only)")
	dir := fs.String("dir", "", "data dir for the durable body store")
	priv := fs.String("priv", "", "our medium-term privkey (hex)")
	interval := fs.Duration("interval", 5*time.Second, "anchor poll interval")
	reap := fs.Duration("reap", 30*time.Second, "body reaper interval")
	// The bind gate below refuses a non-loopback listen unless a token is
	// supplied, and names this flag as the remedy. It did not exist here, so
	// the refusal was unreachable: an operator told to pass -token got
	// "flag provided but not defined" and had no way to serve their own inbox
	// to their own phone. Measured on the built binary before this fix.
	token := fs.String("token", "", "shared secret; require `Authorization: Bearer <token>` on every route (required for a non-loopback -listen)")
	addRPCFlags(fs)
	_ = fs.Parse(args)

	if *dir == "" || *priv == "" {
		fmt.Fprintln(os.Stderr, "daemon: -dir and -priv required")
		fs.Usage()
		os.Exit(2)
	}
	// Exposure policy (audit C2): the daemon inbox accepts pushed bodies from
	// the network; refuse a non-loopback bind without a token, and enforce that
	// token on every route when one is set (see the RequireBearer wrap below).
	if err := safehttp.CheckBind(*listen, *token, "daemon"); err != nil {
		fmt.Fprintln(os.Stderr, "daemon:", err)
		os.Exit(2)
	}
	// Refused before the listener opens, not after (see reapcadence.go). This
	// daemon's panic happened one level lower, inside store.NewServer, so the
	// message it produced named internal/store/httpserver.go and never named
	// -reap at all -- the flag was four stack frames from the cause.
	if err := checkReapCadence(*reap, "daemon",
		"the same timer reaps expired bodies from the inbox store, so burnt "+
			"bodies would stay on disk for ever"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	privRaw, err := hex.DecodeString(*priv)
	check(err)

	st, err := store.NewDiskStore(*dir)
	check(err)
	e, err := session.NewFromPriv(st, privRaw)
	check(err)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Inbox: accept pushed bodies into the same durable store the scanner reads.
	inbox := store.NewServer(st, *reap)
	var inboxHandler http.Handler = inbox.Handler()
	// A token the bind gate REQUIRED must be enforced on every route, not only
	// advertised -- otherwise the operator is told the surface is protected while
	// the only code enforcing it does not exist.
	if *token != "" {
		inboxHandler = safehttp.RequireBearer(inboxHandler, *token)
	}
	hsrv := &http.Server{Addr: *listen, Handler: inboxHandler}
	go func() {
		log.Printf("mailbox listening on %s (dir %s)", *listen, *dir)
		if err := hsrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	client := makeClient(fs)
	h, err := client.GetHeight(ctx)
	if err != nil {
		log.Printf("chain unreachable at start (will retry in background): %v", err)
		h = 0
	}
	log.Printf("pubkey %s (chain ~%d)", hex.EncodeToString(e.PublicKey()), h)

	ch, errc := client.IncomingAnchors(ctx, 0, *interval)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return
			}
			pt, err := e.Receive(ev.Anchor)
			if err != nil {
				log.Printf("tx %s: cannot decrypt (skip): %v", ev.TXID, err)
				continue
			}
			fmt.Printf(">> %s\n", pt)
			if ev.Anchor.Flags&anchor.FlagAckRequested != 0 {
				fmt.Printf("   (ack requested)\n")
			}
		case err := <-errc:
			log.Printf("poll error: %v", err)
		case <-ctx.Done():
			inbox.Stop()
			hsrv.Close()
			return
		}
	}
}

// legacyTopSendBanner labels the top-level `spore send` mailbox-session path.
// It predates the 0xE2 X3DH + Double Ratchet path: no sender pins and -msg puts
// plaintext on argv. Kept only so old senders still work; never the default.
const legacyTopSendBanner = "LEGACY: `spore send` is not the forward-private E2 path (no X3DH/Double Ratchet, no sender pins, and -msg puts plaintext on argv). New messages: `spore msg send-e2`."

// send encrypts a message, pushes the ciphertext to the recipient's mailbox
// (peer-inbox), then posts the anchor on-chain. The body never touches a
// shared store or the chain.
func send(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "recipient DERO address")
	peerPub := fs.String("peer-pub", "", "recipient medium-term pubkey (hex)")
	inbox := fs.String("peer-inbox", "", "recipient mailbox base URL (e.g. http://host:19191)")
	msg := fs.String("msg", "", "message text")
	ttl := fs.Duration("ttl", time.Hour, "time-to-live before the body burns")
	ringsize := fs.Uint64("ringsize", dero.DefaultSporeRingSize, "DERO Spore ring size: 8 or 16 (default 16)")
	addRPCFlags(fs)
	_ = fs.Parse(args)
	fmt.Fprintln(os.Stderr, legacyTopSendBanner)
	if err := dero.ValidateSporeRingSize(*ringsize); err != nil {
		check(err)
	}

	if *to == "" || *peerPub == "" || *inbox == "" || *msg == "" {
		fmt.Fprintln(os.Stderr, "send: -to, -peer-pub, -peer-inbox, -msg required")
		fs.Usage()
		os.Exit(2)
	}
	peerRaw, err := hex.DecodeString(*peerPub)
	check(err)

	// The recipient's mailbox is a remote HTTP store from the sender's view.
	st, err := store.NewHTTPStore(*inbox)
	check(err)
	e, err := session.New(st)
	check(err)

	a, err := e.Send(peerRaw, []byte(*msg), *ttl, true)
	check(err)

	txid, err := makeClient(fs).PostAnchor(context.Background(), *to, a, *ringsize)
	check(err)
	fmt.Printf("pushed body to inbox, CID %s\n", hex.EncodeToString(a.CID[:]))
	fmt.Printf("anchor posted on-chain, txid %s\n", txid)
	fmt.Printf("burns at %s (unix %d)\n", time.Unix(int64(a.BurnDeadline), 0).UTC(), a.BurnDeadline)
}

// channelReapHeartbeat prints one line per interval so an operator tailing the
// channel box's log can see the composter advancing. The pass count advances
// even when a pass removes nothing, so a FROZEN count is the dead-reaper
// signal. Same line shape as the two serve daemons on purpose: one watchdog
// parser then covers all three daemons instead of one rule per daemon.
func channelReapHeartbeat(b *channel.Box, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		s := b.ReapStats()
		if s.LastPass.IsZero() {
			fmt.Printf("spore channel: reaper status: %d passes, no pass completed yet (cadence %s)\n",
				s.Passes, s.Every)
			continue
		}
		fmt.Printf("spore channel: reaper status: %d passes, %d lines composted total, last pass removed %d at %s (cadence %s)\n",
			s.Passes, s.Removed, s.LastRemoved, s.LastPass.Format("15:04:05"), s.Every)
	}
}

// channelserve runs an IRC-style channel box: a rendezvous point that relays
// TTL-bounded lines and tracks presence. It never holds a channel key, so it
// stores a private room's ciphertext without being able to read it.
func channelserve(args []string) {
	fs := flag.NewFlagSet("channel", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:19192", "listen address (default loopback-only)")
	linettl := fs.Duration("linettl", 7*24*time.Hour, "line retention (rooms compost after this)")
	presencettl := fs.Duration("presencettl", time.Minute, "presence window")
	maxlines := fs.Int("maxlines", 2000, "per-channel ring cap")
	dir := fs.String("dir", "", "persist rooms to this dir (survives restart); empty = in-memory")
	// Same shape as `daemon`: the bind gate below names -token as the remedy for
	// a non-loopback listen, so the flag has to exist and be enforced.
	token := fs.String("token", "", "shared secret; require `Authorization: Bearer <token>` on every route (required for a non-loopback -listen)")
	_ = fs.Parse(args)

	var b *channel.Box
	if *dir != "" {
		pb, err := channel.NewPersistentBox(channel.BoxConfig{
			LineTTL: *linettl, PresenceTTL: *presencettl,
			ReapEvery: 30 * time.Second, MaxLines: *maxlines,
		}, *dir)
		if err != nil {
			log.Fatalf("channel: cannot open box dir: %v", err)
		}
		b = pb
		// Audit M3 capped every WRITE path and the load path applied none of
		// them, so a restart adopted state nobody capped. Say what fitting the
		// snapshot to this box's caps cost; a count nobody displays is the same
		// defect as a guard nobody calls.
		if lr := pb.LoadReport(); !lr.Empty() {
			log.Printf("channel: load dropped %d room(s), %d line(s) over the ring cap, "+
				"%d over the payload cap, %d over the sender cap, %d expired (kept %d room(s))",
				lr.Dropped(), lr.LinesDropped, lr.DataTooLong, lr.SenderTooLong,
				lr.LinesExpired, lr.RoomsKept)
		}
	} else {
		b = channel.NewBox(channel.BoxConfig{
			LineTTL: *linettl, PresenceTTL: *presencettl,
			ReapEvery: 30 * time.Second, MaxLines: *maxlines,
		})
	}
	// Exposure policy (audit C3/M3): the box relays any room it is given and
	// its sender names are client-supplied — refuse a network bind without a
	// token and serve the tokened surface.
	if err := safehttp.CheckBind(*listen, *token, "channel"); err != nil {
		fmt.Fprintln(os.Stderr, "channel:", err)
		os.Exit(2)
	}
	log.Printf("channel box on %s (lines rot after %s; presence %s)", *listen,
		retentionInForce("linettl", *linettl, b.LineRetention()),
		retentionInForce("presencettl", *presencettl, b.PresenceRetention()))
	// A count nobody displays is the same defect as a guard nobody calls: the
	// box now records its compost passes, so publish them where the continuity
	// watchdog already looks.
	go channelReapHeartbeat(b, 30*time.Second)
	var boxHandler http.Handler = channel.NewServer(b)
	if *token != "" {
		boxHandler = safehttp.RequireBearer(boxHandler, *token)
		log.Printf("channel: HTTP auth enabled — every route requires `Authorization: Bearer <token>`")
	}
	log.Fatal(http.ListenAndServe(*listen, boxHandler))
}

// webchat runs a channel box AND serves the in-browser chat UI on the same
// origin, so friends can join with zero setup (open a URL). Same-origin means
// no CORS needed for the page itself; the API stays permissive for remote
// pages too.
func webchat(args []string) {
	fs := flag.NewFlagSet("web", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:19192", "listen address (default loopback-only)")
	linettl := fs.Duration("linettl", 7*24*time.Hour, "line retention (rooms compost after this)")
	presencettl := fs.Duration("presencettl", 2*time.Minute, "presence window")
	maxlines := fs.Int("maxlines", 5000, "per-channel ring cap")
	cert := fs.String("cert", "", "TLS cert file (enables https)")
	key := fs.String("key", "", "TLS private key file")

	// wallet RPC the browser routes to for whispers (must hold the key).
	// Registered BEFORE Parse so the flags are known.
	wrc := fs.String("wallet-rpc", "", "wallet RPC /json_rpc endpoint for whisper send")
	wlogin := fs.String("wallet-login", "", "wallet RPC basic auth user:pass")
	// Exposure policy (audit C1): the browser whisper proxy makes the wallet
	// SPEND (real postage per send) and serves the DECRYPTED inbox. It is
	// therefore off unless explicitly enabled, and a non-loopback bind with
	// the proxy on requires a token.
	allowSpend := fs.Bool("allow-browser-spend", false, "enable the /whisper/send + /whisper/recv browser proxy (UNSAFE: wallet spend + inbox read; requires -token on non-loopback binds)")
	webToken := fs.String("token", "", "shared secret; require `Authorization: Bearer <token>` on every data route (/line, /lines, /online, /presence, /e2/*, /wallet/*, /whisper/*). Required for any non-loopback bind; the static chat page stays readable so the browser can ask for the token")
	dir := fs.String("dir", "", "persist rooms to this dir (survives restart); empty = in-memory")
	// E2 browser messaging: the server holds the account's ratchet state so
	// the browser can send and receive forward-private messages without
	// holding keys. Same trust model as the whisper proxy — the server is
	// the user's own. Disabled unless -e2-dir is given.
	e2dir := fs.String("e2-dir", "", "spore E2 state dir (identity.key, spk.key, state.key, state/, opk-pool.json, mail.json — see `spore init -dir`): enables /e2/send + /e2/recv (forward-private browser messaging)")
	storeURL := fs.String("store", "", "body store URL for E2 bodies (your mailbox)")
	relayURL := fs.String("relay", "", "anonymous relay hop for E2 body WRITES (e.g. https://relay.example.org): the mailbox sees the relay's IP and the browser session needs no mailbox token")
	ringSize := fs.Uint64("ringsize", dero.DefaultSporeRingSize, "DERO E2 ring size: 8 or 16 (default 16)")
	// EVM carrier for the browser E2 routes (Phase A of docs/NETWORK_EXPANSION.md).
	// The daemon holds no EVM key: /e2/send answers with an UNSIGNED
	// MyceliumMailbox.deliver() transaction for the browser wallet to sign.
	zanoConfig := fs.String("zano-config", "", "absolute path to native Zano testnet wallet JSON config")
	walletPath := fs.String("test-wallet", "", "trusted local Namada/Penumbra lab or Zano testnet wallet adapter")
	e2chain := fs.String("e2-chain", "dero", "E2 carrier for the browser routes: dero (default; daemon signs via -wallet-rpc) or namada/zano/penumbra (-test-wallet, or -zano-config for native Zano testnet) or evm (browser wallet signs an unsigned deliver() tx)")
	evmRPC := fs.String("evm-rpc", "", "evm: JSON-RPC endpoint (e.g. https://mainnet.base.org)")
	evmMailbox := fs.String("evm-mailbox", "", "evm: mailbox override (defaults to evm_mailbox from the E2 directory)")
	evmAddress := fs.String("evm-address", "", "evm: this identity's EVM address (0x…) — Inbox logs addressed to it are read")
	baseRoute := fs.String("base-dero-route", "", "Base only: DERO_ADDRESS=0xRELAY_INBOX for one pinned DERO contact")
	deroRoute := fs.String("dero-base-route", "", "DERO only: 0xBASE_ADDRESS=DERO_RELAY_INBOX for one pinned Base contact")
	_ = fs.Parse(args)

	if *baseRoute != "" && (*e2dir == "" || !strings.EqualFold(*e2chain, "evm")) {
		log.Fatal("web: -base-dero-route requires -e2-dir and -e2-chain evm")
	}
	if *deroRoute != "" && (*e2dir == "" || !strings.EqualFold(*e2chain, "dero") || *wrc == "" || !*allowSpend || *webToken == "") {
		log.Fatal("web: -dero-base-route requires DERO mode, -e2-dir, -wallet-rpc, -allow-browser-spend and -token")
	}
	if err := safehttp.CheckBind(*listen, *webToken, "web"); err != nil {
		fmt.Fprintln(os.Stderr, "web:", err)
		os.Exit(2)
	}
	if *wrc != "" && !*allowSpend {
		log.Printf("web: -wallet-rpc given but the browser whisper proxy is DISABLED (it lets any visitor spend wallet postage and read the inbox). Pass -allow-browser-spend (and use a -token) to enable it deliberately.")
	}
	if *allowSpend && !safehttp.HostIsLoopback(*listen) && *webToken == "" {
		fmt.Fprintln(os.Stderr, "web: refusing to expose the wallet proxy on a non-loopback bind without -token (audit C1)")
		os.Exit(2)
	}

	var b *channel.Box
	if *dir != "" {
		pb, err := channel.NewPersistentBox(channel.BoxConfig{
			LineTTL: *linettl, PresenceTTL: *presencettl,
			ReapEvery: 30 * time.Second, MaxLines: *maxlines,
		}, *dir)
		if err != nil {
			log.Fatalf("web: cannot open box dir: %v", err)
		}
		b = pb
		// Same report on the web surface: one rule, both call sites.
		if lr := pb.LoadReport(); !lr.Empty() {
			log.Printf("web: load dropped %d room(s), %d line(s) over the ring cap, "+
				"%d over the payload cap, %d over the sender cap, %d expired (kept %d room(s))",
				lr.Dropped(), lr.LinesDropped, lr.DataTooLong, lr.SenderTooLong,
				lr.LinesExpired, lr.RoomsKept)
		}
	} else {
		b = channel.NewBox(channel.BoxConfig{
			LineTTL: *linettl, PresenceTTL: *presencettl,
			ReapEvery: 30 * time.Second, MaxLines: *maxlines,
		})
	}
	api := channel.WithCORS(channel.BoxRoutes(b))

	// E2 browser messaging, when the server holds an identity kit. Loaded
	// once at startup so a broken -e2-dir fails loudly instead of half-serving
	// a UI whose send button then errors on every click.
	var e2 *webE2
	if *zanoConfig != "" && (*e2dir == "" || !strings.EqualFold(*e2chain, "zano")) {
		log.Fatal("-zano-config requires -e2-dir and -e2-chain zano")
	}
	if *e2dir != "" {
		if err := dero.ValidateSporeRingSize(*ringSize); err != nil {
			log.Fatalf("web: %v", err)
		}
		loaded, err := newWebE2(*e2dir, *storeURL, "", *relayURL, *ringSize)
		if err != nil {
			log.Fatalf("web: e2: %v", err)
		}
		e2 = loaded
		switch strings.ToLower(strings.TrimSpace(*e2chain)) {
		case "namada", "zano", "penumbra":
			if *webToken == "" || !safehttp.HostIsLoopback(*listen) || *wrc != "" {
				log.Fatal("test wallets require a loopback bind, -token and no DERO -wallet-rpc")
			}
			loaded.testWallet, err = configuredWallet(strings.ToLower(strings.TrimSpace(*e2chain)), *walletPath, *zanoConfig)
			if err != nil {
				log.Fatal(err)
			}
		case "dero":
			if *deroRoute != "" {
				if err := loaded.configureDeroRoute(*deroRoute); err != nil {
					log.Fatal(err)
				}
			}
		case "evm":
			if err := loaded.setEVMFromKit(*e2dir, *evmRPC, *evmMailbox, *evmAddress); err != nil {
				log.Fatalf("web: e2: %v", err)
			}
			if *baseRoute != "" {
				if err := loaded.configureBaseRoute(*baseRoute); err != nil {
					log.Fatal(err)
				}
			}
			log.Printf("web: E2 carrier = evm (mailbox %s, address %s)", loaded.evmMailbox, loaded.evmAddress)
		default:
			log.Fatalf("web: -e2-chain %q is not supported (use dero, evm, namada, penumbra or zano)", *e2chain)
		}
		log.Printf("web: E2 browser messaging enabled (dir %s, chain %s)", *e2dir, loaded.chainName())
	}

	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The chat page polls /e2/recv and advances the same cursor as the
		// extension. A wallet bridge must never compete for those messages.
		if r.URL.Path == "/bridge" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Spore wallet bridge</title>
<h1>Spore wallet bridge</h1>
<p>Leave this tab open for wallet prompts. The wallet controls are in the Spore side panel.</p>
<ol>
<li>In Chrome or Brave, click the Extensions puzzle icon and choose <strong>Spore Messaging</strong>.</li>
<li>In the side panel, click <strong>Find</strong>, choose your wallet, then click <strong>Connect wallet</strong>. Approve the connection in your wallet.</li>
<li>If the controls are missing, open Spore settings and check that the daemon URL matches this tab's address up to the port number, without /bridge. Wallet controls appear for EVM profiles.</li>
<li>If no wallet appears, unlock it in this browser profile, allow access to this site, reload this tab and click Find again.</li>
</ol>
<p>Close any other Spore chat tabs for this daemon. They can receive messages before the extension does.</p>
<p>This page does not need your daemon token or wallet recovery phrase.</p>`))
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/chat" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(chatHTML)
			return
		}
		// A token the bind gate REQUIRED must be enforced on every route that
		// carries data -- not only on the wallet-proxy ones, and not only when
		// the proxy happens to be enabled. MEASURED BEFORE THIS FIX, on the real
		// binary: `spore web -listen 0.0.0.0:18778 -token SECRET123` served
		//   POST /line  -> 200, stored {"sender":"anon-attacker",...}
		//   GET  /lines -> 200, returned it
		// with no Authorization header at all. CheckBind demanded that token for
		// the non-loopback bind, so the operator was told the surface was
		// protected while the only code enforcing it sat inside
		// `if *wrc != "" && *allowSpend` -- the token was advertised and
		// enforced by nothing, which is this repo's halt-flag-nobody-consults
		// defect with a shared secret in the role of the flag.
		//
		// The static app shell stays public on purpose: the browser must be able
		// to load the page (and ask for the token) before it can send one.
		if *webToken != "" {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") ||
				subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, "Bearer ")), []byte(*webToken)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="spore web"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		// /e2/status: read-only readiness probe for browser clients (the
		// extension side panel). Unlike /e2/recv it decrypts nothing and
		// never advances the cursor, so a UI can check the daemon without
		// draining the user's mail.
		if r.URL.Path == "/e2/status" && r.Method == http.MethodGet {
			isEVM := e2 != nil && e2.chainName() == "evm"
			deroGate := *wrc != "" && *allowSpend
			st := map[string]any{
				"ok":       true,
				"e2":       e2 != nil,
				"can_send": e2 != nil && (isEVM || deroGate || (e2.testWallet.canSend() && *allowSpend)),
				"can_recv": e2 != nil && (isEVM || deroGate || e2.testWallet != nil),
				"wallet":   deroGate,
				"evm":      isEVM,
				"chain":    "",
			}
			if e2 != nil {
				st["chain"] = e2.chainName()
				if isEVM {
					if deployment, ok := evm.MailboxDeploymentByAddress(e2.evmMailbox); ok {
						st["chain_id"] = deployment.ChainID
					}
				}
				if e2.testWallet != nil && e2.testWallet.native != nil {
					ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
					_, height, err := e2.testWallet.native.Status(ctx)
					cancel()
					st["network"] = "testnet"
					st["zano_height"] = height
					st["zano_ready"] = err == nil
					if err != nil {
						st["can_recv"] = false
						st["can_send"] = false
					}
				}
			}
			writeJSON(w, st)
			return
		}
		deroGate := *wrc != "" && *allowSpend
		// E2 browser routes. With the DERO carrier they also need the wallet
		// proxy gate (-wallet-rpc + -allow-browser-spend), because the daemon
		// signs there; with the EVM carrier the browser's own wallet signs the
		// unsigned mailbox transaction, so the loaded E2 kit is enough.
		e2Gate := e2 != nil && (deroGate || e2.chainName() == "evm" || (e2.testWallet != nil && ((*allowSpend && e2.testWallet.canSend()) || r.URL.Path == "/e2/recv")))
		if !e2Gate && deroGate {
			if (r.URL.Path == "/e2/send" && r.Method == http.MethodPost) ||
				(r.URL.Path == "/e2/recv" && r.Method == "GET") ||
				(r.URL.Path == "/whisper/send" && r.Method == http.MethodPost) {
				writeJSON(w, map[string]string{"error": "E2 disabled — start `spore web` with -e2-dir"})
				return
			}
		}
		if e2Gate {
			if r.URL.Path == "/e2/send" && r.Method == http.MethodPost {
				webE2Send(w, r, e2, *wrc, *wlogin)
				return
			}
			if r.URL.Path == "/e2/recv" && r.Method == "GET" {
				webE2Recv(w, r, e2, *wrc, *wlogin)
				return
			}
			// Compatibility route: the old browser whisper URL now uses the
			// canonical E2 sender. It is a name-preserving alias, not a
			// stateless DERO whisper fallback (DERO carrier only: it is the
			// wallet-proxy name).
			if e2.testWallet == nil && deroGate && r.URL.Path == "/whisper/send" && r.Method == http.MethodPost {
				webE2Send(w, r, e2, *wrc, *wlogin)
				return
			}
		}
		// Wallet-proxied routes: the browser posts/reads without holding keys.
		if deroGate {
			// Browser wallet strip: read-only balance/address probe and a
			// plain DERO payment from the local wallet RPC.
			if r.URL.Path == "/wallet/status" && r.Method == http.MethodGet {
				webWalletStatus(w, r, *wrc, *wlogin, true)
				return
			}
			if r.URL.Path == "/wallet/send" && r.Method == http.MethodPost {
				webWalletSend(w, r, *wrc, *wlogin)
				return
			}
			if r.URL.Path == "/whisper/recv" && r.Method == http.MethodGet {
				webWhisperRecv(w, r, *wrc, *wlogin)
				return
			}
		}
		api.ServeHTTP(w, r)
	}))
	srv := &http.Server{Addr: *listen, Handler: mux}
	// Ctrl-C and SIGTERM shut the server down gracefully, so the E2 prekey
	// pool's pending rejection counts are written before the process exits.
	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	go func() {
		<-sigCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("web: shutdown: %v", err)
		}
	}()
	var serveErr error
	if *cert != "" && *key != "" {
		log.Printf("spore web chat on https://%s  (public+private rooms, presence; lines rot after %s)", *listen,
			retentionInForce("linettl", *linettl, b.LineRetention()))
		serveErr = srv.ListenAndServeTLS(*cert, *key)
	} else {
		log.Printf("spore web chat on http://%s  (public+private rooms, presence; lines rot after %s)", *listen,
			retentionInForce("linettl", *linettl, b.LineRetention()))
		serveErr = srv.ListenAndServe()
	}
	if serveErr != nil && serveErr != http.ErrServerClosed {
		log.Fatal(serveErr)
	}
	if e2 != nil {
		if err := e2.pool.Flush(); err != nil {
			log.Printf("web: e2: prekey rejection counts not persisted at exit: %v", err)
		}
	}
}

// webE2SendBodyCap bounds the /e2/send request body (P2-2). The JSON holds
// only {"to","msg"}; an unbounded decoder lets any reachable client make the
// server allocate before it looks at the message at all.
const webE2SendBodyCap = 1 << 20

// webE2Send delivers one forward-private message on behalf of the browser.
// Body: {"to": addr-or-nick, "msg": text}. The pinned sig and prekey route
// come from the recipient's maildb contact (saved with `spore msg mail add`).
func webE2Send(w http.ResponseWriter, r *http.Request, e2 *webE2, wrc, wlogin string) {
	var req struct {
		To  string `json:"to"`
		Msg string `json:"msg"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, webE2SendBodyCap)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "e2/send request body exceeds the 1 MiB cap", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if e2.chainName() == "evm" {
		// EVM carrier: the daemon cannot sign. Hand the browser an unsigned
		// MyceliumMailbox.deliver() transaction; the user's wallet supplies
		// `from`, pays gas and broadcasts, then reports the txid.
		u, session, err := e2.sendEVM(ctx, req.To, req.Msg)
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"unsigned": u, "session": session})
		return
	}
	txid, session, err := e2.send(ctx, req.To, req.Msg, wrc, wlogin)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"txid": txid, "session": session})
}

// webE2Recv performs one inbox scan and returns newly delivered messages.
func webE2Recv(w http.ResponseWriter, r *http.Request, e2 *webE2, wrc, wlogin string) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	var (
		msgs []webMsg
		err  error
	)
	if e2.chainName() == "evm" {
		msgs, err = e2.recvOnceEVM(ctx)
	} else {
		msgs, err = e2.recvOnce(ctx, wrc, wlogin)
	}
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, msgs)
}

// webWhisperRecv polls the wallet for incoming whispers and returns them.
// Kept for reading mail sent BEFORE the forward-compostability policy; new
// mail arrives via /e2/recv.
func webWhisperRecv(w http.ResponseWriter, r *http.Request, wrc, wlogin string) {
	u, p := parseLogin(wlogin)
	client := dero.NewClient(wrc, u, p)
	minHeight, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	entries, err := client.GetTransfers(r.Context(), dero.GetTransfersParams{In: true, MinHeight: minHeight})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	type wm struct {
		Txid   string `json:"txid"`
		Sender string `json:"sender"`
		Text   string `json:"text"`
	}
	var out []wm
	for _, e := range entries {
		if e.TXID == "" {
			continue
		}
		raw, decodeErr := dero.EntryPayload(e)
		if decodeErr != nil {
			continue
		}
		args, decodeErr := dero.PayloadToArgs(raw)
		if decodeErr != nil {
			continue
		}
		text, ok := whisper.ParseArgs(args)
		if ok {
			out = append(out, wm{Txid: e.TXID, Sender: e.Sender, Text: text})
		}
	}
	writeJSON(w, out)
}

// chat joins a channel box as one nick. With -say it posts one line and exits;
// otherwise it heartbeats and tails the room, decrypting private lines if -key
// is given.
func chat(args []string) {
	fs := flag.NewFlagSet("chat", flag.ExitOnError)
	box := fs.String("box", "", "channel box base URL")
	room := fs.String("channel", "", "channel name (e.g. #relay)")
	nick := fs.String("nick", "", "our nick/address shown to others")
	keyHex := fs.String("key", "", "channel key (hex) for a private room; omit for public")
	say := fs.String("say", "", "if set, post this line then exit")
	interval := fs.Duration("interval", 3*time.Second, "tail poll interval")
	online := fs.Bool("online", false, "print online members then exit")
	_ = fs.Parse(args)

	if *box == "" || *room == "" || *nick == "" {
		fmt.Fprintln(os.Stderr, "chat: -box, -channel, -nick required")
		fs.Usage()
		os.Exit(2)
	}
	c, err := channel.NewClient(*box, *nick)
	check(err)
	var key *channel.Key
	if *keyHex != "" {
		key, err = channel.KeyFromHex(*keyHex)
		check(err)
	}
	ctx := context.Background()

	if *online {
		on, err := c.Online(ctx, *room)
		check(err)
		for _, m := range on {
			fmt.Println(m)
		}
		return
	}

	if *say != "" {
		var ln channel.Line
		if key != nil {
			ln, err = c.PrivatePost(ctx, *room, key, []byte(*say))
		} else {
			ln, err = c.PublicPost(ctx, *room, []byte(*say))
		}
		check(err)
		fmt.Printf("posted seq %d (%s)\n", ln.Seq, map[bool]string{true: "private", false: "public"}[ln.Private])
		return
	}

	// Tail mode: heartbeat to stay online, poll for new lines.
	c.HeartbeatLoop(ctx, *room, *interval)
	seen := uint64(0)
	for {
		lines, err := c.Poll(ctx, *room, seen)
		if err != nil {
			log.Printf("poll: %v", err)
		} else {
			for _, ln := range lines {
				seen = ln.Seq // advance cursor; box returns seq strictly > after
				switch {
				case !ln.Private:
					fmt.Printf("[%s] %s\n", ln.Sender, ln.Data)
				case key == nil:
					// private ciphertext, no key — skip silently
				default:
					pt, oerr := channel.OpenLine(key, *room, ln.Data)
					if oerr != nil {
						continue // wrong key / tampered
					}
					fmt.Printf("[%s] %s\n", ln.Sender, pt)
				}
			}
		}
		time.Sleep(*interval)
	}
}

// whisper is the DERO carrier compatibility surface. New sends use the
// canonical 0xE2 X3DH + Double Ratchet pointer/body path; only old native
// payloads are decoded by the bare legacy receiver.
//
//	whisper send  -to ADDR -identity F ...
//	whisper recv  -rpc URL -identity F -spk F -store URL -state-dir D -state-key F ...
func whispercmd(args []string) {
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "send":
		whisperSend(args[1:])
	case "send-long":
		whisperSendLong(args[1:])
	case "recv":
		whisperRecv(args[1:])
	case "keygen":
		whisperKeygen(args[1:])
	default:
		usage()
		os.Exit(2)
	}
}

// whisper keygen creates a persistent long-term endpoint (pub+priv) for
// nobody-but-us long bodies. Print pub to give senders; keep priv for recv.
func whisperKeygen(args []string) {
	fs := flag.NewFlagSet("whisper keygen", flag.ExitOnError)
	keyFile := fs.String("key", "", "write persistent privkey (hex) to this file")
	_ = fs.Parse(args)
	st := store.NewMemStore()
	e, err := longmsg.NewEndpoint(st)
	check(err)
	if *keyFile != "" {
		check(os.WriteFile(*keyFile, []byte(hex.EncodeToString(e.PrivKey())), 0o600))
		fmt.Printf("wrote persistent long-term privkey to %s\n", *keyFile)
	}
	fmt.Printf("give senders this spore long-term pubkey:\n%s\n", hex.EncodeToString(e.PublicKey()))
}

// legacySendRefusal is the message shared by blocked non-DERO legacy sends.
// DERO command names are upgraded aliases and do not use this path.
func legacySendRefusal(cmd string) error {
	return fmt.Errorf("%s: REFUSED — this non-DERO legacy carrier is not forward-private. Use `spore msg send-e2` with its supported E2 carrier", cmd)
}

// refuseLegacySend prints why a non-DERO legacy send path is refused. DERO
// whisper and long-body names are routed to the canonical E2 sender instead.
//
// Forward compostability policy: stateless X25519 / the 0xE1 envelope has NO
// key evolution, so a ciphertext recorded today can be decrypted retroactively
// with the recipient's long-term key. This refusal applies only to unsupported
// non-DERO legacy carriers; DERO command names route through the E2 path.
// Receiving mail already sent on legacy paths keeps working.
func refuseLegacySend(cmd string) {
	fmt.Fprintln(os.Stderr, legacySendRefusal(cmd))
	fmt.Fprintln(os.Stderr, "  Legacy RECEIVE remains supported for mail already sent.")
	os.Exit(2)
}

// whisperSendLong is a compatibility command name. It now sends a canonical
// 0xE2 frame whose body is off-chain; it never uses the old one-shot endpoint.
func whisperSendLong(args []string) {
	sendDeroE2(args, "whisper send-long", true)
}

// whisperSend is a compatibility command name. It now sends a canonical 0xE2
// frame over DERO, with X3DH + Double Ratchet state and an opaque pointer.
func whisperSend(args []string) {
	sendDeroE2(args, "whisper send", false)
}

// resolveDest turns a user-supplied destination (a dero-name or a bech32
// address) into an address. Addresses pass through; names resolve via the
// daemon's NameToAddress.
func resolveDest(ctx context.Context, daemonURL, dest string) (string, error) {
	if strings.HasPrefix(dest, "dero1") {
		return dest, nil // already an address
	}
	if daemonURL == "" {
		return "", fmt.Errorf("cannot resolve name %q: no -daemon given", dest)
	}
	dc := derodaemon.NewClient(daemonURL)
	return dc.ResolveName(ctx, dest)
}

func whisperRecv(args []string) {
	if deroE2ReceiveArgs(args) {
		msgRecvE2(append([]string{"-chain", "dero"}, args...))
		return
	}
	fs := flag.NewFlagSet("whisper recv", flag.ExitOnError)
	interval := fs.Duration("interval", 3*time.Second, "poll interval")
	statePath := fs.String("state", "", "file persisting the recv cursor and delivered set across restarts; without it every restart replays the wallet's full history")
	keyFile := fs.String("key", "", "persistent long-term privkey (hex) to decrypt long bodies")
	inDir := fs.String("in-dir", "spore-inbox", "dir to hold fetched bodies")
	peerAddr := fs.String("peer-addr", "", "sender's reachable spore-peer serve address host:port (for long bodies)")
	peerBin := fs.String("peer-bin", "spore-peer", "path to spore-peer binary")
	addRPCFlags(fs)
	_ = fs.Parse(args)

	client := makeClient(fs)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	resumeFrom, known := uint64(0), 0
	if *statePath != "" {
		if st, err := whisper.LoadRecvState(*statePath); err != nil {
			check(err)
		} else if st != nil {
			resumeFrom, known = st.Cursor, len(st.Seen)
		}
	}

	// Build the receiving long-term endpoint (persistent key) so long bodies
	// can be decrypted.
	var recvEP *longmsg.Endpoint
	if *keyFile != "" {
		st, err := store.NewDiskStore(*inDir)
		check(err)
		keyBytes, kerr := os.ReadFile(*keyFile)
		if kerr == nil {
			priv, herr := hex.DecodeString(strings.TrimSpace(string(keyBytes)))
			check(herr)
			recvEP, err = longmsg.NewEndpointFromPriv(st, priv)
			check(err)
		} else {
			// No key file yet — create one so future long bodies decrypt.
			recvEP, err = longmsg.NewEndpoint(st)
			check(err)
			check(os.WriteFile(*keyFile, []byte(hex.EncodeToString(recvEP.PrivKey())), 0o600))
			log.Printf("created persistent long-term key at %s; share its pubkey with senders", *keyFile)
		}
	}

	log.Printf("whisper recv: listening for no-relay messages (own node only)")
	if *statePath != "" {
		log.Printf("whisper recv: resuming from height %d (%d delivered known)", resumeFrom, known)
	} else {
		log.Printf("whisper recv: no -state file — restart will replay the wallet's full history")
	}
	ch, errc := whisper.Recv(ctx, client, 0, *interval, *statePath)
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				return
			}
			if !m.HasPointer {
				fmt.Printf("whisper %s [%s]: %s\n", shortTx(m.TXID), signerTag(m.SenderSigPub), m.Text)
				continue
			}
			fmt.Printf("whisper %s [%s]: long-message pointer (cid %s)\n", shortTx(m.TXID), signerTag(m.SenderSigPub), hex.EncodeToString(m.BodyCID[:]))
			if *keyFile == "" {
				fmt.Println("  (run with -key and -peer-addr to fetch + decrypt this body)")
				continue
			}
			if *peerAddr == "" {
				fmt.Println("  (no -peer-addr given; sender must run spore-peer serve and share its address)")
				continue
			}
			body, err := peer.Fetch(ctx, *peerBin, *peerAddr, m.BodyCID)
			if err != nil {
				fmt.Printf("  fetch failed (is the sender reachable?): %v\n", err)
				continue
			}
			ptr := &longmsg.Pointer{EphemeralPub: m.EphPub, CID: m.BodyCID}
			pt, err := recvEP.ReceiveBody(ptr, func([32]byte) ([]byte, error) { return body, nil })
			if err != nil {
				fmt.Printf("  decrypt failed: %v\n", err)
				continue
			}
			fmt.Printf("  >>> long message (%d bytes): %s\n", len(pt), string(pt))
		case err := <-errc:
			log.Printf("recv error: %v", err)
		case <-ctx.Done():
			return
		}
	}
}

// signerTag renders the VERIFIED envelope signer for display, or a label that
// admits there is none.
//
// WHY THIS EXISTS. internal/secure.Codec verifies the sender's Ed25519 signature
// over a transcript binding our own key, and refuses unpinned senders once any
// key is pinned -- so on a public chain the identity really is authenticated. But
// RecvChain called only DecodeText/DecodePointer, so the verified key was computed
// and then THROWN AWAY, and the CLI printed the message with no attribution at
// all. A recipient could not tell a signed message from an unsigned one, which
// makes the authentication unobservable exactly where a user looks for it.
//
// An unsigned payload is LABELLED, never left blank: silence would read as
// "nothing to report" instead of "nobody vouched for this".
func signerTag(sigPub []byte) string {
	if len(sigPub) == 32 {
		return "signed by " + hex.EncodeToString(sigPub[:8]) + "…"
	}
	if len(sigPub) == 0 {
		return "UNSIGNED (no envelope signer; chain sender label unverified)"
	}
	return fmt.Sprintf("UNSIGNED (malformed signer of %d bytes)", len(sigPub))
}

func shortTx(txid string) string {
	if len(txid) > 16 {
		return txid[:16] + "…"
	}
	return txid
}

// demo exercises the full send→receive→burn lifecycle in-process against the
// in-memory store, without touching a DERO node.
func demo() {
	st := store.NewMemStore()

	alice, err := session.New(st)
	check(err)
	bob, err := session.New(st)
	check(err)

	const ttl = 2 * time.Second
	msg := []byte("meet at the usual place, bring the thing")

	fmt.Println("== send (alice → bob) ==")
	a, err := alice.Send(bob.PublicKey(), msg, ttl, true)
	check(err)
	args := a.ToArguments()
	fmt.Printf("anchor as %d typed arguments (DERO field limit 111 bytes CBOR)\n", len(args))
	fmt.Printf("  kind=%d cid=%s deadline=%d ack=%v\n", a.Kind, hex.EncodeToString(a.CID[:8]), a.BurnDeadline, a.Flags&anchor.FlagAckRequested != 0)
	fmt.Printf("  store bodies=%d\n", st.Len())

	fmt.Println("== receive (bob) ==")
	got, err := anchor.FromArguments(args)
	check(err)
	pt, err := bob.Receive(got)
	check(err)
	fmt.Printf("bob received: %q\n", pt)

	fmt.Println("== wait out TTL + reap ==")
	time.Sleep(ttl + 100*time.Millisecond)
	n := st.Reap(time.Now())
	fmt.Printf("reaped %d body(ies); store now %d\n", n, st.Len())

	fmt.Println("== post-burn read attempt ==")
	_, err = bob.Receive(got)
	if err != nil {
		fmt.Printf("rejected as expected: %v\n", err)
	} else {
		fmt.Println("FAIL: message still readable after burn")
		os.Exit(1)
	}

	fmt.Println("OK: body evicted, key erased, anchor inert.")
}

// defaultDonateRegistry builds the operator's per-chain donation addresses.
//
// It ships with NO addresses: an operator fills these in at deploy time. A
// wallet address in source is personal data, and baking one in also guarantees
// that every fork of this repo donates to the same place.
func defaultDonateRegistry() *donate.Registry {
	r := donate.New()
	r.Register(donate.Entry{
		Chain:   "dero",
		Address: "", // TODO: the operator's own DERO address
		Note:    "DERO mainnet",
	})
	r.Register(donate.Entry{
		Chain:   "xmr",
		Address: "", // TODO: fill once the Hetzner XMR node / wallet is up
		Note:    "Monero — fill after live monero-wallet-rpc",
	})
	r.Register(donate.Entry{
		Chain:   "evm",
		Address: "", // TODO: fill with the operator's EVM/EOA address
		Note:    "EVM-compatible chains",
	})
	return r
}

func donatecmd(args []string) {
	reg := defaultDonateRegistry()
	if len(args) == 0 || args[0] == "--all" || args[0] == "-a" {
		fmt.Print(reg.Render())
		return
	}
	chainArg := args[0]
	if chainArg == "-h" || chainArg == "--help" {
		fmt.Println("usage: spore donate [chain]")
		fmt.Println("       spore donate --all")
		return
	}
	e, ok := reg.Get(chainArg)
	if !ok {
		fmt.Printf("no donation address registered for %q. registered: %v\n", chainArg, reg.Chains())
		os.Exit(1)
	}
	fmt.Println(e.Address)
}

// msg sends/receives a spore message on ANY registered chain backend,
// dispatching on -chain. Uses the chain-agnostic canonical codec so the same
// wire semantics hold across DERO, EVM, and XMR.
func msgcmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: spore msg send|recv|send-e2|recv-e2|send-long|keygen [flags]")
		fmt.Fprintln(os.Stderr, "       (chain-agnostic; see -chain)")
		os.Exit(2)
	}
	switch args[0] {
	case "send":
		msgSend(args[1:])
	case "send-e2":
		msgSendE2(args[1:])
	case "recv-e2":
		msgRecvE2(args[1:])
	case "recv":
		msgRecv(args[1:])
	case "send-long":
		msgSendLong(args[1:])
	case "keygen":
		msgKeygen(args[1:])
	case "-h", "--help":
		fmt.Fprintln(os.Stderr, "usage: spore msg send|recv|send-e2|recv-e2|send-long|keygen [flags]")
	default:
		fmt.Fprintf(os.Stderr, "msg: unknown subcommand %q (want send|recv|send-long|keygen)\n", args[0])
		os.Exit(2)
	}
}

func msgBackend(fs *flag.FlagSet) chain.Chain {
	chainType := fs.Lookup("chain").Value.String()
	cfg := backend.ChainConfig{
		Type:      chainType,
		RPC:       fs.Lookup("rpc").Value.String(),
		Login:     fs.Lookup("rpc-login").Value.String(),
		From:      fs.Lookup("from").Value.String(),
		KeyFile:   fs.Lookup("keyfile").Value.String(),
		ProgramID: fs.Lookup("program").Value.String(),
	}
	if f := fs.Lookup("xmr-unverified"); f != nil && f.Value.String() == "true" {
		cfg.AllowUnverified = true
	}
	cfg.Mailbox = mailboxContractOrDefault(fs)
	c, err := backend.Build(context.Background(), cfg)
	check(err)
	return c
}

func msgSend(args []string) {
	// DERO's historical `msg send` alias is now a canonical E2 send. Other
	// carriers retain the old command only as a receive-compatible surface;
	// they must use `msg send-e2` explicitly so nobody mistakes a legacy
	// envelope for forward-private traffic.
	if deroCompatChain(args) {
		sendDeroE2(args, "msg send", false)
		return
	}
	refuseLegacySend("msg send")
}

func msgRecv(args []string) {
	if deroE2ReceiveArgsForChain(args) {
		msgRecvE2(args)
		return
	}
	fs := flag.NewFlagSet("msg recv", flag.ExitOnError)
	interval := fs.Duration("interval", 3*time.Second, "poll interval")
	minHeight := fs.Uint64("min-height", 0, "scan from height")
	fs.String("chain", "dero", "chain backend: dero|evm|xmr|solana")
	fs.Bool("xmr-unverified", false, "allow the NOT live-verified XMR backend (experimental)")
	fs.String("rpc", "", "wallet/daemon JSON-RPC endpoint")
	fs.String("rpc-login", "", "RPC basic auth user:pass (dero)")
	fs.String("from", "", "our address (evm)")
	fs.String("key", "", "our spore priv key (64 hex) to decrypt E2E messages")
	allowDeroNative := fs.Bool("allow-unauthenticated-dero", false, "DERO only: allow native whispers without an envelope signer; signed envelopes still require an out-of-band -pin")
	fs.String("keyfile", "", "solana signer keypair JSON path")
	fs.String("program", "", "solana mailbox program id (default mainnet)")
	fs.String("mailbox", "", "evm: MyceliumMailbox contract address (log-based delivery)")
	autoBurn := fs.Bool("auto-burn", true, "erase each message from on-chain mailbox state right after receiving it (evm/solana only; nothing persists but a spent tx)")
	var pins repeatedPins
	fs.Var(&pins, "pin", "pin a sender's Ed25519 signing key (hex; repeatable, comma-separated also accepted). "+
		"At least one pin is required for signed envelopes; unknown signers are refused. "+
		"DERO-native unsigned whispers are refused unless -allow-unauthenticated-dero is set.")
	_ = fs.Parse(args)
	if *allowDeroNative && fs.Lookup("chain").Value.String() != "dero" {
		check(errors.New("-allow-unauthenticated-dero is only valid with -chain dero"))
	}
	c := msgBackend(fs)
	codec := secureRecvCodec(fs, c.Name())
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	log.Printf("msg recv on %s: listening for spore messages", c.Name())
	// A payload the codec REFUSED is no longer silent. internal/whisper's
	// refusal.go calls RefusalUnpinned "the one cause that must never be
	// silent", and MEASURED 2026-12-09 at 61042ed this path said nothing at
	// all: it ranged over delivered messages only, so an operator running
	// `msg recv -pin <alice>` who received mail from Mallory saw no error, no
	// count and no line. Enforcement was working and could not be told from
	// an empty inbox.
	//
	// FIRST OCCURRENCE OF EACH CAUSE IS SAID, the rest are counted and
	// summed on exit. Logging every refusal would flood a public chain, where
	// every payload addressed to somebody else is undecryptable; staying
	// silent is the defect being fixed. This keeps both properties.
	refusalCounts := map[whisper.RefusalCause]int{}
	refusalSaid := map[whisper.RefusalCause]bool{}
	defer func() {
		if len(refusalCounts) == 0 {
			return
		}
		total := 0
		var parts []string
		for cause, n := range refusalCounts {
			total += n
			parts = append(parts, fmt.Sprintf("%s=%d", cause, n))
		}
		log.Printf("msg recv: %d payload(s) refused in total (%s)", total, strings.Join(parts, " "))
	}()
	ch, errc, refusals := whisper.RecvChainObservingRefusals(ctx, c, codec, chain.WatchOpts{MinHeight: *minHeight, Interval: *interval, AutoBurn: *autoBurn}, nil)
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				return
			}
			if !m.HasPointer {
				fmt.Printf("msg %s [%s]: %s\n", shortTx(m.TXID), signerTag(m.SenderSigPub), m.Text)
			} else {
				fmt.Printf("msg %s [%s]: long-pointer (cid %x)\n", shortTx(m.TXID), signerTag(m.SenderSigPub), m.BodyCID)
			}
		case cause, ok := <-refusals:
			if !ok {
				// Closed: a nil channel blocks forever, so a closed one is retired
				// rather than selected again.
				refusals = nil
				continue
			}
			refusalCounts[cause] += 1
			if !refusalSaid[cause] {
				refusalSaid[cause] = true
				log.Printf("msg recv: REFUSED a payload that did not decode: cause=%s "+
					"(first of this cause; further ones are counted and totalled on exit)", cause)
			}
		case err := <-errc:
			log.Printf("recv error: %v", err)
		case <-ctx.Done():
			return
		}
	}
}

// msgKeygen generates a spore identity keypair for end-to-end encryption.
// Give the PUB half to people who send you messages; keep the PRIV to decrypt.
func msgKeygen(args []string) {
	fs := flag.NewFlagSet("msg keygen", flag.ExitOnError)
	outFile := fs.String("out", "", "write priv key to file (0600) instead of stdout")
	_ = fs.Parse(args)
	kp, err := crypto.GenerateKey()
	check(err)
	defer crypto.Zero(kp.Priv)
	sigPub, err := secure.SigPubOf(kp.Priv)
	check(err)
	pubHex := hex.EncodeToString(kp.Pub)
	sigHex := hex.EncodeToString(sigPub)
	privHex := hex.EncodeToString(kp.Priv)
	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(privHex), 0o600); err != nil {
			check(err)
		}
		fmt.Printf("wrote priv key to %s\n", *outFile)
	} else {
		fmt.Printf("pub:  %s\n", pubHex)
		fmt.Printf("sig:  %s\n", sigHex)
		fmt.Printf("priv: %s\n", privHex)
	}
	fmt.Println("give 'pub' AND 'sig' to people messaging you; they encrypt to it, you verify sender signatures against 'sig'. Keep 'priv' secret.")
}

// secureFlags returns the send-side secure codec when -key and -peer-pub are
// given, else nil (plaintext codec).
func secureSendCodec(fs *flag.FlagSet, chainType string) whisper.Codec {
	base := whisper.Codec(whisper.CanonicalCodec{})
	// DERO already encrypts natively; use the DERO codec there unless the user
	// explicitly supplies keys for E2E.
	if chainType == "dero" {
		base = whisper.DeroCodec{}
	}
	keyHex := fs.Lookup("key").Value.String()
	peerHex := fs.Lookup("peer-pub").Value.String()
	if keyHex == "" || peerHex == "" {
		return base
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		check(fmt.Errorf("msg: -key must be 64 hex chars (32 bytes)"))
	}
	peer, err := hex.DecodeString(peerHex)
	if err != nil || len(peer) != 32 {
		check(fmt.Errorf("msg: -peer-pub must be 64 hex chars (32 bytes)"))
	}
	sc, err := secure.NewSendCodec(base, key, peer)
	check(err)
	return sc
}

func secureRecvCodec(fs *flag.FlagSet, chainType string) whisper.Codec {
	base := whisper.Codec(whisper.CanonicalCodec{})
	if chainType == "dero" {
		base = whisper.DeroCodec{}
	}
	keyHex := fs.Lookup("key").Value.String()
	allowDeroNative := fs.Lookup("allow-unauthenticated-dero") != nil &&
		fs.Lookup("allow-unauthenticated-dero").Value.String() == "true"
	if keyHex == "" {
		if chainType == "dero" && allowDeroNative && len(pinsFromFlags(fs)) == 0 {
			log.Printf("msg recv: explicit -allow-unauthenticated-dero enabled; native DERO whispers have no signer and are not authenticated")
			return base
		}
		check(fmt.Errorf("msg recv: refusing to start without -key; this path cannot verify signed envelopes (DERO native mail requires explicit -allow-unauthenticated-dero)"))
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		check(fmt.Errorf("msg: -key must be 64 hex chars (32 bytes)"))
	}
	// Public chains (evm/xmr/solana): STRICT — only signed envelopes decode.
	// DERO: legacy mode — its native point-to-point payload encryption is the
	// trusted secrecy layer, so non-envelope whispers still decode.
	if chainType == "dero" {
		sc, err := secure.NewRecvCodecLegacy(base, key)
		check(err)
		pins := pinsFromFlags(fs)
		armPins(sc, pins, "msg recv", pinSourcesFor(fs, ""))
		sc.RequirePinnedSender()
		if allowDeroNative {
			log.Printf("msg recv: explicit -allow-unauthenticated-dero enabled; native DERO whispers may decode without a signer")
		} else {
			sc.RequireSignedSender()
			log.Printf("msg recv: DERO native unsigned whispers are refused; signed envelopes require an out-of-band -pin")
		}
		return sc
	}
	sc, err := secure.NewRecvCodec(base, key)
	check(err)
	// Sender pinning, the same contract `mailbox run`/`mailbox host` arm.
	//
	// WHY THIS IS HERE. docs/SENDER_AUTH.md:31 tells the user "once the
	// recipient pins their contacts' sig keys, unpinned senders' mail never
	// decodes", and `msg recv` is the receive path the usage block documents
	// for evm|xmr|solana. It registered no -pin flag and reached no arming
	// call, so a user following the docs on this path could not arm sender
	// authentication at all: the promise held for the mailbox subcommands and
	// the library, and not for this receive path.
	//
	// The pins come from pinsFromFlags rather than a bound variable so this
	// reader stays the SAME shape as mailboxCodec's: one reader for the flag,
	// one place that decides what a malformed pin means (fatal, never a shrug,
	// because an unarmed list still accepts any valid signature).
	armPins(sc, pinsFromFlags(fs), "msg recv", pinSourcesFor(fs, ""))
	sc.RequirePinnedSender()
	return sc
}

// msgSendLong sends a LONG body whose pointer rides the DERO whisper path — the
// B1 XMR off-chain delivery use case. Monero can't carry message pointers
// on-chain, so XMR contributes identity only; DERO delivers the pointer; the
// body itself never rides any block and is fetched peer-to-peer by CID.
//
//   - The body is E2E-encrypted (X25519) to the recipient's spore pub and held
//     in the sender's out-dir disk store — nobody but sender and receiver.
//   - The pointer (sender ephemeral pub + body CID) is posted as a DERO whisper
//     to the recipient's DERO delivery address (-to): the only live long-body
//     delivery channel.
//   - An optional -xmr address tags the message by writing a plaintext header
//     line ("xmr:<addr>\n") onto the body BEFORE SendBody encrypts it, so the
//     decrypted body tells the recipient which XMR address/context it belongs
//     to. This header is metadata only: it changes neither the canonical
//     pointer format nor the whisper codec.
//
// Only the DERO chain is wired for the pointer whisper today; any other -chain
// is rejected.
// msgSendLong remains a compatibility command name for the old DERO long-body
// command. It now uses the canonical 0xE2 frame and DERO pointer carrier.
func msgSendLong(args []string) {
	sendDeroE2(args, "msg send-long", true)
}

// xmrTagBody prefixes an "xmr:<address>\n" header line onto a body so the
// decrypted message tells the recipient which XMR address/context it belongs
// to (B1 identity). It returns the body unchanged when addr is empty. This is
// a metadata header only — it rides inside the encrypted body and never changes
// the canonical pointer format or the whisper codec.
func xmrTagBody(xmrAddr string, plaintext []byte) []byte {
	if xmrAddr == "" {
		return plaintext
	}
	return append([]byte("xmr:"+xmrAddr+"\n"), plaintext...)
}
