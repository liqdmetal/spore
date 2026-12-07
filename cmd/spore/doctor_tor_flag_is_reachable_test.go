package main

// THE HELP TEXT ADVERTISED A FLAG THAT WAS NEVER REGISTERED.
//
// `cmd/spore/main.go`'s usage block has printed
//
//	spore doctor [-priv HEX] [-dir DIR] [-listen ADDR] [-chain ...] [-json] [-tor]
//
// and `cmd/spore/doctortor.go`'s own header documents
//
//	spore doctor -tor
//	spore doctor -tor -tor-proxy 127.0.0.1:9150 -tor-timeout 20s
//
// but `doctorcmd` registered no `-tor`, no `-tor-proxy` and no `-tor-timeout`.
// MEASURED 2026-12-22 on a binary built at df68665 (pre-fix blob 2cc7d866):
//
//	$ spore doctor -tor
//	flag provided but not defined: -tor
//
// So the command died on its own advertised flag, and 525 lines of tested
// SOCKS5 code in `doctortor.go` — green, including
// TestRunTorDoctorFailsWhenTheProxyIsDown — were reachable only from tests.
// That is exactly the state ROADMAP-PRODUCTION.md §10 records: "a SOCKS5 client
// exists in doctortor.go but NOTHING PRODUCTION CALLS IT — no -tor flag is
// registered, so it is unreachable from the CLI". This file is the pin for the
// sentence being false from now on.
//
// WHY THE ARMS RUN A CHILD. `doctorcmd` ends in `os.Exit` on any failed check,
// which would kill the test binary; the child re-exec pattern is already this
// package's convention (`tls_warn_on_non_loopback_is_driven_test.go`,
// `msgrecv_pin_test.go`). Every arm points `-tor-proxy` at 127.0.0.1:1, a port
// nothing listens on, so every probe is refused locally: this file contacts no
// network and leaves no socket bound.
//
// WHAT IS AND IS NOT CLAIMED. Wiring the flag does not make any carrier work
// through Tor, and it does not touch the honest-limit story. It makes the
// documented command run, makes the probe opt-in (a plain `spore doctor` still
// probes nothing), and makes `-json -tor` a stated refusal instead of silently
// dropping the flag the operator asked for.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// doctorTorChildEnv names the mode the child should run in.
const doctorTorChildEnv = "SPORE_DOCTOR_TOR_CHILD"

// The pre-fix blob, pinned as a full sha read with `git cat-file blob` (never
// `HEAD:path`, which re-resolves the moment this commit lands).
const doctorTorPreFixBlob = "2cc7d8664ef6b3666bc6597427326e00b60cdf4c"

// A port nothing listens on, so every dial is refused locally.
const deadProxy = "127.0.0.1:1"

// The refusal text a flag parser emits for an unregistered flag.
const undefinedFlagText = "flag provided but not defined"

// TestDoctorTorChild is the child body. It runs one doctor mode and never
// returns: doctorcmd exits on any failed check.
func TestDoctorTorChild(t *testing.T) {
	mode := os.Getenv(doctorTorChildEnv)
	if mode == "" {
		t.Skip("not a child run")
	}
	switch mode {
	case "tor":
		doctorcmd([]string{"-tor", "-tor-proxy", deadProxy, "-tor-timeout", "1s"})
	case "plain":
		doctorcmd(nil)
	case "json-and-tor":
		doctorcmd([]string{"-json", "-tor", "-tor-proxy", deadProxy})
	}
	// Every mode above exits through os.Exit; reaching here means doctorcmd
	// returned normally, which none of them is expected to do.
	t.Fatalf("doctorcmd returned instead of exiting; mode=%q", mode)
}

// runDoctorTorChild runs one mode in a child and returns its output and exit
// code. The exit code IS part of the measurement here: a refusal is exit 2, a
// failed check is exit 1, and a flag that does not exist is whatever the flag
// package chose — which is why the text is asserted too.
func runDoctorTorChild(t *testing.T, mode string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestDoctorTorChild$")
	cmd.Env = append(os.Environ(), doctorTorChildEnv+"="+mode)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running the child failed outright: %v", err)
	}
	return string(out), code
}

// ------------------------------------------------------------------ the guards

func TestTheAdvertisedTorFlagIsRegisteredAndReachesTheProbes(t *testing.T) {
	// THE HEADLINE. Before the fix this output was one line:
	// "flag provided but not defined: -tor".
	out, code := runDoctorTorChild(t, "tor")
	if strings.Contains(out, undefinedFlagText) {
		t.Fatalf("`spore doctor -tor` still refuses its own advertised flag.\n"+
			"main.go prints `spore doctor ... [-tor]` and doctortor.go documents\n"+
			"`spore doctor -tor`, so a reader following either gets an error instead\n"+
			"of a measurement.\nOutput was:\n%s", out)
	}
	if !strings.Contains(out, "carrier probes through "+deadProxy) {
		t.Fatalf("`-tor` was accepted but never reached runTorDoctor: no carrier\n"+
			"probe header appeared. A flag that parses and does nothing is the\n"+
			"same unreachable state one step later.\nOutput was:\n%s", out)
	}
	// The probe names the carriers it tried, so the run is a measurement
	// rather than a claim that a proxy was used.
	for _, carrier := range []string{"circuit", "evm-base", "solana", "tron"} {
		if !strings.Contains(out, carrier) {
			t.Fatalf("-tor did not probe carrier %q, so the row table and the\n"+
				"probe list have drifted apart.\nOutput was:\n%s", carrier, out)
		}
	}
	// Every probe against a dead proxy fails, so the run must FAIL rather than
	// report success. A green `all checks passed.` here would mean the proxy
	// failures were not counted.
	if strings.Contains(out, "all checks passed.") {
		t.Fatalf("all probes were refused by the proxy yet doctor reported success:\n%s", out)
	}
	if code != 1 {
		t.Fatalf("a failed check set should exit 1, got %d\nOutput was:\n%s", code, out)
	}
}

func TestAPlainDoctorRunProbesNoCarrier(t *testing.T) {
	// THE CONTROL FOR OPT-IN. The Tor probe is network work; if registering the
	// flag had also enabled it, every `spore doctor` would start dialing ten
	// endpoints, which is a default a reader did not ask for and cannot see.
	out, _ := runDoctorTorChild(t, "plain")
	if strings.Contains(out, "carrier probes through") {
		t.Fatalf("a plain `spore doctor` ran the carrier probes with no -tor:\n%s", out)
	}
}

func TestJsonAndTorTogetherAreRefusedRatherThanSilentlyDropped(t *testing.T) {
	// -json's own help says "no network probes", so it cannot carry a proxy
	// measurement. Accepting the pair would print the local report and drop the
	// flag with no statement — the absent-as-zero defect on the flag axis.
	out, code := runDoctorTorChild(t, "json-and-tor")
	if code != 2 {
		t.Fatalf("-json -tor should be a usage refusal (exit 2), got %d\nOutput was:\n%s",
			code, out)
	}
	for _, want := range []string{"-json", "-tor", "cannot be combined"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the -json/-tor refusal does not name %q, so an operator is\n"+
				"told something is wrong with no stated reason or remedy.\nOutput was:\n%s",
				want, out)
		}
	}
	if strings.Contains(out, "carrier probes through") {
		t.Fatalf("the refusal still ran the probes:\n%s", out)
	}
}

// --------------------------------------------------------- the by-value control

func TestControlThePinnedBlobHasNoTorFlag(t *testing.T) {
	// CONTROL BY VALUE, ON THE ARTIFACT. The guards above would also pass on a
	// tree that never had the defect if they merely checked that the new text
	// is ABSENT-OR-PRESENT — so this builds the PRE-FIX doctorcmd.go into a real
	// binary (go build -overlay, so the working tree is never edited) and
	// requires it to reject `-tor`. That is the defect, measured on the pinned
	// bytes rather than inferred from their text.
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	blob, err := gitCatFileBlob(root, doctorTorPreFixBlob)
	if err != nil {
		t.Fatalf("cannot materialise the pinned blob %s: %v", doctorTorPreFixBlob, err)
	}
	// The pin must genuinely predate the fix, or this control measures the fix.
	if strings.Contains(blob, `fs.Bool("tor"`) {
		t.Fatalf("the pinned blob already registers -tor, so this control measures nothing")
	}
	if !strings.Contains(blob, `fs.Bool("json"`) {
		t.Fatalf("the pinned blob is not `doctorcmd` at all (no -json registration), " +
			"so the overlay would replace the wrong file")
	}

	dir := t.TempDir()
	overlayTarget := filepath.Join(dir, "doctorcmd_prefix.go")
	if err := os.WriteFile(overlayTarget, []byte(blob), 0o600); err != nil {
		t.Fatalf("write the pre-fix file: %v", err)
	}
	live, err := filepath.Abs("doctorcmd.go")
	if err != nil {
		t.Fatalf("resolve the live file: %v", err)
	}
	// go build -overlay wants a JSON manifest of absolute paths.
	manifest := filepath.Join(dir, "overlay.json")
	entry := "{\"Replace\": {\"" + strings.ReplaceAll(live, `\`, `\\`) +
		"\": \"" + strings.ReplaceAll(overlayTarget, `\`, `\\`) + "\"}}"
	if err := os.WriteFile(manifest, []byte(entry), 0o600); err != nil {
		t.Fatalf("write the overlay manifest: %v", err)
	}

	bin := filepath.Join(dir, "spore_prefix.exe")
	build := exec.Command("go", "build", "-overlay", manifest, "-o", bin, "./cmd/spore")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("cannot build the pre-fix binary (the control would be vacuous): %v\n%s",
			err, out)
	}

	out, code := runBinary(t, bin, "doctor", "-tor", "-tor-proxy", deadProxy)
	if !strings.Contains(out, undefinedFlagText) {
		t.Fatalf("the pre-fix binary ACCEPTED -tor, so this control is not measuring\n"+
			"the defect the guards are about.\nOutput was:\n%s", out)
	}
	if !strings.Contains(out, "-tor") {
		t.Fatalf("the pre-fix refusal does not name the flag:\n%s", out)
	}
	if code == 0 {
		t.Fatalf("the pre-fix binary exited 0 on an undefined flag:\n%s", out)
	}
}

// gitCatFileBlob returns the bytes of a git object, read directly (never via a
// revision expression).
func gitCatFileBlob(root, sha string) (string, error) {
	cmd := exec.Command("git", "-C", root, "cat-file", "blob", sha)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// runBinary runs a built binary with args and returns its combined output and
// exit code.
func runBinary(t *testing.T, bin string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running %s failed outright: %v", bin, err)
	}
	return string(out), code
}
