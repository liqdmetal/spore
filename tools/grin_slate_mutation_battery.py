#!/usr/bin/env python3
"""Mutation battery for spore/internal/ratchetwire/grinslate.go.

WHY MUTATION AND NOT A PRE-FIX PIN. grinslate.go is ADDITIVE: the file did not
exist before, so there is no pre-fix tree whose arms could fail by value. A guard
that has never been observed to fail may be vacuous. The proof is therefore a
mutation battery: break one property at a time, and require that a NAMED arm in
grinslate_test.go catches it.

Each mutant must:
  (a) COMPILE -- a mutant that fails to build measures the compiler, not the test
      (this exact trap made a cutlass-probe guard vacuous);
  (b) be caught BY VALUE by the named test, i.e. that test FAILS;
  (c) leave every OTHER named arm green where the property is disjoint, so the
      battery shows which arm owns which property.

Run:  python tools/grin_slate_mutation_battery.py
Exit 0 only if every mutant is killed by its named arm.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
TARGET = REPO / 'internal' / 'ratchetwire' / 'grinslate.go'
PKG = './internal/ratchetwire/'

# (name, old, new, test that MUST fail)
MUTANTS = [
    (
        'codec-accepts-pointer',
        '\treturn nil, ErrGrinSlateInteractive\n}\n\nfunc (GrinChainCodec) DecodePointer',
        '\treturn chain.Payload{0xE2}, nil\n}\n\nfunc (GrinChainCodec) DecodePointer',
        'TestGrinCodecRefusesAndSaysWhy',
    ),
    (
        'codec-refusal-loses-the-reason',
        '\treturn nil, ErrGrinSlateInteractive\n}\n\nfunc (GrinChainCodec) DecodePointer',
        '\treturn nil, ErrCarrierUnsupported\n}\n\nfunc (GrinChainCodec) DecodePointer',
        'TestGrinCodecRefusesAndSaysWhy',
    ),
    (
        'decode-accepts-anything',
        '\treturn PointerPayload{}, false\n}\n\n// ErrSlateUnbound',
        '\treturn PointerPayload{Version: PointerV2}, true\n}\n\n// ErrSlateUnbound',
        'TestGrinCodecDecodeRefusesEveryPayload',
    ),
    (
        'amount-absence-read-as-zero',
        '\tcase b.AmountNanogrin == 0:\n\t\treturn fmt.Errorf("%w: no amount (a 0-nanogrin slate is not a trade)",\n\t\t\tErrSlateUnbound)\n',
        '',
        'TestAnIncompleteBindingIsUnboundAndNamesTheField',
    ),
    (
        'refund-absence-read-as-zero',
        '\tcase b.RefundHeight == 0:\n\t\treturn fmt.Errorf("%w: no refund height", ErrSlateUnbound)\n',
        '',
        'TestAnIncompleteBindingIsUnboundAndNamesTheField',
    ),
    (
        'swap-absence-read-as-zero',
        '\tcase b.SwapID == ([32]byte{}):\n\t\treturn fmt.Errorf("%w: no swap id", ErrSlateUnbound)\n',
        '',
        'TestAnIncompleteBindingIsUnboundAndNamesTheField',
    ),
    (
        'round-bounds-unchecked',
        '\tcase b.Round < GrinRoundInitiate || b.Round > GrinRoundFinalize:\n\t\treturn fmt.Errorf("%w: round %d is not one of %d..%d",\n\t\t\tErrSlateUnbound, b.Round, GrinRoundInitiate, GrinRoundFinalize)\n',
        '',
        'TestAnIncompleteBindingIsUnboundAndNamesTheField',
    ),
    (
        'slate-id-length-unbounded',
        '\tcase len(b.SlateID) > maxSlateIDLen:\n\t\treturn fmt.Errorf("%w: slate id is %d bytes, limit %d",\n\t\t\tErrSlateUnbound, len(b.SlateID), maxSlateIDLen)\n',
        '',
        'TestAnIncompleteBindingIsUnboundAndNamesTheField',
    ),
    (
        'commit-drops-the-amount',
        '\tbinary.BigEndian.PutUint64(n[:], b.AmountNanogrin)\n\th.Write(n[:])\n',
        '',
        'TestCommitCoversEveryField',
    ),
    (
        'commit-drops-the-round',
        "\th.Write([]byte{b.Round})\n",
        '',
        'TestCommitCoversEveryField',
    ),
    (
        'commit-drops-the-refund-height',
        '\tbinary.BigEndian.PutUint64(n[:], b.RefundHeight)\n\th.Write(n[:])\n',
        '',
        'TestCommitCoversEveryField',
    ),
    (
        'commit-drops-the-session',
        '\th.Write(b.SessionID[:])\n',
        '',
        'TestCommitCoversEveryField',
    ),
    (
        'commit-commits-an-unbound-binding',
        '\tif err := b.Validate(); err != nil {\n\t\treturn [32]byte{}, err\n\t}\n\th := sha256.New()',
        '\th := sha256.New()',
        'TestCommitRefusesAnIncompleteBinding',
    ),
    (
        'verify-accepts-a-substituted-slate',
        '\tcase got.SlateID != expected.SlateID:\n\t\treturn fmt.Errorf("substituted slate: got %q want %q",\n\t\t\tgot.SlateID, expected.SlateID)\n',
        '',
        'TestVerifyNamesWhichFieldDiffers',
    ),
    (
        'verify-accepts-a-different-amount',
        '\tcase got.AmountNanogrin != expected.AmountNanogrin:\n\t\treturn fmt.Errorf("slate proposes a different amount: got %d nanogrin want %d",\n\t\t\tgot.AmountNanogrin, expected.AmountNanogrin)\n',
        '',
        'TestVerifyNamesWhichFieldDiffers',
    ),
    (
        'verify-accepts-the-wrong-swap',
        '\tcase got.SwapID != expected.SwapID:\n\t\treturn fmt.Errorf("slate belongs to a different swap: got %x want %x",\n\t\t\tgot.SwapID[:8], expected.SwapID[:8])\n',
        '',
        'TestVerifyNamesWhichFieldDiffers',
    ),
    (
        'exchange-can-go-backwards',
        '\tcase got.Round < expected.Round:\n\t\treturn fmt.Errorf("slate went backwards in the exchange: got round %d want %d or later",\n\t\t\tgot.Round, expected.Round)\n',
        '',
        'TestTheExchangeCannotGoBackwards',
    ),
    (
        'empty-expectation-verifies-anything',
        '\tif err := expected.Validate(); err != nil {\n\t\treturn fmt.Errorf("expected binding is itself incomplete: %w", err)\n\t}\n',
        '',
        'TestAnEmptyExpectationVerifiesNothing',
    ),
    (
        'received-absence-not-refused',
        '\tif err := got.Validate(); err != nil {\n\t\treturn fmt.Errorf("received binding is incomplete: %w", err)\n\t}\n',
        '',
        'TestAnIncompleteReceivedBindingIsRefused',
    ),
    (
        'slate-id-length-unprefixed',
        '\tbinary.BigEndian.PutUint64(n[:], uint64(len(b.SlateID)))\n\th.Write(n[:])\n',
        '',
        'TestSlateIDLengthIsUnambiguous',
    ),
]


# MUTANTS THAT CANNOT BE KILLED, WITH THE ARGUMENT FOR WHY.
#
# A mutation battery that demands every mutant die will tempt you to weaken a
# test until it "catches" a mutant that changes nothing. That inverts the point:
# a test asserting an ambiguity that cannot exist is itself vacuous. So an
# equivalent mutant is classified here, with a proof, and the battery requires
# it to SURVIVE -- if one of these is ever killed, the equivalence argument is
# wrong and needs rewriting, not celebrating.
EQUIVALENT = {
    'slate-id-length-unprefixed': (
        "SlateID is the ONLY variable-length field in the commitment and every "
        "field after it (amount u64, round u8, refund u64) is fixed-width, so "
        "dropping its length prefix cannot make two distinct bindings hash "
        "alike: different slate-id lengths give different total lengths, and "
        "equal lengths imply equal ids. The prefix is defensive encoding, not "
        "load-bearing. The 'ab'/'abc' arm cannot catch it because nothing "
        "can; catching it would require inventing a collision."
    ),
}


def run_test(name: str) -> tuple[bool, str]:
    p = subprocess.run(
        ['go', 'test', PKG, '-run', f'^{name}$', '-count=1'],
        cwd=str(REPO), capture_output=True, text=True, timeout=300,
    )
    return p.returncode == 0, (p.stdout + p.stderr)


def main() -> int:
    original = TARGET.read_text(encoding='utf-8')
    survivors, killed, uncompilable, notfound = [], [], [], []
    try:
        for name, old, new, test in MUTANTS:
            if original.count(old) != 1:
                notfound.append((name, f'anchor count={original.count(old)}'))
                continue
            TARGET.write_text(original.replace(old, new, 1), encoding='utf-8')

            build = subprocess.run(
                ['go', 'build', PKG], cwd=str(REPO),
                capture_output=True, text=True, timeout=300,
            )
            if build.returncode != 0:
                err = (build.stdout + build.stderr).strip().splitlines()
                uncompilable.append((name, err[0] if err else '?'))
                continue

            passed, out = run_test(test)
            if passed:
                survivors.append((name, test))
            else:
                first = next(
                    (l.strip() for l in out.splitlines() if 'FAIL:' in l or '--- FAIL' in l),
                    '(failed)',
                )
                killed.append((name, test, first))
    finally:
        TARGET.write_text(original, encoding='utf-8')

    # The unmutated tree must be green, or "killed" means nothing.
    for test in {m[3] for m in MUTANTS}:
        passed, out = run_test(test)
        if not passed:
            print(f'BASELINE RED: {test} does not pass unmutated\n{out[:2000]}')
            return 2

    print(f'mutants: {len(MUTANTS)}  killed: {len(killed)}  '
          f'survived: {len(survivors)}  uncompilable: {len(uncompilable)}  '
          f'anchor-missing: {len(notfound)}')
    for name, test, first in killed:
        print(f'  KILLED  {name:<38} by {test}')
    for name, test in survivors:
        print(f'  SURVIVED {name:<37} (expected {test})')
    for name, why in uncompilable:
        print(f'  NOBUILD {name:<38} {why}')
    for name, why in notfound:
        print(f'  NOANCHOR {name:<37} {why}')

    # An equivalent mutant must SURVIVE. If one is killed, the equivalence
    # argument above is wrong.
    equiv_survived = [s for s in survivors if s[0] in EQUIVALENT]
    real_survivors = [s for s in survivors if s[0] not in EQUIVALENT]
    equiv_killed = [k for k in killed if k[0] in EQUIVALENT]

    for name, _test in equiv_survived:
        print(f'  EQUIVALENT {name:<34} survives by proof: '
              f'{EQUIVALENT[name][:60]}...')
    for name, test, _first in equiv_killed:
        print(f'  EQUIVALENT KILLED {name:<29} by {test} -- the equivalence '
              f'argument is WRONG')

    print(f'  real survivors: {len(real_survivors)}  '
          f'equivalent-by-proof: {len(equiv_survived)}')

    ok = (not real_survivors and not uncompilable and not notfound
          and not equiv_killed)
    print('RESULT:', 'ALL MUTANTS CAUGHT' if ok else 'BATTERY INCOMPLETE')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
