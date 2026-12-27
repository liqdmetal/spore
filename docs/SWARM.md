# Swarm v1: one file as encrypted, content-addressed pieces

Status: implemented on `main` since 2026-12-14, unreleased as of v0.15.0.
Implemented by `internal/swarm`, driven by `spore share` and `spore fetch`.
Vectors: `docs/swarm-vectors.json`. This document covers the file format, the
fetch rules and the two commands, plus fetching from several holders at once
and finding holders through mycelium holder records (no spore tracker). Paying
holders is not built.

## What it is for

Send a file of any size to chosen recipients so that:

1. only someone holding the ticket can read it;
2. any node can hold and serve the pieces, and can check each one is intact,
   without being able to read any of it;
3. a recipient never uses a byte that did not verify.

## What it does not do

- It does not hide who is fetching. Nodes that exchange pieces see each other's
  network addresses.
- It does not hide the size. Ciphertext sizes give the file length to within
  1024 bytes.
- It does not revoke. A ticket works for as long as any holder keeps the
  pieces; retention is the store deadline, set by whoever stores them.
- It does not authenticate the sender. The ticket says what the file is, not
  who made it; that comes from the message the ticket arrives in.

## Terms

| Term | Meaning |
|---|---|
| file key | 32 random bytes, generated fresh for every share |
| piece | a fixed-size slice of the file, sealed |
| CID | sha256 of a ciphertext body, the address rule the body stores already enforce |
| manifest | the ordered list of piece CIDs plus the file's length, piece size and name, sealed |
| swarm id | the CID of the sealed manifest |
| ticket | swarm id + file key: everything a recipient needs |

## Keys

Two keys are derived from the file key with HKDF-SHA256, no salt, 32 bytes out:

| Key | HKDF info |
|---|---|
| piece key | `spore/swarm/v1/piece-key` |
| manifest key | `spore/swarm/v1/manifest-key` |

The cipher is XChaCha20-Poly1305 (24-byte nonce, 16-byte tag), the one the rest
of the tree uses.

Nonces are fixed by position, not random:

| Body | Nonce (24 bytes) |
|---|---|
| piece `i` | the 16 ASCII bytes `spore-swarm-pc-1`, then `i` as a big-endian 64-bit integer |
| manifest | the 23 ASCII bytes `spore-swarm-manifest-v1`, then one zero byte |

**This is safe only because a file key is never used for two files.** `Share`
generates the key itself and the package exports no way to supply one. An
implementation that lets a caller choose the key must not use this nonce rule.

## Pieces

The file is cut into pieces of `PieceSize` plaintext bytes. `PieceSize` is a
multiple of 1024 between 1024 and 32 MiB; the default is 4 MiB. The number of
pieces is `ceil(length / PieceSize)`, and an empty file has one piece.

Every piece but the last is exactly `PieceSize` bytes. The last piece is padded
with zero bytes to the next multiple of 1024 (an empty last piece is 1024 zero
bytes). A reader refuses a last piece whose padding is not all zero.

Piece `i` is sealed under the piece key with its nonce and this associated
data, so it opens only in its own place:

```
"spore/swarm/v1/piece" | i (uint64) | final (1 byte: 1 for the last piece, else 0) | n (uint32)
```

`n` is the number of real file bytes in the piece, before padding. All integers
in this document are big-endian. The piece is stored under the sha256 of the
sealed bytes.

## Manifest

Plaintext layout:

| Bytes | Field |
|---|---|
| 8 | magic, ASCII `SPSWARM1` |
| 2 | version, 1 |
| 2 | reserved, 0 |
| 4 | piece size |
| 8 | file length |
| 2 | name length `L`, at most 255 |
| `L` | suggested file name, UTF-8, may be empty |
| 4 | piece count `C` |
| 32 x `C` | piece CIDs, in order |

There is exactly one encoding of a manifest. A reader refuses: a wrong magic or
version, non-zero reserved bytes, an invalid piece size, a piece count that is
not the one the length and piece size imply, more than 2^20 pieces, any missing
or trailing byte, and an unsafe name.

The manifest is sealed under the manifest key with the manifest nonce and the
associated data `spore/swarm/v1/manifest`. The sha256 of the sealed bytes is the
swarm id.

### The name is untrusted

The name is a suggestion from the sender. A reader refuses path separators
(`/`, `\`), `:`, control bytes, `.`, `..`, and a trailing dot or space. It does
not refuse Windows device names; the command that creates the file must.

## Ticket

| Form | Layout |
|---|---|
| binary, 65 bytes | version byte 1, swarm id (32), file key (32) |
| text | `spore-swarm-1:` then 128 lowercase hex digits (swarm id, then file key) |

The ticket is the secret. It belongs only inside an end-to-end encrypted
message. It must not appear in a log, a URL, or anything a holder or a tracker
sees.

## Fetching

1. Get the body stored under the swarm id. Refuse it unless it hashes to the
   swarm id. Open it with the manifest key; decode and validate the manifest.
2. For each piece in order: get the body stored under its CID; refuse it unless
   it hashes to that CID; refuse it unless its length is the padded length the
   manifest implies plus 16; open it as piece `i`; check the padding; emit the
   first `n` bytes.

A body that fails its hash is the holder's fault and is reported with the body
store's mismatch error (`ErrBodyMismatch`). A body that hashes correctly and
then does not open is the manifest's fault (`ErrPieceAuth`): only someone with
the file key can cause it. The two are different errors because the remedies
are opposite: try another holder, or distrust the sender.

A fetch given a local store keeps every verified body there. That makes a
second attempt ask holders only for what is missing, and it leaves the
recipient holding exactly the ciphertext the sender held, so it can serve the
next recipient.

## What a holder learns

A holder sees ciphertext bodies, their sizes and their addresses, and who asks
for them. It cannot read a piece or the manifest. Because the manifest is
sealed, a holder cannot tell on its own which bodies make up one file or in
what order; it can infer a grouping from what is stored or requested together.

Consequence for the multi-holder stage: a node that seeds without the ticket
must be told which CIDs to keep, by CID.

## Open questions for review

1. Piece size: 4 MiB is a guess. It has not been measured on a real link.
2. The last-piece bucket (1024 bytes) matches the long-message padding bucket.
   A larger bucket hides more of the length and wastes more.
3. A 65-byte ticket should fit the short on-chain message; this has not been
   checked against the carrier limits.
4. The name is inside the sealed manifest. Should a share be able to omit the
   length from holders more strongly (pad to a size class)?

## Fetching from several holders

A fetch can draw on several holders at once: `spore fetch -holders
host:port,...` adds `spore serve` nodes to the `-store`, and `-parallel N`
(default 4, at most 32) sets how many pieces are in flight.

- Each piece request starts at the next holder in rotation and moves on when a
  holder does not have the piece or cannot be reached. Holding only some of
  the pieces is normal, and is not held against a holder.
- A holder that serves bytes which do not hash to the piece it was asked for
  is dropped for the rest of the fetch. Only the holder can cause that. If
  every holder is dropped, the fetch fails with the mismatch.
- Output is in order and is the same at every `-parallel` setting. No more
  than `-parallel` pieces are ever fetched and not yet written, so memory is
  bounded by `-parallel` times the piece size however slow one holder is.
- At the end the command names every holder and what it served, and always
  names a dropped one.

## Finding holders: mycelium holder records

Holders are found through mycelium, not a spore tracker. A holder publishes a
signed record, a mycelium envelope with schema `spore.swarm.holder/v1`, and the
mycelium substrate fabric stores it across several backends run by different
operators (mycelium: `relay_substrate/spore_swarm.py`).

| Field | Meaning |
|---|---|
| `topic` | the swarm's lookup key, derived from the ticket (below) |
| `endpoint` | `host:port` of the holder's `spore serve` listener |
| `operator_id`, `asn` | who runs it and on which network, for picking independent holders |
| `transports` | `sporepeer` |

The record is signed with the fabric's own envelope signature by the holder's
Ed25519 key, and the issuer field is that key, so a record verifies without a
registry. A record lives at most 30 minutes, and one dated more than 5 minutes
ahead is refused.

The topic is HKDF-SHA256 of the file key, no salt, with info
`spore/swarm/v1/holder-topic` followed by the 32-byte swarm id, 32 bytes out,
in lowercase hex. Only a ticket holder can compute it, and it tells the nodes
that store records nothing about the file. `spore fetch -print-topic` prints
it; a node that only seeds is given the topic, not the ticket.

`spore fetch -holder-records FILE` reads the records mycelium exports
(`spore_swarm.export`), keeps those that verify for the ticket's topic, keeps
the newest per issuer, and asks up to 16 of them, independent operators and
networks first. A record is a claim, not proof of storage: a holder that serves
wrong bytes is dropped like any other.

What a record exposes: its endpoint, which is a network address. Anyone who
can read the backends sees which addresses hold something under a topic.

`docs/swarm-holder-vectors.json` is written by mycelium's own code and
`TestMyceliumHolderVectorsAgreeCaseForCase` requires spore to agree on every
case. `tools/swarm-mycelium/wire.sh` runs the whole path as separate
processes.

## Carrier limits

Every body, pieces and manifest alike, must fit the read limit of the store it
is put in, or it is stored and then refused on every fetch. `spore share`
checks the file against the carrier before it stores anything:

| `-store` | Largest body | Default piece | Largest file at the default piece |
|---|---|---|---|
| `disk://`, `sporepeer://`, `iroh://` | 20 MiB | 4 MiB | about 2.5 TiB (the manifest is the limit) |
| `nostr://` | 256 KiB | 255 KiB | about 2 GiB |
| `http(s)://` mailbox | 64 KiB | 63 KiB | about 125 MiB |
| `peer://` | receive only | refused | refused |

The manifest lists 32 bytes per piece, so it is what runs out first on small
carriers. A larger `-piece-size` raises the file limit wherever the pieces
still fit. `swarm.MaxFileFor` computes the exact figure.

## Commands

```
spore share -store URL -file F -ticket-out TICKET [-ttl 168h] [-piece-size BYTES] [-name NAME | -no-name]
spore fetch -store URL -ticket-file TICKET|- (-out FILE | -out-dir DIR | -info) [-cache-dir DIR] [-max-size BYTES]
```

Both take the body-store flags every E2 command takes (`-store-token`,
`-store-key`, `-store-dir`).

- `share` writes the ticket to a new file with mode 0600 and refuses an
  existing one. It never prints the ticket. The ticket travels to the recipient
  inside a forward-private message: `spore msg send-e2 ... -msg-file TICKET`.
- `fetch` reads the ticket from a file or stdin, never from argv. Whitespace
  around it is accepted; any other text is refused. The output file appears
  only once every piece verified, and an existing file is never replaced.
- `-out-dir` uses the sender's suggested name, checked again for Windows
  device names (`NUL.txt` and the like), and falls back to `swarm-<id>.bin`.
- `-info` reads the manifest only and prints the length and suggested name.

### Serving it yourself, and serving it onward

The sender runs `spore serve -dir HOLD` and shares with `-store disk://HOLD`.
The recipient fetches with `-store sporepeer://<sender-addr> -store-dir
<any dir>`.

`-cache-dir DIR` keeps every verified body. A second fetch then asks holders
only for what is missing. When `DIR` is the recipient's own `spore serve -dir`
hold, the recipient serves the file to the next ticket holder with the sender
offline, holding ciphertext only.

## Vectors

`docs/swarm-vectors.json` holds eight cases: the file key, the two derived
keys, every piece CID, the manifest plaintext and ciphertext, the swarm id and
the ticket text. They were produced by `tools/swarm-ref/swarm_ref.py`, a second
implementation written from this document, and `internal/swarm` reproduces
them in `TestPublishedVectorsReproduce`.
