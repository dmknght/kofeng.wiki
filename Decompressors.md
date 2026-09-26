# Decompressors

`libkofeng/extractor/decomp/` — the codings this engine can read, and the method
constant a module names each one by.

| coding | `KOF_UNP_*` | reached through |
|---|---|---|
| stored | `STORED` | every container |
| DEFLATE | `DEFLATE`, `ZLIB`, `MSZIP` | zip, gzip, PDF, CAB, raw streams |
| LZMA, LZMA2 | `LZMA`, `LZMA_PROPS`, `LZMA2`, `LZMA2_BCJ_X86` | 7z, xz |
| bzip2 | `BZIP2` | `.bz2` |
| LZX | `LZX(bits)`, `LZX_RESET(bits)` | CAB, CHM |
| LZW | `LZW` | PDF, TIFF |
| LZSS + adaptive Huffman | `LZHUF_LH5/LH6/LH7`, `LZHUF_ARJ` | LHA, ARJ |
| NRV2B/D/E, 8/16/32 | `NRV2*_8/16/32` | UPX |
| RAR3 (with its PPMd model), RAR5 | `RAR3`, `RAR5` | RAR |
| BCJ, BCJ2 | `LZMA2_BCJ_X86`, `BCJ2` | 7z, xz — a filter, undone *after* the coder |
| OVBA run-length | `OVBA`, `RUNLENGTH` | Office macro storage |
| transport codings | `HEXTEXT`, `ASCIIHEX`, `ASCII85` | PDF filter chains |

The last row is not compression. `textcode.h` calls them *the codings that are
transport rather than compression*, and they sit here because a PDF filter chain
names them in the same list as the real ones.

## Written, not linked

Two reasons, and neither is enthusiasm for writing decompressors.

1. **One implementation shared by every caller is one place for a bug to be.**
   The alternative — each packer module carrying its own — multiplies the attack
   surface by the number of modules.
2. **A module is a freestanding blob with no writable state.** That is enforced
   at build time. A decompressor needs a window, a model, an arena. There is
   nowhere in a module for any of that to live, and there should not be.

So codecs live in the host and modules call into them.

## One status enum for all of them

`decomp.h` defines four outcomes, shared rather than per-decoder — the outcomes
are a property of *decompressing hostile input*, not of any particular format,
and the host acts on them identically.

The distinction that carries weight is **TRUNCATED / CORRUPT** against
**STOPPED**:

* **TRUNCATED and CORRUPT are the stream failing.** Whatever was decoded before
  the failure is real output and is worth scanning. A damaged archive inside a
  malware sample is the ordinary case, and refusing to look at its first megabyte
  because its last kilobyte is missing discards the part that identifies it.

  > Measured on a 12 GB corpus: of 285 gzip members, **35 were damaged, and every
  > one of them still produced a usable prefix.**

* **STOPPED is the receiver declining more**, which is not a failure of anything.
  Every limit the engine has arrives here: the object cap, the total budget, the
  memory ceiling. Reporting it as corruption would label every object that hit a
  budget as a broken archive.

**A decoder never decides what any of this means.** It reports; the host decides
whether the object is incomplete. That separation is why the same codec serves
both "scan what you can" and "this archive is a bomb".

## Bound at the read, not at the use

`inflate.c` is the clearest statement of the house style. Every place the code
can be lied to is a length, a distance or a code length read out of the stream —
and each is bounded **where it is read**, not where it is used:

| The lie | The answer |
|---|---|
| A code running past fifteen bits | Corrupt, not a longer code |
| An over-subscribed Huffman set | Refused **before** it decodes anything |
| A symbol outside the alphabet its table describes | Corrupt, even though the table was built from lengths the file supplied |
| A distance reaching further back than the stream has produced | Corrupt — **this is what stops the window disclosing an unrelated object** |
| Input running out | Truncation; keep what was decoded |

That fourth row is the security-relevant one. A back-reference is a read from
memory the decoder owns; without that bound, a crafted distance turns a
decompressor into an information leak.

There is **no allocation and no I/O** in `inflate.c` at all, which is what lets
the fuzzer run it in isolation at a rate worth having.

The implementation is checked against **zlib** on random and hostile inputs in
the test suite rather than trusted.

## The window is the output

`inflate.c`, `lzma.c` and `rar3.c` all decode directly into the caller's buffer
and let back-references reach into what has already been written, rather than
keeping a separate circular window and flushing it.

An entry is decoded whole into a buffer the host has already bounded, so a second
copy of the window would be a megabyte of state plus a modulo on every byte, to
arrive at the same bytes.

It also collapses two things into one:

> A distance is valid exactly when it is no larger than the output so far —
> **which is one comparison, and is also the security check.**

## RAR3: matching the format's own bit reader

RAR reads every field as *"the top N bits of the next sixteen"*, then advances
the cursor by N. Big-endian, peek-sixteen.

`rar3.c` keeps peek and advance as **two separate operations** rather than fusing
them into a single read-and-advance that would be tidier. That is deliberate:
matching RAR's own reader exactly is the difference between a decoder that works
and one that drifts a bit at a time — and a bit-level drift does not fail
immediately, it produces plausible garbage some distance into the stream.

## PPMd: offsets, not pointers

RAR3 switches to PPMd variant H for some blocks. The model is a graph of contexts
and symbol states living inside one arena, and Shkarin's original stores machine
pointers in it.

This implementation stores **32-bit offsets from the base** instead, for two
reasons that both matter here:

1. **Size stability.** The structures are the same size whatever the host is, so
   the 12-byte unit the suballocator is built around stays 12 bytes. Pointers
   would make it 16 on a 64-bit host and quietly change the allocator's geometry.
2. **Every dereference is a bounds check away from being safe** — which is the
   whole difference between a model driven by a file and a model driven by an
   attacker.

A zero offset is the null: the arena's first unit is never handed out.

## NRV2: the UPX family

`nrv2.c` implements NRV2B, NRV2D and NRV2E, each in `LE32` and `8` bit-order
variants. The test suite decodes them out of real UPX-packed binaries and checks
every block against its declared output length:

```
upx blocks: 380 block(s), 380 decoded to the declared length (15 big endian)
   NRV2B_LE32   163/163
   NRV2B_8       12/12
   NRV2E_LE32   137/137
   NRV2E_8       40/40
   LZMA          28/28
```

Checking against the **declared length** rather than against a reference
implementation is what makes this a self-contained test: the packer wrote down
how many bytes it expects to come out, and a decoder that is wrong almost never
lands on the right count by accident.

## The branch filters

`bcj.c` and `bcj2.c` are not compression. They rewrite relative branch targets
into absolute ones (and back), which makes machine code compress far better —
LZMA-compressed executables use them routinely.

They matter to a scanner for a reason beyond throughput: **an object that has
been through BCJ has different bytes than the one that will run.** Undoing the
filter is part of getting to the bytes a signature was written against.

## OVBA

`ovba.c` is the compression used inside Office VBA storages. Small, specific, and
the only way to reach macro source without it being someone else's library.

## zlib framing

`KOF_UNP_ZLIB` is not a sixth codec. RFC 1950 is RFC 1951 with a two-byte header
and an Adler-32 trailer, so the host validates the header, moves the window past
it, and runs the same inflate. The trailer needs no handling: inflate stops at
its own end-of-stream marker and never reads it.

A stream that fails the header check is decoded from its **first** byte as raw
DEFLATE — which is what a producer that emitted RFC 1951 under a zlib name
meant. That is why a caller who cannot tell the two apart names this method and
is right either way, and it is what a PDF's `/FlateDecode` needs, being zlib in
most documents and raw DEFLATE in a few.

It lives in the host rather than in the PDF module for the reason this page
opens with: **standard and shared belongs here.** The first module to meet zlib
had open-coded the two-byte check, which is one copy away from every later one
getting it subtly different.

### Raw zlib, and where it is anchored

Two modules read a zlib stream that no format declared. They differ only in the
offset:

| module | target | stream at |
|---|---|---|
| `bases/decomp/zlibraw.c` | `KOF_FMT_UNKNOWN` | offset 0 — the object is the stream |
| `bases/decomp/overlay.c` | `KOF_FMT_PE` | `overlay_off` |

Both apply RFC 1950's own header check before calling inflate: `CM == 8`,
`CINFO <= 7`, `FDICT` clear, `(CMF << 8 | FLG) % 31 == 0`. Inflate is the real
test — a stream that does not decode produces nothing and no child is closed.

**Only the first stream of a concatenation is read.** `kof_unpack_deflate`
returns bytes *produced*, not bytes *consumed*, so the end of the stream it read
is not recoverable from here and the next offset would have to be searched for.
A run of streams belongs to whatever format holds it together — a PyInstaller
archive, a py2exe table — and that format's module is where the second offset is
known.

## What this set does not include

There is no Zstandard and no Brotli. An object needing one is reported
`Unsupported by this build` — a distinct outcome from `Damaged object`,
precisely so that "we cannot read this" is never confused with "this is broken".

The same applies to a coding that exists here but not in the shape an object
uses it, and to an encrypted member: `Unsupported` says a later build closes the
gap, `Encrypted` says no build will.

See [[Reading results|Reading-results]] for how that surfaces.

## Next

[[Disassembly and xref|Disassembly-and-xref]] — reading code rather than data.
