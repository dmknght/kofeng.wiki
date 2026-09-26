# Overlord signatures

*Is this the same thing as that*, asked of two **whole objects**.

A pattern rule says "these bytes are that family". A
[[plague rule|Plague-signatures]] says "this block came from that family's
code". Both are claims about **content**, and both go quiet on an object whose
content is ciphertext.

Overlord asks a question that still has an answer there: given a reference
object somebody identified, is the object in hand the same program? What a
builder produces has a **shape** — how many loadable regions, how big each is
relative to the others, how the file sizes compare, what the segment table looks
like — and encrypting a payload changes none of it.

## Three measures, all module-side references

The reference lives in the module's own `.rodata` — a couple of dozen bytes to a
few kilobytes — not in a pack section. An id would mean a second place for the
two to disagree.

| call | compares | survives |
|---|---|---|
| `kof_ovl_shape(ref)` | the ELF header arithmetic: region count, relative sizes, segment table | encryption of the payload |
| `kof_ovl_blocks(ref, n)` | the object's whole selected-window hash set against the reference's | a rebuild that moved everything |
| `kof_ovl_chain(ref)` | which capabilities the code asks for, in what order, and which were handed something an earlier one produced | recompilation for another architecture |

All three answer 0..100.

### `ovl_blocks` is not `plague_score`

They use the same selected-window hashes — see
[[Plague signatures|Plague-signatures]] — and ask different questions:

* `plague_score` — how much of **one declared run** is here, anchored to the
  region the run was cut from.
* `ovl_blocks` — how much of the reference's **whole set** is here, anchored to
  nothing.

A rule that means *that exact run* wants the first; one that means *built like
that object* wants the second.

### `ovl_chain` is not bytes

A block is a run of bytes; a chain is what the code **does**. A variant
recompiled for another target shares none of the first two measures and all of
this one.

It answers **zero when there is no code the sweep could read** — packed,
ciphertext, or an architecture the decoder does not have. A rule cannot tell
that apart from "none of the chain is here" and must not try: it is one fact
about this object, exactly as with `plague_score`.

## Two tracks, and neither contains the other

Measured on 925 deduplicated IoT-botnet ELFs against 3870 clean objects:

| track | recall | false positives |
|---|---|---|
| structure — shape only, not one byte of content read | 71.5% | 0 |
| strings — the printable runs of each region, library subtracted | 84.3% | 0 |

Across independent collections, 41 objects were caught **only** by strings and 9
**only** by structure. The verdict is their union, and which track fired is
reported: "the shape is identical and the content is not" is a different fact
from "the content matches".

**The string track must be asked of a normalised object.** A run is hashed by
its bytes, so a base64 or hex re-encoding of the same program scores 0, and a
widened one is not collected at all. See [[Normalisation]].

### Why strings and not rolling-hash blocks, for this track

Both were tried. Block hashing is sensitive to **layout** — two builds holding
the same table in a different order share no window — and measured 0.000 on
every cross-architecture pair, every time. The string **set** is layout-free and
the same pairs measured 0.4 to 0.94, because a botnet's table is the same table
on every target it was cross-compiled for.

## The static library is subtracted first

Two unrelated statically linked binaries share their libc, and that shared half
is most of the file. Measured: two **clean** binaries reach a median string-set
Jaccard of 0.25 and a 90th percentile of 0.99 purely through what the linker
pulled in.

So the library is not a nuisance to be thresholded away — it is a region that
was never the author's, and the honest thing is to stop hashing it
(`libkofeng/detector/overlord/koflib.h`). The cut is **deliberately biased
towards removing too much**: subtracting a little user code loses a detection,
while keeping a little library manufactures one.

`kof_ovl_shape.lib_cut` is the reference's declaration, not the engine's choice
— both sides of a comparison must have had the same thing taken out of them.

Known hole, recorded rather than left to be found: on stripped static uclibc
builds the cut currently finds nothing.

## Applied is not the same as failed

A region with no strings on either side did not fail to match; there was nothing
to match. Scoring it zero would drag the mean down for a pair that agrees
everywhere it can.

So **every dimension carries a bit saying whether it applied**, and a rule reads
only the dimensions that did.

## Next

[[Scan pipeline|Scan-pipeline]] — when the descriptor these read is built.
