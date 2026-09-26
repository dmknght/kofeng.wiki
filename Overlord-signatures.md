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

### Three tiers, and which one an object gets

| tier | evidence | runs on |
|---|---|---|
| markers | text the library owns — the errno table, the loader's complaints, the allocator's abort messages | static builds |
| reserved names | ISO C 7.1.3: a file-scope identifier beginning with `_` is reserved, so it came from the toolchain | anything with a `.symtab` |
| gap fill | the runs between two library spans, decided per gap | after the symbol tier |

`kof_lib_find_object` picks by `PT_INTERP`: a **static** object gets all three, a
**dynamic** one skips the markers. That is not tidiness — a marker span runs
from a segment's first library string to its last, which is one run in a static
build and, in a dynamic one, a seven-megabyte "library" across a program's own
code. An 8 MB miner measured exactly that.

The reserved-name tier is what reaches a libc this engine has never met: it
names no library, only the standard. Testing the famous half of that rule — a
second underscore, or an uppercase letter — catches `__libc_start_main` and
misses everything a small libc spells with one underscore and a lowercase
letter, which on one uclibc bot was `_fpmaxtostr`, `_vfprintf_internal` and
`_ppfs_parsespec`.

Gap filling is **self-checking**, which is why it can be done at all. Reducing a
convicted object file to its lowest and highest offset claims everything
between, and in a libc built with function sections the objects interleave — a
glibc build measured 100% of `.text` claimed, with its own `main` inside. So
each gap is decided by whether an *unconvicted* local symbol group has a symbol
in it: on the interleaved build every gap does and nothing widens; on the
uclibc bot the gaps are clean and the library closes up. No list and no
constant.

### The density rule is asked per run of markers

A marker span has to be dense — "a library whose strings are five kilobytes
apart is not one library" — because twelve copies of `GLIBC_2.2.5` spread over
150 KB would otherwise bracket the whole program.

Asked once over a whole segment, that test makes **one stray marker a veto**. A
static MIPS sample measured here keeps its errno table in 585 bytes and one
`__libc_` a quarter of a megabyte away: the span asked about was 249 KB, needed
fifty hits to pass, had four, and the whole of uclibc stayed in CODE.

The hits are clustered instead, on the same constant — a wider gap starts a new
run, and each run is judged alone. The scattered case is unchanged, because
twelve spread markers become twelve runs of one and a run of one never reaches
the three-hit floor.

**Clusters are a fallback, not a replacement**, and the order was decided by
measurement rather than taste. Clustering first cuts a passing span into pieces
and drops the gaps between them: over 6311 corpus ELFs that gained 154 objects
a cut and made **422 cut less**, taking the library bytes removed from 95.1 MB
down to 67.6 MB. Leaving library code in is the loud failure, so that trade is
the wrong way round. Reached only after the whole span is refused, the same
change measures 154 gained, none lost, **none cut less**, and 2178 clean `/usr`
binaries unchanged to the byte.

### The hole that remains

An object with **neither** library text nor a symbol table yields nothing, and
`n = 0` means *cut nothing*, not *there was nothing to cut* — a caller must not
confuse the two. Measured over the reference corpus, that is a stripped static
build with its libc strings gone, and closing it needs a tier keyed on
reference data rather than on anything in the file.

## Applied is not the same as failed

A region with no strings on either side did not fail to match; there was nothing
to match. Scoring it zero would drag the mean down for a pair that agrees
everywhere it can.

So **every dimension carries a bit saying whether it applied**, and a rule reads
only the dimensions that did.

## Next

[[Scan pipeline|Scan-pipeline]] — when the descriptor these read is built.
