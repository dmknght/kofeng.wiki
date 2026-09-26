# String matching engine

`libkofeng/detector/matchers/` — finding a database's markers in the object under scan.

## The shape of the problem

A clean object is asked about nearly every marker in the database and answers
"no" to nearly all of them. Search once per `(marker, region)` and the same bytes
are read once per marker: measured on `/usr/lib/x86_64-linux-gnu`, 324 306
searches reading 77 GB over a 1.7 GB tree — **every byte read about forty-five
times**.

That number is set by the size of the database, not by the object, so it grows
with every signature written. The engine therefore reads each region **once for
all of its markers** and writes the answers down.

## The governing constraint

> **What is built is built once, at database load, and its size follows the
> database rather than the scan.**

Two things follow from that, and they are what keep the cost bounded:

- The tables are **read-only after they are built**, so every scanner thread
  shares one copy. Building them per scanner would duplicate a structure sized by
  the base once per thread.
- Their bucket counts are **derived from the marker count and bounded**. A
  million markers is 40 MB; the shipping base is 0.08 MB. `--stats` prints it, so
  the claim is checkable rather than asserted.

The one structure that is per *object* is the presence table below. Its size is
fixed by a constant, not by the database.

## It trusts nothing

Compiled string arrays arrive as **bytes out of a database file**. Every offset
and length is bounds-checked; a malformed set yields no matches and never reads
outside the array. This is not defensive habit — a `.ksig` is attacker-reachable
input the moment someone ships you a database.

## The sweep

Before any module runs, the scanner walks each region of the object once and
records, for every marker that could reach it, whether it is there.

**Per region, not per region mask.** Regions partition the object exactly
([[Regions]]), so one table per region means the sweep reads every byte once.
One table per *mask* means CODE is read again for `CODE|DATA` and DATA a third
time for `DATA|NOLOAD` — measured at 2972 MB swept over a 1704 MB corpus, 1.74×
for nothing.

What a mask is owed — *"is this marker anywhere in `CODE|DATA`"* — is then an OR
over the regions it names: arithmetic on a word rather than another pass over the
bytes.

```
multi      3056 pass(es) (2292 hash4, 764 wu-manber), 278.77 MB read
  answers written without a search 311712
searches   0, 0.00 MB read
```

The **absent** answers are the point. A sweep that recorded only its hits would
leave every miss to be searched one at a time, which is the cost this exists to
remove. Absent is only written when every region the mask names *and the object
has* was swept; a region the object lacks has no bytes to hide a marker in.

## Which routine, and why

No single routine wins everywhere. Three numbers decide, and the build knows all
three:

| | |
|---|---|
| `K` | markers still live on this region after the [[precondition sweep\|Target-declarations]] |
| `N` | markers declared for this region |
| `Lm` | the **shortest** of them |

```c
if (K < KOF_MULTIMATCH_MIN_LIVE)   per-marker search;   /* 8   */
else if (N > KOF_MULTIMATCH_WM_MAX) hash4;              /* 200k */
else if (Lm >= KOF_MULTIMATCH_LONG_MIN) wu-manber;      /* 8   */
else                                hash4;
```

**`K` — too few markers to pay for a pass.** A region with a handful of live
markers is cheaper read a handful of times than read once by a routine with a
slower inner loop. PE declares two `CODE` markers and three `DATA` markers today,
and per-marker beats sweeping there by 151% and 222%.

**`Lm` — Wu-Manber's skip is bounded by the shortest marker.** A region whose
markers are all long steps over most of the bytes; one short marker caps the skip
at nothing and the gram table's cheap per-position test is the better trade.

**`N` — past roughly two hundred thousand markers the skip table saturates**:
every block hashes to a bucket some marker needs, the shift is zero everywhere,
and Wu-Manber stops being Wu-Manber. So the count is tested before the shape.

Both tables are **sized from the marker count**. A fixed table measures the fixed
size: Wu-Manber with a 2^16 shift table against a million markers reads as an
algorithm that collapses (905 ms/MB); given a table scaled to the set it is 110.

## The gram table, and the byte past the key

`hash4` keys four bytes into a bucket, checks a bitmap first, and verifies each
candidate in full. The bitmap miss is the common case and costs one cached bit.

A bucket is deep when markers share a prefix — and a shared prefix is shared
precisely because what follows it differs. So each chain entry also carries **the
byte just past the key**, compared before the full verify:

```
sys_call_table   sys_mmap   sys_munmap   sys_write
    ^c               ^m         ^m           ^w
```

Those four are the deepest bucket in the shipping base. Without that byte, a file
crafted to fill itself with `sys_` made the sweep **slower than searching one
marker at a time** — the per-marker path gets *faster* on uniform data, because
`memmem` skips it. With it, the worst input measured is faster than per-marker
and ordinary input is unchanged.

It is not a threshold and cannot be wrong: a marker exactly as long as the key
gets a sentinel that always tries, the same value is used where the region ends
before that byte, and every surviving candidate is still verified in full.

`--stats` prints `worst bucket N marker(s)` so the depth is readable without
constructing the file.

## Hex programs

A hex pattern is a program with gaps and alternatives, so it cannot be keyed on
its first bytes — but it carries one concrete run, and the compiler records where
that run sits and how far a match may begin before it. `hex_search` does three
things: find the run, step back over that window, walk the program. **Only the
first is a search**, so only the first joins the sweep; the other two are the
same code, reached through `kof_hex_walk`.

The anchor has to be at least `KOF_MULTIMATCH_HEX_MIN` bytes. An anchor exactly
as long as the key is a key with no verify behind it — and `48 85 F6 75` is
`test rsi,rsi; jne`, which appears all over any x86-64 text section.

## What is left to the per-marker path

By design: markers shorter than the key, hex anchors under that threshold, and
any mask naming the symbol halves — those bytes are not the object's and are
searched by a second matcher over a buffer this one has never seen
([[Symbols and region search|Symbols-and-region-search]]).

Their memo cells are simply not filled, and an unfilled cell reads as *unknown*,
which is what it is. A sweep that guessed at them would be a sweep that could be
wrong; leaving them costs one search each.

## Literal search

`find_lit()` is what the per-marker path and every verify sit on.

**Case-sensitive** is `kof_memmem`: the real `memmem` on POSIX, vectorised in any
real libc and Two-Way internally on glibc. That matters for more than speed — a
`memchr`-anchored scan goes quadratic on a haystack that repeats the needle's
first byte, and object padding, zero-filled sections and repeated bytes in packed
data are ordinary inputs, not adversarial ones. Windows has no `memmem` and gets
the same worst-case bound from Knuth-Morris-Pratt.

**Case-insensitive** keeps the skip inside `memchr`: folding every byte in scalar
code measured 1.55 GB/s against 12.5 GB/s. It anchors on a byte with no case
where the needle has one — a non-letter matches only itself, so one `memchr`
finds every candidate — and otherwise runs `memchr` for both cases of the first
byte and takes whichever comes first. Once a case returns NULL over a suffix it
is marked gone and never re-issued: without that, an all-letter needle over a few
megabytes was **minutes**.

## The presence set

A 24-bit table of 4-gram stamps over the object, consulted before a per-marker
search. It answers *"these four bytes are nowhere in this object"* in one lookup.

```c
#define GRAM_BITS         24        /* 16M slots, 32 MB */
#define GRAM_MIN_PATTERNS 140       /* below this, stamping costs more than it saves */
#define GRAM_MAX_BYTES    (SLOTS * 693 / 1000)   /* half full: 11.7 MB */
```

Stamping is a byte-at-a-time pass while the searches it replaces are vectorised
`memmem`, so below the pattern threshold the two nearly cancel. Past
`GRAM_MAX_BYTES` the table is more than half full, so it admits more than it
rejects while still costing a pass to build, and it is not built at all.

Cells are **generation-stamped rather than cleared**: a cell whose generation is
not the current one reads as empty, which makes starting an object O(1) instead
of a memset proportional to the whole table.

Two things to know about it in a modern scan. It is a **filter, not a sweep** —
it lowers the per-marker line without changing its slope, because a fixed
fraction of N searches still runs. And **occupancy does not predict its admit
rate**: markers are ASCII and real binaries are full of ASCII, so a marker's
first 4-gram genuinely occurs. Measured 9.4% occupancy against a 33.6% admit
rate, and on a crafted file 0.0% occupancy with 100% admits.

## The memo

One cell per `(marker, region mask)`, generation-stamped in the same style. The
sweep fills it; `kof_find_str` reads it.

That is the whole trick that lets the readable authoring form also be the fast
one. A module writing several `kof_find_str()` calls against the same set and
region pays no pass for any of them.

It lives in the matcher rather than in the module because **modules are required
to hold no state** — no `.data`, no `.bss`, by build-time refusal. There is
nowhere in a module for a cache to live.

The module ABI reserved this from the start:

> *A call rather than a precomputed bit, so the host is free to answer from a
> table it filled in one batched pass or to search on the spot and remember. The
> module cannot tell, so batching stays a host side decision.*

## Short-circuiting in the module

`kof_find_str_all(...)` and `kof_find_str_any(...)` are not loops over an array.
They expand to a fold:

```c
(KOF_FS_ONE(r, a) && KOF_FS_ONE(r, b) && KOF_FS_ONE(r, c))
```

Two reasons, and the first is not performance:

1. **A compound literal holding the ids would be data.** A module is freestanding
   position-independent code that the build verifies has no relocations and no
   data sections — and an initialised array is exactly how one appears. Folding
   to `a || b || c` leaves nothing but calls.
2. The short circuit is then **the C operator's**, not something a helper has to
   reimplement: `any` stops at the first string present, `all` at the first
   absent.

Sixteen names per call is the cap, and it is enforced as a *compile error* (an
undefined `KOF_FS_<n>`) rather than a silently truncated list.

Each `KOF_FS_ONE` normalises to 0 or 1. That looks redundant — the host already
returns 0 or 1 — but `kof_find_str_multi` **adds these together**. Were
`find_str` ever to return some other non-zero, a count would silently become a
sum of arbitrary values and a threshold written against it would be wrong in a
way no test would show. The comparison folds at compile time and costs nothing.

## Reading the effect

```
database: ... 39 record(s), 21 unpacker(s), 2 heur rule(s)
          multi-pattern tables 0.08 MB, worst bucket 4 marker(s)
...
multi      3056 pass(es) (2292 hash4, 764 wu-manber), 278.77 MB read
  answers written without a search 311712
searches   0, 0.00 MB read
```

- `multi ... MB read` against `searches ... MB read` is the whole claim. The
  first is what a region cost read once for all of its markers; the second is
  what was left to read one marker at a time. **The second growing with the
  database while the first does not is the shape to watch for** — it means the
  sweep stopped firing, and that failure is silent everywhere else, because an
  unfilled memo cell just means *not known yet*.
- `0 pass(es)` on a corpus is not a fault. It is the `K` rule declining, which is
  what it should do on a format with few rules.
- `worst bucket` is the depth of the deepest chain. It grows as markers with
  shared prefixes are added.

## Next

[[Symbols and region search|Symbols-and-region-search]] — searching something
other than raw bytes.
