# String matching engine

`libkofeng/kofmatchers/` — literal and compiled-hex search over the object under
scan.

## The governing constraint

> **It builds nothing.** No automaton, no per-scan preparation, no structure that
> outlives a call.

Building a shared structure over every pattern in a database is what forces that
structure to be resident and to grow with the database — the exact cost this
design exists to avoid.

The interesting part is that the same reasoning **also rules out the obvious
compromise**: a structure scoped to one module or one call, built lazily and
cached. It is tempting because it does not grow with the whole database at once.
But a long, varied scan run eventually touches most modules that target a common
format anyway, and a cache touched by "most of the database" has paid exactly the
cost it was meant to avoid — just later, and less visibly.

So the rule is absolute: **every optimisation here must hold within a single
call.** No state outlives it, and therefore nothing it does can correlate with
how large the database is.

There is one deliberate exception, and it proves the rule rather than breaking
it: the presence table below is per *thread* and per *object*, not per pattern
or per module. Its size is fixed at 32 MB no matter what the database contains.

## It trusts nothing

Compiled string arrays arrive as **bytes out of a database file**. Every offset
and length is bounds-checked; a malformed set yields no matches and never reads
outside the array. This is not defensive habit — a `.ksig` is attacker-reachable
input the moment someone ships you a database.

## Layer 1 — literal search

`find_lit()` is the bottom of everything.

### Case-sensitive: `memmem`

On POSIX this is the real `memmem`: vectorised in any real libc and **Two-Way**
internally on glibc. That gives both the fast ordinary case and, more
importantly, immunity to a specific failure mode.

A `memchr`-anchored scan — find the first byte, verify, repeat — degrades to
`O(hlen × nlen)` on a haystack that repeats the needle's first byte, because
every position becomes a candidate.

**That case is not hypothetical here.** Object padding, zero-filled sections and
repeated bytes in packed data are ordinary inputs for a malware scanner, not
adversarial ones. A naive implementation would be quadratic on perfectly normal
files.

Windows has no `memmem`, so `kof_memmem` in `core/kofplatform.h` supplies
**Knuth–Morris–Pratt** there, which gives the same worst-case bound.

### Case-insensitive: keep the skip inside `memchr`

The obvious implementation folds every byte in scalar code. Measured:

| Approach | Throughput |
|---|---|
| Fold every byte, scalar | **1.55 GB/s** |
| Keep the skip inside `memchr`, fold only at candidates | **12.5 GB/s** |

An 8× difference, from not leaving the vectorised primitive.

## Layer 2 — the presence set

A 4-gram filter that answers one question cheaply: *can this pattern possibly be
in this object?*

```c
#define GRAM_BITS  24
#define GRAM_SLOTS (1u << GRAM_BITS)
```

**Build**: stamp `hash4(bytes[i..i+4])` for every position in the object.
**Query**: look up the pattern's first 4 bytes. A miss is proof of absence; a hit
is a maybe.

```c
for (i = 0; i + 4 <= b.n; i++)
        g->stamp[gram_hash4(g, b.p + i)] = g->gen;
```

### Why 24 bits

2²⁴ slots × 16-bit stamps = **32 MB**, fixed whatever the database holds.
Measured on 400 binaries:

| Table | Result |
|---|---|
| 22 bits | Saturated on files above 1 MB, **5× the wall time** |
| **24 bits** | chosen |
| 26 bits | Slower again, from TLB pressure |

Both neighbours are worse, for different reasons. That is the shape of an
argument for a constant that will stay put.

### Generation stamps, not clearing

A cell holds the generation that wrote it. Starting a new object increments the
generation; every stale cell instantly reads as absent. Nothing is cleared.

The **only** time anything is memset is the wrap — once every 65,536 objects —
and then it has to be real, because after wrapping, a stamp from 65,536 objects
ago would read as current.

This is what makes a 32 MB table affordable per object: the per-object cost is an
increment, not a 32 MB write.

### When the table is skipped

**Too large an object.** Occupancy after stamping `n` bytes is about
`1 − e^(−n/SLOTS)`, so the table is half full at `SLOTS × ln 2` — a shade under
**11.7 MB** with 24 bits. Past that the filter rejects less than it admits *and*
still costs a full pass to build, so it is skipped and every search runs:

```c
#define GRAM_MAX_BYTES ((uint64_t)GRAM_SLOTS * 693u / 1000u)
```

**Too few patterns.** Stamping costs a pass over the object. That pass is paid
back by the *second* search, not the *hundred and fortieth*:

```c
#define GRAM_MIN_PATTERNS 140
```

Below 140 declared patterns the engine does not build a table at all. This is why
`--stats` on a small database reports `presence 0.00 MB indexed` — not a bug, a
threshold doing its job.

**Too short a pattern.** A pattern under 4 bytes cannot be keyed on, so it is
always a candidate. `ksigbuilder` warns about such patterns for exactly this
reason: every eligible object gets scanned for them.

### The case-insensitive cost

The table holds the object's bytes **as they are**, so a folded pattern must be
looked up as every case combination its first four letters allow — up to 2⁴ = 16
lookups. Cheap, but not free, and a reason to prefer case-sensitive patterns
where the sample permits.

## Layer 3 — the memo

One cell per `(string, range)` pair, generation-stamped in the same style.

Its purpose is to make **the readable authoring form also the fast one**. A
module that writes several separate `kof_find_str()` calls against the same set
and region would otherwise pay a pass for each. Caching one result turns N calls
into one pass plus N−1 comparisons.

It lives in the matcher rather than in the module because **modules are required
to hold no state** — no `.data`, no `.bss`, by build-time refusal. There is
nowhere in a module for a cache to live.

## Layer 4 — short-circuiting in the module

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

`--stats` reports the layers separately:

```
searches   325, 1.67 MB read
  answered without scanning 0
presence   0.00 MB indexed
```

`answered without scanning` is layer 2 earning its keep; `presence ... indexed`
is what it cost. If the first is small and the second is large, your database is
below the useful pattern count, or your objects are above `GRAM_MAX_BYTES`.

## Next

[[Symbols and region search|Symbols-and-region-search]] — searching something
other than raw bytes.
