# Markers

A **marker** is a run of bytes you have decided identifies the sample, together
with everything the engine needs to look for it again: how to compare it, and
where to look.

One marker becomes one declaration in the generated module:

```c
KOF_DEFINE_STR(s0, "/bin/busybox", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);
KOF_DEFINE_HEXSTR(s1, "48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ??");
```

## A marker is not a pattern

The distinction matters because it is where most confusion starts.

| | |
|---|---|
| **The pattern** | the bytes, and how they are compared — a property of the *string* |
| **The range** | where to look — a property of the *call site* |

The same marker can be worth looking for in different places, so the range is
**not** part of the marker. It is chosen when the marker is used in a condition.

That split is also why the literal is declared rather than passed: the host then
knows every pattern before it runs anything, and can answer all of them across
every module in one pass. Nothing about a module holding its own pattern bytes
can be batched away. And the bytes stay out of the blob, so retuning a literal is
a data edit and `strings` on a blob reveals nothing.

## String attributes

Two, and both are properties stored with the string in the pack's string pool.

### Case

```c
KOF_CASE_EXACT = 0    bytes compared as written
KOF_CASE_ICASE = 1    ASCII A-Z and a-z treated as equal
```

Both states are **named, including the default**, because a call site that spells
out `KOF_CASE_EXACT` is readable on its own while one relying on a zero has to be
checked against the header.

**`icase` is not free.** The presence set holds the object's bytes as they are,
so a folded pattern must be looked up as **every case combination its first four
letters allow** — up to 2⁴ = 16 lookups before any search happens. Prefer
`KOF_CASE_EXACT` wherever the sample allows it, and reach for `icase` when the
family genuinely varies (a config key, a user-agent, a Windows path).

### Word boundaries

```c
KOF_WORD_SUBSTRING = 0    match anywhere
KOF_WORD_FULLWORD  = 1    neither neighbour is a word byte
```

A word byte is `[A-Za-z0-9_]`, the same class other engines use.
`KOF_WORD_FULLWORD` means `"/bin/sh"` does not match inside `"/bin/shX"`.

There is an honest caveat, and it is worth knowing before you rely on it:

> "Word" is a text notion and an object under scan is **not text**. The reason
> this works at all in a binary is that C strings are NUL-separated and NUL is
> not a word byte. Where that does not hold — a length-prefixed string, a packed
> table, a string embedded in a resource blob — `KOF_WORD_FULLWORD` will behave
> in ways that are correct by this definition and surprising in context.

**The edge of the searched region counts as a boundary.** Without that rule, the
obvious implementation reads the byte before the match, which at offset zero
reads outside the object.

### Neither applies to hex patterns

`KOF_DEFINE_HEXSTR` takes no case or word option, and the reasons are structural
rather than an omission:

* folding case on a byte that **may be a wildcard** means nothing;
* a word boundary is a notion of **text**, which a hex pattern is not.

## Scan range, and the one hard constraint

A marker is searched inside a **declared range** — a named union of region bits:

```c
KOF_TARGET_RANGE(scan_range_data, KOF_SCAN_ELF_DATA);
KOF_TARGET_RANGE(scan_range_code_data, KOF_SCAN_ELF_CODE | KOF_SCAN_ELF_DATA);
```

> **A search call takes one range for every string in it.**

So *"two of these three, in the code section"* is a sentence the engine can say,
and *"two of these three, wherever they are"* is not.

The consequence for authoring is direct: **a group's region is not chosen, it is
learnt.** It is fixed by the first marker put into the group, and a marker from
anywhere else has to go in a different group. The tool says so at the moment you
add the marker, rather than letting you discover it at build time.

### Merging regions is a decision with a cost

If you genuinely need markers from two regions in one condition, you merge the
regions into one range — as `miner_00.c` does with
`KOF_SCAN_ELF_CODE | KOF_SCAN_ELF_DATA`. But note what that buys and what it
costs:

> A marker in a merged range may then match in **either** half.

You have widened *every* search that names that range, not only the one you were
thinking about. So merging is deliberate, and the tool will not arrange it
quietly behind you.

`prometei_00.c` shows the other choice — three separate ranges, one per region,
each naming what it is:

```c
KOF_TARGET_RANGE(scan_range_unclaimed, KOF_SCAN_ELF_UNCLAIMED);
KOF_TARGET_RANGE(scan_range_data, KOF_SCAN_ELF_DATA);
KOF_TARGET_RANGE(scan_range_code, KOF_SCAN_ELF_CODE);
```

### Declared range versus actual region

These are two different facts, and confusing them is the single most common way
to write a signature that cannot fire:

| | |
|---|---|
| the range the matcher **declares** | where the rule will look |
| the region the bytes are **actually in** | where they live |

> A marker declared in DATA and actually sitting in CODE read as "DATA, found" on
> both counts. The signature looked right and could never match.

The marker row now shows **both** and flags the mismatch.

**The right answer depends on which layer you are on**, so it is not something to
reason out from what the string is. Two real measurements:

```
an ordinary cc -O2 build
  regions  HEADERS=3344  CODE=377  DATA=1744  NOLOAD=4346  UNCLAIMED=9357
  a help string is in .rodata, in a PT_LOAD with permissions R--   -> DATA

a packed layer
  1 PT_LOAD, perm R-X, covering the whole file; sections 0 of 0
  regions  HEADERS=232  CODE=893370  DATA=0  NOLOAD=0  UNCLAIMED=870
  the same string                                                  -> CODE
```

A packer emits payload and stub into one executable segment, so DATA is empty and
everything is CODE. A rule targeting a packed layer therefore declares
`KOF_SCAN_ELF_CODE` for what is plainly text, and that is correct rather than
sloppy.

Read the `regions` line of **the object you selected**, not of the file on disk.
See [[Regions]].

## What else a marker row carries

Each of these exists because its absence produced a specific wrong signature.

### Every occurrence, not just one

A marker records **all** the places its bytes appear, kept sorted and capped.

> The pane used to light only the occurrence inside the searched region, so a
> marker that appears eight times looked like a marker that appears once — and
> the seven places worth reading were the seven the highlight did not point at.

A two-byte marker occurs everywhere, and a list of every offset in a 16 MB object
is neither drawable nor worth drawing, so the list is a prefix and the row
**says** it is clipped rather than implying the count is the whole of it.

Clicking the row returns to the occurrence you last stepped to, not to the first.

### Length is a range, not a number

The stored length is the **shortest** a match can be. A pattern containing a jump
has no single length:

> `GET /[4-7].tsunami` covers 17 bytes of `arm5` and 20 of `powerpc`.

Lighting the minimum at every occurrence cut the tail off the longer ones by
exactly as much as their jump exceeded it — the row said "17-20" and the pane lit
17 either way. Each occurrence now carries its own length.

### Markers carried between samples

A marker taken from one sample and opened against another may not be present at
all. Its position reads `KOF_BROKEN` rather than 0, so **"not in this file" is
distinguishable from "at offset zero"**.

That is the supported way to check a candidate rule against a second sample
before generating anything.

## Choosing bytes that will still work

Guidance that follows from how the engine searches:

**Four bytes is the floor.** A pattern shorter than four cannot be keyed in the
presence set, so *every eligible object is scanned for it*. `ksigbuilder` warns.
Not forbidden — sometimes three bytes really is the evidence — but it should be a
choice.

**Prefer bytes that cannot move.** A string constant, an opcode sequence, a
distinctive header field. Not an address, a size, an offset, or a build
timestamp.

**Wildcard what moves.** In code, the opcode is stable and the displacement is
not:

```
48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ??
```

**Prefer the narrowest region that holds them.** CODE and DATA together are 95.7%
of a typical ELF by bytes, so choosing between them halves the work — and a
narrower region is a narrower claim.

**Consider the symbol regions.** If what identifies the sample is that it
*imports* or *exports* something, say that with `SYM_IMP` / `SYM_EXP` rather than
matching the name as data. See
[[Symbols and region search|Symbols-and-region-search]].

## Next

[[Conditions]] — combining markers into logic that says something.
