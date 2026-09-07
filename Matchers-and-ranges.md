# Matchers and ranges

## Why the literal is declared, not passed

```c
KOF_DEFINE_STR(busybox, "/bin/busybox", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);

if (kof_find_str(loaded, busybox)) ...
```

The literal and its comparison options are properties of **the string**, so they
live at the declaration. Where to look is not — the same marker can be worth
looking for in different places — so **the range stays at the call site**.

Declaring the literal is what moves the search to the host, and three things
follow from that:

1. **The options compose** instead of multiplying into one macro per combination.
2. **The pattern bytes stay out of the blob.** Retuning a literal is a data edit,
   and running `strings` on a blob reveals nothing.
3. **The host knows every pattern before it runs anything**, so it can answer all
   of them — across every module — in one pass rather than one pass per module.

That third point is the load-bearing one: *nothing about a module holding its own
pattern bytes can be batched away.*

Limits are `KOF_MAX_STR_PER_MODULE` and `KOF_MAX_RANGE_PER_MODULE`.

## Ranges are named so ids can be pasted

```c
KOF_TARGET_RANGE(loaded, KOF_SCAN_ELF_CODE | KOF_SCAN_ELF_DATA);
```

The name exists so the build can turn it into an **index**, which is what lets
`kof_find_str` paste both ids from identifiers. It could not do that from an
expression like `A | B`.

A plain `#define` would work and would read as a local implementation detail
rather than as part of the declared shape of the signature — so it is a
declaration.

## The four search forms

```c
kof_find_str      (range, s)                  one string
kof_find_str_all  (range, a, b, c)            every one present
kof_find_str_any  (range, a, b, c)            at least one
kof_find_str_multi(range, a, b, c) >= 2       a count
```

All of them take **one range for every string in the call**. That is the
constraint that shapes authoring: *"two of these three, in the code section"* is
expressible; *"two of these three, wherever they are"* is not.

They expand to a `&&` / `||` fold, capped at sixteen names. Past sixteen you get
a compile error (an undefined `KOF_FS_<n>`), not a silently truncated list —
write two calls and join them.

`kof_find_str_multi` sums 0/1 terms, which is why each term is normalised to
exactly 0 or 1 even though the host already returns that. See
[[String matching engine|String-matching-engine]] for why that normalisation is not redundant.

## Searching at a computed offset

```c
int kof_find_str_at(range_or_off …);   /* one comparison at that offset */
int kof_find_str_in(…, off, len);      /* search an ad-hoc window       */
```

Use these when the module has worked out *where* to look — a field it read, an
offset it computed.

Two things to know:

* **Neither resolves a region and neither is memoised.** The offset is a runtime
  value; there is nothing constant to key on.
* **Both bounds-check.** A module may pass any offset, including one read out of
  the file, and a comparison that walks off the mapping is exactly what this
  layer exists to prevent.

## Hex patterns

The syntax is **YARA's**, because it is the one researchers already write:

```c
KOF_DEFINE_HEXSTR(call32,  "E8 ?? ?? ?? ?? 5D C3");
KOF_DEFINE_HEXSTR(nibble,  "E8 ?4 4?");
KOF_DEFINE_HEXSTR(spaced,  "6A 40 [4-6] 8D 4D");
KOF_DEFINE_HEXSTR(anyjmp,  "6A 40 [-] 8D 4D");
KOF_DEFINE_HEXSTR(opcodes, "( E8 | E9 ) ?? ?? ?? ??");
```

| Form | Meaning |
|---|---|
| `??` | any byte |
| `?4` / `4?` | nibble wildcard — a mask |
| `[4-6]` | a gap of 4 to 6 bytes |
| `[-]` | a gap of any length |
| `( E8 \| E9 )` | alternatives |

They are used with `kof_find_str` and its `_any` / `_all` / `_multi` forms
**exactly like a literal**. The call site does not know which kind it named, which
is the point.

### The model underneath

> A pattern is a sequence of **steps** separated by **gaps**. A step is a set of
> **alternatives**, each a fixed-length run of bytes with an optional mask.

```
{ E8 ?? ?? ?? ?? 5D C3 }        one step, seven bytes, four masked
{ 6A 40 [4-6] 8D 4D }           two steps, gap 4..6 between them
{ ( E8 | E9 ) ?? ?? ?? ?? }     two steps, the first with two alternatives
```

That covers the whole of the syntax worth having: a wildcard is a mask, a nibble
wildcard is a mask, a jump is a gap, an opcode variant is an alternative.

The encoding is defined once in `libkofeng/kofmatchers/hexprog.h`, and both the
compiler and the matcher consult **that file rather than each other** — for the
same reason the pack layout is stated once: a writer and a reader that agree by
inspection eventually do not.

### Compiled at build time

A malformed pattern is a **build error naming a line**, not a search that
silently matches nothing. What the compiler refuses:

| Refused | Why |
|---|---|
| A gap inside an alternative | An alternative has to have a length |
| A leading or trailing gap | That is not a pattern, it is a shorter pattern |
| No concrete byte anywhere | It would match everything |
| More parts than the caps allow | The bound is what keeps matching a hostile object affordable |

### The one performance rule worth internalising

> The compiler searches for the **longest run of concrete bytes**, and the
> presence set keys on **four**. A pattern whose longest run is shorter than four
> is searched on **every object of its format**.

The compiler prints the run length for each pattern, so this is visible at build
time rather than in a profile later. If you see a warning like:

```
zipslip_00.c:22: warning: 'path_on_nix' is 3 bytes; under four the presence set
cannot rule it out, so every eligible object is scanned for it
```

that is this rule firing. It is a warning and not an error because sometimes
three bytes really is the evidence — but it should be a choice.

**The run length matters twice, and eight is the second number.** Four is what
the presence set needs to rule a pattern out. Eight is what the region sweep
needs before it will carry a hex pattern at all: the sweep keys four bytes into a
bucket and then verifies the whole run, so an anchor exactly as long as the key
has no verify behind it and every bucket hit turns into a walk of the program.
`48 85 F6 75` is `test rsi,rsi; jne` and appears all over any x86-64 text
section.

A run under eight is not wrong — it goes on the per-marker path, where
`memmem`'s skip does the rejecting instead, which is what it is good at. It is
just not free. See [[String matching engine|String-matching-engine]].

## Choosing a range well

Two effects, and they point the same direction:

**Correctness.** A narrower region is a narrower claim. A string in `DATA` says
the program carries that constant; the same string anywhere says almost nothing.

**Speed.** `CODE` and `DATA` together are 95.7% of a typical ELF by bytes, so
choosing between them halves the work. `UNCLAIMED` is 1.2% and normally all
zeros, so a match there is cheap *and* is itself the signal.

And remember what a merged range costs: a marker in a range that unions two
regions may match in either half, widening every search that names it.

## Next

[[Heuristic rules|Heuristic-rules]].
