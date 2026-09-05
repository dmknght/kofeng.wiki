# Building a database

Two tools, one toolchain, and neither does the other's job:

| | |
|---|---|
| `ksigcompiler.sh` | compiles **one source** into an artefact |
| `ksigbuilder` | packs **artefacts** into a `.ksig` database |

They live in the same directory because they are one toolchain, and apart from
`bases/` because that holds inputs, not tools.

## Normal use

```sh
make databases                      # bases/ -> build/release/databases
make databases BASEDIR=kofdraft     # -> build/test/databases-kofdraft
```

One source at a time, when developing:

```sh
./ksigbuilder/ksigcompiler.sh bases/signatures/mirai.c
KEEP=1 ./ksigbuilder/ksigcompiler.sh bases/signatures/mirai.c   # keep intermediates
```

## What the compiler does

```
compile    freestanding, position independent, nothing from libc
validate   reject anything that would need relocation or carry state
emit       link to raw bytes, so the database stores code and nothing else
```

**None of the three can be recovered from by a check at load time**, which is why
they are build-time refusals rather than runtime guards.

It is a shell script wrapping five tools — the compiler, `ld`, `nm`, `readelf`,
`size` — and that is deliberate: written in C it would spawn the same five and be
longer. Parsing the declarations is *not* done in shell; that is
`ksigbuilder --extract`, because reading declarations is parsing and shell is not
what parsing is written in.

### Intermediates are destroyed, not tidied

Only the packaged blob lands in the artefact directory. That is not neatness:

> While developing this, a stray `.elf` sitting next to the `.blob` got handed to
> the loader, which happily copied an ELF header into executable memory and
> jumped to it.

An artefact that cannot be picked up by accident is worth more than a note in a
README telling people not to.

## The refusals

These are the checks worth knowing about, because each one is a mistake somebody
made.

### Writable data

```
FAIL: module has writable data (.data=8 .bss=0)
      modules must hold no state; use locals or ask the host
```

Checked on the **object**, where the sections are still visible and
attributable — not on the final image, where they would have been merged away. A
module with writable data is not re-entrant, and `.bss` in particular would
occupy no file bytes yet be expected to exist at runtime.

### Relocations and undefined symbols

`readelf -r` must report no relocation section; `nm -u` must report nothing.
There is no linker at load time and no symbol table in the format.

### A precondition written twice

```
FAIL: obj_size has a lower-bound test in the body and also a
      KOF_TARGET_SIZE_MIN declaration; the declaration is
      authoritative, so remove the check from kof_scan
```

> Two copies are two things that can disagree, and **the one the host cannot see
> is the one that wins silently.**

### One format per header

A module that includes a format header without declaring that format as its
target is refused, and so is one that names one format's subtype values while
targeting another. That is what makes the deliberate numeric collision between
formats' region and subtype bits safe — see [[Regions]].

### Multiple `KOF_TARGET_FORMAT` lines

Rejected rather than merged. Merging would work and would hide a source that says
two different things.

### Kind confusion

A heuristic that would report above `KOF_LVL_HEUR`, or produce children, is
refused — because the difference between a heuristic and a signature is a
property a reader of the output depends on. See [[Heuristic rules|Heuristic-rules]].

### Which symbol landed at offset zero

Verified with `nm`. That is the check that actually matters, and it does not
depend on anything in the linker script.

## What the packer does

`ksigbuilder <artefact-dir> <out-dir>` reads each `.blob` with its `.meta`,
`.strs` and `.names`, and writes `.ksig` packs.

It **groups** artefacts into packs and computes each pack's header — including
the union of its modules' preconditions, which is what lets the engine dismiss a
whole pack with one comparison. Those unions are **computed, never authored**: a
value claiming more than its modules do would silently stop running them, and no
test notices a detection that did not happen.

### The naming rule

The filename says **what is in the pack**, in one short general word: the kind
(`sigs`, `unpack`, `heur`) and the format.

It does **not** encode the preconditions. It used to — `detect-t768-a0` spelled
the masks in decimal, which nobody reads off a number, and the numbers moved
every time a format was added. Spelling the bits instead fixed the reading and
left the deeper mistake in place: the masks are already in the pack header, so a
filename repeating them carries the machine's copy of something the machine
already has.

A label is used only where it is strictly more informative **and cannot grow** —
a pack holding exactly one module, where `unpack-midgetpack-00-x64` says what
`unpack-elf` does not. The moment a pack holds two, the format is the honest
general answer.

### The build stamp

`KOF_PACK_BUILD` is `YYYYMMDDHH`, stamped by the Makefile at compile time:

```make
KOF_BUILD_STAMP := $(shell date -u +%Y%m%d%H)
```

It is **never compared** by the loader — it is provenance, not compatibility. See
[[Database format|Database-format]].

## `--extract`

```sh
ksigbuilder --extract signature.c out.pat.h out.names out.pre out.strs
```

Reads the declarations out of one source. This is what `ksigcompiler.sh` calls,
and it is also where `kof_debug` names come from.

**It does not follow includes.** A `kof_debug` call in a shared header therefore
has no name and the host drops it in silence — which has twice produced the
conclusion *"this code path never runs"* about a path that was in fact dominant.
`ksigbuilder` now warns when it sees one:

```
scfind.h:88 calls kof_debug from an included header; the fact has no name
and the host will drop it in silence
```

## Warnings you will see

```
zipslip_00.c:22: warning: 'path_on_nix' is 3 bytes; under four the presence set
cannot rule it out, so every eligible object is scanned for it
```

Not an error, because sometimes three bytes really is the evidence — but it
should be a decision. See [[Matchers and ranges|Matchers-and-ranges]].

## Testing what you built

```sh
build/release/bin/kofscanner --db build/test/databases-kofdraft \
    --scan-files /path/to/sample --stats
```

Check three things, in order:

1. The **database line** says the counts you expect.
2. The rule **fires on the sample**.
3. The rule **does not fire on a clean corpus** — and `--stats` shows the
   preconditions dismissing most evaluations rather than most modules running.

## Next

Back to [[Home]], or [[Architecture]] for how the pieces you have just built fit
together at scan time.
