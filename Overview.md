# Overview

## The idea

A conventional signature engine keeps patterns in one shared structure — an
Aho–Corasick automaton, a hash of n-grams — and walks every input through it.
That structure is the engine's asset and its liability: it matches many patterns
in one pass, but it grows with the database, it lives in memory for the life of
the process, and a signature can only say what the structure's language can
express.

KOFENG takes the opposite position:

> Each signature is compiled into its own code blob, containing its own scanning
> logic.

A signature is a C file. It is compiled, linked with a linker script that puts
the entry point at offset zero, and emitted as a raw binary. The build then
inspects the linked image and **refuses** it if it has relocations, undefined
symbols, unexpected sections, or `.data`/`.bss`.

Those refusals are what make the runtime cheap:

| Constraint | What it buys |
|---|---|
| Entry point at offset 0 | The loader needs no symbol table — the module *is* its entry point |
| No relocations | Loading a database resolves nothing |
| No writable data | One mapped copy serves every thread; modules are shareable and re-entrant by construction |
| No object header | Loading is `memcpy` + one `mprotect`, not a parse |

The cost is equally real, and stated here rather than buried: a module is
**native code for the machine that built it**. A database is not portable across
architectures, and the loader refuses one that does not match. See
[[Database format|Database-format]].

## What a scan actually produces

Scanning a file is not "read bytes, match patterns". The engine turns the input
into a **tree of objects**:

```
firmware.zip                 the file on disk
├── //0                      first entry, unpacked from the archive
│   └── //0//0               what a packer module produced from it
└── //1                      second entry
    └── //1//0               a stream lifted out of it
```

Children are numbered, not named. A produced object has **no filename** — the
engine never extracts to a path, so a name from inside an archive is evidence
*about* the archive rather than an identity the object carries. (That is also
why a path-traversal entry name is reported as an anomaly instead of being
sanitised: nothing here would have written it. See `kof_name_escapes` in
`libkofeng/kofcore/entryname.h`.)

Every node in that tree is scanned in its own right. A module that targets ELF
never sees the ZIP; a module that targets the unpacked image never sees the
packed one. The path (`//0//0`) is how a finding says *which* object it found.
The separator is two slashes, not one, so that an object path can hold a
filesystem path without ambiguity — see [[Scan objects|Scan-objects]].

This is why unpackers and parsers are first-class parts of the engine and not
preprocessing: most detections in practice are on an object that did not exist
in the file the user handed over.

## What the engine reports

Three levels, defined in `libkofeng/kofeng.h`:

* **Infected** — a module identified the object. The finding carries a name:
  `<target>/<maltype>:<family>#<variant>`.
* **Suspected** — a module matched but declined to claim identity.
* **Heuristic** — no module identified anything; the engine's own scoring found
  the object's *shape* wrong. A heuristic finding never names a family; it says
  what is wrong, e.g. `ELF-x64/Heur:Truncated#s759`.

Separate from all three, an object can be **skipped** (no module targets its
format — not a judgement) or **broken** (the engine could not finish: limit
reached, unsupported, damaged, or encrypted). Those distinctions matter when
reading a report; [[Reading results|Reading-results]] covers them.

## What ships in the tree

The database built from `bases/` contains three kinds of module:

* **signatures** — `bases/signatures/`, detections that name something
* **unpackers** — `bases/unp/` and `bases/decomp/`, modules that produce child
  objects
* **heuristic rules** — `bases/heur/`, modules that score without naming

`kofscanner` prints the exact counts of the database it loaded on its first
line, along with the format version and the build stamp. That line is the
authority; this page deliberately does not repeat the numbers.

Container and executable formats are enumerated in
`libkofeng/kofcore/kofmod/kofsig.h` as `KOF_FMT_*`, and the parsers that back them
in `libkofeng/analyzer/parsers/kofformat.c`. See
[[Parsers and formats|Parsers-and-formats]].

## What this is not

* **Not a production antivirus.** There is no realtime hook, no quarantine, no
  update channel, no service.
* **Not a Kaspersky reimplementation.** The design draws on published
  descriptions of older engine techniques. It contains no Kaspersky code.
* **Not portable at the database level.** See above.
* **Not a YARA replacement.** YARA's language is safer and far easier to write.
  A KOFENG module is native code, which is the whole point and also the whole
  risk: a database is code you are choosing to run.

## Next

[[Build and run|Build-and-run]] to get a scan going, or [[Architecture]] for how
the pieces fit.
