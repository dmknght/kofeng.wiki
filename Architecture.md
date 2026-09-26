# Architecture

## Three layers

```
  kofscanner / kofviewer / kofexamine / ksigbuilder     tools
 ────────────────────────────────────────────────────
  libkofeng                                            the engine
    parsers · matcher · unpack · decomp · disasm · emu
 ────────────────────────────────────────────────────
  bases/  signatures · unp · heur                      the database
```

The dividing line is strict and it is the reason this codebase stays workable:

* **The engine decides.** Verdicts, levels, object identity, names, region
  vocabulary, what a precondition means — all of it is engine-side.
* **The tools present.** A tool asks the engine and formats the answer. When a
  tool computes a verdict itself, two things drift apart and only one of them is
  the truth. Where that happened historically — `kofinspect` kept its own copy
  of the precondition rules — the tool could report "would have run" about a
  module the engine had already excluded, and be believed.
* **The database detects.** Modules are the only place that knows about specific
  malware. Adding a detection touches no engine code.

## Scanning one object

```
        bytes  ──►  sniff  ──►  parse  ──►  object context
                                                  │
                            ┌─────────────────────┤
                            ▼                     ▼
                   precondition filter      region extents
                            │                     │
                            ▼                     │
                    presence prefilter  ◄─────────┘
                            │
                            ▼
                    run surviving modules  ──►  findings
                            │
                            ▼
                    unpacker modules  ──►  child objects  ──┐
                            │                               │
                            ▼                               │
                    heuristic scoring                       │
                                                            │
                            ┌───────────────────────────────┘
                            ▼
                    (recurse on each child)
```

Each stage exists to keep the next one from running.

1. **Sniff** — cheap identification from the leading bytes. Costs a comparison,
   saves a parse.
2. **Parse** — builds a view of the format: sections, entries, streams. Also
   records **anomalies**, which cost nothing extra because the parser is already
   looking at the fields it would have to check anyway. Those anomalies are
   exactly what `--heur 1` scores, which is why level 1 is free.
3. **Object context** (`struct kof_obj_ctx`) — the parse result reduced to what a
   module is allowed to ask about: format, architecture, subtype, size, region
   extents. This is the engine's contract with a module.
4. **Precondition filter** — the module's declared `KOF_TARGET_*` against that
   context. Dismisses most modules without entering them; see
   [[Command line reference|Command-line-reference]] for how to measure it on
   your own database.
5. **Presence prefilter** — for modules that survived, cheap evidence that their
   strings could not possibly be present. See [[String matching engine|String-matching-engine]].
6. **Run** — the module executes. This is the only place a module is ever
   entered, and it takes bytes, never a path.
7. **Unpack** — unpacker modules produce children, which re-enter at step 1.
8. **Score** — heuristics run on what stages 2 and 7 already learned.

## Immutable engine, per-thread scanner

```c
struct kof_scanner {
        const struct kof_engine *eng;   /* shared, immutable  */
        struct kof_match_ctx     m;     /* per thread         */
        ...
};
```

`struct kof_engine` is immutable once `kof_db_load` returns; `struct kof_scanner`
holds everything mutable, one per thread.

That split is not an abstraction preference, it is what makes the expensive
parts affordable. **The presence table is 32 MB.** Allocated per file it would
dominate every scan; allocated per module it would be absurd. Allocated once per
thread and reused for every object, it is paid for once and amortised across the
entire run. The same argument produces the per-format parsed views: allocated on
first sight of that format and kept for the life of the scanner, so a scanner on
a Linux host that never meets a PE never allocates a PE view.

Threading is therefore trivial: `--jobs N` creates N scanners over one engine.
There is no lock in the scan path, because there is nothing shared that is
written. The only observable difference is that objects come back in completion
order.

## Where an object's bytes come from

A scan used to be "map the file, scan it, unmap it". That stops working the
moment an object can yield children, because the cheapest possible child — an
archive entry stored uncompressed, an overlay, anything already contiguous
inside its parent — is not a copy. It is a **window** into the parent's mapping,
and it costs nothing at all, *provided the parent's mapping still exists when the
child is scanned*. Under scope-based lifetime it does not: the parent has been
scanned and unmapped by then.

So bytes get a lifetime of their own, reference-counted rather than scoped
(`libkofeng/scanners/objsrc.h`). Three kinds behind one type:

| Kind | What it is | Cost |
|---|---|---|
| `file` | An `mmap` of a regular file | One mapping |
| `window` | A range inside another source, holding a reference to it | **Zero copy** |
| `produced` | Bytes the engine made: a heap buffer, or an unnamed temporary file mapped back when too large to keep in memory | A copy, by necessity |

Callers cannot tell them apart. `kof_src_buf()` hands back bytes either way, so
the parsers, the matcher and the module ABI are identical in all three cases.

### Why the temporary file is not the usual vulnerability

Writing decompressed output to disk is where a long line of scanner CVEs came
from: attacker-controlled entry names, path traversal, symlink races, cleanup
that did not run.

**Every one of those requires the file to have a name.** These have none.
`O_TMPFILE` creates an inode with no directory entry — it exists only as a
descriptor and is reclaimed by the kernel when that descriptor closes, including
on `SIGKILL`, OOM and a crash. There is nothing to traverse to, nothing to race,
and no cleanup step that can be skipped. On a filesystem without `O_TMPFILE` the
fallback creates a name and unlinks it immediately, reaching the same property
one syscall later.

The entry name from the archive is carried as a **label**, sanitised to
printable ASCII, and the only thing that ever consumes it is the text of a
printed finding. Nothing opens it, joins it to a path, or compares it.

## How deep the walk goes, and why it is not a number

A fixed depth limit is wrong in both directions at once.

* Twenty layers of a Meterpreter stager is twenty passes over roughly a
  kilobyte. Measured: a twenty-deep chain of this engine's own XOR unwrapper is
  21 objects and finishes instantly.
* Twenty layers of a five-megabyte archive is a hundred megabytes of
  decompression — which is exactly the shape a decompression bomb takes.

Pick a number that allows the first and it permits the second; pick one that
refuses the second and it truncates the first.

So the allowance is derived from what a layer **costs**, which is the size of the
object about to be opened:

```
allowed = CHAIN_BYTES / size, clamped to [CHAIN_MIN, CHAIN_MAX]
```

| Object size | Layers allowed | |
|---|---|---|
| 200 B | 64 | a stager encoded over and over |
| 64 KB | 64 | still nothing |
| 1 MB | 64 | |
| 5 MB | 12 | an archive: roughly the ten to twenty a reader expects |
| 16 MB | 4 | |
| 64 MB+ | 4 | the floor |

The floor matters as much as the ceiling: an object too large to descend far into
still gets four levels, because refusing outright would hide a payload behind one
big container.

This bounds **layers, not bytes**. The produced-byte budget already bounds bytes
tree-wide, and a second byte limit here would be the same rule written twice.
Constants: `CHAIN_BYTES`, `CHAIN_MIN`, `CHAIN_MAX` in
`libkofeng/scanners/scan.c`.

**A layer left unopened is said so.** When a budget refuses a child, the object is
marked *not fully examined* **before** its verdict goes out. Refusing in silence
would report an object as examined when a layer of it was never looked at — the
one failure the budgets exist to avoid.

## Why the walk is iterative

The scan of an object tree uses its own explicit stack, not recursion:

1. **The depth is chosen by whoever built the file.** On the C stack, the failure
   mode of a hostile input is a crash inside a library.
2. **There is one parsed view per format per scanner.** A child parsed while its
   parent's view was still live would overwrite it. The iterative walk keeps
   exactly one view of each format in use at a time.

## Subsystem map

`libkofeng/` is grouped by **what a stage does to an object**, not by format.
An object arrives as bytes, is described, is opened until there is nothing left
to open, and is then judged.

```
libkofeng/
├── kofcore/          shared vocabulary; no engine logic
│   └── kofmod/       the module ABI — the only headers a signature includes
├── analyzer/         describe the object
│   ├── parsers/      sniff, parse, regions, anomalies
│   │   ├── binaries/     ELF, PE, CLR, and the symbol readers
│   │   ├── containers/   archives and documents
│   │   ├── scripts/      the sniff, the lexers, script normalisation
│   │   ├── events/       records rather than files
│   │   └── processes/    a live process as an object
│   ├── normalize/    say the object plainly — decode, unwiden, reformat
│   └── disasm/       static cross-reference sweep
├── extractor/        open the object
│   ├── decomp/       codecs: inflate, LZMA/LZMA2, NRV2, PPMd, BCJ, RAR3/5
│   └── unpack/       ELF/PE reconstruction, emulator-driven unpacking
├── detector/         judge the object
│   ├── matchers/     one sweep per region for every marker of it; plague
│   ├── overlord/     whole-object similarity; the static-library cut
│   ├── heur/         scoring
│   └── dbindex.c     which modules are eligible at all
├── databases/        pack format, loading, module table, hex programs
├── disinfect/        repair offers
└── scanners/         the scan loop, object context, object sources
```

| Directory | Responsibility | Page |
|---|---|---|
| `kofcore/kofmod/` | the module ABI and the shared vocabulary headers | [Module anatomy](Module-anatomy) |
| `analyzer/parsers/` | sniff, parse, region vocabulary, anomalies | [Parsers and formats](Parsers-and-formats) |
| `analyzer/parsers/scripts/` | the sniff, the page parsers, script normalisation | [[Scripts]] |
| `analyzer/normalize/` | decoding and the normalised view | [[Normalisation]] |
| `analyzer/disasm/` | static cross-reference sweep | [Disassembly and xref](Disassembly-and-xref) |
| `extractor/decomp/` | codecs | [[Decompressors]] |
| `extractor/unpack/` | reconstruction and emulator-driven unpacking | [[Unpackers]] |
| `detector/matchers/` | marker sweep, per-marker search, presence set, plague index | [String matching engine](String-matching-engine) · [[Plague signatures\|Plague-signatures]] |
| `detector/overlord/` | whole-object similarity, static-library subtraction | [[Overlord signatures\|Overlord-signatures]] |
| `detector/heur/` | scoring | [Heuristic rules](Heuristic-rules) |
| `databases/` | pack format, loading, module table | [Database format](Database-format) |
| `scanners/` | the scan loop, object context, object sources | [[Scan pipeline\|Scan-pipeline]] |
| `libkofemu/` | the interpreter | [[Emulator]] |
| `libkoforbit/` | machine activity, not files | [[Real-time collection\|Real-time-collection]] |

**Nothing in `libkoforbit/` includes `kofeng.h`, and nothing in `libkofeng/`
includes an orbit header.** The engine takes bytes and says what they are; orbit
takes the machine's own state and turns it into records. The two meet only where
a tool hands one to the other.

## Next

[[Parsers and formats|Parsers-and-formats]] — how an object gets its identity.

For what an *object* is in the first place, see
[[Scan objects|Scan-objects]].
