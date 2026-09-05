# Command line reference

```
kofscanner --db <dir-or-blob> --scan-files <path> [options]
```

Exit status: `0` nothing found, `1` infected or suspected, `2` could not scan or
could not scan all of it — see [[Reading results|Reading-results]], because
`broken` objects and heuristic-only findings both behave differently from how
they read.

## Required

| Option | Meaning |
|---|---|
| `--db <path>` | Module database: a directory of `.ksig`, or one `.ksig` |
| `--scan-files <path>` | A file, or a directory scanned recursively |

## Walking the input

| Option | Meaning |
|---|---|
| `--max-depth N` | Directory depth limit |
| `--follow-links` | Follow symlinks. **Off by default**, because a link into an ancestor turns a walk into a loop |
| `-v` | Also report objects that came back clean |

## Scanning

### `--all-matches`

Keep scanning an object after its first finding. Off by default: the first
finding already answers the question the scan was asked, and continuing costs a
full pass over an object that is already condemned. Turn it on when you are
studying a sample rather than triaging it — it is the difference between "this
is Diamorphine" and "this is Diamorphine, and here are the four other things
that also match".

### `--heur N`

How much the engine scores on its own, independently of any module naming
something.

| Level | What it does | Extra cost |
|---|---|---|
| `0` | Gathers and scores nothing | — |
| `1` (default) | Scores what the format parse found wrong with the object, and what the unpackers made of it | **None.** Both facts are produced by work the scan already did |
| `2` | Additionally **runs** an object that no unpacker could open and that looks packed or damaged, and scans what it writes | Real time — this is the only level here that costs any |

The distinction between 1 and 2 is worth internalising. Level 1 is free because
it reads evidence that already exists: the parser recorded anomalies while
parsing, and the unpackers recorded what they could and could not do. Level 2
adds emulation, which is a decision to spend time. See [[Emulator]].

A heuristic finding reports a level of its own and **never a family** — it says
the object's shape is wrong, not what the object is.

### `--emu MODE`

Overrides what `--heur` chose about emulation.

| Mode | Meaning |
|---|---|
| `never` | Interpret nothing |
| `auto` | What `--heur 2` turns on |
| `only` | Interpret **instead of** running the packer modules |
| `ungated` | Interpret without the gate that normally decides it is worth it |

`only` is a diagnostic: if a sample unpacks under `only` but not under `auto`,
the packer module is the thing to look at, not the emulator.

### `--jobs N`

Scan on N threads (default 1). The objects come back in whatever order the
workers finish them — that is the one behavioural difference besides speed.
Finding *content* is unaffected; ordering is not stable and should not be
diffed.

## Budgets

An unpacker can be handed a bomb: an archive that decompresses to terabytes, a
chain of nested containers, a single object that expands without bound. Three
independent budgets bound that, and each answers a different question.

| Option | Bounds |
|---|---|
| `--max-produced N` | Total bytes an object may yield before the scan gives up |
| `--max-resident N` | Bytes of produced data that may be alive at once |
| `--max-object N` | Bytes any one produced object may reach |

They are not redundant. A zip of ten thousand small files hits *produced*
without ever hitting *object*; a single 40:1 compressed file hits *object*
without hitting *resident*; a deep tree of containers hits *resident* while each
individual object stays small. Hitting any of them marks the object **broken**
with reason `Limit reached` — not clean, because the engine did not finish.

## `--stats`

Reports what the prefilter and the presence set earned. This is the option to
reach for when a scan is slower than expected.

```
--- filtering ---
considered 2292 module evaluation(s)
  ran      45
  target   2172
  size     0
  arch     5
  subtype  14
  region   56
searches   325, 1.67 MB read
  answered without scanning 0
presence   0.00 MB indexed
heur emu   0 object(s) interpreted at a rule's request
```

How to read it:

* **considered** is modules × objects — how many times the engine had to decide
  whether a module applies.
* **ran** is how many of those actually executed. In the run above, 45 of 2292 —
  **98%** were dismissed without entering the module.
* The lines beneath name **which precondition** did the dismissing, listed in
  the order the engine applies them: `target`, `size`, `arch`, `subtype`, then
  `region`. That order is not a performance choice — it is a correctness one.
  Subtype values deliberately collide between formats (an ELF subtype and a PE
  subtype can be the same number), so `ctx->subtype` is only safe to read once
  `target` has established which format this is. The order is documented at
  `kof_module_precond` in `libkofeng/kofdb/kofdb.h`.
* In practice `target` still removes the bulk, because most modules do not apply
  to most formats — but that is an observation about databases, not a rule the
  engine relies on.
* **searches** and **MB read** are the actual pattern scanning that survived
  filtering. `answered without scanning` counts searches the presence set could
  rule out with no pass over the data.
* **presence ... indexed** is how much data was indexed to make that possible.
  It is `0.00 MB` here on purpose — building the index is only worth it above a
  threshold in the number of patterns, and below it the engine does not build
  one. [[String matching engine|String-matching-engine]] explains the threshold and how it was
  chosen.

If `ran` is close to `considered`, your modules are declaring preconditions too
loosely — see [[Target declarations|Target-declarations]].

## Related tools

| Tool | Purpose |
|---|---|
| `kofviewer` | Navigate an object interactively and build a signature from it — [A quick look at kofviewer](A-quick-look-at-kofviewer) |
| `kofexamine` | Non-interactive examination of one file |
| `ksigbuilder` | Compile `bases/` into `.ksig` — [Building a database](Building-a-database) |
