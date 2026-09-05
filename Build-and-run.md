# Build and run

## Requirements

* A C11 compiler (`cc` by default; GCC and clang are both supported — the
  Makefile probes which warning flags the compiler understands).
* GNU make.
* A POSIX host. Modules are native code, so the machine you build on is the
  machine the database is valid for.

Nothing else. There are no external dependencies to install; the one vendored
component is a disassembler, checked in under `libkofemu/bddisasm` and covered
in `THIRD-PARTY.md`.

## Build

```sh
make
```

That is `sdk`, `tools` and `databases`. Individual targets:

```
make sdk           libkofeng.a and the public headers
make tools         all four tools
make databases     compile bases/ into the shipping databases
make unit          build and run the tests
make help          the full list
```

## What you get

```
build/release/
├── bin/          kofscanner  kofexamine  kofviewer  ksigbuilder
├── lib/          libkofeng.a
├── include/      the public headers - kofeng.h and kofmod/
└── databases/    *.ksig
```

`include/` and `lib/` are the whole public surface. A program that embeds the
engine needs those two and nothing from the source tree.

## Why the database is several files

`build/release/databases/` holds a set of `.ksig` packs, not one blob:

```
sigs-elf-x64.ksig    unpack-zip.ksig                 heur-elf.ksig
sigs-pe.ksig         unpack-midgetpack-00-x64.ksig   ...
```

The name says **what is in the pack**, in one general word: the kind
(`sigs`, `unpack`, `heur`) and the format it targets. The name deliberately does
**not** encode the preconditions — those are already in the pack header, per
module and unioned, and a filename that repeats them churns every time a module
is added.

Splitting matters for more than tidiness. Each pack header carries the union of
its modules' preconditions, so the engine can dismiss an entire pack — every
module in it — by one comparison against the object in hand, without entering
the pack at all. A PE-only object never touches `sigs-elf-x64.ksig`. See
[[Database format|Database-format]] for the header, and
[[String matching engine|String-matching-engine]] for how the same idea is applied again
inside a pack.

`--db` accepts either the directory or a single `.ksig` file.

## First scan

```sh
build/release/bin/kofscanner \
    --db build/release/databases \
    --scan-files /path/to/sample
```

The first line reports the database that was loaded:

```
database: format 1.0 build 2026090510, 39 record(s), 20 unpacker(s), 2 heur rule(s)
```

`format` is the pack layout version, `build` is the stamp of when the database
was compiled (`YYYYMMDDHH`), and the three counts are what it holds. If this
line is not what you expect, nothing after it is worth reading.

Then one line per finding, and a summary:

```
ELF-x64/Rootkit:Diamorphine#lps1k  /samples/diamondxe.ko
ELF-x64/Heur:Truncated#s759        /samples/_dump/01.KOF_SCAN_ELF_HEADERS

--- scan complete ---
scanned   59 object(s) in 59 file(s), 2.20 MB
infected  2 file(s)
suspected 0 file(s)
heuristic 1 file(s)
  Truncated 1 file(s)
skipped   54 file(s)  (no module targets the format)
clean     2 file(s)
time      0.00 s (618 MB/s)
```

Note **59 objects in 59 files** — one object per file here, because nothing in
that directory was packed. On an archive or a packed executable the object count
runs well ahead of the file count, and that gap is the engine doing its job.
[[Reading results|Reading-results]] explains every line.

Exit status is `0` nothing found, `1` infected or suspected, `2` could not scan
or could not scan all of it. Note that an object stopped by a budget makes the
run `2`, not `0` — see [[Reading results|Reading-results]].

## Building a database from your own sources

```sh
make databases BASEDIR=/path/to/my-bases
```

The result goes to `build/test/databases-<name>/` rather than over the shipping
one. The directory must have the same shape as `bases/` —
`signatures/`, `unp/`, `heur/`. See [[Building a database|Building-a-database]].

## Tests

```sh
make unit
```

The suite parses real binaries from the host, so some counts differ between
machines; the assertions are on invariants, not on the totals it prints. There
is also `make unit-asan`.

## Next

[[Command line reference|Command-line-reference]] for the options, or
[[Architecture]] for what happens between `--scan-files` and the first line of
output.
