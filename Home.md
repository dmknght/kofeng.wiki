# KOFENG

An experimental malware scanning engine in which **each signature is a compiled
code module**, not a row in a pattern database.

A signature is linked into a raw, headerless, position-independent blob with no
relocations, no undefined symbols and no writable data. Loading a database is a
`memcpy` into one arena and a single `mprotect`; there is no object format to
parse at runtime. Each module carries its own preconditions, its own strings and
its own match logic, so a database is a set of small scanners rather than one
large shared automaton.

This wiki explains how that works, why it was built this way, and what was
measured to justify it.

---

## Where to start

**I want to scan something.**
[[Overview]] → [[Build and run|Build-and-run]] → [[Reading results|Reading-results]]

**I want to write a detection.**
Four pages of vocabulary first — you cannot pick a region before you know what
one is, and every walkthrough assumes these four words:

1. [[Scan objects|Scan-objects]] — a file is a *tree* of objects, and the one you
   want is often not the file
2. [[Regions]] — what a byte *is*. Start with the lookup table at the top
3. [[Markers]] — the bytes a rule looks for, and how they are compared
4. [[Conditions]] — turning markers into a claim

Each one leads with what you need to write a rule; the engine mechanics behind it
are linked at the bottom, not in the way.

Then [[A quick look at kofviewer|A-quick-look-at-kofviewer]] and work through the walkthroughs in order:

| | |
|---|---|
| [[A basic sample\|Generating-a-signature]] | the whole loop, end to end |
| [[A packed sample\|Packed-sample]] | which layer the rule belongs on |
| [[A sample with shellcode\|Shellcode-signatures]] | a payload carried in a variable |
| [[A sample the emulator opened\|Emulator-recovered-objects]] | when nothing static can open it |

**I want a rule that survives a rebuild.**
A pattern rule matches bytes. Two measures do not:

| | |
|---|---|
| [[Plague signatures\|Plague-signatures]] | how much of one declared block of code is here |
| [[Overlord signatures\|Overlord-signatures]] | is this the same program as that one — shape, string set, call chain |

**I want to understand the engine.**
[[Architecture]] is the map, and [[Scan pipeline|Scan-pipeline]] is what happens
to one object between arriving as bytes and producing a verdict. Every page
under *Inside the engine* follows the same shape: the problem, the algorithm,
the alternatives that were measured and rejected, and the cost.

**I want to know why a rule did not fire on a file that contains its bytes.**
Three pages, in this order: [[Scan pipeline|Scan-pipeline]] (preconditions, and
that they are silent), [[Normalisation]] (the object a rule matched may be the
*view*, not the file), and [[Caching]] (a file the run never opened).

**I want to watch a machine rather than scan a tree.**
[[Real-time collection|Real-time-collection]] — three collectors, what each one
needs to be privileged for, and which parts are designed rather than built.

**I want to write a module by hand.**
[[Module anatomy|Module-anatomy]] — for heuristics, unpackers, and anything
needing logic between the searches.

---

## What this wiki assumes

Pages cite the file that owns each fact, in the form
`libkofeng/databases/kofpack.h`. **The source is authoritative.** Constants,
enumerations and limits are not copied into these pages, because a number
duplicated in prose has no compiler to keep it honest — the page names the
header and lets you read the value there.

Where a page gives a measurement, it says how the measurement was taken. Where a
claim has not been measured, it says so.

## Not in this wiki

* Build status, roadmap and known limits — see `README.md`, section *Current Status*.
* Vendored code and its licences — see `THIRD-PARTY.md`.

Both live in the repository so there is one copy of each, not two that drift.
