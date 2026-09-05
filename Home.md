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
Read the four short pages under *What a signature is* — they are the vocabulary
everything else uses:

1. [[Scan objects|Scan-objects]] — a file is a *tree* of
   objects, and the one you want is often not the file
2. [[Regions]] — what a byte *is*, and why that changes between packing layers
3. [[Markers]] — the bytes a rule looks for, and how they are compared
4. [[Conditions]] — turning markers into a claim

Then [[A quick look at kofviewer|A-quick-look-at-kofviewer]] and work through the walkthroughs in order:

| | |
|---|---|
| [[1. A basic sample\|Generating-a-signature]] | the whole loop, end to end |
| [[2. A packed sample\|Packed-sample]] | which layer the rule belongs on |
| [[3. A sample with shellcode\|Shellcode-signatures]] | a payload carried in a variable |
| [[4. A sample the emulator opened\|Emulator-recovered-objects]] | when nothing static can open it |

**I want to understand the engine.**
[[Architecture]] is the map. Every page under *Inside the engine* follows the
same shape: the problem, the algorithm, the alternatives that were measured and
rejected, and the cost.

**I want to write a module by hand.**
[[Module anatomy|Module-anatomy]] — for heuristics, unpackers, and anything
needing logic between the searches.

---

## What this wiki assumes

Pages cite the file that owns each fact, in the form
`libkofeng/kofdb/kofpack.h`. **The source is authoritative.** Constants,
enumerations and limits are not copied into these pages, because a number
duplicated in prose has no compiler to keep it honest — the page names the
header and lets you read the value there.

Where a page gives a measurement, it says how the measurement was taken. Where a
claim has not been measured, it says so.

## Not in this wiki

* Build status, roadmap and known limits — see `README.md`, section *Current Status*.
* Vendored code and its licences — see `THIRD-PARTY.md`.

Both live in the repository so there is one copy of each, not two that drift.
