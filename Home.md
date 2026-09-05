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

**I want to understand the engine.**
[[Architecture]] is the map. Every page under *Inside the engine* follows the
same shape: the problem, the algorithm, the alternatives that were measured and
rejected, and the cost.

**I want to write a detection.**
Start with [[Regions]] — it explains how an object is divided, which is the
vocabulary everything else uses. Then [[Viewer tour|Viewer-tour]] to build one
without writing C, or [[Module anatomy|Module-anatomy]] to write one by hand.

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
