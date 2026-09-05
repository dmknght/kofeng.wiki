# Objects the emulator recovered

Sometimes no unpacker can open a sample. The packer is one nobody has written a
module for, or the header has been rewritten past the point a parser can follow
it, or the payload is behind real encryption.

The interpreter is the answer to all three, because a packer stub **has to unpack
itself before it runs** — that is the one thing it cannot avoid doing.

This page is about recognising that case, getting the bytes out, and writing a
rule on what comes back.

## Recognising the case

### From the scanner

```sh
kofscanner --db build/release/databases --scan-files sample --heur 2
```

The signals that mean *"static unpacking got nowhere"*:

* `skipped ... (no module targets the format)` on an object that is plainly an
  executable;
* a `Packer` line saying nothing opened it;
* a heuristic finding about **shape** rather than identity.

`--heur 2` is what turns the interpreter on. It is off by default because it is
the only part of a scan that costs real time.

### From the viewer

Open it and read the object line. The viewer tags the three gate reasons in plain
words:

| Tag | Reason shown | Gate |
|---|---|---|
| **Unknown packer** | executable segments too dense to be code | `DENSE` |
| **Possible packer** | header cannot be loaded as written | `BROKEN` |
| **Possible encryptor** | an encrypted block sits in a non-code segment | `LOADER` |

Those are the same three positive statements the engine's gate makes — never
"because it might be". Each is measured:

* **DENSE** — 7.5 bits per byte over `PT_LOAD|PF_X`: selects 294 objects with
  **no false positive across 2,252 clean ELF files**.
* **LOADER** — a block of at least 8 KB at 7.2 bits per byte in a
  non-executable `PT_LOAD`, **and** the string `mprotect` or `memfd_create`
  present: fires on **none** of 846 clean binaries.
* **BROKEN** — the collector already recorded the header anomalies while
  parsing; a static unpacker needs structure to read, an interpreter needs only
  somewhere to start.

If none of the three tags appears, the emulator will not be offered by itself.
You can still ask for it — see below.

## Getting the bytes out

### In the viewer

**F10** → **Analysis** → **Use Emu unpacker**.

The label names *the tool that will open the file*, not the mechanism: what
changes is only which unpacker is in front of the same object.

To write the result to disk instead: **Analysis** → **Dump** → **Emu unpacker**.

**The gate does not stand between you and this.** A person who already knows they
want emulation should not have to satisfy a heuristic first — which is exactly why
the gate and the run are separate functions in the engine.

### From the command line

```sh
--emu never      interpret nothing
--emu auto       what --heur 2 turns on
--emu only       interpret INSTEAD of running the packer modules
--emu ungated    interpret without the gate deciding it is worth it
```

`--emu only` is a diagnostic worth knowing: **if a sample unpacks under `only`
but not under `auto`, the packer module is the thing to look at, not the
emulator.**

`--emu ungated` is for a sample you are certain about and the gate is not.

## Where the payload is caught

Not at the end of the run — **at the `mprotect` that makes it executable**.

By the end of a run, a program can have mapped something else over it. The W→X
transition is the moment the payload is finished and has not yet been disturbed,
so that is where the snapshot is taken. Each snapshot becomes an object you can
scan.

## Reading the run report

The engine reports rather than letting the caller guess:

| Field | What to do with it |
|---|---|
| `why` | Which gate fired — the three above |
| `stop` | How the run ended |
| `insn` | Instructions retired. The clock **is** this number, not wall time |
| `entry` | Where it was started |
| `improvised` | **The entry or the mapping was guessed.** Treat the output as less trustworthy |
| `images` | Snapshots taken at a W→X `mprotect` — these are your payloads |
| `written` | Runs of written memory |
| `stack_lo` / `stack_hi` | The stack the run was given |
| `detail` | The emulator's own last word |
| *no-run reason* | Why no run was attempted **at all** |

Three of those are worth dwelling on.

**`improvised`** means the header did not say where to start and the bridge chose.
Output from an improvised run is still worth scanning — an emulation that got
sixty percent of the way still produces bytes a signature can name — but a rule
built only on such output deserves a second sample before you trust it.

**`stack_lo` / `stack_hi`** exist so a harvest can leave the stack alone. A stub
pushes, and what it pushed is not something it unpacked — but the written-memory
set cannot tell the difference:

> Before this was reported, a scan of a 32-bit payload came back carrying a 4 KB
> page that was **94% zeros** as though it were a recovered object.

**The no-run reason is distinct from a run that stopped early.** *"The emulator
could not unpack this"* and *"this was never worth emulating"* are different
statements, and the distinction matters to whoever is reading.

## What comes back, and why it is scannable

A packer hands back an **image** — sections at their virtual addresses, no file
header. An image is not a file:

* it identifies as nothing,
* it gets no regions,
* **no rule scoped to code or data can run on it.**

So `pe_rebuild.c` and `elf_rebuild.c` put the file back together, and what you
see in the tree is an ordinary object: parsed, partitioned into regions, with its
own architecture and its own children.

That is the whole point. **You write a normal signature on it**, exactly as in
[[Generating a signature|Generating-a-signature]]. Nothing about the rule says it
came from an emulator.

## Walkthrough

### 1. Confirm the object is unopened

```sh
kofscanner --db build/release/databases --scan-files sample
```

`skipped` or a bare heuristic, with no child objects in any path, means static
unpacking produced nothing.

### 2. Run it and see whether anything comes out

```sh
kofscanner --db build/release/databases --scan-files sample --heur 2
```

Now compare the object count against the file count. **Objects running ahead of
files is the emulator having produced something.**

### 3. Open the recovered child

```sh
kofviewer --db build/release/databases sample
```

**Analysis** → **Use Emu unpacker**, then select the child in the **Tree** pane.
Read its Dashboard: it has its own format, architecture, regions and anomalies.

If the child's architecture is not what you expected, that is informative rather
than wrong — a 64-bit loader routinely carries a 32-bit payload.

### 4. Write the rule on the child

Mark bytes in the child, in the narrowest region that holds them, exactly as
usual. See [[Markers]] and [[Conditions]].

**Prefer the payload's own content over the packer's.** A rule on the stub
catches one packer version; a rule on what it unpacked catches every sample that
carries that payload, including ones packed with something else.

### 5. Check the rule reaches the sample without `--heur 2`

This is the step that decides how useful your rule is.

If the payload is only reachable through emulation, the rule fires only at
`--heur 2`. If you can also find evidence in the parent — a fragment left
un-encrypted, a distinctive stub — a second condition scoped to the parent makes
the detection work in a default scan too.

## Limits, stated plainly

* **It is a memory dumper with a budget, not a sandbox.** The goal is never a
  faithful CPU: it is to run a stub far enough that it writes its payload.
* **Everything is bounded** — instructions, pages, live mappings, snapshots, and
  how many layers of packing deep it goes. A run that hits a bound stops, and the
  object is reported as not fully examined rather than as clean.
* **It gives up loudly.** A run that got part-way still hands back what was
  written; `stop` and `detail` say how it ended.
* **The LOADER gate only sees strong encryption.** A single-byte XOR leaves code
  at the entropy of code and passes straight through. That is a limit of the
  signal, not a bug in it.
* **x86 and x86-64.** The decoder is bddisasm.

## Why this is safe to run on malware

**Nothing is executed.** Every instruction is decoded and applied to registers and
memory the interpreter owns. There is no privilege to escape from — a stronger
property than a virtual machine has, not a weaker one. `rip` is an index into a
page table kept in the interpreter; a jump to a wild address is a fault inside
that file rather than anything the host notices. No system call is made, no file
is opened, no process or thread is started.

The risk that *is* real is the ordinary one: this is C parsing bytes an attacker
chose, and it belongs under the sanitizers and fuzzers like every other parser in
the tree.

Full design detail is in [[Emulator]].

## Next

[[Module anatomy|Module-anatomy]] — when a rule needs more than the viewer can
generate.
