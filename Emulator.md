# Emulator

`libkofemu/` — an x86 interpreter used for exactly one thing:

> **Running an object that no unpacker could open, and keeping what it writes.**

A packer nobody has written a module for still has to unpack itself before it
runs. That is the one thing it cannot avoid doing.

## A memory dumper with a budget, not a sandbox

The goal is never a faithful CPU. It is to run a stub far enough that it writes
its payload somewhere, then hand those bytes to the scanner.

> An emulation that got sixty percent of the way still produces bytes a signature
> can name, and a signature naming a family beats any amount of correctness
> nobody reads.

That is the whole reason this is affordable. A **behavioural** emulator has to be
right about everything the sample touches, forever. This one has to be right
about the few hundred instructions between an entry point and a decompressed
buffer — and it may give up loudly at any point.

## Why it is safe

**Nothing is executed.** Every instruction is decoded by bddisasm and applied to
registers and memory this module owns.

There is no privilege to escape from, which is a **stronger** property than a
virtual machine has, not a weaker one. `rip` is an index into a page table kept
in the interpreter; a jump to a wild address is a fault in that file rather than
anything the host notices. The interpreter makes no system call, opens no file,
starts no process or thread. Every descriptor the guest opens refers to the
buffer it was handed.

Isolation here is a property of **interpretation**, not of a policy that could be
wrong.

The risk that *is* real is the ordinary one: this is C parsing bytes an attacker
chose. It belongs under the sanitizers and the fuzzers like every other parser in
the tree, and the build puts it there.

## The boundary is the syscall, not an API table

On ELF, the boundary worth stubbing is the **syscall**. Ezuri's stub calls
`memfd_create` and `fork` by their amd64 Linux syscall numbers; UPX's stub is the
same shape.

That surface is small — a stub uses a handful — and the Linux syscall ABI does
not move. A guest's calls into libc are just more instructions to interpret.

**The Windows API surface that makes emulation an arms race is simply not
present here.** That is not a claim of superiority; it is why this approach is
viable on ELF and would need rethinking elsewhere.

## Time

The clock advances with **instructions retired**, not with wall time. Three
consequences, all deliberate:

* A run is **reproducible**.
* The ratio a timing check measures stays plausible.
* A delay loop — the cheapest anti-emulation trick there is — is recognised and
  granted its wait **in jumps** rather than being sat through.

A `sleep` is granted in full and waited for not at all. That sounds like a
detectable tell, and it is the right trade: **a sleep that took no time is a
louder signal than a slow machine.**

## Catching the payload at the right moment

The payload is caught **at the `mprotect` that makes it executable**, not at the
end of the run.

By the end of a run, a program can have mapped something else over it. The W→X
transition is the moment the payload is finished and has not yet been disturbed —
so that is where the snapshot is taken. `images` in the run report counts them.

## The gate: never "because it might be"

Emulation is the one part of a scan that costs real time, so what selects
candidates matters more than what the interpreter can do.

`enum kof_emu_unp_why` has three values, and **each is a positive statement about
the file**:

### 1. DENSE — the executable segments are too dense to be code

> Threshold 7.5 bits per byte over `PT_LOAD|PF_X`. Measured: selects **294
> objects with no false positive across 2,252 clean ELF files**, and every one of
> them is x86-64.

Something in the file writes its own code before running it, and no unpacker here
knows which packer did it — which is exactly when running it is the only way to
find out.

### 2. BROKEN — the header cannot be loaded as written

This is the **fail-safe**, and the reasoning is worth following.

A hand-written loader, a stripped and patched binary, a file whose program header
table was overwritten by the thing that packed it: the collector reports these as
anomalies rather than refusing, so the facts to act on are already in hand.

A **static** unpacker has nothing to work with here — it needs structure to read.
An **interpreter** needs only somewhere to start, and can be given one.

> So the case that defeats every other module is the case this handles best.

### 3. LOADER — encrypted payload plus a way to make memory executable

The C-loader shape. The executable segments decode as ordinary code, so DENSE
says nothing — but a block of a writable or read-only segment has the entropy of
ciphertext, *and* the object imports `mprotect` or `memfd_create`, the two ways a
program hands itself a page it can execute.

**Neither fact alone is worth a run.** A resource, a certificate or a compressed
asset is a high-entropy block with no intent; `mprotect` is imported by anything
with a JIT. Together they are a program carrying code it means to run and hide
until it does.

> Measured over 846 clean binaries: a block of at least 8 KB at 7.2 bits per byte
> in a non-executable `PT_LOAD`, **AND** the string `mprotect` or `memfd_create`
> present — fires on **none** of them.

Its limit is stated in the same breath: it only sees **strong** encryption. A
single-byte XOR leaves code at the entropy of code and passes straight through.
That is a limit of the signal, not a bug in it. What it catches is the RC4/AES-
wrapped payload an interpreter can decrypt by running the loader that was written
to decrypt it.

## Gate and run are separate on purpose

```
the gate   decides whether emulating is worth a budget at all
the run    builds a process image and hands back what it produced
```

Two reasons:

1. The gate has to be cheap enough to ask about **every** object; the run is not.
2. A caller that already knows it wants to emulate — the viewer, told so by a
   person — **should not have to satisfy a heuristic first**.

`emu_unpack.h` is the only place the ELF collector and the interpreter meet, and
it reads `struct kof_elf_info` rather than the file. `libkofemu` knows nothing
about ELF and must not: asking a second parser the same questions would be two
answers to disagree about.

## The run report

`struct kof_emu_unp_report` exists so the caller **reports rather than guesses**:
why the run happened, how it stopped, instructions retired, entry point, whether
the entry or mapping was improvised, images snapshotted, runs of written memory.

Two fields are worth calling out.

**`stack_lo` / `stack_hi`** — the stack this run was given, so a harvest can leave
it alone. A stub pushes, and what it pushed is not something it unpacked; the
written-memory set cannot tell the difference. Before this was reported, a scan
of a 32-bit payload came back carrying a 4 KB page that was **94% zeros** as
though it were a recovered object. It is reported rather than recomputed by the
caller, because where the stack went is a decision made inside the run and
differs by width.

**`no_run` detail** — why no run was attempted at all, distinct from a run that
stopped early. *"The emulator could not unpack this"* and *"this was never worth
emulating"* are different statements, and the distinction matters to whoever is
reading.

## 32-bit mode

The interpreter also runs 32-bit code. That was chosen over writing individual
decoders for the encoder families involved: one interpreter handles the whole
family, including the context-keyed variants that are provably undecodable
statically because the key is not in the file.

## When it runs

Only at `--heur 2` by default, because it is the one part of a scan that costs
real time — or whenever a module explicitly requests it, or when
`--emu` overrides the choice. See
[[Command line reference|Command-line-reference]].

Everything is bounded: instructions, pages, live mappings, snapshots, and how
many layers of packing deep it will go.

## Next

[[Database format|Database-format]] — how modules are stored and loaded.
