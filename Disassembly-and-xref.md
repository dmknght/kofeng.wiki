# Disassembly and xref

`libkofeng/analyzer/disasm/` — a static sweep answering one question:
**which code refers to a data address, and how.**

## Why this question and not the previous one

A rule looking for an embedded payload used to ask what the **bytes** look like:
how many are unprintable, whether one value owns too much of the blob, whether a
syscall instruction is in there.

Every one of those is defeated by encoding the payload — which is the first thing
anyone does to it.

The insight that replaces them:

> **An ordinary variable is READ. A payload variable is EXECUTED.**
>
> That difference is in the *code*, not in the data, and it survives any encoding
> of the data.

```asm
    mov  rax, [rip+0x2ee8]   # shellcode      <- read: passed to strlen below
    mov  rdi, rax
    call strlen                               <- a DIRECT call, not this
    ...
    mov  rax, [rip+0x2ebb]   # shellcode      <- and now
    call rax                                  <- EXECUTED
```

Both instructions name the same variable. Only the second calls it, and only
**through a register** — a direct call names a code address and never a variable.
That is the whole discriminator.

## What this is not

It is **not dataflow analysis** and does not try to be: one linear sweep, a
shadow map of sixteen registers, and no notion of a basic block.

A payload copied into a fresh mapping and called there is **not seen** — the call
targets the mapping, not the variable. That is a real limit, stated rather than
papered over. What is here catches the shape the loaders in the sample set
actually use, at a cost bounded by the code size.

## The shadow map

Each of the 16 GPRs (plus a small set of stack slots) carries the data address
that reached it, either as the address itself (`LEA`) or as what was loaded from
it (`MOV` from memory).

**The two are deliberately not told apart.** For an array the address *is* the
payload; for a pointer variable the loaded value is. In both cases, calling the
register means the variable led to execution.

## What the sweep emits

The engine records mechanical facts only — `KOF_XREF_READ`, `WRITE`, `CALL`,
`JUMP`, `ARG`, `PARTIAL`, and region facts. It does **not** decide what they
mean. Composing them into "this is a staged payload" is a module's job, in
`bases/`. See [[Heuristic rules|Heuristic-rules]].

### The flags are defined once, and there is a scar to prove it

The flag values live in the module ABI (`kofmod/kofsig.h`), not in `xref.h`.
Briefly there were two definitions:

> `xref.h` had `KOF_XREF_RGN_ICALL` at bit 5 while the ABI had
> `KOF_XREF_PARTIAL` there. A rule asking *"is this address referred to by code
> that calls it"* read a region fact as *"this build cannot analyse the object"*
> and fell through to accept every candidate.
>
> **Eighteen X11 utilities came back carrying shellcode.**

The engine writes these values and a module reads them. One side owning the
numbers and the other repeating them is the same mistake as duplicating a
constant, in a smaller space and with worse consequences — the failure was silent
and looked like a detection.

## Query by range, not by address

```c
uint32_t kof_xref_in(struct kof_xref *u, uint64_t va, uint64_t n);
```

A blob is not referred to at its first byte. Measured on `gcc -O0` output for a
`memcpy` of a 23-byte array:

```asm
mov 0x2eab(%rip),%rax   # 4020 <pay>
mov 0x2eac(%rip),%rdx   # 4028 <pay+0x8>
mov 0x2ea5(%rip),%rax   # 402f <pay+0xf>
```

Three references, **two of them into the middle of the variable**. Asking about
the first byte alone found one of the three — and would have found none at all
had the compiler started anywhere but the front.

The function is deliberately **not `const`**: the first query sorts the entries
into a searchable index, so the map is finished by asking it a question.

## The three sizing decisions, all measured

### `USE_MAX 512` — addresses one sweep may remember

The caller bounds the code it hands over (the rule that asks refuses an object
whose code exceeds eight kilobytes), so this is a second bound on a different
axis. A pathological eight kilobytes is a few thousand instructions, and
remembering every distinct address they name would be a table the size of the
code.

512 is far past what the loaders measured name — **nine at most**. Hitting it
sets `full` rather than dropping a row silently, so a caller can tell *"not
used"* from *"not known"*.

### `USE_HASH 1024` — finding them again

The list was originally searched from the front for every address recorded, which
is quadratic in the number of distinct addresses:

> Measured over `/usr/bin`: **220,000 comparisons against 4,900 instructions
> decoded** — the bookkeeping cost forty-five times the disassembly it was
> bookkeeping for.

Now open-addressed, twice the entries so the load factor stays at one half, with
a **multiply-shift** mix rather than the low bits. That choice is not
superstition: data addresses are aligned and clustered, so the low bits are
precisely the ones that collide.

### `USE_RGN 64` — regions one sweep may distinguish

A region ends at a `RET`, so this is roughly the function count of the code
swept — and the code swept is bounded at eight kilobytes, which no compiler fills
with more than a few dozen functions.

> Measured over **4,940 ELF files**: the most regions one sweep ever
> distinguished was **35**, and the cap was never reached.

Past the cap everything falls into the last region, which **blurs** the grouping
rather than losing it — a degradation mode chosen so that overflow cannot produce
a wrong answer, only a less specific one.

## Sweeping every executable section, largest first

`kof_xref_add` is called **once per executable section**, and the caller is
expected to make all of them.

Sweeping only the first was tried and was wrong in a way worth recording:

> The first executable section of an ordinary ELF is **`.init`** — twenty-three
> bytes of prologue that names no variable at all. The comment justifying the
> shortcut asserted that `.text` came first. It does not.

The result was a sweep that answered *"nothing is called"* for every file, which
is the worst kind of wrong: plausible, uniform, and silent.

There is a second ordering issue behind it. The sweep has a byte budget, and
spending it in section-table order starves the section that matters — measured
over the same 4,940 files, `.text` was left entirely unswept in **56** files and
truncated in **466** (10.6%). Sweeping the **largest executable section first**
fixes it.

## Telling compiler code from author code

A rule cares about what the *threat actor* wrote, not what the toolchain emitted.
`kof_xref_startup()` marks an address as startup code — the entry point, each
`.init_array` / `.fini_array` entry, whatever the entry stub hands to
`__libc_start_main`.

The transitive rule is what makes it useful:

> Anything a startup region calls **directly** and nothing else calls is startup
> too.

That is how `register_tm_clones` and its siblings are found: nothing points at
them from outside, so no list of names is needed and none can go stale.

### A correction worth recording

An earlier version of this analysis blamed `__libc_csu_init` for false positives.
**`__libc_csu_init` does not exist on glibc ≥ 2.34**, and a measurement over 400
binaries in `/usr/bin` found it 0 times.

The real cause was different and far more common: every dynamically linked binary
calls `__libc_start_main` **through the GOT** — an indirect call — from the entry
region. That was 107 of 107 binaries measured. The lesson is that a plausible
explanation and a measured one are not the same thing, and only the second one
survives.

## Architecture support

The sweep uses the vendored **bddisasm** decoder (`libkofemu/bddisasm`,
Apache-2.0, see `THIRD-PARTY.md`), which covers x86 and x86-64 only.

Non-x86 objects return `KOF_XREF_PARTIAL` — *"this build cannot analyse the
object"* — rather than a plain zero. That distinction is the whole point of the
flag: a zero means "nothing refers to it", and returning zero for an
unanalysable object silently turned an all-ELF rule into an x86-only one for a
while. ARM is out of scope because the decoder does not support it.

## Cost and when it runs

Static disassembly is enabled at `--heur 1`. It is bounded by the code size, and
the rule that asks for it refuses objects whose code exceeds `KOF_XREF_MAX`
(8 KB), so the worst case is bounded before the sweep begins.

Emulation, which is unbounded in a way this is not, stays at `--heur 2` — except
when a module explicitly requests it. See [[Emulator]].

## Beside it: what the code will DO

`analyzer/disasm/flow.h` reads the same decoded operands for a different reason.
`xref.c` follows where an address **came from**; `flow.c` follows what the code
**does** — which capabilities it asks the system for, in what order, and which
of them were handed something an earlier one produced.

The case it was written for is a stager, which is four things in a row: get a
mapping that can be executed, pull bytes down a socket into it, jump into it,
and sleep between attempts. None of those is a byte pattern — they are syscalls
— so every byte rule written for one of them is really a rule about **one
encoding of one syscall number**:

```
6a 2a 58        push 0x2a ; pop rax      rax = 42 = connect
0f 05           syscall
[8-15]                                   <- a gap, in BYTES
6a 23 58        push 0x23 ; pop rax      rax = 35 = nanosleep
```

A rule written that way misses the next compiler and the next register
allocation. The chain is what survives both, and it is what
`kof_ovl_chain` compares — see
[[Overlord signatures|Overlord-signatures#ovl_chain-is-not-bytes]].

Two sweeps reading one decode is also why `gpr.h` exists: the general-purpose
register a decoded operand names is a question both of them ask, and answering
it twice is two answers that can disagree.

**Used by little so far.** One shipped rule and one similarity measure; it is
newer than the xref sweep and has not accumulated callers yet.

## Next

[[Emulator]] — when reading the code is not enough.
