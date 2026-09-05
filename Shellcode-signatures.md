# Shellcode signatures

A shellcode loader is a small program whose real content is a blob in a variable.
Writing a rule for **the loader** catches one builder's output. Writing a rule for
**the payload** catches everything that carries it.

This page is about getting at the payload and writing the second kind.

## The problem, stated precisely

```c
unsigned char shellcode[] = { 0x48, 0x31, 0xc0, ... };

int main(void) {
        void *p = mmap(...);
        memcpy(p, shellcode, sizeof shellcode);
        ((void(*)(void))p)();
}
```

Three things make this hard for a byte scanner:

1. **The blob is often encoded** — base64, XOR, RC4 — so its bytes on disk are not
   the bytes a signature was written against.
2. **The variable name is worthless.** A rule matching `"\0shellcode\0"` is
   matching a run of bytes in the **string table**: rename the variable and the
   rule dies, and any unrelated debug string spelling the same thing matches for
   free.
3. **A payload is not a file.** Even once you have the bytes, every rule declares
   a format and scopes itself to a region — so bare bytes are offered to no
   module at all and come back `no module targets this format`.

The engine solves all three, and understanding how is what lets you write the
rule in the right place.

## How the payload is found

Not by scanning for shapes in the data. The discriminator is in **the code**:

> An ordinary variable is **read**. A payload variable is **executed**.

That survives any encoding of the data, because it is a fact about the
instructions that touch the variable, not about the variable's contents. The
static cross-reference sweep records it — see
[[Disassembly and xref|Disassembly-and-xref]].

Combined with the symbol block, the question becomes answerable precisely:
*a global object, of this size, that some instruction calls through a register.*
That is a statement about a **symbol**, not about bytes that happen to spell one —
see [[Symbols and region search|Symbols-and-region-search]].

The search lives in `bases/unp/scfind.h` and is shared by exactly two modules:

```
bases/heur/scloader_00.c    SCORES the loader      -> Heur:SCLoader
bases/unp/scpayload_00.c    PRODUCES the payload   -> a child object
```

> Two searches would be two chances to disagree about where the payload is.

## Why there is an unpacker and not just a heuristic

For a while there was only the heuristic. It found the payload and reported where
it was, and that left the bytes **unscanned by anything**:

> A debug fact is not an object. No module is offered one, and the scanner walked
> past a cleartext `execve("/bin/sh")` stub while reporting only the loader
> around it.

The viewer worked around it by carving the payload out of the debug value for its
own pane — which fixed the pane and **left the scanner exactly as blind as
before**. That is the concrete cost of putting engine work in a tool.

In this engine only an unpacker yields children, so producing the payload as an
object is an unpacker's job.

## The pseudo file, and why it is built the way it is

`kof_wrap_elf` (`kofmod/wrap.h`) writes a minimal ELF header in front of the
payload bytes. **This is not a claim that such a file ever existed on disk.** It
is what makes the payload reachable by rules.

### Why a writable, non-executable segment

The payload goes in a segment that is writable and **not** executable, so it
lands in region **DATA**. Three measured reasons, and the first is the point of
the whole design:

**1. One rule reaches both copies.**

> In the parent, the payload sits in `.data` — region DATA. A DATA-scoped rule
> therefore reaches the un-encoded payload sitting in the loader's variable *and*
> the decoded payload in the reconstruction. **Nine of twelve samples measured
> are already matchable in the parent that way, with no reconstruction at all.**

So a signature you write for the payload needs no second signature for the
wrapped copy.

**2. The obvious alternative breaks the emulator gate.**

An entry point inside a non-executable segment raises
`KOF_ELF_ANOM_ENTRY_NOT_EXEC`, which the emulation gate reads as *"unloadable"* —
and would hand every reconstructed child to the interpreter for nothing. So the
header is `ET_DYN` with `e_entry` **0**, which raises nothing:

> An image with no entry point is what a blob lifted out of a variable **is**.

**3. The other obvious alternative makes the engine detect itself.**

An RWX segment with the entry on it lands the payload in CODE and is
byte-for-byte the shape `bases/heur/shellcode_00.c` looks for — no section table,
one program header, one executable `PT_LOAD` that is the whole file. Measured:
**the engine flagged its own reconstruction as an msfvenom template.**

There is a fourth trap with the same flavour: `p_filesz` must not exceed what is
actually written, or `KOF_ELF_ANOM_SEG_PAST_EOF` fires and the heuristic scores
it `Truncated` — the engine detecting its own output. `p_memsz` may be larger;
that is what `.bss` is. Both were measured.

### The width follows the payload, not the parent

```c
hn = kof_wrap_elf(hdr, len, h.bits ? h.bits : 64u);
```

**A 64-bit loader routinely carries 32-bit shellcode.** Taking the parent's class
would disassemble an x86 stub as amd64 and name the object's architecture
wrongly — and architecture is a precondition every signature is filtered by, so
the mistake would silently stop your rule from ever being offered the object.

The class is read off the payload itself.

### Decoded bytes, not the encoding

```c
len = h.dec_n ? h.dec_n : (uint32_t)h.len;
```

When the finder decoded the blob, the child holds the **decoded** bytes:

> A base64 payload emitted as its text would be a child nothing can match. The
> machine code is what a signature is written against.

### It counts as a layer of packing

```c
KOF_UNPACK_KIND(KOF_UNP_PACKER);
```

A **container** holds files that were separately there — a zip, a tar. This
produces one object out of one, which is what a **packer** does, and it is what
makes the child count against the depth limit. See [[Object model|Object-model]].

## Walkthrough: writing the payload rule

### 1. Scan the sample and see what the engine already says

```sh
kofscanner --db build/release/databases --scan-files loader --heur 2
```

A loader with an undecodable payload reports the shape:

```
ELF-x64/Heur:SCLoader#...
```

If the payload *was* decoded, you will also see a child object in the path —
`loader//0` — and any rule that matches it names itself instead. **A named
finding always supersedes the heuristic**: `Trojan:Meterp` on the payload beats
`Heur:SCLoader` on the loader around it.

`--heur 2` is required for the loader rule, because building the symbol block
means reading the symbol table and its string table — the one piece of real work
in it. The gates in front keep it to 1.80% of objects.

### 2. Open it in the viewer

```sh
kofviewer --db build/release/databases loader
```

**Analysis** → **Find shellcode in variables** shows what the heuristic already
found. It **runs nothing** — the rule ran during the scan and reported where the
payload is, so this item only displays what is known.

If the payload came out as a child, it is in the **Tree** pane. Select it: that
child is an ordinary object with its own regions, its own architecture, and its
own hex.

### 3. Mark the payload, not the loader

Now write the rule on the child, in **DATA**, exactly as in
[[Generating a signature|Generating-a-signature]].

Two things to prefer, because they are what makes the rule general:

* **Mark the payload's own instruction sequences**, wildcarding addresses — open
  the disassembly to see which bytes are opcode and which are displacement.
  A stub's syscall setup is stable across every loader that carries it.
* **Do not mark the loader's variable name, its size, or its `mmap` call.** Those
  are the builder's, and the next builder will differ.

### 4. Check it reaches both copies

This is the payoff of the DATA placement. After building your database, scan:

* the loader **with** the payload decoded — your rule should fire on the child;
* a sample where the payload sits **un-encoded in the parent's `.data`** — the
  same rule should fire on the parent, with no reconstruction involved.

If it fires on one and not the other, your range is wrong.

## When the payload cannot be decoded

The finder only decodes what it recognises. A payload behind RC4 or AES stays
encoded, and no static rule will match its bytes.

That is the case the interpreter exists for — running the loader that was written
to decrypt it. See
[[Objects the emulator recovered|Emulator-recovered-objects]].

## Limits worth knowing

* **A payload copied into a fresh mapping and called there is not seen.** The
  call targets the mapping, not the variable, and the sweep is one linear pass
  with no dataflow analysis. Stated rather than papered over.
* **x86 and x86-64 only.** The decoder is bddisasm; other architectures report
  `KOF_XREF_PARTIAL`, meaning *"this build cannot analyse the object"* — which a
  rule must treat as **unknown**, never as absence.
* **The heuristic is a shape, not an identity.** `Heur:SCLoader` says a program
  looks like a shellcode loader. A legitimate program can look like one. The
  finding is worth acting on; it is not worth reporting as a family.

## Next

[[Objects the emulator recovered|Emulator-recovered-objects]].
