# A packed sample

Most samples worth a signature are packed. This walkthrough is about recognising
that, understanding what the engine does about it, and deciding **which layer**
your rule belongs on — which is the decision that makes a signature general or
useless.

## What a packer does to a file

A packer takes a program, compresses it, and puts a small stub in front that
decompresses it back into memory at run time. The result is one file that
contains a *different* file.

Measured on a UPX-packed ELF:

```
segments  3 of 3 declared
   PT_LOAD  off=0  size=893602  vaddr=0x0      perm=R-X    <- the whole file
   PT_LOAD  off=0  size=0       vaddr=0xdb000  perm=RW-    <- empty
   PT_GNU_STACK
sections  0 of 0 declared
regions   HEADERS=232  CODE=893370  DATA=0  NOLOAD=0  UNCLAIMED=870
anomalies SECTAB_MISSING
symbols   none  count=0
```

Three things to read off that, because each one changes how you write a rule:

* **One executable segment covers everything.** `DATA` is zero. Every byte the
  original had in `.rodata` is now inside `CODE`.
* **`sections 0 of 0`.** No section table, so `NOLOAD` is empty too — no
  `.comment`, no `.symtab`, no `.strtab`.
* **No symbols.** `SYM_IMP` and `SYM_EXP` are empty blocks. A rule scoped to
  either cannot fire on this object.

That is not damage. It is what a packed file *is*, and the parser reports it
rather than refusing it — `SECTAB_MISSING` is an anomaly, not an error.

## Step 1 — notice it is packed

```sh
kofscanner --db build/release/databases --scan-files upx_Xvfb
```

```
scanned   2 object(s) in 1 file(s), 2.81 MB
```

**Two objects in one file.** That gap is the whole signal: an unpacker produced a
child. And 2.81 MB scanned from an 894 KB file — the child is bigger than the
file that contained it, which is what decompression means.

If you see `1 object in 1 file` on something you believe is packed, either no
module recognises the packer, or you forgot `--db`.

In the viewer, the same fact is the **Tree** pane having a child under the top
node. The Dashboard's `Packer` line names which module opened it.

## Step 2 — see which packer, and how far it got

```sh
kofexamine --db build/release/databases --debug upx_Xvfb
```

```
UPX.ELF.version   13
UPX.ELF.format    22
UPX.ELF.shape      0
UPX.ELF.loads      4
UPX.ELF.method     8
```

These are facts the module recorded while working: the UPX version stamp, the
format code, how many loads it walked, which compression method each block used.
When an unpacker half-works, this is where you see where it stopped.

## Step 3 — look at the recovered child

```
regions   HEADERS=2712  CODE=1418917  DATA=622272  NOLOAD=337  UNCLAIMED=8314
symbols   ... XkbIMWhichStateMaskText ...
```

Compare with the parent:

| | packed parent | recovered child |
|---|---|---|
| `CODE` | 893370 | 1418917 |
| `DATA` | **0** | 622272 |
| `NOLOAD` | 0 | 337 |
| sections | none | present |
| symbols | none | present |

**The child is an ordinary ELF again.** It has regions that mean what they
normally mean, a symbol table, and its own children if anything inside it is
packed in turn.

This is the point of producing children at all: a payload's own format is parsed,
its regions partitioned, and its children unpacked in turn — so a rule written
for the child is an ordinary rule with nothing packer-specific in it.

## Step 4 — decide which layer the rule belongs on

This is the actual decision, and it has three answers depending on what you are
trying to catch.

### Rule on the child — catches the malware

Write it here when you are identifying **what the program is**. The child is the
real binary: its strings, its symbols, its code are the family's.

A rule on the child survives the sample being repacked with a different packer,
or with different UPX options, because none of that changes the child.

**This is the default answer.** Prefer it unless you have a reason not to.

### Rule on the parent — catches the packaging

Write it here when the evidence *is* the packaging: a modified UPX stub, a
distinctive corruption of the header used to defeat generic unpackers, a
signature the builder left in the padding.

Remember what is available on a packed parent: `CODE`, `HEADERS`,
`UNCLAIMED` — and often nothing else. `UNCLAIMED` is worth checking here
specifically, because a packer that appends its configuration lands it there.

### Rule on both — when the child may not be reachable

If your database might meet the sample without an unpacker that can open it —
a newer packer version, a deliberately broken header — a parent-scoped condition
keeps some detection. Two conditions in one module, one per layer, is normal:

```c
void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (kof_find_str_all(range_child, s0, s1))      /* the real thing */
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
        else if (kof_find_str_any(range_packed, s2))    /* the wrapper    */
                KOF_SCAN_SUSPECT(KOF_MALVAR_GENERIC);
}
```

Note the levels: identifying the family is INFECT, recognising only the packaging
is SUSPECT. See [[Conditions]].

## Step 5 — write it

From here it is the ordinary walkthrough: select the object in the Tree pane,
read its `regions` line, mark bytes, group, name, generate. See
[[Generating a signature|Generating-a-signature]].

The one thing to keep checking is that you are on the object you meant to be on.
The marker row flags a range/region mismatch, but it cannot tell you that you
marked bytes in the stub when you meant the payload.

## What the engine does behind this

### Packers and containers are different kinds

```c
KOF_UNPACK_KIND(KOF_UNP_PACKER);
```

A **container** holds files that were separately there — a zip, a tar. A
**packer** produces one object out of one. The distinction is declared, and it
matters because a packer's child counts as a *layer of packing* against the depth
limit, while an archive's entries do not.

### How deep it will go

Not a fixed number, because a fixed number is wrong in both directions at once —
twenty layers of a small stager is trivial, twenty layers of a five-megabyte
archive is a decompression bomb. The allowance is derived from what a layer
**costs**:

```
allowed = CHAIN_BYTES / size, clamped to [4, 64]
```

An 894 KB object like this one gets the full 64 layers; a 16 MB one gets 4. See
[[Scan objects|Scan-objects]].

### When a packer returns an image, not a file

Some packers hand back sections at their virtual addresses with no file header.
An image is not a file: it identifies as nothing, gets no regions, and no rule
scoped to code or data can run on it. `elf_rebuild.c` and `pe_rebuild.c` put the
file back together first, which is why the child you see is always a parseable
object.

### The budgets

Unpacking is where a hostile sample tries to exhaust you, so three independent
budgets bound it — total produced, resident at once, and any single object. An
object that hits one is reported **broken / Limit reached**, never clean:
whatever it held was not examined, and saying so is the point.

## When nothing opens it

If the scan shows one object and you are confident the file is packed, the packer
is one no module recognises. That is not the end — a packer stub has to unpack
itself before it runs, and the interpreter can watch it do so.

See [[Objects the emulator recovered|Emulator-recovered-objects]].

## Next

[[A sample with shellcode|Shellcode-signatures]].
