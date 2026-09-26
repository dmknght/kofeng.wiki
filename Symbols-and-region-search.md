# Symbols and region search

Searching bytes answers "do these ten bytes appear anywhere". That is usually not
the question a detection wants to ask.

> `"inflateEnd"` searched in DATA is *any occurrence of that string anywhere in
> the data*. Searched in SYM_EXP it is the claim that **this file exports
> inflateEnd**.
>
> The second is a far narrower statement about the same ten bytes, and narrower
> is what a signature is for.

This page is about how the engine makes the second question askable.

## The problem with matching the file's own symbol table

Symbols are already scannable. `.symtab` and `.strtab` are non-`ALLOC` sections,
so the NOLOAD region covers them and a signature can match their bytes today.

That is exactly what makes such a rule fragile. A rule that matches
`"\0shellcode\0"` is matching **a run of bytes in a string table**:

* rename the variable and the rule dies;
* a debug string elsewhere in NOLOAD that happens to spell the same thing matches
  it for free.

What the rule actually wants to say is *"a **global object** of 949 bytes named
`shellcode`"*. The file does hold that — as `st_info`'s two nibbles and `st_size`
inside a 24-byte `Elf64_Sym`. Matching that directly has two problems:

1. **The layout is ELF64's.** ELF32 packs the same fields into 16 bytes in a
   *different order* (`name,value,size,info,other,shndx` versus
   `name,info,other,shndx,value,size`), and a PE export table shares none of it.
   Neither order can be the one a rule is written against.
2. **The name is not there.** `st_name` is an index into another section, so name
   and attributes can never be one pattern.

## KSYM: one layout, ours

`libkofeng/kofcore/kofmod/kofsym.h` defines a re-presentation: a 16-byte header
followed by fixed-stride 64-byte records, every field at a constant offset, the
name inline.

```
header  16 bytes   "KSYM" | version | reclen | count | origin | trunc | _start
record  64 bytes   attributes … name (40, NUL-padded) … numeric fields
```

### The values are ELF's, deliberately

`type`, `bind` and `visibility` carry the numbers **ELF itself defines** —
`STT_OBJECT` is 1 here because it is 1 in the ABI. A private numbering would buy
nothing, would cost every rule author a translation table, and would rot the
first time a value was added. A format with its own vocabulary (PE export
ordinals) maps *into* these.

### The field order is chosen for the pattern, not for the struct

The question a rule asks is almost always some form of *"a GLOBAL OBJECT called
X"*. So the four attribute bytes and the name are **one contiguous run**.

They were not, once: with the numeric fields in between — twenty bytes of
`shndx`, reserved, `value`, `size` — that single question needed a hex pattern
with a gap step across all twenty, *on every rule*. Now the pattern has no gap in
it at all.

The numeric fields go last because they are **read far more often than they are
matched**: an address and a size move with every build, so a rule that pinned
them would be a rule about one binary.

### Alignment is deliberately not preserved

`value` and `size` sit at 54 and 46, neither 8-aligned. That is safe because
**nothing casts a pointer into a record** — every read goes through `kof_rd_*` or
the viewer's byte loop, both of which assemble a value one byte at a time.
Alignment would have cost the contiguity above, which is the property that
matters.

The record stays **64 bytes** rather than shrinking to the 62 the fields need,
because a power of two keeps a record an exact number of hex rows — four rows at
16 bytes, eight at 8 — so record boundaries line up down the viewer's display.

### `reclen` is in the header

Not assumed by the reader. A record that grows later becomes a version bump
rather than a silent misparse of every field after the one that moved. The
version history shows why that matters: version 1 put the name at offset 24 with
the numeric fields in front, so a reader trusting those offsets would decode
every record wrong.

### An empty block is a normal answer

A stripped binary has no `.symtab`, so the count is zero and the block is a
header alone. That is not a failure to report — **it is what the file says**.

## The two symbol regions

```c
#define KOF_SCAN_SYM_IMP (1u << 30)
#define KOF_SCAN_SYM_EXP (1u << 31)
```

Unlike every other region, **these are not bytes of the file.** They address the
block the host built while parsing and cached for the object.

Three design points worth noting:

* **They are shared, not per-format.** The block means the same thing for every
  input that has one. Both builders fill one layout, so a rule scoped to
  `SYM_IMP` reads an ELF undefined symbol and a PE import as *the one claim they
  both are*.
* **The bits are allocated from the top** (30, 31) because format regions number
  upward from bit 1, and these must never collide with a region some format adds
  later. The highest bit any format uses today is 7.
* **The extents cover records only** — the block's own header is not searched.
  Its count and `_start` index change with the file, so a pattern over them would
  be matching the host's bookkeeping rather than anything the object says.

The split between the two is on `KOF_SYM_F_UNDEFINED`, tested once by the builder
rather than by every rule that cares:

| Region | ELF | PE |
|---|---|---|
| `SYM_IMP` | an **undefined** symbol (`st_shndx == SHN_UNDEF`) | an entry in the **import** directory |
| `SYM_EXP` | a **defined** symbol | an entry in the **export** directory |

The record's `origin` byte says where it came from — `SYMTAB` (ELF `.symtab`,
full, removed by `strip`), `DYNSYM` (ELF `.dynsym`, what dynamic linking needs),
or `PE_DIR`. There is **one** origin value for both PE directories, because they
are one block and which half a record came from is already in its flags: a second
origin would say the same thing twice and let the two disagree.

### Facts the record states that the fields only imply

| Flag | Means |
|---|---|
| `KOF_SYM_F_DEFINED` / `KOF_SYM_F_UNDEFINED` | `st_shndx`, tested once here |
| `KOF_SYM_F_IN_WRITABLE` | the symbol lands in a writable section |
| `KOF_SYM_F_IN_EXEC` | it lands in an executable one |
| `KOF_SYM_F_HAS_SIZE` | it has a declared size |

`IN_WRITABLE` and `IN_EXEC` are the flags of the section the symbol lands in —
which is the question *"is this data the program can jump to"*, and the one a
loader heuristic actually asks.

## Searching the block efficiently

### Walking backwards from `_start`

The header carries the index of `_start`, or `KOF_SYM_NO_START`.

Why that helps: `_start` comes from `crt1.o`, which the link line puts **before**
the object a person wrote, so a program's own globals are emitted after it. A
rule looking for a payload in a global can therefore begin at `_start + 1` rather
than at record zero.

> Measured on the loaders examined: **6 or 7 records to examine instead of 63 to
> 66.**

The builder is the only place recording this is free — it already reads every
name to copy it into the record, so noticing one costs a comparison it is
effectively already doing. A rule finding the same index would have to walk the
names itself, which is precisely the search the index exists to avoid.

**What it is not.** This is a *convention of the link*, not a rule of the format.
ELF guarantees only that local symbols precede global ones (`sh_info`) and says
nothing about the order among globals. A static link, `-nostartfiles`, a
different libc, or a linker that emits in another order can all put a global
before `_start`.

So it is offered as **a starting point, never as a bound**: a rule that must not
miss anything walks from zero; a rule that trades that for a shorter walk does so
knowingly. The index is 16 bits, which is enough by construction —
`KOF_SYM_MAX_RECS` is 4096, so no valid index needs more, and `0xffff` cannot
collide with one.

### Retuning the presence set for a small buffer

The presence table described in [[String matching engine|String-matching-engine]] is sized for
a whole file: 32 MB, and worth building above 140 patterns.

A matcher over the symbol block wants **neither default**:

* The table is sized to keep occupancy low for the largest buffer it will ever
  stamp. That buffer here is **a quarter megabyte**, not a hundred — so 32 MB of
  table would be memory nothing reads.
* The 140-pattern threshold exists because stamping costs a pass over the buffer.
  For a few kilobytes, that pass is paid back by the **second** search, not the
  hundred-and-fortieth.

So `kof_match_ctx` carries `gram_bits` and `gram_min` overrides, zero meaning
"use the defaults". Same algorithm, retuned for the buffer it is actually run
against — rather than a second implementation for small inputs.

## Next

[[Decompressors]] — getting at bytes that are not there yet.
