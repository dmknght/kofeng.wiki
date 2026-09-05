# Regions

A region is **what a byte is**, in the vocabulary of the format it belongs to.

This is the first thing to understand before writing any detection, because it
is what separates a signature from a substring search.

## The idea

A pattern found *anywhere* in a file is a weak claim. The same bytes mean
different things depending on where they are:

| The same 10 bytes, found in… | The claim |
|---|---|
| `ELF_DATA` | a string constant the program carries |
| `ELF_CODE` | an instruction sequence |
| `ELF_NOLOAD` | a debug string or a symbol name the loader never reads |
| `ELF_UNCLAIMED` | bytes nothing in the file admits to owning |
| `SYM_EXP` | the file **exports** a symbol with that name |

A rule that does not say where is a rule that accepts all five. Regions let it
say one.

## How a region is expressed

A region is **a bit**. A set of regions is a mask. The engine turns a mask into
the byte ranges it names:

```c
uint32_t (*resolve_scan)(const struct kof_obj_ctx *ctx, uint32_t scan_mask,
                         struct kof_range *out, uint32_t max_out);
```

Ranges come back **sorted by offset, coalesced where they touch or overlap, and
clipped to the object**. So a mask naming three regions produces one clean set of
ranges to search, not three overlapping ones.

The mask is why a range is not an index into a list of ranges. There is no list
to keep: a range has no existence apart from a matcher naming it.

## The vocabularies

Each format publishes its own. They are **not** a shared abstraction with format
-specific names — a container's regions and an executable's regions describe
genuinely different things.

### ELF

```c
KOF_SCAN_ELF_HEADERS     the three header tables: ehdr, phdr, shdr
KOF_SCAN_ELF_CODE        PT_LOAD with PF_X
KOF_SCAN_ELF_DATA        PT_LOAD without PF_X
KOF_SCAN_ELF_NOLOAD      sections without SHF_ALLOC
KOF_SCAN_ELF_UNCLAIMED   bytes nothing accounts for
```

Each of those carries a decision worth reading:

**HEADERS is one bit, not three.** Nothing wants one table and not the others.
And it is rarely the right thing to search — every field of all three is already
parsed into the view — so it exists for checksums and for raw byte comparison
over structure a packer may have written distinctively.

**CODE and DATA come from the program headers**, so both survive stripping and
neither can be removed from a working file. CODE is for opcode patterns, DATA for
string constants.

> Together they are **95.7% of the corpus by bytes** — so searching the wrong one
> is not a small waste.

**NOLOAD is derived from the flag, not from section names**, so it stays a range
on the file rather than a list of names that could go stale. In practice
`.comment`, `.debug_*`, `.symtab`, `.strtab`. Absent on a stripped object, and
most of the file on a debug build.

**UNCLAIMED is the interesting one.** The padding cave between the front headers
and the first section, end-of-segment alignment padding, and anything appended
past everything.

> It is **1.2% of the corpus by bytes**, and on `/usr/bin/ls`, `gcc`, `python3`
> and `bash`, **every byte of it was zero**.

Normally present and normally blank — so in this one region, **matching at all is
the signal**, rather than a narrower place to look.

Note which way it moves under damage: it **grows** when structure is damaged, not
shrinks. Zeroing `e_shoff` leaves the `.comment` and `.symtab` bytes in place
while removing what claimed them, so they move from NOLOAD into UNCLAIMED.

### PE

```c
KOF_SCAN_PE_HEADERS      [0, e_lfanew) plus the PE signature
KOF_SCAN_PE_CODE         sections with MEM_EXECUTE
KOF_SCAN_PE_DATA         non-executable sections with file bytes
KOF_SCAN_PE_RESOURCE     the resource directory
KOF_SCAN_PE_SIGNATURE    the attribute certificate table
KOF_SCAN_PE_OVERLAY      past the last claimed byte
KOF_SCAN_PE_UNCLAIMED    alignment slack and gaps
```

Note that PE splits **OVERLAY** from **UNCLAIMED** where ELF has one region. That
is not inconsistency: a PE overlay is a well-known place where installers and
packers append data, and it is worth naming separately. ELF has no equivalent
convention, so it does not invent one.

### ZIP

```c
KOF_SCAN_ZIP_HEADERS
KOF_SCAN_ZIP_NAMES
KOF_SCAN_ZIP_STORED
KOF_SCAN_ZIP_PACKED
KOF_SCAN_ZIP_UNCLAIMED
```

Entirely different questions, because a container has different parts. `NAMES` is
the entry names; `STORED` is entries kept uncompressed (searchable as they are);
`PACKED` is entries that are compressed (searching them raw finds nothing
meaningful).

## Two universal regions

### KOF_SCAN_ALL

The whole object. The **host answers this without a parser**, so a module naming
only this region works on input nothing has identified. That is what makes rules
possible against raw blobs and unknown formats.

### KOF_SCAN_SYM_IMP / KOF_SCAN_SYM_EXP

The symbol records — and unlike every other region, **these are not bytes of the
file**. See [[Symbols and region search|Symbols-and-region-search]].

They are allocated from bit 30 and 31, downward, because format regions number
upward from bit 1 and must never collide with a region some format adds later.

## Bits collide between formats, and that is safe

`KOF_SCAN_ELF_CODE` and `KOF_SCAN_PE_CODE` are both `1u << 2`.

That is safe by construction: naming one requires including that format's header,
and **the build rejects a module that includes a format header without declaring
that format as its target**. The collision cannot be reached by accident.

This is the same technique the subtype field uses — see [[Object model|Object-model]].

## Absent is normal

A stripped static binary has no section table, so `NOLOAD` is absent while `CODE`
and `DATA` are present.

**Searching an absent region finds nothing — it does not fall back to the whole
object.** That is the correct behaviour and it is worth being explicit about,
because the alternative would silently turn a narrow rule into a broad one on
exactly the files most likely to be interesting.

## Extents, and what happens when there are too many

An executable's regions are a handful of ranges. A container's are not:

> A ZIP stores each entry's name between two pieces of header, twice over, so its
> NAMES and HEADERS regions fragment at roughly **two runs per entry each**.
> Measured over 280 archives, the largest holds 991 entries — about four thousand
> runs. At a cap of 256, the regions of **nineteen** of those archives did not
> cover the file at all.

Hence:

```c
#define KOF_SCAN_MAX_EXTENTS 4096
```

The buffers this sizes live in the scanner rather than on the stack, which is
what makes a number that large affordable.

It is still a bound, and a hostile archive will still exceed it. **That is handled
rather than assumed away**: a resolve that fills the buffer records a limit, so a
region that could not be described in full is never quietly searched in part.

## Regions versus entries

Worth repeating here because it catches people: a region is *what a byte is*, an
entry is *what a byte belongs to*. A compound file's macro region is every VBA
stream at once; decompressing is something done to one stream. Joining the region
gives a concatenation with no boundaries in it.

Region ranges are sorted and coalesced. Entry ranges are **not** — a stream is a
chain and its sectors arrive in the order the chain gives, which is the order its
bytes go back together in. Sorting them would corrupt the stream.

## Next

[[Viewer tour|Viewer-tour]] — seeing all of this on a real file.
