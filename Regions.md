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

## Executable file regions

Two formats, and they do **not** share a vocabulary. They are separate
enumerations that happen to agree on the words CODE and DATA because those are
the words a signature author already thinks in — *the string is in the data, the
call is in the code*.

### What a boundary is anchored on

Before the lists, the idea that decides which regions exist at all.

> A boundary is worth exactly as much as the field that defines it, and fields
> differ enormously in how freely a file can lie about them.

| Tier | Meaning | Examples |
|---|---|---|
| **1** | The loader **must** read it correctly or the file does not run. A lie here changes what executes | `e_lfanew`, the COFF and optional headers, the section table's `Characteristics`, ELF program headers |
| **2** | The system reads it later, or only for some feature. A lie breaks a feature, not the load | The PE data directories |
| **3** | Nothing is required to read it. **A lie is free** | Section *names*, and in ELF the entire section header table |

Demonstrated rather than asserted:

> Removing the section header table from a working binary leaves it running,
> leaves CODE and DATA identical to the byte, and makes every tier 3 region
> vanish.

So regions are built from tier 1 wherever possible. Tier 2 is used only when the
payoff is large and the structure unambiguous. **Tier 3 is never a boundary** —
it is evidence, and evidence belongs in the view and the anomaly bits.

This is why neither format selects CODE by section name. A packer writes `UPX0`
and `UPX1`; nothing stops one calling its code section `.data`; and a section
literally named `.text` with characteristics `0xc0000040` — writable, **not**
executable — is in the corpus. Not hypothetical.

---

## ELF

```c
KOF_SCAN_ELF_HEADERS     the three header tables: ehdr, phdr, shdr
KOF_SCAN_ELF_CODE        PT_LOAD with PF_X
KOF_SCAN_ELF_DATA        PT_LOAD without PF_X
KOF_SCAN_ELF_NOLOAD      sections without SHF_ALLOC
KOF_SCAN_ELF_UNCLAIMED   bytes nothing accounts for
```

**HEADERS is one bit, not three.** Nothing wants one table and not the others.
And it is rarely the right thing to search — every field of all three is already
parsed into the view — so it exists for checksums and for raw byte comparison
over structure a packer may have written distinctively.

**CODE and DATA come from the program headers**, so both survive stripping and
neither can be removed from a working file. Partitioned by `PT_LOAD` permission,
which is tier 1.

> Together they are **95.7% of the corpus by bytes** — so searching the wrong one
> is not a small waste.

**NOLOAD is derived from the flag, not from section names**, so it stays a range
on the file rather than a list of names that could go stale. In practice
`.comment`, `.debug_*`, `.symtab`, `.strtab`. Absent on a stripped object, and
most of the file on a debug build.

**UNCLAIMED** is the padding cave between the front headers and the first
section, end-of-segment alignment padding, and anything appended past everything.

> It is **1.2% of the corpus by bytes**, and on `/usr/bin/ls`, `gcc`, `python3`
> and `bash`, **every byte of it was zero**.

Normally present and normally blank — so in this one region, **matching at all is
the signal**, rather than a narrower place to look.

Note which way it moves under damage: it **grows** when structure is damaged, not
shrinks. Zeroing `e_shoff` leaves the `.comment` and `.symtab` bytes in place
while removing what claimed them, so they move from NOLOAD into UNCLAIMED.

### A worked check

`kofexamine` prints the partition, which is the fastest way to see where a
candidate marker will actually be:

```
regions   HEADERS=3344 CODE=377 DATA=1744 NOLOAD=4346 UNCLAIMED=9357  (sum 19168 of 19168)
```

On that binary — an ordinary `cc -O2` build — a help string lives at file offset
8226, and `.rodata` starts at 8192 inside a `PT_LOAD` whose permissions are
`R--`. It is in **DATA**, because modern toolchains link with `-z separate-code`
and put read-only data in its own non-executable segment.

### Packing changes which region a byte is in

That answer is a property of **the object**, not of the string — and packing
rearranges it completely. The same command on a UPX-packed ELF:

```
segments  3 of 3 declared
   PT_LOAD  off=0  size=893602  vaddr=0x0      perm=R-X
   PT_LOAD  off=0  size=0       vaddr=0xdb000  perm=RW-
   PT_GNU_STACK ...
sections  0 of 0 declared
regions   HEADERS=232  CODE=893370  DATA=0  NOLOAD=0  UNCLAIMED=870
anomalies SECTAB_MISSING
```

**One executable `PT_LOAD` covering the whole file. DATA is zero.** A packer emits
its compressed payload and its stub into a single RX segment, so every byte that
was `.rodata` in the original is now in **CODE**.

The consequence for authoring is direct, and it is the reason to check rather
than reason from what the string *is*:

| The object you are writing the rule against | Where a `.rodata` string is |
|---|---|
| The original, unpacked binary | `DATA` |
| A packed layer of it | `CODE` — there is no DATA |
| The object an unpacker recovered | wherever the *reconstruction* puts it |

A rule targeting a packed layer correctly declares `KOF_SCAN_ELF_CODE` for text
that would be DATA in the original. That is not a mistake; it is the object
saying what it is.

So: open the object you are actually targeting, read its `regions` line, and let
that decide. The marker row flags a mismatch, but knowing why the answer differs
between layers is what stops you writing the rule against the wrong layer in the
first place.

---

## PE

```c
KOF_SCAN_PE_HEADERS      [0, e_lfanew) plus the PE signature, COFF header,
                         optional header with its data directories, section table
KOF_SCAN_PE_CODE         sections with IMAGE_SCN_MEM_EXECUTE
KOF_SCAN_PE_DATA         sections with file bytes, not executable,
                         less whatever RESOURCE takes
KOF_SCAN_PE_RESOURCE     what DataDirectory[RESOURCE] covers
KOF_SCAN_PE_SIGNATURE    the attribute certificate table
KOF_SCAN_PE_OVERLAY      past the last claimed byte
KOF_SCAN_PE_UNCLAIMED    the complement
```

**The six regions partition the object**: every byte is in exactly one, so OR-ing
masks scans nothing twice.

**CODE is `IMAGE_SCN_MEM_EXECUTE`, never a name.** PE has no "code segment"; it
has sections, and this is the set of them the loader will execute. Tier 1 — the
same choice ELF made by partitioning on `PT_LOAD` permission.

**RESOURCE is the region where narrowing changes the order of the cost**, not
just trims it:

> Measured on the corpus: resources are **61.3% of a GUI binary's bytes** and
> **0.5% of a console one's**, and a single sample (`radmin.exe`) is **87.5%
> resource**.

Scoping a search to the code of such a file — or to the resources of it — is the
difference between reading most of the file and reading almost none. Icons,
version strings, embedded manifests, and dropped payloads all live here, so it is
both the biggest region and often the interesting one.

Two details about it are worth knowing:

* **It is tier 2.** Nothing has to read the resource directory for the image to
  load, so a file can lie about it without failing to run. When the range does
  not resolve, **the region is empty and the bytes stay with the section** —
  never a guess.
* **The bit was appended, not renumbered.** A region bit ends up in the `.meta`
  record of every blob already built, so changing an existing value would
  silently repoint every signature that names one. That is why `RESOURCE` is bit
  7 rather than sitting tidily beside DATA.

**SIGNATURE** is the attribute certificate table — the Authenticode blob. Worth
naming separately because it is appended data that is *supposed* to be there, and
because a packer hiding bytes inside it is a known trick.

**OVERLAY is split from UNCLAIMED**, where ELF has one region. That is not
inconsistency: a PE overlay is a well-known place where installers and packers
append data, and it is worth naming on its own. ELF has no equivalent convention,
so it does not invent one.

**UNCLAIMED** is then the true complement: alignment slack, gaps, and anything a
directory points to outside a section.

---

## Container regions

Containers ask different questions again, because a container has different
parts. ZIP, for example:

```c
KOF_SCAN_ZIP_HEADERS
KOF_SCAN_ZIP_NAMES       the entry names
KOF_SCAN_ZIP_STORED      entries kept uncompressed - searchable as they are
KOF_SCAN_ZIP_PACKED      entries that are compressed - searching them raw
                         finds nothing meaningful
KOF_SCAN_ZIP_UNCLAIMED
```

The STORED/PACKED split is the one that matters in practice: a string in a
STORED entry is findable without unpacking anything, and the same string in a
PACKED entry is not there at all until an unpacker has run.

## Two universal regions

### KOF_SCAN_ALL

The whole object. The **host answers this without a parser**, so a module naming
only this region works on input nothing has identified. That is what makes rules
possible against raw blobs and unknown formats.

### KOF_SCAN_SYM_IMP / KOF_SCAN_SYM_EXP

The symbol records — and unlike every other region, **these are not bytes of the
file**. They address a block the host built while parsing and cached for the
object.

```
KOF_SCAN_SYM_IMP    what this object IMPORTS   - it needs someone else to provide
KOF_SCAN_SYM_EXP    what this object EXPORTS   - it provides this itself
```

**The split is one flag**, `KOF_SYM_F_UNDEFINED`, tested once by the builder
rather than by every rule that cares.

#### The same two words for both formats

This is the part that makes them worth having. Both builders fill **one layout**,
so the two regions mean the same thing whatever the input was:

| Region | ELF | PE |
|---|---|---|
| `SYM_IMP` | an **undefined** symbol — `st_shndx == SHN_UNDEF` | an entry in the **import** directory |
| `SYM_EXP` | a **defined** symbol | an entry in the **export** directory |

So a rule scoped to `SYM_IMP` reads an ELF undefined symbol and a PE import as
*the one claim they both are*: **this program needs something it does not
contain.**

The record's `origin` byte says where it came from — `SYMTAB` (ELF `.symtab`,
full, removed by `strip`), `DYNSYM` (ELF `.dynsym`, what dynamic linking needs),
or `PE_DIR`. There is **one** origin value for both PE directories, because they
are one block and which half a record came from is already in its flags: a second
origin would say the same thing twice and let the two disagree.

#### Why this beats matching the name as data

```
"mprotect" found in DATA       ->  those bytes appear somewhere
"mprotect" found in SYM_IMP    ->  this program calls mprotect
```

The second is the claim you actually wanted, and it is not defeated by the string
also appearing in a log message, a help text, or another library's name table.

It is the shape a real gate uses: the emulator's LOADER gate needs *"the object
imports something that can turn memory into code"*, and asking `SYM_IMP` is how
that question gets asked honestly. See [[Emulator]].

#### What else the record carries

A rule matching in these regions can also name attributes the ELF fields only
imply, because the builder resolves them once:

| Flag | Means |
|---|---|
| `KOF_SYM_F_DEFINED` / `KOF_SYM_F_UNDEFINED` | `st_shndx`, tested once here |
| `KOF_SYM_F_IN_WRITABLE` | the symbol lands in a writable section |
| `KOF_SYM_F_IN_EXEC` | it lands in an executable one |
| `KOF_SYM_F_HAS_SIZE` | it has a declared size |

`IN_WRITABLE` and `IN_EXEC` are the flags of the section the symbol lands in —
which is the question *"is this data the program can jump to"*, and the one a
loader heuristic actually asks.

#### Practical notes

* **An empty block is a normal answer.** A stripped binary has no `.symtab`, so
  the count is zero. That is what the file says, not a failure to report.
* **The extents cover records only** — the block's own header is not searched,
  because its count and `_start` index change with the file, so a pattern over
  them would match the host's bookkeeping rather than the object.
* **The bits are allocated from the top** (30 and 31) because format regions
  number upward from bit 1 and these must never collide with a region some format
  adds later. The highest bit any format uses today is 7 — PE's `RESOURCE`.

Full detail, including the record layout and how to search the block cheaply, is
in [[Symbols and region search|Symbols-and-region-search]].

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
