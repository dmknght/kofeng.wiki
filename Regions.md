# Regions

A region is **what a byte is**, in the vocabulary of the format it belongs to.
Every format the engine parses has one — executables, documents and archives
alike.

Naming a region is what separates a signature from a substring search.

## Why it matters

The same ten bytes mean different things depending on where they are:

| `"inflateEnd"` found in | The claim |
|---|---|
| `ELF_DATA` | a string constant the program carries |
| `ELF_CODE` | part of an instruction sequence |
| `ELF_NOLOAD` | a debug string the loader never reads |
| `ELF_UNCLAIMED` | bytes nothing in the file admits to owning |
| `SYM_EXP` | the file **exports** a symbol with that name |

A rule that does not say where accepts all five.

## Quick answer

| I want to match… | Region |
|---|---|
| a string the program prints or carries | `ELF_DATA` / `PE_DATA` |
| an instruction sequence | `ELF_CODE` / `PE_CODE` |
| a function or library the program **calls** | `SYM_IMP` |
| a symbol the program **provides** | `SYM_EXP` |
| a debug string, section name, or build id | `ELF_NOLOAD` |
| anything appended to the file | `ELF_UNCLAIMED` / `PE_OVERLAY` |
| an icon, manifest, or embedded blob in a PE | `PE_RESOURCE` |
| a VBA macro in an Office document | `DOCOLE_CONTENT_MACROS` |
| an object embedded in an RTF | `RTF_OBJDATA` |
| a JavaScript action in a PDF | `PDF_OBJECTS` |
| an archive entry stored uncompressed | `*_STORED` |
| the whole object, whatever it is | `KOF_SCAN_ALL` |

**Two rules of thumb.** Pick the narrowest region that holds your bytes — it is
both a stronger claim and less work. And when in doubt, open the object and read
its `regions` line rather than reasoning from what the bytes *are*.

## How a region is expressed

A region is **a bit**; a set of them is a mask. A named mask is a range:

```c
KOF_TARGET_RANGE(scan_range_code, KOF_SCAN_ELF_CODE);
KOF_TARGET_RANGE(loaded, KOF_SCAN_ELF_CODE | KOF_SCAN_ELF_DATA);
```

The engine turns a mask into byte ranges: **sorted, coalesced where they touch,
clipped to the object**. So a mask naming three regions produces one clean set to
search, not three overlapping ones.

---

# Executables

## ELF

| Region | What it is | Use it for |
|---|---|---|
| `KOF_SCAN_ELF_HEADERS` | `ehdr`, `phdr`, `shdr` — one bit, not three | Checksums; structure a packer wrote distinctively |
| `KOF_SCAN_ELF_CODE` | `PT_LOAD` **with** `PF_X` | Opcode patterns |
| `KOF_SCAN_ELF_DATA` | `PT_LOAD` **without** `PF_X` | String constants |
| `KOF_SCAN_ELF_NOLOAD` | Sections without `SHF_ALLOC` — `.comment`, `.debug_*`, `.symtab`, `.strtab` | Build fingerprints, debug leftovers |
| `KOF_SCAN_ELF_UNCLAIMED` | Bytes nothing accounts for | Appended data — see below |

**CODE and DATA come from the program headers**, so both survive stripping and
neither can be removed from a working file. Together they are **95.7% of the
corpus by bytes** — searching the wrong one is not a small waste.

**NOLOAD is derived from the flag, not from section names**, so it stays a range
on the file rather than a list of names that could go stale. Absent on a stripped
object; most of the file on a debug build.

**UNCLAIMED is the one region where matching at all is the signal.**

> It is **1.2% of the corpus by bytes**, and on `/usr/bin/ls`, `gcc`, `python3`
> and `bash`, **every byte of it was zero**.

Note which way it moves under damage: it **grows**. Zeroing `e_shoff` leaves the
`.comment` and `.symtab` bytes in place while removing what claimed them, so they
move from NOLOAD into UNCLAIMED.

## PE

| Region | What it is | Use it for |
|---|---|---|
| `KOF_SCAN_PE_HEADERS` | `[0, e_lfanew)`, PE signature, COFF and optional headers, section table | Packer-written structure |
| `KOF_SCAN_PE_CODE` | Sections with `IMAGE_SCN_MEM_EXECUTE` | Opcode patterns |
| `KOF_SCAN_PE_DATA` | Non-executable sections with file bytes, less RESOURCE | String constants |
| `KOF_SCAN_PE_RESOURCE` | What `DataDirectory[RESOURCE]` covers | Icons, manifests, version strings, dropped payloads |
| `KOF_SCAN_PE_SIGNATURE` | The attribute certificate table | Authenticode blobs, and bytes hidden in them |
| `KOF_SCAN_PE_OVERLAY` | Past the last claimed byte | Installer and packer appendices |
| `KOF_SCAN_PE_UNCLAIMED` | Alignment slack, gaps, anything a directory points outside a section | Hidden data |

**The six regions partition the object** — every byte is in exactly one, so
OR-ing masks scans nothing twice.

**CODE is `IMAGE_SCN_MEM_EXECUTE`, never a name.** A section literally called
`.text` with characteristics `0xc0000040` — writable, **not** executable — is in
the corpus. Not hypothetical.

**RESOURCE is where narrowing changes the order of the cost, not just trims it:**

> Resources are **61.3% of a GUI binary's bytes** and **0.5% of a console
> one's**. One sample (`radmin.exe`) is **87.5% resource**.

Scoping to the code of such a file — or to the resources of it — is the
difference between reading most of the file and reading almost none.

**OVERLAY is split from UNCLAIMED**, where ELF has one region: a PE overlay is a
well-known place for installers and packers to append data. ELF has no equivalent
convention, so it does not invent one.

---

# Documents

## Office compound files (DOCOLE)

| Region | What it is | Use it for |
|---|---|---|
| `KOF_SCAN_DOCOLE_HEADERS` | The compound-file header and FAT | Structural anomalies |
| `KOF_SCAN_DOCOLE_DIRECTORY` | The directory entries | Stream names |
| `KOF_SCAN_DOCOLE_CONTENT_DATA` | Document content streams | Text and payloads |
| `KOF_SCAN_DOCOLE_CONTENT_MACROS` | **Every VBA stream at once** | Macro malware — the region most rules want |
| `KOF_SCAN_DOCOLE_CONTENT_METADATA` | Summary information | Authoring artefacts |
| `KOF_SCAN_DOCOLE_RESOURCES` | Embedded objects | Dropped payloads |
| `KOF_SCAN_DOCOLE_UNCLAIMED` | Unreferenced sectors | Hidden data |

**`CONTENT_MACROS` is every VBA stream joined**, which is what you want for
matching and **not** what you want for decompressing — a stream is decompressed
one at a time. That is the region-versus-entry distinction, below.

## RTF

| Region | What it is | Use it for |
|---|---|---|
| `KOF_SCAN_RTF_BODY` | The control words and text | Obfuscated control-word tricks |
| `KOF_SCAN_RTF_OBJDATA` | `\objdata` — an embedded OLE object as hex text | Exploit payloads |
| `KOF_SCAN_RTF_BINARY` | `\bin` runs | Raw embedded bytes |
| `KOF_SCAN_RTF_UNCLAIMED` | Everything else | Appended data |

`OBJDATA` is the one that matters in practice: RTF exploits carry their payload
there, as hex text rather than bytes.

## PDF

| Region | What it is | Use it for |
|---|---|---|
| `KOF_SCAN_PDF_HEADER` | `%PDF-` and the version | Version-specific tricks |
| `KOF_SCAN_PDF_OBJECTS` | Object definitions outside streams | `/JavaScript`, `/OpenAction`, `/Launch` |
| `KOF_SCAN_PDF_STREAM_PLAIN` | Uncompressed stream content | Searchable as it is |
| `KOF_SCAN_PDF_STREAM_PACKED` | Compressed stream content | **Searching it raw finds nothing** |
| `KOF_SCAN_PDF_UNCLAIMED` | Everything else | Appended data, incremental-update leftovers |

---

# Archives

Containers ask different questions again, because a container has different
parts. The split that matters everywhere is **stored versus packed**: a string in
a stored entry is findable without unpacking anything; the same string in a
packed entry is not there at all until an unpacker has run.

| Format | Regions |
|---|---|
| ZIP | `HEADERS` `NAMES` `STORED` `PACKED` `UNCLAIMED` |
| RAR | `HEADERS` `NAMES` `STORED` `PACKED` `UNCLAIMED` |
| TAR | `HEADERS` `DATA` `UNCLAIMED` |
| 7z | `HEADERS` `PACKED` `UNCLAIMED` |
| xz | `HEADERS` `PACKED` `UNCLAIMED` |
| gzip | `HEADER` `NAME` `DATA` `TRAILER` `UNCLAIMED` |

TAR has no `PACKED` because tar does not compress; 7z and xz have no `STORED`
because they always do.

`NAMES` is worth knowing: entry names are the one part of an archive that is
always readable, so a rule about *what a dropper unpacks* can fire without any
decompression at all.

---

# Two universal regions

## KOF_SCAN_ALL

The whole object. **The host answers this without a parser**, so a module naming
only this region works on input nothing has identified — raw blobs and unknown
formats included.

## KOF_SCAN_SYM_IMP / KOF_SCAN_SYM_EXP

The symbol records — and unlike every other region, **these are not bytes of the
file**. They address a block the host built while parsing.

```
KOF_SCAN_SYM_IMP    what this object IMPORTS   - it needs someone else to provide
KOF_SCAN_SYM_EXP    what this object EXPORTS   - it provides this itself
```

The split is one flag, `KOF_SYM_F_UNDEFINED`, tested once by the builder rather
than by every rule that cares.

**The same two words for both formats:**

| Region | ELF | PE |
|---|---|---|
| `SYM_IMP` | an **undefined** symbol (`st_shndx == SHN_UNDEF`) | an entry in the **import** directory |
| `SYM_EXP` | a **defined** symbol | an entry in the **export** directory |

So a rule scoped to `SYM_IMP` reads an ELF undefined symbol and a PE import as
*the one claim they both are*: **this program needs something it does not
contain.**

Why this beats matching the name as data:

```
"mprotect" found in DATA      ->  those bytes appear somewhere
"mprotect" found in SYM_IMP   ->  this program calls mprotect
```

The second is not defeated by the string also appearing in a log message, a help
text, or another library's name table. It is the shape a real gate uses: the
emulator's LOADER gate needs *"the object imports something that can turn memory
into code"*.

A record also carries flags a rule can name:

| Flag | Means |
|---|---|
| `KOF_SYM_F_DEFINED` / `KOF_SYM_F_UNDEFINED` | `st_shndx`, tested once here |
| `KOF_SYM_F_IN_WRITABLE` | the symbol lands in a writable section |
| `KOF_SYM_F_IN_EXEC` | it lands in an executable one |
| `KOF_SYM_F_HAS_SIZE` | it has a declared size |

`IN_WRITABLE` and `IN_EXEC` answer *"is this data the program can jump to"* —
the question a loader heuristic actually asks.

The extents cover **records only**; the block's own header is not searched. Full
detail in [[Symbols and region search|Symbols-and-region-search]].

---

# Things that will bite you

## Packing changes which region a byte is in

The region a byte is in is a property of **the object**, not of the byte. Two
real measurements:

```
an ordinary cc -O2 build
  regions  HEADERS=3344  CODE=377  DATA=1744  NOLOAD=4346  UNCLAIMED=9357
  a help string is in .rodata, in a PT_LOAD with perm R--        -> DATA

the same program, UPX-packed
  1 PT_LOAD, perm R-X, covering the whole file; sections 0 of 0
  regions  HEADERS=232  CODE=893370  DATA=0  NOLOAD=0  UNCLAIMED=870
  the same string                                                -> CODE
```

A packer emits payload and stub into one executable segment, so **DATA is empty
and everything is CODE**. A rule targeting a packed layer correctly declares
`KOF_SCAN_ELF_CODE` for what is plainly text.

**Read the `regions` line of the object you selected**, not of the file on disk.
See [[A packed sample|Packed-sample]].

## Absent is normal, and it does not fall back

A stripped static binary has no section table, so `NOLOAD` is absent while `CODE`
and `DATA` are present. A packed object has no symbols, so `SYM_IMP` is empty.

**Searching an absent region finds nothing — it does not fall back to the whole
object.** The alternative would silently turn a narrow rule into a broad one on
exactly the files most likely to be interesting.

## Bits collide between formats, and that is safe

`KOF_SCAN_ELF_CODE` and `KOF_SCAN_PE_CODE` are both `1u << 2`.

Safe by construction: naming one requires including that format's header, and
**the build rejects a module that includes a format header without declaring that
format as its target.**

## Regions and entries are different questions

| | Region | Entry |
|---|---|---|
| Question | What a byte **is** | What a byte **belongs to** |
| Ranges come back | sorted, coalesced | **in chain order** |

A compound file's macro region is every VBA stream at once; decompressing is done
to one stream. Joining the region gives a concatenation with no boundaries in it.

And entry ranges must **not** be sorted: a stream is a chain, its sectors arrive
in the order the chain gives, and that is the order its bytes go back together
in.

## Too many extents

An executable's regions are a handful of ranges. A container's are not:

> A ZIP stores each entry's name between two pieces of header, twice over, so
> NAMES and HEADERS fragment at roughly **two runs per entry each**. Over 280
> archives the largest holds 991 entries — about four thousand runs. At a cap of
> 256, the regions of **nineteen** archives did not cover the file at all.

Hence `KOF_SCAN_MAX_EXTENTS 4096`. A hostile archive will still exceed it, and
that is handled rather than assumed away: a resolve that fills the buffer records
a limit, so **a region that could not be described in full is never quietly
searched in part**.

---

# What a boundary is anchored on

Worth knowing if you ever wonder why a region exists and another does not.

> A boundary is worth exactly as much as the field that defines it, and fields
> differ enormously in how freely a file can lie about them.

| Tier | Meaning | Examples |
|---|---|---|
| **1** | The loader **must** read it correctly or the file does not run | ELF program headers; PE `e_lfanew`, COFF and optional headers, section `Characteristics` |
| **2** | Read later, or only for some feature. A lie breaks a feature, not the load | PE data directories |
| **3** | Nothing is required to read it. **A lie is free** | Section *names*; in ELF, the whole section header table |

Demonstrated rather than asserted:

> Removing the section header table from a working binary leaves it running,
> leaves CODE and DATA identical to the byte, and makes every tier 3 region
> vanish.

Regions are built from tier 1 wherever possible. Tier 2 is used only when the
payoff is large and the structure unambiguous — `PE_RESOURCE` is the one case,
and when its range does not resolve the region is **empty and the bytes stay with
the section**, never a guess. **Tier 3 is never a boundary**; it is evidence, and
evidence belongs in the anomaly bits.

## Next

[[Markers]] — the bytes a rule actually looks for.
