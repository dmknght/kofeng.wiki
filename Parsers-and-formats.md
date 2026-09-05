# Parsers and formats

## One registry

Every parser is a row in one table, `libkofeng/kofparsers/kofformat.c`, reached
through `kof_parser_list()`:

```c
struct kof_parser {
        uint8_t  format;
        uint32_t view_size;
        int (*sniff)(kof_buf);
        int (*parse)(kof_buf, void *view, struct kof_obj_ctx *);

        const uint32_t *regions;      /* every region bit, in order */
        uint32_t    n_regions;
        const char *(*region_name)(uint32_t bit);
        const char *(*anomaly_name)(unsigned index);
        uint64_t  (*anomalies)(const void *view);
};
```

The list exists because **the answer to "what is this object" must not depend on
who asked.** Before it, the scanner and the examine tools each kept their own
copy, and the copies had drifted: a parse that failed mid-way made the scanner
try the next format and made the viewer give up. Same file, two identities.

The last four fields are the format's **vocabulary** — which regions it can name,
what it calls them, what its anomaly bits mean. Each format already published
those beside its parse; what was missing was any way to ask *without naming a
format*. Five separate copies of that join had grown in tools and tests before
the columns were added here.

`anomalies` is a function pointer rather than an offset because the anomaly word
sits at a different place in every view struct, and reading it needs a cast that
only the engine should be making.

## Order is part of the contract

Sniffs are **not mutually exclusive**. A self-extracting archive is a PE *and* a
ZIP; a document is a ZIP *and* a DOCZIP. The first row whose sniff accepts wins.

Therefore: **adding a row in the middle changes what such an object is called.**
Add at the end unless that change is precisely the point. This is documented at
the top of `kofformat.h` because it is the kind of rule that is obvious once
stated and invisible otherwise.

`KOF_PARSER_COUNT` is public and static-asserted against the table length, so a
caller keeping a parallel table of its own fails to build rather than falling
quietly behind.

### One row can serve two formats

The ZIP row handles both `KOF_FMT_ZIP` and `KOF_FMT_DOCZIP`: the parse decides
between them from the entry names and sets `ctx->format` itself. The format named
in the row is only *which view to allocate*, and both share one.

## Sniff, then parse

**Sniff** is a cheap look at leading bytes. It costs a comparison and saves a
parse.

**Parse** builds the view: segments, sections, entries, streams — and records
**anomalies** as it goes. This is the part worth understanding, because it is
where the engine's heuristics get their evidence for free.

## Anomalies: evidence produced by work already being done

A parser has to check a field before it can use it. Recording *why* a check
failed costs one bit-set beyond the check itself. So the ELF parser publishes a
64-bit anomaly word (`libkofeng/core/kofmod/elf.h`):

```c
KOF_ELF_ANOM_BAD_MAGIC
KOF_ELF_ANOM_TRUNCATED_HEADER
KOF_ELF_ANOM_PHOFF_PAST_EOF
KOF_ELF_ANOM_PHNUM_CLAMPED
KOF_ELF_ANOM_SEG_FILESZ_GT_MEM
KOF_ELF_ANOM_SEG_OVERLAP
KOF_ELF_ANOM_NO_LOAD_SEGMENT
KOF_ELF_ANOM_ENTRY_ZERO
KOF_ELF_ANOM_ENTRY_UNMAPPED
KOF_ELF_ANOM_ENTRY_ZEROFILL
...
```

This is why `--heur 1` costs nothing extra. The scoring at level 1 reads facts
the parse already produced; it adds no pass over the data. Only `--heur 2`, which
*runs* the object, buys anything with time.

Note the shape of these names. They describe **what is wrong with the file**, not
what the engine concluded. `SEG_FILESZ_GT_MEM` is a fact; "packed" is an
interpretation, and interpretation belongs to `bases/`, not to a parser.

## Parse tolerantly, clamp hostilely

A parser here does not reject a malformed file — it parses what it can and
records what was wrong. A malformed file is often exactly the interesting one.

But tolerance and unboundedness are different things, and the bounds are
measured, not guessed:

```c
#define KOF_ELF_MAX_SEGMENTS 64
#define KOF_ELF_MAX_SECTIONS 128
```

> Measured over 556 objects in `/usr/bin` and `/usr/lib`: program headers reach a
> maximum of 15 and section headers a maximum of 38, with p99 at 15 and 34.
> Neither has a long tail — unlike symbol counts, which run from a median of 76
> to a maximum of 43,912, which is why symbols are not stored in the view at all
> and are reached through an accessor instead.

**The bound is also the clamp.** A forged count cannot drive iteration; hitting
the bound sets an anomaly (`PHNUM_CLAMPED`, `SHNUM_CLAMPED`) rather than failing
the parse. The file still gets scanned, and the fact that it lied is recorded.

### A worked example: the string-table denial of service

Section names are hashed over the **full** name from the string table, not over
the truncated copy stored in the view, so a comparison stays correct even when
the copy is cut short.

But "the whole name" is a run of the string table that ends at a NUL — and the
string table's size is a field *the file chose*. A section whose name offset
points into a megabytes-long table containing no NUL makes the hash scan the
entire table, once per section.

> Measured: a 200 MB file with 128 such sections took **22 seconds and 26 billion
> iterations** to parse.

That is a denial of service out of one malformed header, and it scales with file
size. The fix is a scan bound:

```c
#define KOF_ELF_SECNAME_SCAN 256u
```

A name that reaches it is marked truncated — the same anomaly a name longer than
the stored copy already raises. The bound is ten times the longest section name
measured across `/usr/bin` and `/usr/lib` (25 bytes, `.gresource.widget_factory`).
A name between 256 bytes and the size of a hostile string table is not a name.

The stored copy is separately sized at `KOF_ELF_SECNAME_MAX 32`, from 17,214
section names: p50 is 9, p99 is 18, longest 25. **20 was tried first and
truncated two real binaries** — which is the reason the number is 32 and not a
round guess.

## How a parser chooses its region boundaries

[[Regions]] lists the vocabulary each format publishes. This is how the choice of
what to publish is made.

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

So regions are built from **tier 1 wherever possible**. Tier 2 is used only when
the payoff is large and the structure unambiguous — `PE_RESOURCE` is the one
case, and when its range does not resolve the region is **empty and the bytes
stay with the section**, never a guess. **Tier 3 is never a boundary**: it is
evidence, and evidence belongs in the anomaly bits.

This is why neither ELF nor PE selects CODE by section name. A packer writes
`UPX0` and `UPX1`; nothing stops one calling its code section `.data`; and a
section literally named `.text` with characteristics `0xc0000040` — writable,
**not** executable — is in the corpus.

## When a region has too many extents

An executable's regions are a handful of ranges. A container's are not:

> A ZIP stores each entry's name between two pieces of header, twice over, so
> NAMES and HEADERS fragment at roughly **two runs per entry each**. Over 280
> archives the largest holds 991 entries — about four thousand runs. At a cap of
> 256, the regions of **nineteen** of those archives did not cover the file at
> all.

Hence `KOF_SCAN_MAX_EXTENTS 4096`, with the buffers living in the scanner rather
than on the stack, which is what makes a number that large affordable.

It is still a bound, and a hostile archive will exceed it. That is handled rather
than assumed away: a resolve that fills the buffer **records a limit**, so a
region that could not be described in full is never quietly searched in part.

## Adding a format

1. Add a `KOF_FMT_*` value in `libkofeng/core/kofmod/kofsig.h`.
2. Write the parser under `kofparsers/binaries/` or `kofparsers/containers/`,
   publishing: a view struct, `sniff`, `parse`, a region bit list with names, an
   anomaly enum with names, and an accessor for the anomaly word.
3. Add one row **at the end** of the table in `kofformat.c` and bump
   `KOF_PARSER_COUNT`. The static assert will tell you if you forgot.

Nothing else in the engine dispatches on format, so there is no fourth step. If
you find yourself adding a `switch` on `ctx->format` outside a parser, that is
the signal something belongs in the row instead.

## Next

[[String matching engine|String-matching-engine]] — what happens to an object once it has an
identity.
