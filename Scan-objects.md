# Scan objects

The engine does not scan *files*. It scans **objects**, and a file is only the
first one.

An object is a run of bytes the engine can identify and scan. A file is an
object; so is each archive entry inside it, and so is whatever a packer module
produced from one of those. Everything below the tool layer works on objects,
never on paths.

## What a module is allowed to know

`struct kof_obj_ctx` in `libkofeng/core/kofmod/kofsig.h` is the contract. It is
deliberately small — the parse result reduced to what a detection may ask about.

```c
struct kof_obj_ctx {
        uint8_t  format;      /* enum kof_format */
        uint8_t  arch;        /* enum kof_arch   */
        uint8_t  subtype;     /* the format's own vocabulary */
        uint8_t  reserved;
        uint64_t obj_size;
        uint64_t entry_off;
        uint32_t (*resolve_scan)(...);
        uint32_t (*resolve_entry)(...);
        ...
};
```

### format, arch, subtype — three prefilter axes

`format` and `arch` are **normalised** across the engine: `KOF_ARCH_X86_64`
means the same thing whether it came from an ELF header or a PE one.

`subtype` deliberately is **not**. It is whatever the format's own header field
says — for ELF, `e_type` verbatim; for PE, composed from the DLL characteristic
and the subsystem. Those are no more comparable than `EM_AARCH64` is to
`IMAGE_FILE_MACHINE_ARM64`, so no normalisation would be honest.

The consequence is that subtype numbers **collide between formats**:
`KOF_ELF_REL` and `KOF_PE_DLL` are both `1`. That is safe rather than sloppy,
and it is safe for two specific reasons:

1. `target_mask` is tested first, so the subtype test is only ever reached for an
   object of a format the module already declared.
2. The build **refuses** a module that names one format's subtypes while
   targeting another, so the collision cannot be reached by accident.

Why is subtype an axis at all, instead of just more format values? The test that
settled it: DOCOLE and DOCZIP are different *formats* because a document's parts
live in different **places** in each — a module written for one cannot run
against the other. A shared library and an executable are read identically: same
parser, same view, same regions. So they are one format and two kinds.

### entry_off

Where execution begins, in object coordinates. Two sentinels rather than an
overloaded zero: `KOF_NA` when the format has no such notion, `KOF_BROKEN` when
it has one and the value could not be resolved. A module that needs an entry
point can tell "there isn't one" from "there is one and it is wrong" — and the
second is itself evidence.

## Regions and entries are different questions

Two function pointers, deliberately shaped the same and answering different
questions:

| | `resolve_scan` | `resolve_entry` |
|---|---|---|
| Question | **What a byte *is*** | **What a byte *belongs to*** |
| Input | a region mask | an entry index |
| Output | ranges, sorted, coalesced, clipped | ranges, in chain order |

The distinction is not academic. A compound file's *macro region* is every VBA
stream at once; *decompressing* is something done to one stream. Joining the
region gives a concatenation with no boundaries in it, which is why both exist.

And note that entry ranges are **not sorted**. A stream is a chain, its sectors
arrive in the order the chain gives, and that is the order the bytes go back
together in. Sorting them would corrupt the stream. Region ranges are sorted and
coalesced; entry ranges must not be.

`resolve_scan` is set by whichever parser identified the object and is reached
through the pointer, so the host never dispatches on format. When nothing
identified the object it is `NULL`, only `KOF_SCAN_ALL` is answerable, and the
host answers that itself.

See [[Regions]] for the vocabulary itself.

## Addressing an object

```
/samples/firmware.bin//0//2
└──────┬───────────┘ └─┬─┘
   filesystem path   object path
```

The separator is `//`, two slashes, defined once as `KOF_OBJ_SEP` in
`libkofeng/kofeng.h`. Two rather than one so that a filesystem path — which
contains single slashes — can be concatenated with an object path without
ambiguity.

Two helpers are the supported way to take one apart, and exist so that no tool
writes the parsing a third time:

```c
size_t   kof_obj_toplevel_len(const char *name);  /* the file's name */
uint32_t kof_obj_depth(const char *name);         /* 0 for the file itself */
```

Children are **numbered, not named**. A produced object has no filename: the
engine never extracts to a path, so an entry name from an archive is carried
only as a printable label for reporting, and is never opened, joined, or
compared.

## How deep unpacking goes, and why it is not a number

A fixed depth limit is wrong in both directions at once.

* Twenty layers of a Meterpreter stager is twenty passes over roughly a
  kilobyte. Measured: a twenty-deep chain of this engine's own XOR unwrapper is
  21 objects and finishes instantly.
* Twenty layers of a five-megabyte archive is a hundred megabytes of
  decompression — which is exactly the shape a decompression bomb takes.

Pick a number that allows the first and it permits the second; pick one that
refuses the second and it truncates the first.

So the allowance is derived from what a layer **costs**, which is the size of
the object about to be opened:

```
allowed = CHAIN_BYTES / size, clamped to [CHAIN_MIN, CHAIN_MAX]
```

| Object size | Layers allowed | |
|---|---|---|
| 200 B | 64 | a stager encoded over and over |
| 64 KB | 64 | still nothing |
| 1 MB | 64 | |
| 5 MB | 12 | an archive: roughly the ten to twenty a reader expects |
| 16 MB | 4 | |
| 64 MB+ | 4 | the floor |

The floor matters as much as the ceiling. An object too large to descend far
into still gets four levels, because refusing outright would hide a payload
behind one big container.

This bounds **layers, not bytes**. The produced-byte budget already bounds bytes,
tree-wide; a second byte limit here would be the same rule written twice. The
constants are `CHAIN_BYTES`, `CHAIN_MIN`, `CHAIN_MAX` in
`libkofeng/kofscanners/scan.c`.

### A layer left unopened is said so

When a budget refuses a child, the object is marked **not fully examined**
*before* its verdict goes out. Refusing a child in silence would report an object
as examined when a layer of it was never looked at — the one failure the budgets
are written to avoid. This is why `broken / Limit reached` is a distinct outcome
and not folded into `clean`.

## Why the walk is iterative

The scan of an object tree uses its own explicit stack, not recursion, for two
reasons:

1. **The depth is chosen by whoever built the file.** On the C stack, the failure
   mode of a hostile input is a crash inside a library.
2. **There is one parsed view per format per scanner.** A child parsed while its
   parent's view was still live would overwrite it. The iterative walk keeps
   exactly one view of each format in use at a time.

A child holds a reference to whatever its bytes live in, so a parent's mapping
survives exactly as long as something still points into it — and no longer.

## Next

[[Regions]] — the vocabulary for saying *where* inside an object.
