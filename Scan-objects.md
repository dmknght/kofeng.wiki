# Scan objects

The engine does not scan *files*. It scans **objects**, and a file is only the
first one.

An object is a run of bytes the engine can identify and scan. A file is an
object; so is each archive entry inside it, and so is whatever a packer module
produced from one of those. Everything below the tool layer works on objects,
never on paths.

## What a module is allowed to know

`struct kof_obj_ctx` in `libkofeng/kofcore/kofmod/kofsig.h` is the contract. It is
deliberately small — the parse result reduced to what a detection may ask about.

```c
struct kof_obj_ctx {
        uint8_t  format;      /* enum kof_format */
        uint8_t  arch;        /* enum kof_arch   */
        uint8_t  subtype;     /* the format's own vocabulary */
        uint8_t  subfamily;   /* KOF_SFAM_*, scripts only */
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

### subfamily — a fourth axis, for scripts only

`subtype` on a script is the language. `subfamily` is a **set** of languages,
and it exists for the case where the language is unknowable but the set is not:
`<%` with no directive is asp, aspx or jsp, and is not php.

| value | holds |
|---|---|
| `KOF_SFAM_NONE` | everything — no constraint |
| `KOF_SFAM_PHP` | `KOF_SCRIPT_PHP` |
| `KOF_SFAM_SVR` | `KOF_SCRIPT_ASP`, `KOF_SCRIPT_ASPX`, `KOF_SCRIPT_JSP` |
| `KOF_SFAM_CFM` | `KOF_SCRIPT_CFM` |
| `KOF_SFAM_HTML` | everything — an island's language is not constrained by its page |

`kof_script_fam_mask()` in `kofmod/script.h` returns the set as a mask over
`enum kof_script_type`; `NONE` and `HTML` return all-ones. `kof_module_precond`
declines a module whose `subtype_mask` shares no bit with it.

**The family comes from a tag that was accepted.** A tag the parse then
rejects — an inference beaten by a shebang, a tag naming no language, a `<?php`
the shell lexer places inside a string — contributes neither the kind nor the
family. The two are one decision.

Every script is `KOF_ARCH_ANY`, so `kofexaminer` prints the family in the
architecture column:

```
format    Script php PHP    14996 bytes
format    Script any Shell  27042 bytes
```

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

## Not every object is a file

`KOF_FGRP_EVENT` names the formats that are not files at all. They reach the
engine because something **declared** them, never from a sniff — a record is a
header of integers and a text arena, and a sniff would have to accept it on
fields that look plausible.

| format | is | regions |
|---|---|---|
| `KOF_EVT_AMSI` | one reassembled AMSI submission | `AMSI_META`, `AMSI_OBJ` |
| `KOF_EVT_PROC` | a live process | `PROC_META`, `PROC_CMDLINE`, `PROC_FD`, `PROC_ENV`, `PROC_NET` |

They keep the same region contract every format keeps: OR-ing any set of bits
scans no byte twice and leaves none unreachable. That is what lets a rule name
both halves when it really does mean *anywhere in the event*, and what makes
"in the submitted content" a different claim from "in the collector's account
of it".

Two declarations that matter when writing for them:

* an event's `obj_size` is the **record**, not a sample, so
  `KOF_TARGET_SIZE_MIN` is a statement about the transport — see
  [[Target declarations|Target-declarations]];
* `KOF_SCAN_AMSI_OBJ` is raw bytes and usually UTF-16, so a literal wants
  `KOF_DEFINE_STR_WIDE`.

See [[Real-time collection|Real-time-collection]] for where the records come
from.

## The normalised view

An object may produce one child that is itself, transformed: an ordinary scan
object, addressed as `//N:NORMALIZED` and carrying `KOF_ENT_NORMALIZED`. It is
where base64, hex and percent encodings are decoded, and for a script where the
formatting is removed.

Two properties a rule depends on: the decode is **length preserving**, so an
offset in the view is an offset in the object; and the view **declares** its
language and regions rather than being re-read for them, because a decode can
change what the bytes look like without changing what the file is.

See [[Normalisation]].

## How deep it goes

Unpacking is bounded, and the bound is **not a fixed number of layers** — it is
derived from what a layer costs, which is the size of the object about to be
opened. A small stager gets 64 layers; a 16 MB archive gets 4.

What matters when writing a rule is the failure mode: when a budget refuses a
child, the object is marked **not fully examined** *before* its verdict goes out.
So `broken / Limit reached` is a distinct outcome and never folded into `clean` —
a layer nobody opened is never reported as a layer nobody found anything in.

The arithmetic and the reasoning behind it are in [[Architecture]].

## Next

[[Regions]] — the vocabulary for saying *where* inside an object.
