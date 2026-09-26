# Unpackers

An unpacker is a module that **produces child objects**. It exports
`kof_unpack` instead of `kof_scan`, and the host gives it two vtable slots a
detector does not have.

```c
kof_child_window(off, len)   a range of this object, no copy
kof_emit(bytes, n)           bytes that did not exist before
kof_child()                  close this child, start the next
```

Those are the module-facing spellings; underneath they are `window`, `emit` and
`child` in `struct kof_content`.

They are `NULL` for a detector — the same way `resolve_scan` is `NULL` when
nothing identified the object. A detector that calls one gets nothing, rather
than a special case somewhere in the host:

> The rule that only an unpacker produces is a property of **the pointers**,
> rather than a check that could be forgotten.

## kof_child_window: the free child

```c
kof_child_window(off, len);
```

A child that is already a contiguous range of this object — an overlay, a stored
archive entry — costs **no copy and no memory**, because it is the parent's
mapping seen through a different offset.

It **spends no byte budget**, since nothing was produced. Depth and the child
count are what bound it.

Reach for it whenever the bytes already exist where they need to be. Most
container unpackers are mostly `kof_child_window` calls — `bases/unp/tar.c` is
one line of it per entry.

### When a window is worth producing

A window adds no bytes — it is a region of the parent under a second name, and
the parent's own regions already reach it. It earns an object only when a
**different reader** will take it: a parser that will identify it, or an
unpacker that will decode it.

Size and entropy do not answer that. They exclude alignment slack and filler and
say nothing about whether the run is a file.

`bases/decomp/overlay.c` states the rule for a PE overlay:

| overlay begins with | action |
|---|---|
| a zlib header | `kof_unpack_deflate` in place — the child is the content |
| a container or executable magic | `kof_child_window` — a parser takes it |
| anything else | nothing; the bytes stay in `KOF_SCAN_PE_OVERLAY` |

The magic list in the module is a **floor, not an identifier**. The engine still
decides what the child is. A format missing from the list is an overlay left in
its parent — reachable by a rule on the region, so the failure mode is a missed
child object and never a wrong one. That asymmetry is what allows a short list.

A compressed stream is decoded rather than framed: a window over raw zlib
identifies as `unrecognised` and needs a second module to read it, which puts
the compressed bytes and the decoded bytes in the tree as two objects where one
carries all the information.

## kof_emit: bytes that did not exist before

```c
kof_emit(bytes, n);       /* returns 0 once the budget is gone */
kof_child();              /* close this object, start the next */
```

**A module must stop when `kof_emit` returns zero.**

The budget is the host's and is checked **at the write**, not after a buffer has
been filled — by then the memory has already been spent, which is the whole
failure being prevented.

Whether output ends up in memory or in an unnamed temporary file is decided by
the host, and a module cannot tell. See [[Architecture]] for why that temporary
file is not the usual vulnerability.

## inflate and unpack: decoding without pulling bytes through the module

```c
uint64_t (*unpack)(const struct kof_obj_ctx *, uint32_t method,
                   uint64_t off, uint64_t len, uint64_t out_hint,
                   uint32_t form);
```

The module names **a stream inside this object and a codec**; the host decodes
straight into the sink. Output never crosses back into the module.

Two consequences:

* A bomb is refused by the same code that refuses an ordinary `emit`, and the
  decoder stops the moment it is.
* A decoder *inside* a module would pull its input one byte at a time through
  `rd8` — an indirect call per byte of a compressed stream — and every module
  that met a DEFLATE stream would carry its own copy of the decoder.

**The dividing line:** standard and shared belongs in the host; a transform
peculiar to one family — an XOR key, a bespoke run encoding, a packer's own
scheme — is the module's own business and is written with `emit`. That is why
both exist.

### out_hint is a hint in the strict sense

It **sizes a buffer and bounds nothing**. The bounds are the host's budgets,
which never read it.

It exists because not every decoder can stream:

* **DEFLATE** bounds a back-reference at 32 KB, so inflate runs in fixed memory
  and ignores `out_hint` entirely.
* **NRV2** bounds it at nothing — a match may reach any byte already produced —
  so its output has to be addressable in full while it decodes, and *something*
  has to decide how large before the first byte comes out.

A container that states the size is the only party that knows. A container that
**lies** gets a buffer of the size it asked for, clamped to the ceiling, and a
decode that stops when it fills.

## Rebuilding: an image is not a file

Two unpackers do something more than extract.

A packer hands back an **image** — sections at their virtual addresses, no file
header. An image is not a file:

* it identifies as nothing,
* it gets no regions,
* **no rule scoped to code or data can run on it.**

`extractor/unpack/pe_rebuild.c` and `elf_rebuild.c` put the file back together, so the
recovered payload is parsed, partitioned into regions, and scanned like any other
object.

## Wrapping a formatless blob

A module that recovers **raw machine code** — a decoder's output, a payload lifted
out of a loader's variable — hands back bytes that are not a file at all. The
scan then reports `SKIPPED - no module targets this format`, and nothing looks at
it.

```c
#include <kofmod/wrap.h>

kof_wrap_elf(...);   /* a minimal container around bytes of unknown origin */
```

**This is not a claim that such a file ever existed on disk.** It is what makes
the payload reachable by rules that, like every rule, declare a format and scope
themselves to a region.

### Where the payload is placed, and why

`kof_wrap_elf` puts the payload in a **writable, non-executable segment**, so it
lands in region `DATA`. The first of the measured reasons is the one that
matters:

> In the **parent**, the payload sits in `.data` — region DATA. One DATA-scoped
> rule then reaches **both**: the un-encoded payload sitting in the loader's
> variable, and the decoded payload here.

### Prefer a specific template where one applies

`bases/unp/msf_elf32.h` and `msf_pe.h` are the other kind of reconstruction: they
put back a **specific template that a known builder produced**.

Where one of those applies it is the better answer, because it is a
reconstruction of *something that existed*, rather than a container invented to
hold something.

### A lesson attached to this code

`kof_wrap_elf` used to live in `kofviewer.c`.

> A **tool** built the header so its own pane could show the payload as an
> object — which meant the **scanner never saw that object at all**. The engine
> located the payload, reported its offset as a debug fact, and stopped. The
> bytes were never scanned by anything.

In the engine, an unpacker emits it and **every front end gets the same object
for free**. This is the concrete cost of putting engine work in a tool, and it is
worth remembering when something seems easier to do in the UI.

## A declared table, validated by arithmetic

`bases/decomp/rcpfile.c` is the minimum case of `KOF_UNP_CONTAINER`: the header
is the table.

```
C<4 octal> <decimal length> <name>\n     the record
<length bytes>                           the member
\0                                       optional, the sink's acknowledgement
```

The shape — `C`, four octal digits, a space — is reachable by accident in text.
The arithmetic is not: `header_len + length` must equal the object size, or be
one short of it. That test runs before anything is produced, and it is what
makes the module safe without a magic number.

The protocol also defines `D` (directory), `T` (timestamps) and sequences of
records. None is read: a sequence has no single length that must come out right,
so the check above does not apply to it, and a format read half-way is worse
than one left alone.

## Splitting search from production

`bases/unp/scpayload_00.c` and `bases/heur/scloader_00.c` are the model to copy
when a rule and an unpacker are about the same thing:

```
bases/unp/scfind.h          finds it        (shared)
bases/heur/scloader_00.c    scores it       (heuristic)
bases/unp/scpayload_00.c    produces it     (unpacker)
```

> Two searches would be two chances to disagree about where the payload is.

The shared header holds the search; the two modules hold what each of them owns.

## Writing one

```c
#include <kofmod/kofsig.h>

KOF_TARGET_FORMAT(KOF_FMT_ELF);
/* an unpacker declares no KOF_TARGET_NAME - it names nothing */

void kof_unpack(const struct kof_obj_ctx *ctx)
{
        /* recognise the packer */
        if (!looks_like_mine(ctx))
                return;

        /* produce */
        while (more_blocks) {
                if (!kof_emit(buf, n))
                        return;              /* budget gone - stop */
        }
        kof_child();                         /* close this child   */
}
```

Preconditions work exactly as they do for a detector — see
[[Target declarations|Target-declarations]] — minus the region test, which an
unpacker does not get.

## Next

[[Building a database|Building-a-database]].
