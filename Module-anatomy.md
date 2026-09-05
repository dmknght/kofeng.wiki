# Module anatomy

A module is a single C file compiled to a **raw, headerless,
position-independent blob**. This page is what that means in practice.

## The three kinds

A module exports **exactly one** of three entry points:

```c
void kof_scan  (const struct kof_obj_ctx *ctx);   /* a detector      */
void kof_unpack(const struct kof_obj_ctx *ctx);   /* produces children */
void kof_heur  (const struct kof_obj_ctx *ctx);   /* scores, never names */
```

Which one you write determines everything else: which vtable slots are non-NULL,
which pack the module lands in, and where in the pipeline it runs.

## The smallest complete detector

```c
#include <kofmod/kofsig.h>

KOF_TARGET_FORMAT(KOF_FMT_ELF);
KOF_TARGET_NAME(KOF_MALTYPE_HACKTOOL, "pnscan");

KOF_TARGET_RANGE(scan_range_code, KOF_SCAN_ELF_CODE);

KOF_DEFINE_STR(s0, "This program implements a multithreaded TCP port scanner",
               KOF_CASE_EXACT, KOF_WORD_FULLWORD);

void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (kof_find_str(scan_range_code, s0))
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
}
```

There is no init, no registration, no teardown. The declarations are consumed by
the build, not executed at runtime.

## What a module may not have

The build **inspects the linked image** and refuses it if it has any of:

| Refused | Why |
|---|---|
| Relocations | Loading a database would have to resolve them |
| Undefined symbols | There is no linker at load time |
| `.data` or `.bss` | One mapped copy must serve every thread |
| Unexpected sections | The blob is raw; anything else is not addressable |

These are refusals, not warnings. A module that fails one does not become a
signature.

### The practical consequences

**No global variables. No static locals. No string literals used as arrays.**

A string literal you pass to a function is data, and data is `.rodata`, which is
placed with the code — fine. But an *initialised writable* array is `.data`, and
a *zero-initialised* one is `.bss`, and both are refused.

This is why `kof_find_str_all(...)` is a macro fold into `a && b && c` rather
than a loop over an array: **a compound literal holding the ids would be exactly
how `.data` appears.**

It is also why the memo lives in the matcher rather than in the module. A module
has nowhere to cache anything.

## The linker script

`ksigbuilder/module.ld` places everything in one output section at address zero,
with the entry point first so its offset is zero and the loader needs no symbol
table.

Two details there are worth knowing because they are counter-intuitive:

**There is no `ENTRY`.** `ENTRY(kof_scan)` made `ld` demand that symbol, so every
unpacker failed to link with *"undefined symbol kof_scan"* — for a value that
decides nothing, since the output is a raw binary with no ELF header to carry an
entry address and the loader enters at offset zero regardless.

**`KEEP` names the roots instead.** Dropping `ENTRY` alone left `--gc-sections`
with no root, and it collected the entire module. `KEEP` on all three entry
sections keeps whichever one exists and collects the rest.

Which symbol actually landed at offset zero is verified by the build with `nm` —
and that check does not depend on anything in the linker script.

`.data` and `.bss` are `/DISCARD/`ed there too, as a second line of defence: the
build script already rejects a module that has them, and discarding ensures a
mistake cannot silently end up inside the blob and be executed as if it were
code.

## How a module reaches the object

Through a vtable — `struct kof_content`, reached from `ctx`. **Never through a
pointer to the bytes.**

```c
uint8_t  (*rd8) (const struct kof_obj_ctx *, uint64_t off);
uint16_t (*rd16)(const struct kof_obj_ctx *, uint64_t off);
uint32_t (*rd32)(const struct kof_obj_ctx *, uint64_t off);
uint64_t (*rd64)(const struct kof_obj_ctx *, uint64_t off);
int      (*memeq)(const struct kof_obj_ctx *, uint64_t off,
                  const void *pat, uint32_t len);
```

Three reasons, in order of importance:

1. **A module cannot read out of bounds through a call that checks**, so the
   untrusted surface collapses to these few functions.
2. **The addressing model survives a change of source.** When input arrives as a
   stream rather than a mapping, the host implements these differently and no
   module changes.
3. **Hot loops stay on the host side**, optimised once.

An out-of-range read yields **zero rather than faulting**.

### Searching

```c
int (*find_str)(const struct kof_obj_ctx *, uint32_t str_id, uint32_t range_id);
int (*find_str_at)(const struct kof_obj_ctx *, uint32_t str_id, uint64_t off);
int (*find_str_in)(const struct kof_obj_ctx *, uint32_t str_id,
                   uint64_t off, uint64_t len);
```

Both arguments to `find_str` are **indices the build assigned**, so the pattern
bytes are neither in the call nor in the blob — the host holds them in the record
beside it.

It is a **call rather than a precomputed bit**, deliberately: the host is then
free to answer from a table it filled in one batched pass, or to search on the
spot and remember. The module cannot tell the difference, so batching stays a
host-side decision.

`find_str_at` and `find_str_in` are priced differently and it is worth knowing
which you are using: `find_str_at` is one comparison the length of the pattern;
`find_str_in` searches an ad-hoc window. **Neither resolves a region and neither
is memoised**, because the offset is a runtime value and there is nothing
constant to key on.

Both bounds-check against the object. A module may hand over any offset — one
read out of the file, one computed from it — and a comparison that walks off the
mapping is the failure this layer exists to prevent.

## Reporting

```c
KOF_SCAN_INFECT("Variant-42bb");        /* this module's own variant text  */
KOF_SCAN_INFECT(KOF_MALVAR_GENERIC);    /* the family's one generic bucket */
KOF_SCAN_INFECT(KOF_MALVAR_AUTO);       /* derived from the guarding pattern */
KOF_SCAN_SUSPECT(...);                  /* same three forms, lower level   */
```

`KOF_TARGET_NAME` supplies the maltype and family **once per file**, and is
required before the first report call — so a report says only the variant.

`KOF_MALVAR_AUTO` derives the variant from the region and patterns of the
*guarding* call, not from anything the report macro itself knows. That is what
makes it stable: the same evidence produces the same variant string.

## The ABI version

```c
#define KOFSIG_ABI_VERSION 2
```

The vtable is **append-only**. An old module in a new host is safe by
construction — every slot it knows is still where it was. The other direction is
a wild call out of a file, which is why the pack carries the number and the
loader refuses a module built against a newer vtable. See
[[Database format|Database-format]].

## Debugging a module

`kof_debug` records a named fact from inside a module. The mechanism is worth
understanding because of one sharp edge:

The macro sends `__LINE__`; the names are extracted by `ksigbuilder --extract`
from the single named `.c` file — **and includes are not followed.**

A `kof_debug` call inside a shared header therefore has no name, and the host
drops it in silence. That has produced wrong conclusions twice in this project's
history: a probe placed in a shared header reported nothing, which was read as
*"this code path never runs"* when it was in fact the dominant path.

`ksigbuilder` now warns:

```
foo.h:42 calls kof_debug from an included header; the fact has no name
and the host will drop it in silence
```

If you are instrumenting, put the probe in the `.c`.

## Next

[[Target declarations|Target-declarations]].
