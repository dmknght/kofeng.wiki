# Database format

A database is one or more `.ksig` **packs**. The format is defined in
`libkofeng/databases/kofpack.h`; the loader is `kofdb.c`.

## What a pack is

```
struct kof_pack_hdr        88 bytes + a 14-entry section table
─────────────────────────────────────────────────────────────
KOF_SEC_PRE_TARGET   uint32 × n_mods    ┐
KOF_SEC_PRE_SCAN     uint32 × n_mods    │ the hot side: preconditions,
KOF_SEC_PRE_ARCH     uint32 × n_mods    │ read for every object
KOF_SEC_PRE_SIZE     uint64 × n_mods    │
KOF_SEC_PRE_SUBTYPE  uint32 × n_mods    ┘
KOF_SEC_MODS         struct kof_pack_mod × n_mods   the cold side
KOF_SEC_STR_DESC     descriptors
KOF_SEC_STR_POOL     bytes
KOF_SEC_NAME_DESC    descriptors
KOF_SEC_NAME_POOL    NUL-terminated names
KOF_SEC_RANGE        uint32 × n_rng
KOF_SEC_CODE         the module blobs, concatenated
KOF_SEC_IDX_BITMAP   inverted index bitmap
KOF_SEC_IDX_SLOT     inverted index slots
```

### Hot and cold are separated deliberately

The precondition arrays are parallel arrays of scalars, one entry per module, not
fields inside the module record. That is a cache-layout decision: the scan loop
reads *every* module's target mask for *every* object, and touches the module
record only for the few that survive.

### Slices, not inline arrays

`struct kof_pack_mod` holds offsets into pools rather than inline storage. The
loose-file loader learned the alternative the expensive way:

> 64 inline name slots of 196 bytes cost **12.5 KB per module** whether or not
> the module had two names — which at scale was the dominant memory term.

## The header

```c
struct kof_pack_hdr {
        uint32_t magic;
        uint16_t major;      /* refused unless equal */
        uint16_t minor;      /* refused if higher    */
        uint32_t build;      /* never compared       */
        uint32_t crc32;
        uint32_t machine;
        uint64_t file_len;
        ...
};
```

### Three version fields, three different rules

This is the part worth reading carefully, because the three fields exist to
answer three different questions and each comparison is chosen for a reason.

| Field | Rule | Why |
|---|---|---|
| `major` | Refuse unless **equal** | It describes the **layout** — where sections are, how records are shaped. A reader that gets it wrong reads the wrong bytes. There is no partial compatibility to negotiate. |
| `minor` | Refuse if **higher** | Changes are **additive**. A newer engine can read an older database; an older engine cannot read a database that needs something it does not have. |
| `build` | **Never compared** | It is **provenance**, not compatibility. `YYYYMMDDHH`, so it sorts and reads as a date without being a string. |

The asymmetry on `minor` is the point: it is what lets an engine keep working
with a database compiled before it, which is the ordinary case in the field.

The values live in exactly one place — `KOF_PACK_MAJOR`, `KOF_PACK_MINOR`,
`KOF_PACK_BUILD` in `kofpack.h` — and every reader takes them from there.
`KOF_PACK_BUILD` is stamped by the Makefile at compile time.

### machine — and why there is no "unknown"

```c
enum kof_pack_machine {
        KOF_PACK_MACH_NONE = 0, X86_64, ARM64, RISCV64,
        X86, ARM, RISCV32, MIPS64, MIPS
};
```

**A pack holds native code.** Loading one built for another machine is not a
compatibility inconvenience, it is a wild jump into foreign instructions. So the
loader refuses a mismatch outright.

The build refuses to guess:

```c
#error "unknown build machine: a pack holds native code and cannot guess"
```

`KOF_PACK_MACH_NONE` exists as a value the loader rejects, not as a state the
build can produce. A host whose machine cannot be identified does not build at
all — because the alternative is a database that claims nothing and is loaded
anyway.

### crc32 covers everything after itself

```c
#define KOF_PACK_CRC_FROM ((uint64_t)(sizeof(uint32_t) * 4))
```

The checksum starts after the first four 32-bit words — magic, version, build.
That boundary is not arbitrary:

> What precedes the checksum is exactly what a reader must understand **before**
> it can decide whether the checksum is worth computing: which file this is,
> which layout, and when it was made.

This is **integrity, not authenticity**. A CRC detects corruption; it does not
establish that a database came from anyone in particular. A `.ksig` is native
code — treat one the way you would treat a shared library from the same source.

### file_len

What the file says its own length is, checked against `fstat`. A truncated pack
is caught here, **before any offset inside it is used**.

## Pack-level preconditions

```c
uint32_t any_target;   /* OR of every module's target_mask */
uint32_t any_scan;     /* OR of every module's scan_mask   */
uint32_t any_arch;     /* OR of every module's arch_mask   */
uint64_t min_size_min; /* smallest size_min in the pack    */
```

This is what makes packs worth grouping at all. The prefilter measurement on a
real corpus put `target` as the single most selective condition — so with one
pack per format, that test **moves up a level** and costs one compare for
thousands of modules instead of one per module.

> A pack ruled out here is a pack whose pages are never touched.

Note the constraint on these fields: they are **unions and a minimum, never
authored**. A value that claims more than its modules do would silently stop
running them — and no test notices a detection that did not happen. They are
computed by the packer, and that is the only way they may be produced.

`kind` sits above the preconditions rather than beside them, because a pack of
the wrong kind is not *filtered out* — it is never looked at by that part of the
pipeline in the first place.

## abi_version — a different question from `major`

```c
uint32_t abi_version;
```

`major` says **how this file is laid out**. `abi_version` says **which
`struct kof_content` the code inside expects**.

The failure modes differ accordingly:

* Wrong `major` → the reader reads the wrong bytes.
* Wrong `abi_version` → the host calls a function pointer that **is not there**.

The vtable is **append-only**, so an old module in a new host is safe by
construction: every slot it knows is still where it was. The other direction is
not. A module built against a newer header calls a slot past the end of the
host's table — a wild call out of a file, which is the one failure this whole
design exists to make impossible, since the blob is untrusted code that runs
native.

`kofsig.h` had always *promised* the host refuses this. It did not: the constant
was defined and read by nothing, and the pack had nowhere to carry it. Zero in
this field means a pack written before the field existed.

### Two numbers, not one

```c
#define KOFSIG_ABI_VERSION 3    /* what this header is */
#define KOFSIG_ABI_MIN     3    /* the oldest it will load */
```

A floor **and** a ceiling, because the two failure directions are not the same:

* **Add a vtable slot** → raise `VERSION` only. An old module in a new host is
  safe by construction, so the engine still reads databases built before it.
* **Remove a slot, or move, resize or retype any field of any `kof_*_info`** →
  raise **both**. There is no safe reading of the old layout.

`ABI 3` is the second kind. The string measure was removed, taking a vtable slot
with it: `ovl_strings` sat between `plague_score` and `ovl_blocks`, so every slot
after it moved up one and `ovl_shape` was appended at the end. A module built
against ABI 2 would call `ovl_blocks` where it meant `ovl_strings`. The view
structs moved too — `kof_ovl_desc` lost its string pool, `kof_ovl_region` lost
the slice that indexed it, `kof_ovl_vec` lost two dimensions, and
`kof_ovl_shape` gained `lib_cut`.

Why that measure went is in [[Overlord signatures|Overlord-signatures]]: it
hashed printable runs by their bytes, so any re-encoding of the strings answered
zero, and on a large statically linked binary most of what it collected was not
strings at all but printable byte sequences inside machine code that unrelated
programs share.

The pack format is versioned separately — `KOF_PACK_MAJOR` 2, `KOF_PACK_MINOR`
0, which is the `format 2.0` a scanner prints on startup.

## The inverted index

```c
uint32_t idx_bits;      /* bitmap is (1 << idx_bits) bits */
uint32_t n_idx_slots;   /* open-addressed, power of two   */
```

These are **fields, not constants**, and the reason is worth noting: the right
value depends on how many distinct grams the pack's patterns actually have, and
that is a property of a signature set, not of the format. The packer chooses them
by measurement and writes down what it chose.

## memo_slots

Total memo slots the pack needs, summed over its modules. The engine turns this
into each pack's base when several are loaded.

The file stores **only what is true about itself** — not its position among other
packs — so it stays immutable and shareable between processes.

## Loading

```
mmap the file
  → check magic, major, minor, machine, file_len
  → verify crc32 over [CRC_FROM, file_len)
  → check abi_version
  → memcpy the code section into the arena
  → one mprotect
```

There is no relocation step, no symbol resolution, and no object format to parse.
That is the payoff for the constraints described in [[Overview]].

## Testing it

`tests/unit/pack_load.c` builds a good pack and then mutates the header field by
field, asserting each refusal fires: bad magic, wrong major, newer minor, wrong
machine, `NONE` machine, bad CRC, wrong `file_len`, out-of-range section offsets,
and more.

Two notes from writing that test, both instructive:

* The **older-minor** case is vacuous while `KOF_PACK_MINOR` is 0 — there is no
  smaller value. The test detects this and prints `older minor NOT EXERCISED`
  rather than passing silently. A test that cannot fail is not a passing test.
* The `machine == NONE` refusal is **unreachable from a real build**, because the
  `#error` above prevents a NONE host. It is kept as a defence against a
  hand-written or corrupted pack, and the comment says so — a guard whose
  justification is wrong is worse than no guard.

## Next

[[Scan objects|Scan-objects]] — the start of the signature
authoring path.
