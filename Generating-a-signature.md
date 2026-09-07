# Generating a signature

A walkthrough first, then the reference. If you have never used the viewer,
follow the walkthrough with any binary in front of you — it does not have to be
malware.

---

# A worked example

The target: a port scanner shipped as a hacktool. The finished module is
`bases/signatures/pnscan_00.c`, so you can compare your result against it.

## 1. Open it with a database

```sh
kofviewer --db build/release/databases --bases kofdraft samples/pnscan
```

`--db` matters: without it there is one object and no markers, because unpacking
is what modules do. `--bases` is where your drafted `.c` will be written.

## 2. Pick the object, not the file

The **Tree** pane on the left is the object tree. If the sample is packed, the
thing you want to write a rule about is usually a child, not the top node —
`//0`, or `//0//0`.

Move with the arrows; `Tab` cycles Tree → Hex → Markers.

**Write the rule against the object you can see the evidence in.** If the strings
you need only exist after unpacking, the rule belongs on the child, and its
`KOF_TARGET_FORMAT` is the child's format.

This sample is two layers of packer deep, which matters for step 7 more than it
looks like it should.

## 3. Read the Dashboard before choosing anything

`F10` → **Analysis** → **Dashboard**.

```
Regions     HEADERS=3344  CODE=377  DATA=1744  NOLOAD=4346  UNCLAIMED=9357
Anomalies   (none)
Packer      no module opened this object
Heuristic   -
Signatures  -
```

This tells you three things before you have marked anything:

* **Which regions exist.** A rule scoped to a region this object does not have
  can never fire.
* **How big each one is.** That is where your rule's cost goes.
* **Whether anything already matches**, so you do not write a second rule for
  something already covered.

## 4. Find candidate bytes

`Ctrl+F` opens find; `Ctrl+N` steps to the next match. Search for something a
build of this family would carry — a usage line, a protocol banner, a distinctive
error message.

For this sample, two strings stand out:

```
This program implements a multithreaded TCP port scanner
<host-range> <port-range>
```

Good candidates because **nothing about them moves between builds**. Compare with
what to avoid: an address, a size, a timestamp, a path from the build machine.

## 5. Decide whether you need the disassembly

You do **not** need it for a string. Text is text.

You *do* need it when the evidence is code — an unusual instruction sequence, a
hand-rolled decode loop, a syscall stub. Then:

`F10` → **Analysis** → **Show disassembly** (the label flips to **Hide
disassembly** once it is up). Selecting a run in the Hex pane and viewing the
disassembly pins the panel to that run.

Here is why it matters. This is a real fragment:

```asm
1059:  48 8d 3d a8 0f 00 00    lea    0xfa8(%rip),%rdi
1060:  e8 cb ff ff ff          call   1030 <puts@plt>
1065:  48 8d 3d dc 0f 00 00    lea    0xfdc(%rip),%rdi
106c:  e8 bf ff ff ff          call   1030 <puts@plt>
```

If you marked those 14 bytes literally, your rule would be about **one build**:
`a8 0f 00 00` and `cb ff ff ff` are a displacement and a relative call target,
and both move if anything in the file shifts. The disassembly is what shows you
*which bytes are the instruction and which are the address*, so you can wildcard
the second group:

```
48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ??
```

That is the whole reason to open it. Marking code without disassembling it
produces rules that work on exactly the sample you built them from.

## 6. Mark the bytes

Select the run in the Hex pane and add it. The **draft panel** below the rule
gets a row; `m` opens the marker list.

Check the row. It reports two separate things:

| | |
|---|---|
| the range the matcher **declares** | where the rule will look |
| the region the bytes are **actually in** | where they are |

**If those disagree, the rule cannot fire**, however right it looks. This is the
single most common mistake.

And the answer is **not** something you can reason out from what the string is —
it depends on which layer you are looking at. Both of these are real
measurements:

```
an ordinary cc -O2 build
  regions   HEADERS=3344  CODE=377  DATA=1744  NOLOAD=4346  UNCLAIMED=9357
  -> .rodata is in a PT_LOAD with permissions R--, so a help string is in DATA

a packed layer
  segments  1 PT_LOAD, perm R-X, covering the whole file
  sections  0 of 0 declared
  regions   HEADERS=232  CODE=893370  DATA=0  NOLOAD=0  UNCLAIMED=870
  -> there is no DATA. The same string is in CODE
```

A packer emits its payload and stub into one executable segment, so everything
collapses into CODE. That is why the rule for this sample declares
`KOF_SCAN_ELF_CODE` for what is plainly text: **the object it targets is a packed
layer, and in that object the text really is in the code region.**

Read the marker row, and read the `regions` line of the object you selected in
step 2. Do not reason from the original file.

Also worth reading on the row:

* **every occurrence**, not just one — a marker appearing eight times is not the
  same evidence as one appearing once;
* **the length as a range**, when the pattern has a jump — `17-20` means the
  match is at least 17 bytes.

## 7. Set the range

`KOF_TARGET_RANGE` is a named union of region bits. Pick the narrowest that holds
your markers:

```c
KOF_TARGET_RANGE(scan_range_code, KOF_SCAN_ELF_CODE);
```

Narrowest **for this object**. On the packed layer that is CODE, because it is
the only region with bytes in it.

**All markers in one group must share one range** — a search call takes one range
for every string in it. So the group's region is not chosen, it is *learnt* from
the first marker you put in. A marker from elsewhere goes in a different group,
or you merge the regions into one range and accept that every search using it is
now wider.

## 8. Group them into a condition

Decide what combination counts before deciding which markers:

| | |
|---|---|
| `find_all` | every marker present |
| `find_any` | at least one |
| `find_multi` | at least N of them |

For two independent usage strings from the same program, `find_any` is right: a
build that reworded one still carries the other.

```c
kof_find_str_any(scan_range_code, s0, s1)
```

The chooser shows which call each group will become, so the preview and the
generated source cannot disagree.

Once a matcher is in a condition, clicking its id on the `Matchers:` row asks
what to do with it: negate it (the row then reads `!1`), put a different matcher
in its place, or take it out. Negation is `!` on the generated call — see
[[Negating a matcher|Conditions#negating-a-matcher]].

## 9. Name it

| Field | Here |
|---|---|
| maltype | `Hacktool` |
| family | `pnscan` |
| variant | `KOF_MALVAR_AUTO` — derived, not typed |
| target | not yours to write; the engine fills in `ELF-x64` |

## 10. Declare preconditions

Filled from what the engine says this object is, but **edit them to be true of
the family, not of this sample**:

```c
KOF_TARGET_FORMAT(KOF_FMT_ELF);
```

A size minimum from one binary is a rule about one binary. An architecture
constraint is right only if the family really is one architecture.

## 11. Generate

**File** → **Save** writes the `.c` into the `--bases` tree. You get:

```c
/*
 * Generated by KOFViewer.
 *
 * Test sample: 793599165003c5f0cb774236db8c99554286b73d3b804b79f1f7b9864481f9fa
 * Researcher:  dmknght
 * Created 2026-08-31, updated 2026-08-31
 * Engine:      db format 1.0, module ABI 2
 */

#include <kofmod/kofsig.h>

KOF_TARGET_FORMAT(KOF_FMT_ELF);
KOF_TARGET_NAME(KOF_MALTYPE_HACKTOOL, "pnscan");

KOF_TARGET_RANGE(scan_range_code, KOF_SCAN_ELF_CODE);

KOF_DEFINE_STR(s0, "This program implements a multithreaded TCP port scanner",
               KOF_CASE_EXACT, KOF_WORD_FULLWORD);
KOF_DEFINE_STR(s1, "<host-range> <port-range>",
               KOF_CASE_EXACT, KOF_WORD_FULLWORD);

void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (kof_find_str_any(scan_range_code, s0, s1))
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
}
```

That is a complete signature. Note how little of it is machinery.

## 12. Build and test it

**Analysis** → **Rebuild database**, or from a shell:

```sh
make databases BASEDIR=kofdraft
build/release/bin/kofscanner --db build/test/databases-kofdraft \
    --scan-files samples/pnscan
```

Then the three checks, in order:

1. **Does it fire on the sample?**
2. **Does it fire on a second sample of the family?** Open that one in the viewer
   with your markers — a marker not present reads as `KOF_BROKEN`, so you see
   exactly which part of the rule was sample-specific.
3. **Does it stay silent on clean software?**

```sh
build/release/bin/kofscanner --db build/test/databases-kofdraft \
    --scan-files /usr/bin --stats
```

The third check is the one people skip. Every threshold in this engine has a
number attached because someone ran it — the emulation gate against 2,252 clean
ELF files, the loader gate against 846 clean binaries. A signature deserves the
same.

`--stats` also tells you whether your preconditions are doing their job: if `ran`
is close to `considered`, they are too loose.

---

# Reference

## What the generated text contains

* **The sample hash and researcher line** are provenance. A signature nobody can
  trace back to a sample is a signature nobody can re-examine.
* **`db format`** is the version this build *writes* — the honest thing to record
  in a source file, which is not a pack. It comes from `KOF_PACK_MAJOR` /
  `KOF_PACK_MINOR` and `KOFSIG_ABI_VERSION`; nothing is a typed-in literal.
* **The range name is derived from its regions**, so someone grepping for a
  region finds the rules that use it.
* **`kof_scan` is spelled out** rather than written through a macro, so the file
  reads as ordinary C.
* **A size limit becomes an early `return`**, not a declaration — `kofsig.h`
  refuses an upper bound at `KOF_TARGET_SIZE_MIN` and explains why.
* **Markers become `KOF_DEFINE_STR`**, or `KOF_DEFINE_HEXSTR` when the pattern
  has wildcards or jumps.
* **A threshold group becomes a counted sum**, which is why every term normalises
  to exactly 0 or 1.

## What the viewer will not generate

It produces one shape of module — preconditions, ranges, strings, a combination,
a verdict — and is deliberately limited to what it can generate *correctly*.

It does not generate:

* **heuristic rules**, which score rather than name;
* **unpackers**, which produce child objects;
* anything needing logic between the searches — arithmetic on a header field,
  walking a structure, decoding before matching.

Those are written by hand, and the file you just generated is exactly the shape
they start from.

## Related walkthroughs

* [[Shellcode signatures|Shellcode-signatures]] — writing a rule for the payload
  a loader carries, rather than for the loader.
* [[Objects the emulator recovered|Emulator-recovered-objects]] — when no
  unpacker can open the sample and the interpreter gets the bytes out.

## Next

[[A packed sample|Packed-sample]] — where most real samples start.
