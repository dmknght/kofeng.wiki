# Marking a sample

A **marker** is a run of bytes you have decided identifies the sample. Markers
become `KOF_DEFINE_STR` declarations in the generated module.

## Making one

Select bytes in the hex pane and add them. The draft panel gets a row; `m` opens
the marker list.

Each marker carries more than its bytes, and each extra fact exists because its
absence caused a specific wrong signature.

### Every occurrence, not just one

A marker records **all** the places those bytes appear, kept sorted and capped.

> The pane used to light only the occurrence inside the searched region, so a
> marker that appears eight times looked like a marker that appears once — and
> the seven places worth reading were the seven the highlight did not point at.

A two-byte marker occurs everywhere, and a list of every offset in a 16 MB object
is neither drawable nor worth drawing, so the list is a prefix and
`hits_clipped` makes the row **say so** rather than imply the count is the whole
of it.

Clicking the row returns to the occurrence you last stepped to, not to the first.

### Length is a range, not a number

`len` is the **shortest** a match can be. A pattern containing a jump has no
single length:

> `GET /[4-7].tsunami` covers 17 bytes of `arm5` and 20 of `powerpc`.

Lighting `len` bytes at every occurrence cut the tail off the longer ones, by
exactly as much as their jump exceeded its minimum — the row said "17-20" and the
pane lit 17 either way. Each occurrence now carries its own length.

### The region a marker is *really* in

Two separate facts, and confusing them is the single most common way to write a
signature that cannot fire:

| | |
|---|---|
| The range the matcher **declares** | what the rule will search |
| The region the bytes are **actually in** | where they live |

> A marker declared in DATA and actually sitting in CODE read as "DATA, found" on
> both counts. The signature looked right and could never match.

The panel now shows both, and flags the mismatch. If a marker row says the bytes
are outside the declared range, the rule is broken — fix it here, not after a
scan comes back empty.

## Literal options

Two properties, both from `KOF_DEFINE_STR`:

* **fullword** — the match must be bounded by non-word characters.
* **icase** — case-insensitive comparison.

Neither exists for a **hex pattern**, and that is not an omission:

* folding case on a byte that may be a wildcard means nothing;
* a word boundary is a notion of *text*, which a hex pattern is not.

Remember the cost from [[Matching engine|Matching-engine]]: an `icase` pattern
must be looked up in the presence set as every case combination its first four
letters allow — up to 16 lookups. Prefer case-sensitive where the sample allows.

## Choosing bytes that will still work

Some practical guidance that follows from how the engine searches:

**Four bytes is the floor.** A pattern shorter than four cannot be keyed in the
presence set, so *every eligible object gets scanned for it*. `ksigbuilder` warns
about this. Short patterns are not forbidden — sometimes three bytes really is
the evidence — but they are a cost you should be choosing on purpose.

**Prefer bytes that cannot move.** An address, a size, or an offset moves with
every build. A string constant, an opcode sequence, or a distinctive header field
does not.

**Prefer the narrowest region that holds them.** A string in `DATA` is a much
narrower claim than the same string anywhere in the file — and it is also faster,
because `CODE` and `DATA` together are 95.7% of a typical ELF by bytes, so
searching the wrong one is most of the work for none of the answer.

**Consider the symbol regions.** If what identifies the sample is that it
*exports* something, say that with `SYM_EXP` rather than matching the name as
data. See [[Symbols and region search|Symbols-and-region-search]].

## Ranges: markers from two regions cannot share a condition

This is the one hard constraint in the model, and it is worth understanding
before it surprises you.

`kof_find_str_all` and its siblings take **one range for every string in the
call**. So:

* *"Two of these three, in the code section"* — a sentence the engine can say.
* *"Two of these three, wherever they are"* — **not** a sentence the engine can
  say.

Therefore a group's region is **not chosen — it is learnt**. It is fixed by the
first marker put into the group, and a marker from anywhere else has to go in a
different group. The tool says this at the moment you add the marker, rather than
letting you discover it at build time.

### Merging regions is a decision with a cost

A `struct range` is a **named union of region bits** — exactly `KOF_TARGET_RANGE`
in the module language. It is its own entity rather than a property of a
condition, because that is what it is in the language: any number of searches can
name the same range.

If you genuinely need markers from two regions in one condition, you merge the
regions into one range. But note what that costs:

> A marker in a merged range may then match in **either** half.

You have widened every search that uses that range, not just the one you were
thinking about. So merging is something you do on purpose — the tool will not
arrange it quietly behind you.

## Markers carried between samples

A marker taken from one sample and opened against another may not be present at
all. Its position reads `KOF_BROKEN` rather than 0, so "not in this file" is
distinguishable from "at offset zero".

That is the supported way to check a candidate signature against a second sample
before generating it.

## Next

[[Generating a signature|Generating-a-signature]].
