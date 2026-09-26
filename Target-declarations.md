# Target declarations

Declarations tell the host **whether to run this module at all**, without running
it. They expand to nothing at compile time; the build reads them out of the
source into the record beside the blob.

```c
KOF_TARGET_FORMAT(KOF_FMT_ELF);
KOF_TARGET_SUBTYPE(KOF_ELF_REL);
KOF_TARGET_ARCH(KOF_ARCH_X86_64);
KOF_TARGET_SIZE_MIN(4096);
KOF_TARGET_NAME(KOF_MALTYPE_ROOTKIT, "Diamorphine");
KOF_TARGET_RANGE(name, KOF_SCAN_ELF_CODE | KOF_SCAN_ELF_DATA);
```

## Declaring is not the same as checking

This is the central idea and it is easy to miss:

> The same test written inside `kof_scan` is **correct and useless for
> filtering**, because reaching it costs exactly what filtering saves.

A precondition inside the body runs after the module has been entered, after its
pages have been touched, after the call. Declared, it is an integer comparison
against a record the host is already walking.

It follows directly that **a declared precondition must not also be written in
the body**: two copies of one condition are two things that can disagree, and the
declaration is the one the host trusts.

## The default is "unconstrained", on purpose

Declaring nothing constrains nothing. That asymmetry is chosen:

> An unconstrained module runs, so a missing declaration costs **time**. A
> wrongly assumed constraint costs **detections, silently**.

Given that only one of those two failures is visible, the default falls toward
the visible one.

## Filtering on positive knowledge only

Subtype `0` means *not known*, and an unknown value never declines. The mask
removes an object only when its kind **is** known and is not one the module
asked for.

This makes recognition quality a dial on performance rather than on coverage:
better sniffing declines more, worse sniffing declines less, and neither changes
what is found. It is also what every container relies on, since containers
report subtype `0`.

For `KOF_FMT_SCRIPT` a second test runs on the same declaration, against
`ctx->subfamily` — see
[[subfamily|Scan-objects#subfamily--a-fourth-axis-for-scripts-only]]. A module
whose declared subtypes share no bit with `kof_script_fam_mask(subfamily)` is
declined.

Both tests are silent: a module that is not entered leaves no trace of what it
would have matched. `kofexaminer --markers` reports the markers found **and**
each module skipped with its reason, which is how a precondition is checked
against a real object.

## `KOF_TARGET_SIZE_MIN` — and why there is no maximum

A minimum only, deliberately.

* **A file cannot be smaller than the content it carries**, so a lower bound
  holds however a sample is built.
* **An upper bound is escaped by appending bytes nothing reads** — which would
  turn padding into a way to have the module skipped entirely.

A module that wants an upper bound writes it against `ctx->obj_size` in its own
body, where it reads as its own logic rather than as engine-level filtering. The
viewer's generator does exactly that, emitting an early `return`.

## Only cheap, always-available facts belong here

Size, format, architecture, subtype. Anything that needs bytes read or a decision
made stays in `kof_scan`, where the full language of C is available.

`KOF_ARCH_LIST` in `kofsig.h` is the vocabulary. It is a list of what rules are
written against, not of what ELF can name; anything outside it is
`KOF_ARCH_OTHER`, which no declaration can select.

```
any  x86  x64  a32  a64  r32  r64  m32  m64  p32  p64
arc  sh   68k  spc  spc64  mbz  xts  cris  or1k
```

`KOF_ARCH_COUNT` is the list length and the width of `kof_module.arch_mask`
(`uint32_t`). `KOF_ARCH_OTHER` is 255 and deliberately outside the list.

> A precondition language rich enough to express real logic would be a second,
> worse programming language — which is the trap this whole design exists to
> avoid.

That sentence is the reason there is no expression syntax in the declarations,
and it is worth remembering whenever one feels too limited.

## `KOF_TARGET_SUBTYPE`

A mask over the **format's own** subtype values:

```c
KOF_TARGET_FORMAT(KOF_FMT_ELF);
KOF_TARGET_SUBTYPE(KOF_ELF_REL);     /* relocatable objects only */
```

The values come from the format header the module includes. **Naming one format's
values while targeting another is refused at build time** — which is what makes
the deliberate numeric collision between formats safe. See
[[Scan objects|Scan-objects]].

Absent means unconstrained, so every module written before this declaration
existed keeps running against everything it used to.

## `KOF_TARGET_NAME`

```c
KOF_TARGET_NAME(type, family);
```

**Exactly one per file**, and required before the first `KOF_SCAN_INFECT` or
`KOF_SCAN_SUSPECT`. The type comes from `enum kof_maltype`; the family is text.

Avoid `#` in a family: it is the separator the composed name uses between family
and variant.

## `KOF_TARGET_RANGE`

```c
KOF_TARGET_RANGE(scan_range_code, KOF_SCAN_ELF_CODE);
```

A **named union of region bits**, which any number of searches can then name. It
is its own declaration rather than a parameter on each search because that is
what it is in the model — see [[Regions]].

The name matters more than it looks: someone grepping the sources for a region
finds the rules that use it through this name, so the generator derives it from
the regions rather than numbering them.

## String declarations

```c
KOF_DEFINE_STR(s0, "text", KOF_CASE_EXACT, KOF_WORD_FULLWORD);
KOF_DEFINE_HEXSTR(s1, "4889??E8[4-8]C3");
```

### Case

```c
KOF_CASE_EXACT = 0    bytes compared as written
KOF_CASE_ICASE = 1    ASCII A-Z and a-z treated as equal
```

Both states are **named, including the default**, because a call site that spells
out `KOF_CASE_EXACT` is readable on its own, while one relying on a zero has to
be checked against the header.

### Word boundaries

```c
KOF_WORD_SUBSTRING = 0    match anywhere
KOF_WORD_FULLWORD  = 1    neither neighbour is a word byte
```

A word byte is `[A-Za-z0-9_]`. `KOF_WORD_FULLWORD` means `"/bin/sh"` does not
match inside `"/bin/shX"`.

There is an honest caveat attached to this in the header, and it is worth
repeating:

> "Word" is a text notion and an object under scan is not text. The reason this
> works at all in a binary is that **C strings are NUL-separated and NUL is not a
> word byte**. Where that does not hold — a length-prefixed string, a packed
> table — `KOF_WORD_FULLWORD` will behave in ways that are correct by this
> definition and surprising in context.

**The edge of the searched region counts as a boundary.** Without that rule the
obvious implementation reads the byte before the match, which at offset zero
reads outside the object.

### Neither applies to hex patterns

`KOF_DEFINE_HEXSTR` takes no case or word option, and the reasons are structural
rather than an oversight: folding case on a byte that may be a wildcard means
nothing, and a word boundary is a notion of text.

## Writing declarations that hold for a family

The declarations are where a rule stops being about one sample:

* Declare the format and architecture the **family** targets, not the one your
  sample happens to be.
* Declare a size minimum only if the family genuinely cannot be smaller.
* Declare the subtype only if the family is genuinely one kind — a rule scoped to
  `KOF_ELF_REL` will not see the same code linked into an executable.

Then measure the result with `--stats`: if `ran` is close to `considered`, the
declarations are too loose.

## Next

[[Matchers and ranges|Matchers-and-ranges]].
