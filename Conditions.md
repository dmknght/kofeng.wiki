# Conditions

Markers say *which bytes*. Conditions say *what combination of them means
something* — and what that something is.

## The three building blocks

### A matcher is one search call

```c
kof_find_str      (range, s)                one string
kof_find_str_all  (range, a, b, c)          every one present
kof_find_str_any  (range, a, b, c)          at least one
kof_find_str_multi(range, a, b, c) >= 2     a count
```

**A matcher carries no verdict.** It says whether those bytes are there and takes
no position on what that means — which is precisely what lets the same matcher
serve two different conclusions.

### A group is a matcher plus its markers

The group is created **first**: you decide "any of these" before deciding which
these. Its region is then fixed by the first marker you add, because a call takes
one range for every string in it.

### A condition is a group plus a conclusion

```c
if (kof_find_str_any(scan_range_data, s0, s1))
        KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
```

Three report forms, and the level is **the macro, not a parameter** — so a reader
sees what was decided without looking up a second argument:

```c
KOF_SCAN_INFECT("Variant-42bb");      /* this module's own variant text  */
KOF_SCAN_INFECT(KOF_MALVAR_GENERIC);  /* the family's one generic bucket */
KOF_SCAN_INFECT(KOF_MALVAR_AUTO);     /* derived from the guarding call  */
KOF_SCAN_SUSPECT(...);                /* the same three, lower level     */
```

`KOF_MALVAR_AUTO` derives the variant from **the region and patterns of the call
that guarded it**, not from anything the report macro knows. That is what makes
it stable: the same evidence produces the same variant string every time.

## Pattern 1 — a ladder of confidence

The most useful shape, and the one most rules should be. Real module,
`bases/signatures/miner_00.c`:

```c
void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (kof_find_str_any(scan_range_code_data, s0, s1, s2))
                KOF_SCAN_SUSPECT(KOF_MALVAR_GENERIC);
        else if (kof_find_str_any(scan_range_code_data, s3, s4, s5, s6))
                KOF_SCAN_INFECT(KOF_MALVAR_GENERIC);
        else if (kof_find_str_any(scan_range_code_data, s7))
                KOF_SCAN_INFECT("XMRStak");
        else if (kof_find_str_any(scan_range_code_data, s8, s9))
                KOF_SCAN_INFECT("Xmrig");
}
```

Read what each rung is claiming:

| Evidence | Verdict | Why |
|---|---|---|
| `"Started Mining"`, `"Miner will restart"` | **SUSPECT**, generic | Log text. A monitoring tool could carry it |
| `stratum+tcp://`, `daemon+http://` | **INFECT**, generic | Pool protocol schemes. Something here mines |
| `xmr-stak` | **INFECT**, `"XMRStak"` | Names the product |
| `xmrig.com`, `xmrigMiner` | **INFECT**, `"Xmrig"` | Names the product |

Two lessons in that table.

**Weak evidence gets a weaker level, not a lower threshold.** The temptation is
to require more log strings and call it INFECT. Reporting SUSPECT is the honest
answer and it still reaches the user.

**Specific evidence gets a specific variant.** Generic where the rule cannot tell
which miner it is, named where it can. A variant that claims more than the
evidence supports is worse than no variant.

## Pattern 2 — independent evidence, several places

`bases/signatures/prometei_00.c`. Three matchers, three **different ranges**, any
one of which is conclusive on its own:

```c
void kof_scan(const struct kof_obj_ctx *ctx)
{
        /* matcher 1: Json config of enc key in Unclaimed */
        if (kof_find_str_all(scan_range_unclaimed, s1, s2, s3))
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
        {
                /* matcher 2: Download URL and Persistence path */
                if (kof_find_str_any(scan_range_data, s0, s4))
                        KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
                /* matcher 3: Mining strings */
                if (kof_find_str_any(scan_range_code, s5, s6))
                        KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
        }
}
```

Notice what makes this shape necessary rather than stylistic: **the three pieces
of evidence live in three different regions**, so they cannot be one call. `if`
rather than `else if` because each stands alone.

Matcher 1 is `find_all` over three JSON keys **in UNCLAIMED**, which is the
sharpest claim in the file: UNCLAIMED is 1.2% of a typical ELF and normally all
zeros, so a JSON config sitting there is already anomalous before its contents
are read.

Note the comments naming each matcher. A condition without one is a condition the
next reader has to reverse-engineer.

## Pattern 3 — a gate with children

A condition can have children. Then it **concludes nothing itself** and its
children are what happens once it holds:

```c
if (kof_find_str_all(range_a, marker_of_the_family))     /* gate */
{
        if (kof_find_str_any(range_b, v1, v2))
                KOF_SCAN_INFECT("VariantA");
        else if (kof_find_str_any(range_b, v3))
                KOF_SCAN_INFECT("VariantB");
        else
                KOF_SCAN_INFECT(KOF_MALVAR_GENERIC);
}
```

This is *"if it is this family, then work out which variant"*, and it is only
sayable because **a matcher carries no verdict of its own**. It is also the
efficient shape: the variant tests never run on objects that are not the family.

### What "no verdict" buys you, concretely

Because the group decides nothing, the **same** group can gate two different
conclusions — the gate says *what was found*, the children say *what it means*:

```c
/* The gate. Says the family's marker is present in DATA. Reports nothing. */
if (kof_find_str_any(scan_range_data, s0, s1)) {
        /* Same evidence, two readings, decided by a second matcher. */
        if (kof_find_str(scan_range_code, s2))
                KOF_SCAN_INFECT("Loader");             /* it carries the stub */
        else
                KOF_SCAN_SUSPECT(KOF_MALVAR_GENERIC);  /* the strings alone   */
}
```

Written flat, that is two calls over DATA instead of one, and the two rungs can
drift apart as the marker list grows. Written as a gate, DATA is asked once and
the second question is only asked when it is worth asking.

The engine does not need the nesting to make the DATA search cheap — a repeated
`(marker, range)` pair is memoised, and in a modern scan it is answered before
the module even runs ([[String matching engine|String-matching-engine]]). The
nesting is for the **reader**: it puts the family test and the variant tests in
the relationship they actually have.

### Braces are not a gate

`bases/signatures/prometei_00.c` has a block that looks like one and is not:

```c
if (kof_find_str_all(scan_range_unclaimed, s1, s2, s3))
        KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
{
        if (kof_find_str_any(scan_range_data, s0, s4))
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
        if (kof_find_str_any(scan_range_code, s5, s6))
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
}
```

The braces there are **grouping for the eye**, not a condition: nothing guards
them, and the two inner tests run whatever the first one found. That is correct
for this rule — the three pieces of evidence are independent, each conclusive on
its own — but a reader skimming it can take the block for a gate.

If you mean a gate, the guard goes on the `if`, not on the brace. If you mean
"these belong together", say so in a comment, which is what that file does.

## Pattern 4 — counting

```c
if (kof_find_str_multi(range, s0, s1, s2, s3, s4) >= 3)
        KOF_SCAN_INFECT(KOF_MALVAR_GENERIC);
```

Use a threshold when **no single marker is conclusive but the combination is** —
five common API names where any two are ordinary and four together are not.

The generated form hoists the count so it is computed once:

```c
uint8_t m1 = kof_find_str_multi(range, s0, s1, s2, s3, s4);

if (m1 >= 3) ...
else if (m1 >= 2) ...
```

A ladder of thresholds therefore costs one pass, not one per rung. The count
cannot exceed 16, because a search call takes at most sixteen names.

## Negating a matcher

A condition names matchers; each of them can be asked for its **absence**
instead of its presence. The panel writes it `!1`, and the generated source
wraps the call:

```c
if (kof_find_str_any(scan_range_data, s0) && !(kof_find_str_all(scan_range_code, s2, s3)))
        KOF_SCAN_INFECT("Loader");
```

Use it for **what the family does not have**: a packed sample whose loader
strings are present and whose payload strings are not yet, or a variant told
apart from its sibling by a string only the sibling carries.

Two things to know about it.

**The brackets are not decoration.** A threshold matcher is a comparison, so
without them `!` binds to the count rather than to the answer:

```c
!(m1 >= 3)      /* what is meant: fewer than three of them */
!m1 >= 3        /* what "!" alone gives: (!m1) >= 3 - always false */
```

The generator always writes the brackets. Hand-written code has to.

**A negated marker is still searched.** Absence is an answer, not a skipped
search — the sweep records "not here" for every marker it did not find
([[String matching engine|String-matching-engine]]), so `!1` costs what `1`
costs. What it does change is what the rule means on an object the engine could
not fully read: a range that was truncated, an object that failed to unpack. A
condition built out of presences says nothing when it finds nothing; one built
out of absences fires. Negation reads best as a **narrowing term beside a
positive one**, and worst as the only thing a condition tests.

## What cannot be said, and what to do instead

| You want | The engine | Do this |
|---|---|---|
| "two of these three, anywhere" | ✗ one call, one range | Merge the regions into one range, accepting the widening — or use two groups |
| "this string within 100 bytes of that one" | ✗ no positional relation between markers | One `KOF_DEFINE_HEXSTR` with a gap: `AA BB [0-100] CC DD` |
| "this string, but not that one" | ✗ not inside one call | Two matchers, the second negated — see above. A call answers a question, so `!` applies to the answer |
| "an object smaller than N" | ✗ no upper bound declaration | `if (ctx->obj_size > N) return;` in the body |
| "this field equals that field plus 8" | ✗ not a search at all | Read them with `kof_u32()` and compare — that is what the body is for |

The last row is the general answer. **The declarations are a filter, not a
programming language:**

> A precondition language rich enough to express real logic would be a second,
> worse programming language — which is the trap this whole design exists to
> avoid.

Below the declarations you have C. Use it.

## Ordering, and why it is yours to get right

The engine does not reorder your conditions. Two consequences:

**Cheap first.** A `kof_u16()` read costs one bounds-checked call; a search over
CODE reads most of the object. If a header field can rule the object out, test it
before searching.

```c
void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (kof_u16(0x18) != 0x1234)      /* cheap: one read */
                return;
        if (kof_find_str_all(range, s0, s1))   /* expensive: a pass */
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
}
```

**Specific before generic**, in a ladder. Once a rung fires, the ladder stops, so
a generic rung placed first hides every specific one below it.

There is one thing you do **not** have to hand-optimise: repeating the same
`(string, range)` pair. The matcher memoises it, so N calls become one pass plus
N−1 comparisons. Write the readable form.

## A similarity term evaluates like any other

```c
if (kof_find_str_multi(scan_range_code, s0, s1, s2) >= 2 ||
    kof_plague_score(blk_51f88b7c) >= 70u)
        KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
```

`kof_plague_score` returns containment in per cent; the threshold is the
author's. The shipped rules use `70`. Below roughly fifty the measure is not
discriminating, because objects built by the same toolchain share block hashes.

`||` skips its right side only when the left is **true**, so the score above is
computed on every object the strings do not carry. That is a cost, not a
correctness problem — but it does mean a block was scored on objects the rule
did not match, which is why naming has the rules in
[[Reading results|Reading-results#similarity-names]].

Put the cheaper term first for the usual reason: `kof_plague_score` builds the
object's hash set on the first ask.

## Do not write a precondition twice

```c
KOF_TARGET_SIZE_MIN(4096);

void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (ctx->obj_size < 4096)     /* refused at build time */
                return;
        ...
}
```

The build rejects this:

```
FAIL: obj_size has a lower-bound test in the body and also a
      KOF_TARGET_SIZE_MIN declaration; the declaration is
      authoritative, so remove the check from kof_scan
```

> Two copies are two things that can disagree, and **the one the host cannot see
> is the one that wins silently.**

An *upper* bound in the body is fine and expected — there is no declaration for
it, deliberately, because an upper bound declared to the host is escaped by
appending bytes nothing reads.

## Stopping at the first finding

A report stops the module. Across modules, the scanner stops at the first family
by default; `--all-matches` keeps going. So a ladder's rungs are alternatives,
not an accumulating list — which is what makes "specific before generic" the
right order rather than a preference.

## Next

[[A quick look at kofviewer|A-quick-look-at-kofviewer]] — the tool that builds all of this for you.

For the declaration syntax in full, see
[[Matchers and ranges|Matchers-and-ranges]].
