# Plague signatures

A pattern rule answers *are these exact bytes present*. A plague rule answers
*how much of this block is present*, as a percentage, and the percentage is the
finding.

It finds **variants of a codebase**: the same family rebuilt, reconfigured or
cross-compiled. Measured on IoT botnet families, one block taken from one sample
reached every other sample of its family across seven and eight architectures.

It is **not** a discovery tool. A block comes from a sample somebody already
analysed, and every number it produces is relative to a block a human picked.

## The shape

```c
#include <kofmod/kofplague.h>

KOF_TARGET_FORMAT(KOF_FMT_ELF);
KOF_TARGET_NAME(KOF_MALTYPE_BOTNET, "Mirai");

KOF_PLAGUE_BLOCK(blk_2845bfaf, KOF_SCAN_ELF_CODE, KOF_PLAGUE_RAW,
        0x00060aa7u, 0x002ebecau, /* … */);

void kof_scan(const struct kof_obj_ctx *ctx)
{
        if (kof_plague_score(blk_2845bfaf) >= 70u)
                KOF_SCAN_INFECT(KOF_MALVAR_AUTO);
}
```

A block is **a region, a normalizer, and a set of hashes**. It has no name in
the database — the fold of its hashes is its identity, and that fold is what the
source writes after `blk_`.

## Content-defined sampling

Every 8-byte window is hashed, and a window is kept when its hash lands in one
slice of the value space — one in `2 ^ KOF_PLAGUE_SEL_BITS` = 32.

| constant | value | why |
|---|---|---|
| `KOF_PLAGUE_NG` | 8 | wide enough that a window is not a coincidence, narrow enough that an edit disturbs only the 8 windows covering it |
| `KOF_PLAGUE_SEL_BITS` | 5 | a 150 KB region yields ~4700 hashes to look up |
| `KOF_PLAGUE_MIN_HASH` | 16 | below this the percentage moves in steps too coarse to mean anything |
| `KOF_PLAGUE_MAX_HASH` | 128 | measured: a rule cut to 128 reached what the full block reached in 11 of 12 comparisons |

Nothing depends on an offset. A block that moved, or that had entries inserted
before it, produces the same hashes — and the target file is chunked by the same
rule, so the two sides agree without knowing each other's layout.

Matching is **set containment, not sequence**: a credential table shuffled or a
config rewritten in another order changes nothing.

The cut to `MAX_HASH` is by value — the smallest hashes — so both sides keep the
same subset.

## Normalizers

| value | hashes | makes vanish |
|---|---|---|
| `KOF_PLAGUE_RAW` | the bytes | — |
| `KOF_PLAGUE_XOR` | `b[i] ^ b[i+1]` | a constant XOR key |
| `KOF_PLAGUE_SUB` | `b[i+1] - b[i]` | a constant additive key |

The difference forms cost one operation per byte and **lose information** — the
absolute value of each byte — which is why `RAW` is the default. Measured:
`XOR` tripled what one block reached on a family that re-keys per campaign, left
recall unchanged on two others, and multiplied collisions with unrelated
families sevenfold. It is a property of the family, so it is declared per rule.

## The score, and the two thresholds

Measured over one rule against 1300 objects:

| | score |
|---|---|
| clean files | under 10% |
| unrelated malware | under 10% |
| the rule's own family | 70–79% |
| 53 samples of *other* families | 10–99% — forks sharing part of the block |

That middle band is real, and it is the whole reason the score is reported
rather than reduced to yes or no. Shipped rules use `>= 70`.

## What it costs

* one linear pass per (region, normalizer) a rule asked for — about two
  operations a byte,
* one bitmap test per window; most windows are not selected, and of those that
  are, most are in no rule,
* a binary search only for the few that survive.

**Linear in the bytes and independent of the number of rules.** That is why the
index is inverted rather than the rules being walked: ten thousand rules walked
per object would be a million set intersections.

`kof_plague_set` is built once and shared by every thread; `kof_plague_ctx` is
the counters, one per scanner — the same split `kof_engine` and `kof_scanner`
already have.

## Blocks are chosen, not computed

Automatic block discovery was tried three times and failed the same way each
time: it selects whatever is locally rare, which on a mixed corpus is the C
runtime, the packer's scrambled alphabet, or a bundled licence text. None belong
to a family and all look distinctive. A researcher looking at the bytes rejects
them instantly.

So the block is an input. `kofviewer` carves a candidate span, hashes it, and
tells you whether the database already has a block with that fold.

## In a condition

`kof_plague_score` is an ordinary term. See
[[Conditions#a-similarity-term-evaluates-like-any-other|Conditions]] for
evaluation order, and
[[Reading results#similarity-names|Reading-results]] for how the verdict is
named — in particular, a score that ran in a condition that failed does not name
a verdict reached by a string.

## Next

[[Overlord signatures|Overlord-signatures]] — the same question asked of two
whole objects.
