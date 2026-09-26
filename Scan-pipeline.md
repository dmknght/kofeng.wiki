# Scan pipeline

What happens to one object between arriving as bytes and producing a verdict,
and which of that work is avoided.

## The order

```
identify          which parser claims these bytes
  ↓
lib_facts         subtract the static library, once, if anything will need it
  ↓
module loop       detectors, unpackers and heuristics, each gated by precondition
  ↓
analyze           open the object: UNWRAP · UNPACK · DECRYPT · CARVE · NORMZ
  ↓
children          each produced object re-enters at identify
```

`analyze_steps[]` in `libkofeng/scanners/scan.c` is the table:

| step | run by |
|---|---|
| `UNWRAP` … `CARVE` | `step_open` — every unpack module eligible for this object |
| `NORMZ` | `step_normz` — the normalised view |

The steps stop at the first one that produces a child, on the reading that the
child replaces its parent as the subject. `KOF_UNP_CARVE` is the exception and
exists for it: an ELF with a file glued past its last segment is still a whole
program, so a carve does not suppress `NORMZ` and does not discard the parent's
heuristic findings.

## Nothing is built before something needs it

Three structures cost a pass over the object, and each is built on the first ask
rather than in a prologue:

| structure | built by | used for |
|---|---|---|
| the batched marker sweep | `need_multi` → `multi_prepass` | all string searches |
| the plague hash set | `need_plague` | `kof_plague_score` |
| the overlord descriptor | `ovl_of` | `kof_ovl_*`, and the string set |

`need_multi` and `need_plague` are called only when a module that **declares**
markers or blocks has survived its precondition. What a module declares is the
test, because that is what the loader knows without running anything.

Measured on 5248 ELF samples: 167 objects reached the end of the module loop
with no marker-carrying detector surviving the prefilter — 25 MB that would have
been swept for nobody.

## One sweep per region, not one per marker

`multi_prepass` walks the detector, unpacker and heuristic arrays together —
all three run against this object and share this memo — and counts, **per
region**, how many eligible modules want it swept. A region wanted by nobody is
never read.

The sweep is what makes cost independent of database size: a region is read once
for every marker of it, rather than once per marker. `--stats` prints
`multi_bytes` against `bytes_searched`, and the ratio is the whole claim the
engine makes about its own scaling.

## Answers are memoised by the question

A memo cell is keyed by `(marker uid, region mask)` — **the question, not the
asker**. Two modules declaring the same marker over the same region get one
answer between them.

Keying by module was tried and is wrong: the answer becomes private to whoever
asked first, and no signature author can be asked to know which markers other
authors chose.

Consequence for a rule author: repeating a `(string, range)` pair costs one
pass plus N−1 comparisons. Write the readable form.

## Preconditions, in order

`kof_module_precond` is an integer comparison against a record the host is
already walking — no bytes read, no module entered:

| axis | declines when |
|---|---|
| format | the module's `target_mask` lacks this format |
| size | `obj_size` below `KOF_TARGET_SIZE_MIN` |
| arch | known and not in `arch_mask` |
| subtype | known (non-zero) and not in `subtype_mask` |
| subfamily | script, and `subtype_mask` shares no bit with the family's set |
| region | the module's `scan_mask` names no region this object has |

`--stats` counts each: `by_target`, `by_size`, `by_arch`, `by_subtype`,
`by_region`.

Every one of these is silent when it fires. `kofexaminer --markers` reports the
markers found **and** each module skipped with its reason, which is the way to
check a declaration against a real object.

## Where the bytes come from

An object source is one of three kinds behind one type
(`libkofeng/scanners/objsrc.h`): a mapping of the file, a window into a parent's
mapping, or a buffer something produced. A window costs no copy and no byte
budget; only produced bytes are charged.

The budget is not a layer count. It is derived from what a layer costs — the
size of the object about to be opened — so a small stager gets 64 layers and a
16 MB archive gets 4. When a budget refuses a child the object is marked **not
fully examined before its verdict goes out**, so `broken / Limit reached` is
never folded into `clean`.

## Where a child comes from

Three files divide one question:

| file | answers |
|---|---|
| `scanners/objctx.c` | what a module sees of **one** object |
| `scanners/objsrc.c` | where an object's **bytes** come from |
| `scanners/objtree.h` | how one object comes to have **children** |

The tree is named for its subject rather than for the option that switches it
on, because which children exist is a fact about the scan whether or not
anything is reporting them.

## Per-object state, and what resets it

`struct kof_scanner` holds the per-thread counters; the engine beside it is
immutable and shared. Two reset scopes matter to a rule author:

* **Per object** — the marker memo, the plague generation stamp, the overlord
  descriptor, `cur_present`.
* **Per module** — everything naming what *this* rule found: `plague_asked`,
  `plague_blk[]`, `plague_hit`, `plague_best`, `str_hit`. Two rules on one
  object are two verdicts, each naming what it measured.

The plague counters use a generation stamp rather than a clear: an object bumps
a counter and every stale count reads as zero. At ten thousand blocks a memset
per object is 40 KB of stores on the path where nothing matches.

## Next

[[Normalisation]] — the last step, and what it rewrites.
