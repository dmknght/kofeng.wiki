# Reading results

## The finding name

```
ELF-x64/Rootkit:Diamorphine#lps1k
└─┬──┘ └──┬──┘ └────┬─────┘└─┬──┘
  │       │         │        └── variant
  │       │         └─────────── family
  │       └───────────────────── malware type
  └───────────────────────────── target: format and architecture
```

Four parts, and a fifth that only heuristics have. The engine composes the name
and also hands back each part already separated, in `struct kof_finding`
(`libkofeng/kofeng.h`) — so no consumer has to re-split the string. That is not
tidiness: the separator between variant and family has changed once already, and
every tool that split the string itself broke silently, one at a time.

**The target is not authored.** A module cannot claim `PE-x64` in a name; the
engine writes what the object actually was when the module ran on it. A module
that lies about its target would otherwise be undetectable in a report.

### Heuristic names

```
ELF-x64/Heur:Meterp#g7q2x?Shellcode
             └─┬──┘       └───┬───┘
               │              └── shape: what was actually recognised
               └───────────────── family: what the rule GUESSES it is
```

The maltype word is always `Heur` — that word belongs to the engine and no
module can put it there. The `?` is the important punctuation: everything before
it is a guess, and the **shape** after it is the only thing actually
demonstrated. A rule that recognised a shellcode layout and suspects Meterpreter
says so honestly in one string.

When a rule offers no prediction, the shape is all there is and it occupies the
family slot:

```
ELF-x64/Heur:Truncated#s759
```

Only **one** heuristic line is reported per object, for the same reason the
detector loop stops at the first family: further rules can only lengthen a list
that already says what the object looks like.

### Similarity names

A verdict reached through a similarity measure rather than a marker carries the
measure and its result:

```
ELF-m32/Botnet:Mirai#2845bfaf!Plague?100
                    └───┬───┘ └────┬───┘
                        │          └── measure, and containment in per cent
                        └───────────── fold of the block set the rule asked about
```

The variant is the fold of **every** block the module scored, sorted — so the
evaluation order of a C expression cannot change it, and a single-block rule
folds to that block's own name, which is what follows `blk_` in the source.

Three conditions must hold before the measure names the verdict:

* the module scored at least one block (`kof_plague_score` was called),
* the blocks matched at least one hash between them,
* **no declared string of the module matched.**

The third exists because a score is not a reason. `kof_plague_score` may run in
a condition that failed and the module infect on a later matcher; the engine
cannot see the module's threshold, so it uses the fact it does have — a string
matched, therefore the string is what recognised the object.

The percentage is `KOF_SIM_PLAGUE` containment: matched hashes over declared
hashes, for the best single block. `kof_finding` carries it as `sim_pct`,
`sim_kind` and `sim_of` rather than only in the string.

## The three levels

| Level | Meaning |
|---|---|
| **infected** | A module identified the object and named it |
| **suspected** | A module matched but declined to claim identity |
| **heuristic** | No module named anything; the engine's own scoring found the shape wrong |

Defined in `libkofeng/kofeng.h` as `KOF_LEVEL_*`, with `kof_level_rank()` giving
the order used when one file yields several verdicts.

Heuristics are suppressed when something already named the object: a file that
is identified as Mirai does not also need to be told its entropy is high.

## What is not a verdict

Two counters in the summary are frequently misread, so they are worth separating
clearly.

### skipped

```
skipped   54 file(s)  (no module targets the format)
```

**This is not a judgement about the file.** It means the database contains no
module whose preconditions admit that object — a Perl script, when the database
holds ELF and PE modules. It is a statement about your *database*, not about the
sample. A scan of a source tree will skip most of it and that is correct
behaviour.

The reason it is counted separately, rather than folded into `clean`, is that
those are different claims: `clean` means modules ran and found nothing;
`skipped` means nothing ran.

### broken

```
broken    442 file(s) the engine could not finish
            Limit reached                46
            Unsupported by this build    27
            Damaged object               47
            Encrypted content           322
```

The engine started and could not finish. Four reasons, from `kof_broken_name()`
in `libkofeng/kofeng.c`:

| Reason | What happened |
|---|---|
| **Limit reached** | A budget stopped it — see `--max-produced`, `--max-resident`, `--max-object` |
| **Unsupported by this build** | The format or codec was recognised but this build cannot open it |
| **Damaged object** | The structure did not hold together well enough to continue |
| **Encrypted content** | The content is there but locked |

A broken object is **not clean**. Whatever it holds was not examined. In a
triage workflow, a large `Encrypted content` count is normal (password-protected
archives); a large `Limit reached` count means your budgets are too tight for
the corpus, or something in it is a bomb.

## The summary, line by line

```
scanned   59 object(s) in 59 file(s), 2.20 MB
```

**Objects, then files.** The gap between the two numbers is what the unpackers
did. Equal counts mean nothing in the input was packed or contained; on an
archive corpus the object count runs far ahead. If you expect a gap and do not
see one, the unpackers are not firing — check the database line at the top.

The byte figure is the total size of the **objects scanned** (`object_bytes`),
which includes everything the unpackers produced — so on a packed corpus it
exceeds the size of the files on disk. It is not a count of bytes read from the
filesystem, and the throughput figure at the bottom is derived from it.

```
infected  2 file(s)
suspected 0 file(s)
heuristic 1 file(s)
  Truncated 1 file(s)
```

Counted per **file**, not per object: a file whose fourth nested object is
infected is one infected file. Heuristics break down by shape underneath, since
"249 heuristic" is not actionable but "246 Truncated, 3 Shellcode" is.

```
time      0.00 s (618 MB/s)
```

Throughput over bytes read.

## Locating the object inside the file

A finding on a nested object carries the path:

```
ELF-x64/Heur:Truncated#s759   /samples/packed_binary//0//0
```

`//0//0` is the second-level child of the first child. The separator is two
slashes — see [[Scan objects|Scan-objects]] for why, and for
`kof_obj_depth()` / `kof_obj_toplevel_len()`, which are the supported way to
take such a path apart.

To look at that object rather than read about it, open the file in
[[A quick look at kofviewer|A-quick-look-at-kofviewer]] — the viewer shows the same object tree the scanner
walked, because it asks the same engine for it.

## Exit status

| Code | Meaning |
|---|---|
| `0` | Scanned, nothing found — **and everything was examined** |
| `1` | Something was **infected or suspected** |
| `2` | Could not scan, **or could not scan all of it** |

Two things about this are easy to get wrong.

**A detection outranks an error.** If something was found, that is the answer,
whatever else was skipped alongside it — so `1` wins over `2`.

**`broken` objects produce `2`, not `0`.** An exhausted budget, a damaged object,
an encrypted one: each of those means a layer was never looked at.

> A caller that treats an exhausted budget as a clean scan has been evaded rather
> than reassured.

So `2` is not only "no database" or "unreadable path". Any object a limit or a
gap stopped turns the run into `2`, and that is deliberate.

**A heuristic-only result exits `0`.** Only `infected` and `suspected` raise the
status to `1`. A heuristic is a claim about *shape*, not identity, so it is
reported in the output but does not by itself make the scan say "something was
found". If you are driving the scanner from a script and want heuristics to
count, read the summary rather than the exit code.
