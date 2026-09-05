# Heuristic rules

`bases/heur/`, written against `kofmod/heur.h`.

## Not kofsig.h with a lower ceiling

A heuristic answers a **different question** and is allowed to do less. Both are
why it has its own header and its own module kind, rather than being a convention
inside the detector's.

| | |
|---|---|
| A signature says | *"these bytes **are** that family"* |
| A heuristic says | *"this object has a **shape** clean software does not"* |

So a rule here **names no family, reports nothing above `KOF_LVL_HEUR`, and
produces no child objects.** The build refuses all three.

That is not tidiness. A rule that could report INFECT would be a signature
written in the wrong file — and the difference matters to whoever reads the
output: a family name is a claim about **identity**, a heuristic word is a claim
about **shape**.

## The two phases, and why exactly two

An object's life in the scanner is: parse → run the signatures → open it (unpack,
children recurse) → score. There are exactly two useful points to insert a rule,
and a rule declares which:

```c
KOF_HEUR_PHASE(KOF_HEUR_EXAMINE);
KOF_HEUR_PHASE(KOF_HEUR_VERDICT);
```

| Phase | When | Sees |
|---|---|---|
| `EXAMINE` | After the signatures, **before the object is opened** | The bytes and the parse. **The only phase that can still change what the engine does with the object**, because opening has not happened yet |
| `VERDICT` | After it has been opened and its children scanned | Everything EXAMINE sees, plus how the unpacking went — packed, gave up part way, too many layers |

Rule of thumb: *"this is a shape"* wants EXAMINE. *"this was reached in a way
clean software is not"* wants VERDICT.

The phase is a **prefilter field**, so a rule that asked for one is not
considered at the other — at no cost.

A phase is **required**. A rule with no phase is a rule whose author has not
decided what it is looking at.

## Asking the engine for something

A rule may ask for work to be done on the object it fired on. Today the only
thing to ask for is the emulator:

```c
KOF_HEUR_WANT(KOF_ENG_USE_EMU);
```

**The ask is declared, not called**, and the three reasons are worth more than
the flexibility a runtime call would add:

1. **It is greppable.** *Which rules can turn the emulator on* is a question with
   an answer in the source.
2. **It is fixed at build time**, so a hostile object cannot steer the engine by
   what it *contains* — only by whether it matches.
3. **It cannot leak.** There is no state to set, so *"this object asked for the
   emulator"* can never become *"the rest of the scan uses it"* — the bug that
   would otherwise be waiting inside a runtime switch.

The engine may still refuse: an explicit `--emu never` wins, `--heur 0` skips
these modules at the prefilter, and there is a ceiling on how many times one scan
will honour the ask. **A rule asks; it does not decide.**

Only meaningful at EXAMINE — at VERDICT the object has already been opened — and
the build says so rather than letting it read as working.

## Levels

```c
KOF_HEUR_LEVEL(2);      /* default is 1 */
```

A rule declares this when its evidence is worth more work than a default scan
should spend, or when it is new enough that it should not reach a caller who did
not ask for the extra scrutiny.

Level 0 turns every rule off and **no rule can opt into it**, because a level that
gathers nothing has nothing to gather.

The engine **skips** a rule whose level is above the scan's. That is a prefilter,
not a check inside the rule:

> A rule that must not run at level 1 must not be **entered** at level 1, or the
> cost it was gated for is paid anyway.

## Naming: shape versus prediction

```c
KOF_HEUR_NAME("Shellcode");     /* the SHAPE, which the rule established */
KOF_HEUR_PREDICT("Meterp");     /* the FAMILY it expects, which it has not */
```

`KOF_HEUR_NAME` is the word that appears where a family name would. It is
`"Shellcode"`, **not** `"Trojan:Shellcode"` — the engine writes the `Heur` part,
and a rule that spelled a maltype would be claiming to have identified something.

`KOF_HEUR_PREDICT` is optional and is written into the finding after a `?`:

```
ELF-x64/Heur:Meterp#g7q2x?Shellcode
```

**The question mark is the whole point**: this is a prediction and nothing has
confirmed it.

The moment a signature matches on real bytes — the payload an unpacker or the
emulator recovered — that signature's name **supersedes the finding entirely**
and the guess is gone.

> A prediction never becomes a verdict by being repeated. It is replaced by
> evidence, or it stays a question.

A prediction also **steers**: an object predicted to be family F has F's decoders
tried on it.

## A real rule, and what it does not contain

`bases/heur/scloader_00.c` is 52 lines. The interesting thing about it is what is
*absent*:

```c
#include <kofmod/kofsig.h>
#include "../unp/scfind.h"

KOF_TARGET_FORMAT(KOF_FMT_ELF);
KOF_HEUR_PHASE(KOF_HEUR_EXAMINE);
KOF_HEUR_LEVEL(2);
KOF_HEUR_NAME("SCLoader");

KOF_DEFINE_HEUR
{
        struct scf_hit h;

        if (!scf_find(ctx, &h, 0, 0))
                return;
        ...
}
```

**The search is not in this file.** It lives in `bases/unp/scfind.h`, because
`bases/unp/scpayload_00.c` needs the same answer for a different purpose:

* this file **scores** the loader;
* that one **produces** the payload as an object, so every signature gets a chance
  at it.

> Two searches would be two chances to disagree about where the payload is.

What stays in the heuristic is what a heuristic owns: that the shape is worth
reporting, and the facts a reader needs to act on it.

Note also the comment justifying `KOF_HEUR_LEVEL(2)`, which is the right shape
for such a decision: everything above it is arithmetic over tables the parse has
already built, but the walk itself needs the symbol block — the one piece of real
work — and the gates in front keep it to **1.80% of objects**.

### Reporting where, not just what

The rule reports the payload's location as **the symbol's own value**, not as a
file offset into the block the engine built. The reason is durability: anything
that re-groups those records — the viewer splits them into imports and exports —
renumbers them, while the symbol's value is the symbol's own and survives.

## Mechanical facts versus meaning

The engine emits mechanical facts about code:
`KOF_XREF_READ`, `WRITE`, `CALL`, `JUMP`, `ARG`, `PARTIAL`, and region facts.

**Composing them into meaning is a rule's job**, in `bases/`:

```c
#define SCF_EXECUTED  (KOF_XREF_CALL | KOF_XREF_JUMP)
#define SCF_IS_STAGED(x) (((x) & KOF_XREF_ARG) && \
                          ((x) & (KOF_XREF_RGN_ICALL | KOF_XREF_RGN_NEAR)))
#define SCF_NO_XREF(x)  (((x) & KOF_XREF_PARTIAL) && !((x) & SCF_EXECUTED))
```

That division is deliberate. The engine can say *"this address is passed as an
argument, in a region containing an indirect call"*; only a rule can say that
combination means **staged payload**.

Note `SCF_NO_XREF`: `PARTIAL` means *"this build could not analyse the object"*,
and a rule that needs "definitely not referred to" has to treat it as **unknown**
rather than as absence. Getting that backwards is how a non-x86 object silently
turned an all-ELF rule into an x86-only one.

## What heuristics are honestly worth here

This is stated plainly rather than sold:

> Every scoring approach that tried to be a second opinion about *content* was
> measured and dropped. The ceiling for this evidence was **7% of malware at zero
> false positives** — and a number that small is worth reporting honestly rather
> than inflating.

Heuristics here score what the parse and the unpackers **already produced** —
structural anomalies, whether a packer opened the object, whether it opened only
part of it. That costs no extra pass, which is why it is on by default.

If you are writing a rule, measure it against a clean corpus before believing it.
Every threshold in this tree has a number attached to it for that reason.

## Next

[[Unpackers]].
