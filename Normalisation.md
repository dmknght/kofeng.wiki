# Normalisation

A normalised view is a **child object that is its parent, transformed**: the
same file with what it says written plainly. It is an ordinary scan object —
identified, given regions, scanned by every module — addressed as
`//N:NORMALIZED` and carrying `KOF_ENT_NORMALIZED`.

It exists because a marker is bytes, and an author writes the bytes the program
*means*, not the bytes an obfuscator left. `echo -n 'd2dldCBodHRw...'` carries
no `wget http`, and a rule for `wget http` should still reach it.

## One per object, chosen by format

| format | pass | source |
|---|---|---|
| ELF, PE | `norm_emit` | `libkofeng/scanners/scan.c` |
| Script | `c_script_unpack` | `libkofeng/scanners/objctx.c` |

The two do not both run on one object, and neither runs on a child already
marked `KOF_ENT_NORMALIZED` — a form of a form is the form.

## What each pass does

| transform | applied to | where |
|---|---|---|
| base64, hex and percent decoding | both | `kof_exe_decode` |
| UTF-16 folded to ASCII, zero runs collapsed | executables | `norm_emit` |
| indentation, comments, line breaks removed | scripts | `kof_script_norm` |
| literals folded into the program they build | scripts | `kof_script_fold` |

`libkofeng/analyzer/normalize/executables.h` carries the measurements behind
each decoder's thresholds.

## The decode

Three encodings, each with its own anchor, run in this order per round:

| pass | anchor | floor |
|---|---|---|
| base64 | a decoder named in the text (`base64 -d`, `FromBase64String`, …) | a run long enough to carry a payload |
| hex | a delimiter before the run | `HEX_RUN_MIN` = 24 characters, **or** a quoted literal (below) |
| percent | a delimiter before the run | `PCT_MIN` = 4 escapes in a run of `PCT_RUN_MIN` = 8 |

Base64 goes first because its anchor is a decoder the text names and hex has no
anchor at all; percent goes last because its runs are the widest, so a base64 or
hex payload sitting inside a URL is read as itself first.

Every pass requires **all** decoded bytes to be printable text. That one rule
rejects hashes, GUIDs, colours and version numbers without any of them being
special-cased.

`kof_exe_decode` repeats up to `DEC_MAX_ROUND` = 4 rounds, each round scanning
only the stretches the previous one rewrote, so a payload encoded twice is read
twice without re-scanning the file.

### Quoted hex literals

A run under 24 characters has nothing behind it but the byte before it. A run
that is the **entire body of a string literal** — quote, hex, matching quote,
even length — has the quoting, which is what an obfuscator writes:

```php
$Array = [
        '7068705f756e616d65',      // php_uname
        '6368646972',              // chdir
```

The floor there is `HEXQ_RUN_MIN` = 8 characters, and it is not enough on its
own: one quoted hex constant is a magic number as often as a payload. The run is
put aside and decoded only once `HEXQ_MIN` = 4 literals **carrying a hex
letter** have been seen in the same range. Decimal integers in quotes — `"2147483648"` —
are all hex digits and often decode to printable text, and no decimal contains
`a`–`f`; the letter test is what separates the two. It is a test on the *count*,
so an all-digit member of a real table (`chdir` is `6368646972`) still decodes.

### `%%` is a format string

An encoder spells a literal percent `%25` and never writes two in a row. A shell
about to print an encoded payload does, because `printf` eats one:

```sh
printf '%%7B%%22f%%22:%%22x%%22%%7D'
```

Read as escapes, the second `%` of each pair opens one and the first is left
behind. The run is refused rather than half-decoded.

## Two properties a rule depends on

**The decode is length preserving.** Vacated bytes are zeroed rather than closed
up, so an offset taken in the view is still an offset in the object, and the
region map the producer declared still describes it.

**The view declares its language.** It is the same file, so `ctx->subtype` and
`ctx->subfamily` are the parent's rather than re-derived. This matters precisely
because the decode rewrites the view's own text: a shell script carrying a
base64 PHP payload decodes to PHP source whose quoting no longer balances, so
`<?php` appears at what reads as shell top level. Re-read, the view would be
typed php and every `KOF_TARGET_SUBTYPE(KOF_SCRIPT_SHELL)` rule declined on the
one object that holds the evidence.

The same applies to regions: the producer declares them, and a view is not
re-parsed for its own.

## What is kept out of the decode

`norm_keep_bits` protects bytes a decode must not rewrite: an ELF or PE header
a parse addresses structurally, and instruction bytes, where a decode landing in
either would say something the object never said. A script keeps nothing —
rewriting its text into what it decodes to is the entire job.

## Seeing it

```sh
kofexaminer --dump --db build/release/databases sample
```

writes `unpacked.N.NORMALIZED` beside the region dumps, which is the exact
buffer the scan matched against.
