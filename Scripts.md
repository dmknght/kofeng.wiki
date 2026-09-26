# Scripts

A script has no header. Everything the engine says about one — which language,
which bytes are code, which are the page around it — is read out of the text,
and `analyzer/parsers/scripts/` is where that is done.

Identification precedence is in
[[Parsers and formats|Parsers-and-formats#script-identification-precedence]].
This page is the rest: how a page is cut up, and what normalisation does to it.

## Three regions, and they partition the object

| region | holds |
|---|---|
| `KOF_SCAN_SCRIPT_HEADER` | the shebang line, or a page directive — the thing that *declares*, not code |
| `KOF_SCAN_SCRIPT_BODY` | code |
| `KOF_SCAN_SCRIPT_MARKUP` | what the server prints rather than runs |

The split between the last two is the whole value of parsing a page. A marker
found in MARKUP is text a server copies out; the same marker in BODY is
something it executes, and a rule that cannot say which it meant is making the
weaker claim by accident.

`HEADER` is a **declaration and never a block of code**. `<%@ Page … %>` declares
the page; `<?php` and a bare `<%` *open* a block, so they belong to the body
they open. Calling a bare `<%` a header cost the first block of every page it
appeared on.

## Server pages: three languages, one syntax

`svrpage_parse.h` handles classic ASP, ASP.NET and JSP together, because the
syntax is theirs jointly — all three declare in `<%@ … %>` and run code in
`<% … %>`. What differs is the language inside, and that is a **subtype**, not a
different parse.

There are **two** places a page keeps code, and the second is where the
webshells are:

```
<% ... %>                                  the delimiter form
<script runat="server"> ... </script>      the element form
```

An ASP.NET shell is most often a page directive followed by a
`<script runat="server">` holding the whole program. With only the delimiter
form read, that whole program was MARKUP — never formed, and offered to rules as
text the server prints rather than as code it runs.

A `<script>` **without** `runat` is client-side: markup the server copies out,
and it stays markup. That precedence is why a `<?php` tag wins over a `<script>`
element on the same page.

## Islands

Code and markup alternate, so a page's body is a list of **islands** rather than
one span, capped at `KOF_SCRIPT_MAX_ISLAND` = 256.

Two rules keep a page from dissolving into fragments:

* **The element walk goes first.** It absorbs an island that sits on a single
  line of html — in a server page that island is `<%= $row %>`, a value being
  printed. Joining before absorbing put `<% Next %>`, a blank line and
  `<% For each %>` into one island with a newline in it, so a pair of loop
  fragments around a table read as one block.
* **Not for ColdFusion.** Every CFML statement is a one-line tag inside html, so
  the same absorption would swallow `<cfexecute>` into the `<form>` around it and
  leave the page with no code at all.

`markup_parse.h` holds the other half: one html element that wraps code is **one**
block of markup, so a table emitted by a loop is a table and not five regions.

## PHP is a program in most files and a page in some

`php_parse.h` decides which. A php **page** has content after a `?>` and nothing
else distinguishes it; a php **program** keeps the simple partition it had,
which is what makes its closing tag a footer rather than the start of markup.

## Normalisation of a script

`script_norm.h` puts a script into **one form, so a signature survives how it
happened to be typed**. The same program can be written a thousand ways that
differ only in whitespace — `eval (` and `eval(`, a brace at the end of a line
or the next one, four spaces or a tab or none — and a marker matches the bytes
it was given.

Three constraints define it:

* **Form, not hiding.** Nothing here decodes, evaluates or renames anything. A
  file that builds its source out of fragments, or writes `\160\x68` where it
  means `ph`, is doing something else — see [[Normalisation]].
* **Only outside string literals.** Inside one, every byte is a value: `"a   b"`
  is not `"a b"`, and a `#` in a URL is not a comment. The pass carries a small
  state machine, and a table says what opens what.
* **The language matters and there is no way around it.** Whitespace between a
  name and a `(` is nothing in php and is the argument separator in sh —
  `ls -la` and `ls-la` are different commands. That is one flag, not a parser.

### The fold

`kof_script_fold` answers a different question: *what does this script build out
of its own literals*. Its output is not a reformatting of the file, it is a
different program, so it is given the tag its parent opened with.

It only displaces the formed view when it is **most of the file**. Measured over
30 php shells that fold to anything: coverage is 0–16% for twenty-three of them
and 57–99% for seven, with nothing in between. A third of the file is the middle
of that empty band. Handing over a 1% fold would have replaced 87 KB of shell
with the 3 KB blob it carries.

Nothing in the fold looks *inside* the value it built. Deciding what a value
contains is parsing data, and a pass that cuts on its own reading of data can
corrupt it; "does this appear in the file" is the same question the fold already
answered, asked backwards.

## Reading text without deciding what it is

`scantext.h` is for the case where no language has been established — a decoded
blob, a fragment, an object that sniffed as text. It reads runs without claiming
a syntax, which is what keeps a "language" from being invented for something
that has none.

## Next

[[Normalisation]] — what happens to the bytes after the form is settled.
