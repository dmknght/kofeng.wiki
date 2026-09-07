# A quick look at kofviewer

The previous four pages describe what the engine sees — [[Scan objects|Scan-objects]],
[[Regions]], [[Markers]], [[Conditions]]. This is the tool that shows you all of
it on a real file, and writes the signature for you at the end.

```sh
kofviewer [--db <dir>] [--bases <dir>] <file>
```

`kofviewer` is **the engine's view of a file, navigable**. That phrasing is the
design constraint, not a slogan: everything it shows comes from the same engine
calls the scanner makes. When the viewer says an object is at `//0//1`, or that a
byte is in `ELF_DATA`, or that a module would not run — it is reporting what the
engine answered, not computing its own opinion.

That matters because the viewer is where you build a signature. A tool that
computed its own view could show you a marker in a region the engine disagrees
about, and you would only find out when the finished rule never fired.

<img width="1722" height="1393" alt="image" src="https://github.com/user-attachments/assets/b7bb4f96-1def-4965-9a3e-480cd011cff9" />


## Why `--db` changes what you see

```
--db D      load that database. Without it there is one object and
            no markers: unpacking is what modules do, and modules
            live in a database.
```

Without a database there is nothing to unpack the file with, so the object tree
is one node deep. This surprises people once. If you opened a packed sample and
see no children, that is the reason.

```
--bases D   the signature source tree, which is also where a drafted
            signature is written. A content root or one of its kind
            directories both work. No default: without it a draft can
            be written but not saved.
```

## Panes and panels

The two words are not interchangeable here, and the program uses them the way
this page does.

**Panes** are the views over the object itself. `Tab` cycles three of them,
`Shift+Tab` cycles back:

| Pane | What it holds |
|---|---|
| **Tree** | The object tree the engine produced — every child an unpacker made |
| **Hex** | The bytes, with region colouring and marker highlights |
| **Markers** | The byte runs picked out so far |

The **draft panel** below the rule is focusable too, but only by clicking into
it — `Tab` does not reach it. The divider above it is also the handle that
resizes it; it is marked with a grip in the middle rather than announced in a
legend.

Arrows, click, double-click, right-click and the wheel do what they do
everywhere else.

**Panels and pages** are the working surfaces beside the panes:

| | What it is |
|---|---|
| **Draft panel** | The signature being written, below the rule |
| **Disassembly panel** | Optional; pinning it to a hex selection holds it there |
| **Dashboard** | A near-full-screen **page**, not a pane — `Analysis ▸ Dashboard` |
| **Symbols** | A page over the symbol block; `Tab` there switches imports and exports |

### The Dashboard is the engine's answer sheet

It is deliberately near-full-screen: the sections below the fold are the ones a
reader has to go looking for, and a small box would put every section but the
first one there. Reading it top to bottom tells you why a scan produced what it
did:

* **ELF** / **PE** — the header fields, as parsed.
* **Object** — format, architecture, subtype, size, entry.
* **Regions** — which regions this object actually has, and how much of it they
  cover. An absent region here means a rule scoped to it can never fire.
* **Anomalies** — what the parser found wrong. These are the facts `--heur 1`
  scores.
* **Packer** — which unpacker opened the object, or that none did.
* **Heuristic** — the engine's own scoring.
* **Signatures** — what matched.

Infected and heuristic findings are coloured by level, matching the scanner's
colours, so a verdict reads the same in both tools.

## The menus

`F10` opens the menu bar. **`F10` is the only way in** — a terminal cannot report
a bare `Alt`, so no amount of pressing it will work.

```
File        Open...   Save   Save As...   Quit
Edit        Find...   Go to...
Analysis    Dashboard
            Symbols
            Show disassembly          (reads "Hide" once it is up)
            Find shellcode in variables
            Use Emu unpacker
            ─────────────
            Dump ▸ Static unpacker
                 ▸ Emu unpacker
            Rebuild database
Switch-File Next   Previous
Help        Keyboard   About
```

Two items are worth explaining.

**Use Emu unpacker** names *the tool that will open this file*, not the
mechanism. Two earlier wordings were worse in the same way: "Reopen with" named
the mechanism rather than the result, and "Examine with emulator" read as though
the menu would open the emulator and show its insides — when what changes is only
which unpacker is in front of the same object. It says "Emu" rather than
"emulator" because the column is narrow and it is a word a researcher reads
without expanding.

**Show disassembly** flips to **Hide disassembly** once it is up, so the label
always says which way the toggle goes.

**Dump ▸ Static / Emu** is the deliberate escape hatch. A person who already
knows they want emulation should not have to satisfy a heuristic gate first —
which is exactly why the gate and the run are separate functions in the engine
(see [[Emulator]]).

## Keys worth knowing

The help page lists **only what you would not think to try**. The arrows, click
and wheel were listed once and removed: a help page that spends half its rows on
them buries the few things that are actually particular to this program.

```
F10        the menu bar          Esc        leave it
Ctrl+F     find                  Ctrl+N     next match
Ctrl+C     copy the field        Ctrl+V     paste
Ctrl+O     open a file           Ctrl+Q     quit
Ctrl+]     next file             Ctrl+\     previous file
Tab        next pane             m          the marker list
```

`Shift+Tab` steps the other way. Neither reaches the draft panel — click into it.

## About

`Help ▸ About` shows **three versions, and they are three different things**:

| | |
|---|---|
| **Engine** | This binary — `libkofeng`'s own version |
| **Database** | Whatever directory was loaded beside it, with its own build stamp. This is the one that changes weekly, so it is shown separately and says plainly when none is loaded |
| **Module ABI** | What the code inside a pack was compiled against — the number that explains a refusal nobody expected |

Alongside them: how many signatures, unpackers and heuristic rules the loaded
database holds, and which formats this build supports.

They are built at draw time rather than kept as literals, because two of the
three are not properties of this file: the engine's comes from the library
actually loaded, and the database's from the packs.

## The workflow this exists for

1. Open a sample with a database loaded.
2. Read the object tree — find the object that is actually the malware, which is
   often not the file.
3. Read the Dashboard: Regions tells you where a marker can live, Anomalies tells
   you what the parser found wrong.
4. Mark the byte runs that identify it — see [[Markers]].
5. Group them into conditions — see [[Conditions]].
6. Generate the module and build it into a database.

## Next

The walkthroughs, in order:

* [[A basic sample|Generating-a-signature]]
* [[A packed sample|Packed-sample]]
* [[A sample with shellcode|Shellcode-signatures]]
* [[A sample the emulator opened|Emulator-recovered-objects]]
