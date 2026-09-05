# Viewer tour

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
            signature is written. Default kofdraft/.
```

## Panes and panels

The two words are not interchangeable here, and the program uses them the way
this page does.

**Three panes over one object** — the views of the object itself:

| Pane | What it holds |
|---|---|
| **Object list** | The object tree the engine produced — every child an unpacker made |
| **Hex** | The bytes, with region colouring and marker highlights |
| **Properties** | What the engine knows: `ELF`/`PE` header fields, `Object`, `Regions`, `Anomalies`, `Packer`, `Heuristic`, `Signatures` |

`Tab` moves between panes. Arrows, click, double-click, right-click and the wheel
do what they do everywhere else.

**Panels** are the working surfaces beside them, about something other than the
object's bytes:

| Panel | What it holds |
|---|---|
| **Draft panel** | The signature being written |
| **Marker list** | The byte runs picked out so far (`m`) |
| **Disassembly panel** | Optional; pinning it to a hex selection holds it there |

### The properties pane is the engine's answer sheet

Reading it top to bottom tells you why a scan produced what it did:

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
File        Open…  Save  Save As…  Quit
Edit        Find…  Go to…
Analysis    Dashboard
            Symbols
            Disassembly
            Find shellcode in variables
            Use … unpacker
            ─────────────
            Dump ▸ Static unpacker
                 ▸ Emu unpacker
            Rebuild database
Switch-File Next  Previous
Help        Keyboard  About
```

Two items are worth explaining.

**Use … unpacker** names the tool that will open this file — "Use Emu unpacker",
"Use UPX unpacker". It names the *result*, not the mechanism: earlier wordings
("Reopen with…", "Examine with emulator") described what the program does instead
of what you get.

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
3. Read Regions and Anomalies to understand what the engine sees.
4. Mark the byte runs that identify it → [[Marking a sample|Marking-a-sample]].
5. Group them into conditions and generate the module →
   [[Generating a signature|Generating-a-signature]].

## Next

[[Marking a sample|Marking-a-sample]].
