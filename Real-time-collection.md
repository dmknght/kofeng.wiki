# Real-time collection

`libkoforbit/` answers *what is the machine doing*. `libkofeng/` answers *what
are these bytes*. They are siblings, not layers:

> Nothing in `libkoforbit/` includes `kofeng.h`, and nothing in `libkofeng/`
> includes an orbit header. The two meet only where a tool hands one to the
> other.

## Three collectors, and none substitutes for another

| file | mechanism | answers |
|---|---|---|
| `antarc/aproc.h` | `/proc` | **what is here** — every process at this instant, its address space, the bytes in any of it |
| `antarc/afan.h` | fanotify | **what the filesystem did** |
| `antarc/apev.h` | netlink process connector | **what ran** |

`antarc/amon.h` puts all three behind one `kof_mon_api`. That is a unit and not
a few lines in a tool, because knowing that two of them report one event twice
is knowledge about antarc's own collectors — it lived inside `kofwatchtower` as
three static functions, which is why `kofmontrace` once had only the file half
and a Linux trace showed no process starts at all.

A stream cannot see backwards: a machine compromised on Tuesday with a sensor
started on Thursday produces a perfectly clean stream. That is why the snapshot
half exists beside it, not underneath it.

A dropper that writes a file and executes it produces one record in `afan` and
one in `apev`, and **only the pair says what happened**.

## fanotify: two modes, and the session says which

Notify only. No `FAN_CLASS_CONTENT`, no `FAN_*_PERM` — this watches and never
decides whether an open succeeds.

| `enum kofa_fan_mode` | needs | mark | events | pid |
|---|---|---|---|---|
| `KOFA_FAN_FULL` | `CAP_SYS_ADMIN` | filesystem or mount | per-file, including `FAN_CLOSE_WRITE`, `FAN_MODIFY`, `FAN_OPEN_EXEC` | real |
| `KOFA_FAN_DEGRADED` | nothing | directory | dirent only — create, delete, move | 0 for anything this process did not do |

Measured on this kernel:

```
fanotify_init(FAN_CLASS_NOTIF)                  EPERM unprivileged
fanotify_init(NOTIF | FAN_REPORT_DFID_NAME)     works unprivileged
fanotify_init(NOTIF | FAN_REPORT_PIDFD)         EPERM unprivileged
fanotify_mark(FAN_MARK_FILESYSTEM, "/")         EPERM unprivileged
fanotify_mark(FAN_MARK_ADD, "/some/dir")        works unprivileged
```

The kernel fills `pid` only for events the listener itself raised, deliberately,
so an unprivileged listener cannot learn which process touched what. For a
sensor that is not a reduced answer, it is **the wrong half of it**: "a file
appeared in /tmp" with no actor is not evidence of anything.

A degraded session is reported through `kofa_fan_mode`, and every record it
produces carries `KOF_F_PID` in `miss` rather than a pid of zero — zero is a
legal pid, and a consumer that cannot tell *absent* from *zero* will eventually
decide something on a field nobody supplied.

The unprivileged mode earns its keep as a **test surface**: the event walk, the
name assembly, the verb mapping and the record are all exercised by it on a
machine with no root, which is what a CI is.

### A directory mark and an inode mark are not the same watch

Marking a directory reports only dirent events about its children — measured:
marking one with `FAN_CLOSE_WRITE | FAN_MODIFY | FAN_OPEN_EXEC` and writing a
file in it produced `CREATE` and nothing else. Marking the **file** does deliver
`FAN_MODIFY` and `FAN_CLOSE_WRITE`, unprivileged. It still does not buy the
actor: the same measurement came back `pid=0`.

So `kofa_fan_option` carries `dirs` and single `files` beside each other, and
whole-filesystem is the default — a sensor watching a list of directories misses
a dropper that picked one not on it, and the list nobody can complete is exactly
the shape of an evasion that costs an attacker nothing.

## Process events: why there is no unprivileged mode

`afan` degrades because a directory mark still reports real events. There is no
equivalent here, and it is not for want of looking.

The only unprivileged way to see processes on Linux is to scan `/proc` and diff,
and a scan cannot see a process that has already exited. Measured — 150 children
per run, born every 5 ms, each reaped immediately:

| scan every | exits at once | lives 20 ms | lives 200 ms |
|---|---|---|---|
| 1000 ms | 0% | 0% | 0% |
| 250 ms | 0% | 6% | 74% |
| 100 ms | 0% | 14% | 89% |
| 20 ms | 0% | 74% | 99% |

A process that exits immediately is caught **never**, at any interval anybody
would run. `sh -c "curl … | sh"` is the shape of the thing being looked for and
it lives microseconds. A polling collector would report the long-running
processes — which `aproc` already enumerates without pretending to be a stream —
and silently miss every short one. So the library does not offer it.

What is left is the netlink process connector, which needs `CAP_NET_ADMIN`. The
kernel does not refuse the subscription, so the session has to verify it got
one rather than trust success codes.

## Windows: AMSI is the only source of content

`grille/` subscribes to ETW providers — process, file, net, registry, DNS — and
one of them is different in kind:

| | |
|---|---|
| provider | `KOFW_PROV_AMSI` — Microsoft-Antimalware-Scan-Interface |
| subscription | `KOFW_SUB_AMSI`, on by default |

Everything else a collector gathers is **the fact of something**: a file
appeared, a connection opened. AMSI reports the buffers applications hand to
`AmsiScanBuffer` — an expanded PowerShell command, a macro body, a script block
on its way to being executed. It is the only source of **content**, which is
what makes it worth a provider of its own despite being small.

Low volume: it fires only when a scripting host asks, so an idle machine
produces none at all. Cheap to leave on.

**Not a substitute for anything.** It is a user-mode provider, so a process can
silence its own submissions, and a payload that never uses a scripting host was
never going to appear there.

### An AMSI event is a scan object

The record reaches the engine as `KOF_EVT_AMSI`, with a parser of its own
(`analyzer/parsers/events/`) and two regions that partition it:

| region | holds |
|---|---|
| `KOF_SCAN_AMSI_META` | the collector's account — which process, which image, the command line |
| `KOF_SCAN_AMSI_OBJ` | what was submitted, exactly as the provider handed it over |

The split is the point. A rule matching `powershell.exe` without saying which of
the two it meant would fire on the image name of every legitimate script host,
forever. A claim about META is a claim about context and is usually much weaker
than one about OBJ.

`KOF_SCAN_AMSI_OBJ` is **raw bytes, not text**: it may hold NULs, it is usually
UTF-16, and it may be a PE image — so a literal written for it usually wants
`KOF_DEFINE_STR_WIDE`.

**The object is the reassembled event, not one record.** A submission longer
than one record arrives as an event plus continuations, and the joining happens
outside the engine, in whatever holds the records. A rule that saw only the
first few hundred bytes would miss whatever a downloader assembled past them,
which is where it puts it.

This parser **never sniffs**. A `struct kof_evt` has no magic — a header of
integers and a text arena — so a sniff would have to accept a buffer on the
strength of fields that look plausible, and plausible is what arbitrary data is.
An event is *declared* by the client that read it off the channel, so the sniff
refuses everything and the row is reached only that way.

## The vocabulary is defined once

`evt/kofevt.h` owns the record: the verb an event happened under, where it
happened, which technique that location **is**, and the log those go in. It owns
none of the collecting.

The enums live there and nowhere else. They were once declared in `kofgrille.h`
and mirrored into `kofevt` — a shape that works until the two copies disagree,
and then the conversion between them compiles, runs, and silently files every
module load as a process start.

A tool picks a collector by what it was built for and reads the same record
either way.

## The pieces

| directory | job |
|---|---|
| `antarc/` | Linux collection (`kofa_`): `/proc`, fanotify, netlink |
| `grille/` | Windows collection (`kofw_`): ETW; also classification and filtering |
| `evt/` | the event record, the vocabulary, the log |
| `mon/` | what a sensor needs from a collector — collector-agnostic |
| `chan/` | the channel from a sensor to whoever is deciding |
| `proc/` | build the record the engine scans a process as |
| `walk/` | what a scanner needs from a machine's running processes |
| `path/` | where a host keeps what it must keep between runs |
| `fridge/` | the clean-file set — see [[Caching]] |
| `report/` | output |

`antarc/` is a **sibling** of `grille/`, not a port. The two answer the same
questions with mechanisms that have nothing in common. Where a decision is the
same it is the same because the argument is the same; where Linux cannot answer
what Windows answers, it says so rather than guessing.

## The tools

| tool | job |
|---|---|
| `kofwatchtower` | print what the machine is doing, and what it cost to find out. **Detects nothing, deliberately** |
| `kofwatchman` | the half that decides: takes those records, loads a database, and says which were worth reporting |
| `kofmontrace` | run a program and show only what **it** did, and what it went on to create |

The split is for **stability, not privilege**. Matching means running compiled
modules and, for anything naming a file, reading and scanning it — work bounded
by nothing in particular. Inside the collector a slow scan stops the drain, the
ring fills, and the events dropped are not the ones being scanned, they are
everybody else's. Behind a boundary the same slow scan costs a queue.

## Detection today, and what is missing

An event that names a file gets that file scanned by the engine — **the same
engine, the same database and the same finding** a command-line scan produces.
That is a real answer to *is this process running something known*.

It is not an answer to *did this process behave like a dropper*. Two things are
designed and not built, and both are named in the source rather than left to be
discovered:

| | state |
|---|---|
| `chan/` shared-memory channel | designed, not built — `kofwatchman` reads a recorded log (`--log`), live or finished. The channel will carry the same `struct kof_evt` in the same order, so only *where records come from* changes |
| `bases/evts` event rules — facts, windows, M-of-N | designed, not implemented, so nothing evaluates a **sequence** of events |

Blocking (`FAN_*_PERM`) is deliberately absent: a decision loop that dies or
falls behind makes every `open()` on the system wait.

## A process as a scan object

`proc/kofproc.h` builds the record the engine scans a process as, which is how a
resident payload with no file behind it reaches the same modules a file does.
See [[Scan objects|Scan-objects]] — a process is one more kind of object, and
`analyzer/parsers/processes/` is its parser.
