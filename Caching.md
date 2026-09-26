# Caching

The scanner keeps **the set of files this database has already called clean**,
so a second sweep of a tree reads the files that changed and skips the rest.

Nothing about a detection is cached. The set holds clean answers only: a file
that is in it was scanned, was clean, and nothing has happened to it since.

## What is stored

One 64-bit key per file, sorted, on disk, **searched where it lies**
(`libkoforbit/fridge/fidset.h`). Not loaded, not parsed, not turned into a hash
table: the file's layout is the lookup structure, and a query touches one page.

That shape follows from the use: the cache is read far more often than written,
and the reader wants **one answer** rather than the set.

## A key is a file identity, not a content hash

The identity is what the filesystem says: volume, node, size, and the times the
file was made and last written. Hashing content would mean reading the file,
which is the cost the cache exists to avoid.

> **This is sound while something is watching.** A file patched in place at the
> same length, with its timestamps put back, has the same key.

Kaspersky's iChecker keyed on exactly this and was sound anyway, because what
invalidated an entry was not the timestamp — it was a filesystem filter driver
that saw every write. The stamp was a cheap consistency check for what the
driver could not see, such as a volume modified while mounted elsewhere.

The same holds here. With a watcher — `libkoforbit/antarc` on Linux,
`libkoforbit/grille` on Windows — the identity is backed by something that sees
writes. Without one, on a one-shot sweep of a machine somebody else has been on,
a metadata key can be made to lie, and the honest tool for that is `--no-cache`.

It is written down because **the failure is silent**: a file that should have
been scanned is not, and nothing says so.

### Where the timestamp is not a field at all

The paragraph above assumes an attacker has to *restore* a timestamp, which
costs them a step. On a machine that normalises mtimes there is no step to take.

Measured on the development host, which uses an overlay store of the kind
reproducible builds produce:

```
/usr/lib/x86_64-linux-gnu/libc.so.6    mtime=0
/bin/ls                                mtime=0
1465 of 1962 system files              mtime=0   (74%)
```

There the identity is effectively (volume, node, size), and a file rewritten in
place at the same length is indistinguishable from the original. Nix stores,
many container images and any tree built for bit-reproducibility are in this
state; an ordinary distribution install is not.

`born` — the ctime as the file sits on **this** disk — is what is left on such a
machine. A normalised mtime is normalised at build time; the ctime moved when
the package was installed. It is one field an attacker has to put back rather
than one they find already flat, and on Linux `utimensat` cannot put it back at
all.

## What invalidates the whole set

The cache is opened with two stamps and is discarded if either moved:

| stamp | what it covers |
|---|---|
| database | every loaded pack's checksum, length and build, combined order-independently |
| engine | version major, minor and build |

**The build stamp alone is not enough**, and that is measured rather than
assumed. `kof_engine_db_version` reports the *oldest* pack's build, to an hour:

* removing a pack leaves the oldest one where it was, so a database with a whole
  family taken out has the same stamp as the one it came from — a cache written
  with the text signatures present was reused by a scan of the same tree without
  them, and the other way round;
* adding a newer pack does not move a minimum either;
* two builds in one hour share a stamp whatever changed between them.

So the key is over **content**. The checksums are already computed and verified
at load, so this costs no extra read of the database.

## Three answers, not two

| event | effect |
|---|---|
| file scanned, clean | added to the set |
| file scanned, not clean | **dropped** from the set |
| file in the set | not opened; counted as `cached` |

The drop is wired even when the set is not being read, because that is the case
it exists for: a `--no-cache` run is the one that reaches a file an older entry
would have skipped, and its finding has to outlive the run that made it.

`cached` is counted and reported for the same reason `unreadable` is — a scan
that quietly visits a tenth of what it was pointed at reads as a scan of a tree
with nothing in it.

## Options

| option | effect |
|---|---|
| *(default)* | the cache outlives the run |
| `--cache-file F` | keep it in `F` |
| `--no-cache` | trust nothing carried between runs; still record what this run finds |

Use `--no-cache` on a machine you do not trust, and whenever measuring: a
cached run measures the cache.

## Not this cache

Two other things in the engine are also called caching and are unrelated:

* the **marker memo**, which is per object and keyed by the question — see
  [[Scan pipeline|Scan-pipeline]];
* the **plague generation stamp**, which avoids clearing per-object counters.

Neither survives a run.
