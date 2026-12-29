# abr-backup-lib

AltaStor Backup Library — a C++20 static library for creating and restoring
sector-level image backups, with pluggable storage backends (local
filesystem and S3-compatible object storage) and optional Zstd compression
and AES-256-GCM encryption.

## What it does

A backup is a byte range extracted from a raw image (e.g. a disk or volume),
split into fixed-size chunks. Chunks that are entirely zero are dropped
instead of stored, so sparse images only cost the space of the data they
actually contain. Each backup is made of two files, plus an optional
metadata blob:

- `<name>.abri` — the index: a fixed-size header (`IndexHeader`) followed
  by an array of `IndexRecord`s, one per stored chunk. It records where
  each chunk lives in the data file, its original offset/length in the
  image, and a CRC32C checksum.
- `<name>.abrd` — the data file: the (optionally compressed and/or
  encrypted) chunk bytes.
- `<name>.abrm` — optional free-form metadata associated with the backup.

The on-disk format is defined in [inc/abr_backup_format.h](inc/abr_backup_format.h)
and described field by field in [doc/abr-backup-format.md](doc/abr-backup-format.md).

The header, the record array and every chunk carry a CRC32C, and a reader
checks all of them; a stored zero is checked like any other value rather
than read as "no checksum". A reader also refuses a backup whose records
do not describe one data file and the disk: records without a length, outside
of the disk, over each other, with gaps in the data file, or that do not add
up to the sizes in the header.

A changed index can carry checksums that match. `BackupInfo::indexDigest`, the
SHA-256 of the whole index, tells it from the one that was written: the
library sets it when a backup is finalized and when one is opened, and
a caller that recorded it elsewhere compares the two.

A backup can be `full` or `incremental`; an incremental backup stores only
the blocks that changed since its parent and is not restorable on its own.

## Public API

The public interface lives in [inc/abr_backup.h](inc/abr_backup.h):

- `Abr::IBackupManager` — opens a storage location (a local folder or an
  S3 bucket) and manages the backups inside it:
  - `initialize(params)` — configure and open/create the storage location.
  - `listBackups(path, backups)` — list backup names under a path.
  - `createBackup(path, name, info, pBackup, encryptionKey = "")` —
    start a new backup, returning an `IBackup` to write into.
  - `openBackup(path, name, pRestore, decryptionKey = "")` — open an
    existing backup for restore, returning an `IRestore`.
  - `loadMetaData` / `saveMetaData` — read/write the metadata blob. On a
    file storage a save goes through a temporary file that is flushed and
    renamed over the old blob, so a failed save leaves the previous one.
  - `metaDataPresence(path, name)` — whether a metadata blob is stored under
    a name, so a missing blob can be told from one that cannot be read.
  - `listNames(path, recursive, names)` — list the names that hold a backup,
    metadata or both, also in every subfolder.
  - `deleteBackup(path, name)` — remove a backup and its files.
- `Abr::IBackup` — write side of a backup in progress:
  - `saveDataRange(buf, length, origOffset)` — write a chunk at a given
    offset in the original image.
  - `finalizeBackup(abort = false)` — finish (or discard) the backup.
- `Abr::IRestore` — read side of a finished backup:
  - `getDataRanges(ranges)` — enumerate the stored (non-zero) ranges.
  - `loadDataRange(rangeIndex, buf, length, offset)` — read data back.
  - `checkDataRange(rangeIndex, tempBuf)` — verify a chunk's checksum.
  - `checkDataFile(reason)` — compares the size of the data file, and the
    checksum S3 storage took when it got the file, with the index, in one
    request. It proves that the right data was stored, not that the storage
    still holds it intact.
  - `keyCheck()` — whether the key given to `openBackup` is the key of
    the backup. A backup opens with a wrong key too, so that its header and
    its checksums can be read; its data stays closed.
  - `close()` / `remove()`.
- `Abr::createBackupManager(mode, params)` — factory that builds an
  `IBackupManager`; `mode` is `"file"` ([inc/file_backup.h](inc/file_backup.h))
  or `"s3"` ([inc/s3_backup.h](inc/s3_backup.h)).

`loadDataRange` and `checkDataRange` may be called from several threads at
once on one `IRestore`: both storage backends read at an offset of their own.

Chunks that lie next to each other in the data file can be read with one
request. `maxMergedRead()` tells how long such a read may be: 4 MiB on S3,
where every request costs a round trip, and 0 for files, which gain nothing by
it. `getStoredRanges`, `readStored`, `decodeStored` and `checkStored` are the
steps of such a read, and each chunk keeps its own check. The two readers below
use them where the storage gains by it.

`Abr::checkDataRanges(backup, threads, stopRequested, onRange)` in
[inc/abr_check.h](inc/abr_check.h) checks every chunk of a backup on several
threads and reports each in order. A chunk that does not pass within a merged
read is read once more alone, so damage is reported for that chunk only.
It ends early when the storage gives out no data any more
(`IRestore::storageIsDown()`), since that says nothing about the backup.

A chain of backups, a full one and the incrementals taken on top of it, is
read as one disk through [inc/abr_chain.h](inc/abr_chain.h):

- `Abr::buildChainPlan(backups, names, plan, total)` — where every block of
  the merged image comes from: the newest backup that holds it.
- `Abr::ChainDecoder` — reads the merged image by offset. Stored chunks are
  fetched and decoded on a pool of threads, in one of two modes the caller
  picks with `ChainReadOptions`:
  - `ReadAhead`, for restores and copies that read the image once in order:
    the next chunks of the plan are fetched ahead of the caller and dropped
    once read.
  - `BlockCache`, for random access such as file-level restore: decoded
    chunks are kept by least recent use, bounded in bytes and in chunks, and
    fetched ahead only while reads move on from chunk to chunk.

  Neighbouring chunks are fetched with one read on S3, within the same bounds.
  When such a read fails, each of its chunks is read again on its own.
  `stopRequested` ends the reads that are under way.

`BackupInfo` describes the image being backed up (sector size, physical
sector size, sector count, chunk alignment/size bounds, compression level,
encryption algorithm, full/incremental).

The key given to `createBackup` protects a random data key of the backup. It
goes through Argon2id (64 MiB, 3 passes) with a salt of the backup, so a guess
of it is slow and serves one backup only. Encrypted backups written before
this derivation existed are still read; `BackupInfo::keyWrap` tells the two
apart. See [doc/abr-backup-format.md](doc/abr-backup-format.md#encryption).

## Storage backends

- **File** (`FileBackupManager`) — stores backups under a local folder,
  which it locks down to `750` permissions (or stricter) and can create
  on demand. With `m_groupMayWrite` it accepts `770`, for a folder shared
  with the hosts that write into it; others still get nothing. The index
  of a backup is written as `<name>.abri.tmp`, and gets its name once the
  data file and the index are flushed to stable storage, so a listed
  backup is a complete one, also after a run that was killed.
- **S3** (`S3BackupManager`) — stores backups as objects in an S3-compatible
  bucket via the AWS SDK for C++. Supports a custom endpoint, region,
  credentials/profile, path-style addressing, and TLS verification
  toggling; can create the bucket if missing and cleans up any multipart
  uploads left behind by an interrupted run. A data file is one multipart
  upload, whose parts are sized from the disk so that the 10,000 that S3
  takes hold it; a part is kept in memory until it is sent, and small
  backups of large disks keep small parts. A disk over 47 TiB is refused.
  Each part is sent with its CRC32C, and the storage is asked to keep the one
  of the whole object. Storage that does not know them works as well.
  Reads of a backup and the requests of its upload are tried for 45 s while the
  storage is busy, longer than the three attempts of the SDK. `m_retryTimes`
  sets the times, and `m_stopRequested` ends the pauses.
  With a region or an endpoint named, the client does not ask the EC2
  instance metadata service for a region, a question that outside EC2 only
  waits for a timeout.

On Windows the library tells OpenSSL to read no configuration file. OpenSSL
looks for `openssl.cnf` in the directory it was built for, which may be one
that any local user can create, and loads the libraries that file names.

## Building

This repository vendors [google/crc32c](https://github.com/google/crc32c)
as a submodule fallback, so clone it with submodules (or run
`git submodule update --init --recursive` after a plain clone):

```sh
git clone --recurse-submodules <repo-url>
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
```

Dependencies: AWS SDK for C++ (`core`, `s3`), OpenSSL 3.2 or newer (for
Argon2id), Zstd, and Crc32c.
Crc32c is resolved in order: an installed CMake package, a plain system
library, and finally the bundled [third_party/crc32c](third_party/crc32c)
submodule built from source (the `crc32c` static library only — its own
tests/benchmarks are skipped). Build options:

- `ABR_BACKUP_BUILD_TESTS` (default `ON`) — build the `btest` utility.
- `ABR_BACKUP_BUILD_UNIT_TESTS` (default `ON`) — build the GoogleTest unit
  tests, fetching GoogleTest automatically if it isn't installed.

## Tests

### Unit tests ([test/unit/](test/unit/))

GoogleTest-based tests that exercise the library's internals directly
(including the private `backup_core.h` core), registered with CTest via
`gtest_discover_tests`:

- `test_join_backup_path.cpp` — joining a path and a backup name.
- `test_index_format.cpp` — binary layout of `IndexHeader`/`IndexRecord`
  matches the documented on-disk format.
- `test_crc32c_combine.cpp` — the checksum of a file from the ones of its
  pieces.
- `test_backup_core.cpp` — backup creation: parameter validation (sector
  size, alignment, compression level, encryption, name length), refusing
  to overwrite, and empty-block elimination.
- `test_restore_core.cpp` — opening a backup for restore: header/record
  validation, checksum checks, and reading data ranges back (including
  boundary and corruption cases).
- `test_compression.cpp` — Zstd compression round-trips at every
  supported level, shrinks compressible data, and detects corruption.
- `test_encryption.cpp` — AES-256-GCM round-trips, per-backup key
  material, authentication-tag verification, and tamper detection; the key
  derivation and wrapping against plain OpenSSL calls and a vector of
  the reference Argon2, a wrong key told on opening, and backups with
  the older key protection.
- `test_file_backup_manager.cpp` — the file backend: folder
  initialization/permissions, listing, backup lifecycle, and metadata.
- `test_s3_backup_manager.cpp` — the S3 backend, against an S3 storage in
  memory: deleting names that hold only metadata, and earlier versions;
  creating a backup under a name that is taken or cannot be checked; the
  checksum of the data object, with storage that keeps it, ignores it, refuses
  it, or tells one of the parts; reads and uploads while the storage is busy,
  and a check of a backup on storage that is down.
- `test_retry.cpp` — `RequestRetry`: which errors are tried again, for how
  long, and what ends the pauses.
- `test_backup_manager_factory.cpp` — `createBackupManager` mode
  dispatch and error handling.
- `test_chain_decoder.cpp` — the chain plan, and `ChainDecoder` in both
  modes: the merged image, chunks fetched ahead and dropped, the cache's
  eviction, neighbouring chunks fetched with one read, failed and cancelled
  loads while chunks are in flight.
- `test_backup_check.cpp` — `checkDataRanges`: merged reads, damage reported
  for the damaged chunk alone, and a request to stop; the check of the data
  file by its size and checksum.

Run them with:

```sh
ctest --test-dir build -L unit
```

### `btest` end-to-end utility ([test/btest/](test/btest/))

A small CLI (`btest`) that exercises a real `IBackupManager` against a
live folder or S3 bucket:

```
btest [options] <bucket/dir> <command> [parameters]
  Options:
    -f, --file     Use a local folder instead of an S3 bucket
    -c, --create   Create the folder/bucket when it is missing
  Commands:
    list [<path>]
    backup <path> <name>
    restore <path> <name>
    remove <path> <name>
    crypto <path> <name>
```

[scripts/tests.sh](scripts/tests.sh) drives `btest` through a black-box test
suite (repository setup/permissions, backup/list/restore, encryption,
removal, and failure cases) against a throwaway temporary folder for the
file backend, and optionally against S3:

```sh
scripts/tests.sh --build            # configure, build, and run
ABR_TEST_S3_BUCKET=my-bucket scripts/tests.sh   # also exercise the S3 backend
```

## Authors and license

abr-backup-lib is developed by [AltaStor.com](https://altastor.com), copyright © 2026 Norvitex OÜ.
It is licensed under the [Apache License, Version 2.0](LICENSE), marked in the source files with an
`SPDX-License-Identifier: Apache-2.0` line.
A redistribution keeps the attribution in [NOTICE](NOTICE).

The dependencies keep their own licenses: 
- the AWS SDK for C++ and OpenSSL 3 under Apache 2.0,
- Zstd under BSD-3-Clause,
- Crc32c under BSD-3-Clause, which also covers the copy bundled in [third_party/crc32c](third_party/crc32c).
- GoogleTest, under BSD-3-Clause, is used by the unit tests only and is not linked into the library.
