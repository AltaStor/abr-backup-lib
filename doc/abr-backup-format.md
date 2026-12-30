# ABR Backup Format v1.0

This document describes version 1.0 of the `.abr` backup format.
That is the format this library (`backuplib`) writes and reads, and the one `abr-vmdk-tool` and `abr-vhdx-tool`
store their backups in.

## Contents

- [Overview](#overview)
- [Repository layout](#repository-layout)
- [Index file (.abri)](#index-file-abri)
  - [IndexHeader (4096 bytes)](#indexheader-4096-bytes)
  - [IndexRecord (32 bytes)](#indexrecord-32-bytes)
- [Data file (.abrd)](#data-file-abrd)
  - [Chunking and zero-block elimination](#chunking-and-zero-block-elimination)
- [Encryption](#encryption)
- [Integrity](#integrity)
- [Full and incremental backups](#full-and-incremental-backups)
- [Write and commit protocol](#write-and-commit-protocol)
- [Metadata (.abrm)](#metadata-abrm)
- [Immutability (S3 Object Lock)](#immutability-s3-object-lock)
- [Reading a backup](#reading-a-backup)
- [Limitations and compatibility notes](#limitations-and-compatibility-notes)
- [Source references](#source-references)

## Overview

An ABR backup is a sector-level image of one disk.
The image is split into chunks, and all-zero chunks are left out.
Each chunk that remains is stored with a CRC32C checksum, optionally Zstd-compressed and AES-256-GCM-encrypted.
One backup is made of up to three objects that share a base name:

| Object | Required | Contents |
| --- | --- | --- |
| `<name>.abri` | yes | **Index.** A fixed 4096-byte header followed by one 32-byte record per stored chunk. It says where each chunk sits in the data file and where it belongs in the disk image. The index is what makes a backup exist. |
| `<name>.abrd` | yes | **Data.** The stored chunk bytes, written back to back with no framing, padding or header. |
| `<name>.abrm` | no | **Metadata.** An opaque blob that the format never interprets, for example the JSON manifest a backup server keeps about the disk. |

A backup is either **full**, holding the whole disk, or **incremental**, holding only the blocks that changed since its
parent.
An incremental cannot be restored on its own.

## Repository layout

A repository is a local folder (`file` backend) or an S3 bucket (`s3` backend).
Backups live under an optional sub-path, so each object of a backup is found at `<path>/<name><ext>`, or at
`<name><ext>` when the path is empty.
On S3 that string is the object key.

```text
<repository>/
  <path>/
    web01-sda.abri        index
    web01-sda.abrd        data
    web01-sda.abrm        metadata (optional)
    web01-sda-inc1.abri
    web01-sda-inc1.abrd
```

- **Listing.** A backup is listed when its `.abri` exists.
  A data file with no index is not a backup: it is the leftover of a run that died before it committed.
  On the file backend the index of a backup that is being written is `<name>.abri.tmp`, which is not listed either.
- **Naming.** The base name plus `.abrd` must fit in 3519 bytes, the size of the name list in the index header.
  Longer names are refused when the backup is created.
- **No overwrite.** Creating a backup fails if its index already exists, on both backends.
  On S3 it also fails if its data object exists, or if the storage does not answer whether one of them does.
  On the file backend it also fails while `<name>.abri.tmp` exists: another run is writing the backup, or a run that
  was killed left the file, and the backup has to be deleted before it is written again.
- **File backend permissions (POSIX).** Folders are created as `0750` and files as `0640`.
  An existing repository folder more permissive than `0750` is refused, or tightened when the caller asked for the
  folder to be set up.
  On Windows the folder ACL decides access instead.
- **Delete.** Deleting a backup removes `.abri`, `.abrd` and `.abrm` by name, in this order.
  On the file backend `<name>.abri.tmp` goes after the index.
  While the index cannot be removed, for example under Object Lock, the other files are kept.
  It does not need a readable index, so it also cleans up the leftovers of an interrupted run.
  On S3 it also aborts any pending multipart upload of the data object.
  In a versioned bucket it deletes the earlier versions of the three objects as well, since metadata that was saved
  more than once would otherwise come back.
  It fails while Object Lock holds one of these versions.

## Index file (.abri)

All integers are **little-endian**.
The structures are written as their in-memory image on x86-64 (GCC and MinGW), with natural alignment, and the
library refuses to build on a big-endian host.
The offsets below are the on-disk contract.

```text
offset 0       +------------------------------+
               | IndexHeader       4096 bytes |
offset 4096    +------------------------------+  <- index_offset
               | IndexRecord[0]      32 bytes |
               | IndexRecord[1]      32 bytes |
               | ...                          |
               | IndexRecord[index_count - 1] |
               +------------------------------+  file size = 4096 + 32 * index_count
```

### IndexHeader (4096 bytes)

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `signature` | ASCII `abrindex`, not NUL-terminated. |
| 8 | 2 | `version` | Format version, `1`. Readers reject any other value. |
| 10 | 1 | `compression` | `0` means raw. `1` to `22` means Zstd at that level. The level is recorded for information only, since decompression does not need it. The header comment says 1 to 9, but the code accepts the whole Zstd range. |
| 11 | 1 | `encryption` | `0` means none. `1` means AES-256-GCM. Readers reject other values. |
| 12 | 4 | `header_crc32c` | CRC32C of all 4096 header bytes, computed with this field set to zero. Readers always check it. |
| 16 | 8 | `image_size` | Size of the original disk in bytes, which is `sectors × sector_size`. Readers get the sector count by dividing it by `sector_size`. |
| 24 | 2 | `sector_size` | Logical sector size, `512` or `4096`. Readers reject anything else. |
| 26 | 2 | `phy_sector_size` | Physical sector size, a non-zero multiple of `sector_size`. |
| 28 | 4 | `index_count` | Number of index records. It can be `0`, for an empty disk or a no-change incremental. Writers store at most 134,217,727, see [Limitations](#limitations-and-compatibility-notes). |
| 32 | 4 | `index_offset` | Offset of the first record from the start of the file. Always `4096` today, and readers seek to it. |
| 36 | 4 | `index_crc32c` | CRC32C over all `32 × index_count` record bytes. `0` when there are no records. Readers check it whenever there are records. |
| 40 | 4 | `min_data_block` | Minimum data block size the writer was given. `0` means no minimum. It raises the zero-block detection granularity, described below. |
| 44 | 4 | `max_data_block` | Maximum original length of a chunk. `0` means no limit. Restore uses it as its read buffer size, falling back to 4 MiB when it is zero. |
| 48 | 4 | `data_file_names_offset` | Offset of `data_file_names` from the start of the header, which is `576`. |
| 52 | 1 | flags | Bit 0 is `incremental`: `0` means full, `1` means incremental. Bit 1 is `key_wrap`: how `encryption_key` is wrapped, `1` in every encrypted backup written today and `0` in older ones and in unencrypted ones. Bits 2 to 7 are reserved and must be zero; readers refuse a backup that has one of them set. |
| 53 | 1 | `key_passes` | Argon2id passes of the key derivation, when `key_wrap = 1`. Otherwise zero. Writers store `3`, readers accept `1` to `16`. |
| 54 | 2 | `key_memory` | Argon2id memory of the key derivation in MiB, when `key_wrap = 1`. Otherwise zero. Writers store `64`, readers accept `1` to `1024`. |
| 56 | 8 | `reserved` | Must be zero. |
| 64 | 32 | `encryption_key` | The wrapped data encryption key, when `encryption = 1`. Otherwise zero. See [Encryption](#encryption). |
| 96 | 16 | `encryption_iv` | Random IV of this backup, when `encryption = 1`. Otherwise zero. With `key_wrap = 1` it is also the salt of the key derivation. |
| 112 | 8 | `orig_data_size` | Sum of `orig_length` over all records, which is the bytes of data the backup holds. Readers refuse a backup whose records add up to another number. |
| 120 | 8 | `stored_data_size` | Sum of `chunk_length` over all records, which equals the size of the data file. It counts the bytes after compression and encryption, GCM tags included. Readers check it as well. |
| 128 | 16 | `encryption_key_tag` | AES-GCM tag of `encryption_key`, when `key_wrap = 1`. Otherwise zero. |
| 144 | 432 | `reserved1` | Must be zero. |
| 576 | 3520 | `data_file_names` | List of NUL-terminated UTF-8 data file names. Today it always holds one entry, `<name>.abrd`, and the rest is zero. |

### IndexRecord (32 bytes)

One record describes one stored chunk.
Records appear in the order the chunks were written, so `chunk_offset` increases and the chunks tile the data file
without gaps.
The tools write in increasing disk offset order, but readers do not depend on that.

Readers refuse a backup in which a record

- has an `orig_length` or a `chunk_length` of zero,
- reaches past `image_size`,
- has a `chunk_offset` other than the end of the chunk before it, or other than `0` in the first record,
- covers a part of the disk that another record covers as well.

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `chunk_offset` | Byte offset of the chunk in the data file. |
| 8 | 4 | `chunk_length` | Stored length of the chunk in the data file, after compression and encryption. It includes the 16-byte GCM tag when the backup is encrypted. |
| 12 | 4 | `chunk_crc32c` | CRC32C of the stored bytes, exactly as they are in the data file. Readers always check it. |
| 16 | 8 | `orig_offset` | Byte offset of the data in the original disk image. |
| 24 | 4 | `orig_length` | Length of the data in the original image, before compression. A chunk therefore covers less than 4 GiB of the disk. |
| 28 | 1 | `file_id` | Index into `data_file_names`. Always `0`; readers refuse a backup with any other value. |
| 29 | 3 | `reserved` | Must be zero. Readers do not look at it, since the first versions of the software stored random bytes there. |

A range of the disk that no record covers reads back as zeros in a full backup, and as *unchanged* in an incremental
one.

## Data file (.abrd)

The data file is the plain concatenation of the stored chunks.
It has no header, no magic and no per-chunk framing; every boundary comes from the index.
An empty backup has an empty data file.

Each stored chunk is produced from `orig_length` bytes of the disk in this order:

```text
disk bytes [orig_offset, orig_offset + orig_length)
   |
   |  compression != 0:  one independent Zstd frame (ZSTD_compress at the header's level)
   v
compressed bytes
   |
   |  encryption == 1:   AES-256-GCM, ciphertext followed by a 16-byte tag
   v
stored bytes  -- chunk_length bytes at chunk_offset in .abrd
   |
   '-- chunk_crc32c = CRC32C(stored bytes)
```

Because every chunk is self-contained, any chunk can be read, checked and decoded independently of the others.

### Chunking and zero-block elimination

The writer receives the disk as a sequence of buffers, each with its disk offset.
The tools read only the allocated ranges the source reports and pass at most 4 MiB at a time, rounded to whole
sectors.
Each buffer is cut into chunks like this:

1. The detection block size is `max(phy_sector_size, 4096, min_data_block)`.
2. **Full backups only:** leading whole blocks that are entirely zero are skipped.
   No record and no data are written for them.
3. The next run of blocks that hold any non-zero byte becomes the chunk, capped at `max_data_block` when that is set.
4. A tail shorter than one block that is all zero is dropped as well.

An **incremental** backup stores every byte it is given, zeros included.
In an incremental a missing block means "unchanged", so a block that changed from data to zeros has to be stored, or
the parent's stale data would survive a restore.

## Encryption

Encryption is per backup and uses a random data encryption key (DEK) that is wrapped with a key derived from the
user's secret (`--key`).

### At backup creation

1. Generate a random 32-byte **DEK** and a random 16-byte **IV** (OpenSSL `RAND_bytes`).
2. Derive the key encryption key: `KEK = Argon2id(secret, salt = IV)`, 32 bytes.
   The secret is taken as raw bytes and the salt is all 16 bytes of the IV.
   Argon2id is version 1.3 as in RFC 9106, with one lane, no secret value and no associated data.
   Its memory is `key_memory` MiB and its passes are `key_passes`: 64 MiB and 3 passes today.
3. Wrap the key: `encryption_key, encryption_key_tag = AES-256-GCM(KEK, nonce, DEK)`.
   The nonce is bytes 0 to 11 of the IV, and no additional authenticated data is used.
   The result is a 32-byte ciphertext and a 16-byte tag.
4. Store `encryption_key`, `encryption_key_tag`, the IV, `key_memory` and `key_passes` in the index header, and set
   the `key_wrap` flag.

A guess of the secret costs one Argon2id run with that memory, and the salt makes the run worth nothing for any other
backup.
The KEK encrypts nothing but this one DEK, so its nonce is never used twice.

### Per chunk

- Cipher: AES-256-GCM with the DEK.
  No additional authenticated data is used.
- Nonce: 12 bytes, the standard GCM nonce length, which writer and reader set explicitly.
  It is bytes 0 to 11 of the header IV, with `orig_offset` XORed into bytes 0 to 7 as little-endian.
  Bytes 12 to 15 of the IV are not part of the nonce.
- Output: ciphertext, which is as long as the plaintext, followed by the 16-byte tag.
  `chunk_length` includes the tag.

Nonces are unique within a backup because each disk offset is stored at most once.
Across backups they are unique because every backup has its own DEK.

### On restore

The reader derives the KEK from the secret it was given, with the costs the header names, and unwraps the DEK.
The tag of the wrapped key tells whether the secret is the right one, also for a backup that stored no chunk.
A wrong secret is not a failure to open the backup: its header and its checksums can still be read, and every
attempt to decrypt a chunk is refused.
The tools refuse a wrong key before any target is opened.

The costs come from a header that whoever can write to the repository can change.
A reader therefore refuses, before it derives anything, a header that asks for more than 1024 MiB or more than
16 passes, or for none.
Changed costs, a changed IV or a changed wrapped key give another KEK or fail the tag, and read as a wrong secret.

### Backups with the older key protection

Encrypted backups written before the `key_wrap` flag existed have it at `0`, with `key_passes`, `key_memory` and
`encryption_key_tag` zero, which is what the reserved bytes held.
Readers still restore them; no writer produces them any more.

1. `KEK = SHA-256(secret)`, where the secret is taken as raw bytes.
2. `DEK = AES-256-CTR(KEK, IV, encryption_key)`, with all 16 bytes of the IV as the initial counter block and no tag.

Such a header holds no key check value, so a wrong secret yields a wrong DEK without any error at unwrap time.
The tools decrypt the first chunk up front and refuse a key that fails it, before any target is opened.
A backup of this kind that stored no chunk gives a key nothing to be tried on.

One SHA-256 has no salt and no work factor, so the secret of these backups can be guessed at the speed of the hash,
for all of them at once.
They keep that weakness for as long as they are stored: copying a chain with `copy` writes a new backup with
the current protection.

## Integrity

| Check | Covers | When it runs |
| --- | --- | --- |
| `header_crc32c` | The 4096-byte header | When the backup is opened |
| `index_crc32c` | All index records | When the backup is opened, if it has records |
| `chunk_crc32c` | Stored chunk bytes | On every chunk read, and on `verify`, which does not decrypt |
| GCM tag | Chunk ciphertext, for authenticity | On every decrypt |
| Zstd size check | The decompressed length must equal `orig_length` | On every decompress |
| Record check | The records describe one data file and parts of the disk that do not overlap, see [IndexRecord](#indexrecord-32-bytes) | When the backup is opened |
| Index digest | The whole index | Where the caller has the digest of the backup it wants |
| Data file check | The size of the data file, and its checksum where the storage keeps one | On a quick check |

All checksums are CRC32C (Castagnoli).
Readers check every one of them; a stored `0` is checked like any other value, never read as "not recorded".
The CRCs detect accidental corruption only.
The index carries no MAC, so only the chunk contents and the wrapped data key are authenticated.

### Index digest

The CRCs of an index can be written again by whoever changes it, and a complete backup in the place of another one has
the right ones anyway.
What tells either is a value kept outside of the repository: the **index digest**, which is the SHA-256 of
the whole `.abri` file, header and records, in lower case hex, as `sha256sum` prints it.
The index holds the CRC32C of every chunk, so the digest of the index stands for the data as well.

The library calculates it when a backup is finalized and when one is opened, and reports it as
`BackupInfo::indexDigest`.
`IBackupManager::readIndexDigest` gives it for any stored index, also a damaged one that no backup can be opened from.
It is not stored in the backup.
A caller records it with the job, and has a later restore, copy or check compare it.
A CRC32C is no protection against someone who makes data to fit it, so in a backup without encryption the digest does
not cover data that was changed to keep its checksums.

### Data file check

The chunks fill the data file, so the CRC32C of the whole file follows from the `chunk_crc32c` and `chunk_length` of
the records alone.
S3 storage can keep the CRC32C of an object, taken when the object arrived, and tells it on a `HEAD` request.
A reader can compare the two with that one request, whatever the size of the backup:

| Found | Result |
| --- | --- |
| The size of the data file is another one than `stored_data_size` | The data is not the one of this backup |
| The checksums are equal, or the backup has no data | The storage was given the right data |
| They differ, and the storage says that its value is the one of the whole object (`FULL_OBJECT`) | The data is not the one of this backup |
| They differ, and the storage does not say what its value is of; or it has none | Not checked |

Equal checksums prove that the right data was stored.
They do not prove that the storage still holds it intact, which only a read of the data does.
Storage without such checksums, and the file backend, can only compare the size.

## Full and incremental backups

- A **full** backup describes the whole disk. Uncovered ranges are zeros.
- An **incremental** backup has the `incremental` bit set and holds only changed blocks, from VMware CBT or Hyper-V
  RCT. Uncovered ranges are unchanged.
- **No parent link.** The format records nothing that ties an incremental to its parent: no parent name, no change id,
  no image identity.
  The chain is whatever order the caller supplies.
  Restore applies the full backup and then each incremental onto the same target with `--force`.
  `copy --source-names` merges a chain into a new full backup, with later backups winning where they overlap.
- What the tools can check is that the first backup in a chain is full, that every later one is incremental, and that
  all of them have the same `sector_size` and sector count.

## Write and commit protocol

A backup becomes visible atomically, through its index:

1. Create the index object, failing if it already exists, and the data object.
   On S3 the data object is a multipart upload, for which the writer asks the storage to keep the CRC32C of the whole
   object (`x-amz-checksum-algorithm: CRC32C`, `x-amz-checksum-type: FULL_OBJECT`).
   Storage that refuses such an upload gets one without checksums.
   On the file backend the index is created as `<name>.abri.tmp`, failing if that file exists.
2. Stream chunks into the data object.
   On S3 they are buffered into parts. S3 takes 10,000 of them in one upload, so their size is planned from the size of
   the disk: up to about 47 GiB every part is 5 to 8 MiB, and for a larger disk each part is a little larger than the
   one before it, at most 5 GiB.
   A disk over 47 TiB does not fit into one upload and is refused before anything is written.
   Each part goes with its CRC32C, so storage that knows checksums refuses a part that arrives damaged.
   Completing the upload names the checksums of all parts again, as such storage asks for.
3. Close the data object.
   On S3 this completes the multipart upload.
   On the file backend the data file is flushed to stable storage.
4. Only then write the whole index, header and records, in one write, and close it.
   On S3 this is a single `PutObject`.
   On the file backend the index is flushed, renamed to `<name>.abri`, and its folder is flushed.
   A flush that fails fails the backup.

Any failure, abort or interruption before step 4 completes removes what was written, index first, so a listed backup
is never one that cannot be restored.
If even that cleanup fails, the library reports that the partial backup has to be deleted by hand.

A run that is killed removes nothing.
On the file backend it leaves `<name>.abri.tmp` and a part of the data file, and on S3 a pending multipart upload.
No listing shows them, and deleting the backup by name removes them.

## Metadata (.abrm)

The metadata blob is stored and returned byte for byte through `meta_save` and `meta_load`.
It is written separately from the backup, has no header or checksum, is not encrypted, and is not carried over by
`copy`.
A name may hold the metadata alone, without `.abrd` and `.abri`, for example a manifest of a whole VM stored next to
the backups of its disks.
Consumers that store JSON in it own that schema.

## Immutability (S3 Object Lock)

Retention is a property of the storage, not of the format: the index header has no retention field.
On a bucket with Object Lock, `.abrd` and `.abri` are written with the requested mode, `GOVERNANCE` or `COMPLIANCE`,
and a retain-until date.
`retention` later applies the same hold to all three objects, including `.abrm` when it exists.
The `.abri` object decides what a name holds: with it, `.abrd` must be there as well; without it, the name holds only
metadata, and `.abrm` alone is held.
Readers report the retention found on the `.abri` object as the backup's retention.

## Reading a backup

1. Read the first 4096 bytes of `<name>.abri`.
   Check the signature, `version == 1` and `header_crc32c`.
2. Validate `sector_size` (512 or 4096), `compression` (22 or less) and `encryption` (1 or less).
   Refuse a header with a reserved flag set, or with `key_wrap` set and no encryption or costs outside the limits.
   If the backup is encrypted, unwrap the DEK the way `key_wrap` says.
3. Read `index_count × 32` bytes at `index_offset`, and check `index_crc32c` when there are records.
   Refuse a backup with more than 134,217,727 records.
   A changed header can still claim almost 4 GiB of them.
   Make sure that the file is long enough before reserving memory for a large number of records, and stop at the first
   record without a length: a sparse file has any length and holds nothing.
   Refuse the backup if any record has a `file_id` other than `0`, if the records break one of the rules under
   [IndexRecord](#indexrecord-32-bytes), or if they do not add up to `orig_data_size` and `stored_data_size`.
   Compare the [index digest](#index-digest) with the one that was recorded, where there is one.
4. Open `<name>.abrd`.
   The reader derives this name from the base name and does not consult `data_file_names`.
5. For each record, read `chunk_length` bytes at `chunk_offset`, check `chunk_crc32c`, decrypt, decompress, and write
   `orig_length` bytes at `orig_offset` on the target.

## Limitations and compatibility notes

- **Byte order and layout** are the x86-64 little-endian struct image, and the library refuses to build on a
  big-endian host.
  A big-endian or differently packed implementation must serialise field by field at the offsets above.
- **The GCM nonce is 12 bytes.**
  Bytes 12 to 15 of `encryption_iv` are part of the Argon2id salt but of no nonce.
  In a backup with the older key protection they are the end of the 16-byte CTR counter block.
- **Older encrypted backups derive their key with a single unsalted SHA-256** of the secret, with no work factor.
  See [Backups with the older key protection](#backups-with-the-older-key-protection).
- **The key derivation needs memory.**
  Opening an encrypted backup with its key takes 64 MiB for a fraction of a second, once per backup of a chain.
- **Multi-file support is reserved but unused.**
  `file_id`, the `data_file_names` list and `INDEX_FILE_MAX_FILES = 256` anticipate a backup split across several
  data files.
  Writers always produce one data file; readers open only that one and refuse records with a non-zero `file_id`.
- **A backup has at most 134,217,727 chunks.**
  A writer that needs more fails and leaves nothing behind.
  The records of one more would take 4 GiB, a size that versions of the software up to 26.12 computed in 32 bits:
  they would open such a backup as one without most of its data.
  The records stay in memory while a backup is written, 32 bytes each, and twice as much when the index is stored.
  Readers refuse a header that claims more.
- **Write alignment is not recorded.**
  `BackupInfo.alignment` is validated at creation (1 MiB or less) but is not stored in the header and does not affect
  the layout.
- **Versioning.** Readers accept exactly version 1.
  Any change to the layout or the meaning of an existing field needs a new version number.
  New optional data can use the reserved areas, which writers zero today.
  The key protection was added this way, with a flag and three fields in reserved bytes.
  A reader older than the flag does not look at it: it unwraps the DEK the older way, gets a wrong one, and reports
  that the key does not decrypt the backup.
  Readers from the flag on refuse a header with a reserved flag set, so that the next addition is told as such.

## Source references

- [inc/abr_backup_format.h](../inc/abr_backup_format.h): the on-disk structures and constants
- [src/crc32c_combine.h](../src/crc32c_combine.h): the checksum of the data file from the ones of its chunks
- [src/backup_core.cpp](../src/backup_core.cpp): chunking, compression, encryption, the commit protocol and the reader
- [src/file_backup.cpp](../src/file_backup.cpp), [src/s3_backup.cpp](../src/s3_backup.cpp): the storage backends
- [test/unit/test_index_format.cpp](../test/unit/test_index_format.cpp): tests that pin the binary layout
- [test/unit/test_encryption.cpp](../test/unit/test_encryption.cpp): tests that pin the key and nonce derivation
