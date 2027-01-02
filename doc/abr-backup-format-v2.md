# ABR Backup Format v2.0

This document describes version 2.0 of the `.abr` backup format.
Version 2 keeps the data of backups in a **block store**: every block of a disk is one object, named by a hash of its
content, and a backup is an index of block names.
Blocks are shared by all backups that use one store, so data that is stored once is not stored again.

Version 1.0, one index and one data file per backup, is described in [abr-backup-format.md](abr-backup-format.md).
It stays readable for good, and a repository can hold backups of both versions.

The library has the blocks, the store description, the index and the block stores on files and on S3 of version 2,
with tests that pin their layouts, makes stores, writes and reads backups of this version, merges a chain into
a full, takes the blocks of a session into their store, removes the blocks that no backup names, checks a store,
holds backups with their blocks under Object Lock, and goes back to an older version of a block whose newest one is
not the block.

## Contents

- [Overview](#overview)
- [Repository layout](#repository-layout)
- [Blocks](#blocks)
  - [Block names](#block-names)
  - [Block object](#block-object)
  - [Compression](#compression)
  - [Encryption of a block](#encryption-of-a-block)
  - [Decoding and the check of a block](#decoding-and-the-check-of-a-block)
- [Block store](#block-store)
  - [Store description (.store.abrs)](#store-description-storeabrs)
  - [Folders of a store](#folders-of-a-store)
  - [.counter](#counter)
  - [Hidden blocks](#hidden-blocks)
  - [New blocks of a session](#new-blocks-of-a-session)
- [Keys](#keys)
- [Index file (.abri)](#index-file-abri)
  - [IndexHeader (4096 bytes)](#indexheader-4096-bytes)
  - [IndexRecord (40 bytes)](#indexrecord-40-bytes)
  - [Kinds of backups](#kinds-of-backups)
  - [Parent](#parent)
- [Integrity](#integrity)
  - [Index digest](#index-digest)
- [Writing a backup](#writing-a-backup)
  - [Blocks on S3](#blocks-on-s3)
  - [Blocks on the file backend](#blocks-on-the-file-backend)
  - [Commit](#commit)
  - [Merging a chain](#merging-a-chain)
- [Reading a backup](#reading-a-backup)
- [Removing blocks](#removing-blocks)
- [Checking a store](#checking-a-store)
- [Immutability (S3 Object Lock)](#immutability-s3-object-lock)
- [Limitations and compatibility notes](#limitations-and-compatibility-notes)
- [Source references](#source-references)

## Overview

An ABR backup is a sector-level image of one disk.
In version 2 the image is cut into **blocks** of one size, and all-zero blocks are left out.
Each block that remains is stored as one object in a block store, under a name that is a hash of its content, optionally
Zstd-compressed and AES-256-GCM-encrypted.
A block that the store holds already is not written again, whichever backup stored it.

| Object | Contents |
| --- | --- |
| `<name>.abri` | **Index.** A fixed 4096-byte header followed by one 40-byte record per block, compressed. A record gives the number of a block on the disk and the name of the block. The index is what makes a backup exist. |
| `<name>.abrm` | **Metadata**, optional. An opaque blob, as in version 1. |
| `<store>/3f/a9/3fa9…c2` | **Block.** A 32-byte header and the stored bytes of one block. It belongs to the store and not to a backup. |
| `<store>/.store.abrs` | **Store description.** The block size, the way blocks are named and, for an encrypted store, the wrapped key. |

A backup has no data file.
It is **full**, listing every block of the disk that holds data, or **incremental**, listing the blocks that changed
since its parent, which it names.
A full that was made by merging the indexes of a chain, without a read of any data, is a **merged full**.

## Repository layout

A repository is a local folder (`file` backend) or an S3 bucket (`s3` backend), as in version 1.
The format fixes the layout of a store and how an index names its store and its parent.
A store lies in a folder `.blocks`, and the backups that use it lie in the folder of that `.blocks` or below it.
Everything else about where backups and stores lie is up to the caller.
This is the layout a backup server uses:

```text
<repository>/
  .blocks/
    <store ID>/                   a common store, shared by jobs
  <job>/
    .blocks/
      <store ID>/                 a block store of the job
        .store.abrs               store description, written once
        .counter                  counter of removals
        3f/a9/3fa9...c2           one object per block, in two folder levels
        .trash/3f/a9/3fa9...c2    hidden blocks, where the storage keeps no versions
    <VM>/
      <session>/
        manifest.abrm
        scsi0.abri                index: store ../../.blocks/<store ID>, parent ../<session>/scsi0
        .blocks/3f/3fa9...c2      file backend: new blocks on their way into the store
```

- **Dot names.** Every folder and file of the format whose name is not a backup starts with a dot: `.blocks`,
  `.store.abrs`, `.counter`, `.trash`.
  In a store, the block folders `00` to `ff` are the only names without one.
- **Listing.** A backup is listed when its `.abri` exists, as in version 1.
  A recursive listing does not enter a folder named `.blocks`, so it never walks a store.
  On S3, where a listing returns the keys of a whole prefix in their order, it goes on behind such a folder as soon as
  it meets one: the keys of `.blocks/` all come before `.blocks0`, so a store costs one more request, whatever its size.
- **No overwrite.** Creating a backup fails if its index exists.
  A stored block is never replaced by other content.
- **Delete.** Deleting a backup removes `.abri` and `.abrm`.
  It removes no block: blocks are removed from a store as a whole, see [Removing blocks](#removing-blocks).

## Blocks

- All blocks of a store have one size, the **block size**: 64 KiB, 128 KiB, 256 KiB, 512 KiB, 1 MiB, 2 MiB or 4 MiB.
  The store description records it, and every index of the store repeats it.
- Block `n` covers the bytes `n × block_size` to `(n + 1) × block_size` of the disk image.
  The last block of an image whose size is not a multiple of the block size is shorter.
- A writer that is given only a part of a block, as an incremental read of changed ranges gives it, completes the block
  from the source disk before it is named and stored.
  It never completes a block from the repository.
- **A block of zeros is not stored.**
  A full backup has no record for it.
  An incremental backup records it with a flag, the highest bit of the record's block number, which says that the
  place holds zeros now.

### Block names

The name of a block is 32 bytes, written as 64 lower case hex digits where it is a file name or an object key.

| `name_algorithm` | Store | Name |
| ---: | --- | --- |
| `0` | not encrypted | SHA-256 of the block's content |
| `1` | encrypted | HMAC-SHA-256 of the block's content under the names key of the store, see [Keys](#keys) |

The content is the bytes of the block as they are on the disk, before compression and encryption: `block_size` bytes,
or fewer for the last block of the image.
Two blocks of a store with one name hold the same content.
A keyed name tells nothing about the content to who does not hold the key, and only a holder of the key can make the
name that a given content has.

### Block object

A block object is a 32-byte header followed by the payload and, in an encrypted store, a 16-byte tag.
All integers are **little-endian**.

```text
offset 0    +------------------------------+
            | BlockHeader         32 bytes |
offset 32   +------------------------------+
            | payload                      |   the content, or its Zstd frame; encrypted in an encrypted store
            +------------------------------+
            | tag                 16 bytes |   encrypted stores only
            +------------------------------+
```

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 4 | `signature` | ASCII `abrb`. |
| 4 | 1 | `version` | Version of the block object, `1`. Readers refuse any other value. |
| 5 | 1 | `compression` | How the payload is packed: `0` means raw, `1` means one Zstd frame. Readers refuse other values. |
| 6 | 1 | `encryption` | `0` means none, `1` means AES-256-GCM. It equals the `encryption` of the store. |
| 7 | 1 | `level` | The compression level the writer was set to, a signed byte: `0` for none, `1` to `22` for Zstd, `-1` to `-7` for Zstd's fast levels. A decoder does not need it. A writer needs it to make the same object again, see [Blocks on S3](#blocks-on-s3). |
| 8 | 4 | `orig_length` | Length of the content in bytes. At most the block size, and never zero. |
| 12 | 4 | `encoding` | What produced the payload: the version number of the Zstd library the writer packed with, `major × 10000 + minor × 100 + release`, and `0` when `level` is `0`. A decoder does not need it. |
| 16 | 12 | `nonce` | The GCM nonce of the payload in an encrypted store. Otherwise zero. |
| 28 | 4 | `reserved` | Must be zero. Readers refuse a header that has a bit set here. |

The object is at most `32 + orig_length + 16` bytes, since a payload is never longer than its content.

### Compression

- With `level = 0` the payload is the content, and `compression` is `0`.
- With another level the writer packs the content into one Zstd frame with `ZSTD_compress` at that level: default
  parameters, one thread, no dictionary, the content size in the frame header and no checksum.
  If the frame is shorter than the content, it is the payload and `compression` is `1`.
  If it is not, the payload is the content and `compression` is `0`, while `level` and `encoding` still say what
  was tried.
- Zstd is the only algorithm.
  `compression` leaves room for another one, which needs no new format, only readers that know it.

So a writer makes **the same object from the same content** whenever the level and the Zstd version are the same.
Two writers with different levels or versions may make different objects of one block.
Either object decodes to the content, and a store keeps whichever came first.

### Encryption of a block

In an encrypted store the payload is encrypted with AES-256-GCM.

1. `block key = HMAC-SHA-256(blocks key, name)`, 32 bytes.
   A key therefore encrypts the objects of one content only.
2. `nonce = first 12 bytes of HMAC-SHA-256(nonces key, header bytes 0 to 15 ‖ plaintext payload)`.
   The same payload under the same header gives the same nonce, and so the same object.
   Another payload of the same content, as another level or Zstd version makes it, gives another nonce.
   A nonce is therefore not used twice with one key for different data.
3. `ciphertext, tag = AES-256-GCM(block key, nonce, plaintext payload)`, with header bytes 0 to 15 as additional
   authenticated data.
   The ciphertext is as long as the plaintext and takes its place, followed by the 16-byte tag.

The blocks key and the nonces key come from the key of the store, see [Keys](#keys).

### Decoding and the check of a block

1. Check the header: signature, version, known `compression` and `encryption`, zero `reserved`, and an `orig_length`
   from 1 to the block size.
2. In an encrypted store, derive the block key from the name the block was asked for by, and decrypt.
   A tag that does not match refuses the block.
3. With `compression = 1`, decompress. The frame must yield exactly `orig_length` bytes.
4. **Compute the name of the content again and compare it with the name the block was asked for by.**
   A block that fails is not used.

Step 4 is the check of restored data, in unencrypted stores too.
It takes the place of the CRC32C of version 1 and cannot be met by someone who changes a block, short of a second
content with the same SHA-256.
Checking a block therefore needs the key of an encrypted store.
Without the key a reader can tell only that a named block is stored and has a plausible size, from 33 bytes to
`32 + block_size + 16`.

## Block store

A store is a folder, or a key prefix on S3, with the description, the blocks in their folders and the few names that
start with a dot.
All blocks of a store have one block size and one way of naming, so a name is enough to find a block, and no map of
blocks is kept anywhere.

### Store description (.store.abrs)

512 bytes, written once when the store is made and never changed.
A store is made in the folder `.blocks` of the folder it is for, which is that of a job, or the top of the repository
for a common store.
Whoever makes a store draws its ID at random and writes the description as the first object of the folder
`<store ID>`: on S3 with `If-None-Match: *`, on the file backend flushed and then given its name, which fails if
the name is taken.
All integers are little-endian, with natural alignment.

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `signature` | ASCII `abrstore`. |
| 8 | 2 | `version` | Version of the store, `1`. Readers refuse any other value. |
| 10 | 1 | `name_algorithm` | `0` means SHA-256, `1` means HMAC-SHA-256. |
| 11 | 1 | `encryption` | `0` means none, `1` means AES-256-GCM. Today `encryption` and `name_algorithm` are both `0` or both `1`, and readers refuse other pairs. |
| 12 | 4 | `header_crc32c` | CRC32C of all 512 bytes, computed with this field set to zero. |
| 16 | 4 | `block_size` | Block size in bytes, one of the seven sizes. |
| 20 | 1 | `kind` | `0` means the store of one job, `1` means a common store. Information for the caller. |
| 21 | 1 | `key_passes` | Argon2id passes of the key derivation, in an encrypted store. Otherwise zero. Writers store `3`, readers accept `1` to `16`. |
| 22 | 2 | `key_memory` | Argon2id memory of the key derivation in MiB, in an encrypted store. Otherwise zero. Writers store `64`, readers accept `1` to `1024`. |
| 24 | 8 | `created` | When the store was made, in seconds since the Unix epoch (UTC). Information. |
| 32 | 16 | `store_id` | The ID of the store: a random UUID, as the 16 bytes that its text form spells. The folder of the store has the text form as its name, lower case with dashes. |
| 48 | 16 | `key_salt` | Random, in an encrypted store. Otherwise zero. Salt of the key derivation; its bytes 0 to 11 are the nonce of the wrapped key. |
| 64 | 32 | `wrapped_key` | The key of the store, encrypted, in an encrypted store. Otherwise zero. |
| 96 | 16 | `wrapped_key_tag` | AES-GCM tag of `wrapped_key`. Otherwise zero. |
| 112 | 80 | `owner` | NUL-terminated UTF-8, the ID of the server that made the store. It may be empty. Information for the caller. |
| 192 | 320 | `reserved` | Must be zero. Readers refuse a description that has a bit set here. |

A reader refuses a store whose folder name is not the text form of `store_id`.

### Folders of a store

- A block with the name `3fa9…c2` is the object `<store>/3f/a9/3fa9…c2`: the first two bytes of the name are its two
  folder levels.
  That makes 65,536 folders, each with a 65,536th of the blocks.
- On the file backend a folder is made when its first block arrives.
  On S3 the levels are a part of the key.
- The block folders are the only names in a store that do not start with a dot.
  A listing of the keys after `<store>/0`, or one per first hex digit, returns blocks and nothing else, whatever a later
  version adds to a store.
- A pass over all blocks on S3 lists without a delimiter, 1,000 keys per request, and not folder by folder.
- On the file backend a writer leaves a file that ends in `.tmp` beside a block until the block is whole.
  Such a file is no block, and one that a killed writer left is removed with the unused blocks.

### .counter

The counter of the store tells writers that blocks were hidden, see [Removing blocks](#removing-blocks).
Whoever hides blocks adds one to it before the first block and once more after the last, so that a writer that ends
meanwhile and one that ends later both learn of it.
It is a decimal number in ASCII digits followed by a line feed, and a store without the file has the counter `0`.
Only what hides blocks writes it.

### Hidden blocks

Blocks are removed in two steps: a block is **hidden** first, which can be undone, and **purged** later.
For a writer a hidden block is not stored.

| Storage | Hidden | Put back | Purged |
| --- | --- | --- | --- |
| S3 bucket with versions | A delete marker on the name | The delete marker is deleted | Every version of the name is deleted |
| S3 bucket without versions | Copied to `<store>/.trash/3f/a9/<name>`, then deleted | Copied back, then the copy deleted | The copy is deleted |
| File backend | Renamed to `<store>/.trash/3f/a9/<name>` | Renamed back | The file is deleted |

`.trash` has the folder levels of the store.
The moment a block was hidden is the time the storage gives for the delete marker or for the object in `.trash`;
on the file backend the file gets that time when it is renamed.
A bucket that does not tell whether it keeps versions is treated as one without them, which loses nothing where it
keeps them after all, and a block in `.trash` is looked for in every bucket.

### Damaged blocks

A block that turned out not to be the block of its name is hidden as well, and noted: an empty object
`<store>/.damaged/3f/a9/<name>`.
The note keeps the block from being put back, so the next backup of its content stores it again.
It goes when the block was stored again, or with the purge of the hidden block.

### New blocks of a session

On the file backend a writer that shares the repository with others does not write into a store.
It puts its new blocks below the folder `.blocks` beside its index, `<folder of the index>/.blocks/3f/<name>`, with one
folder level, or with two, `.blocks/3f/a9/<name>`, when it has many blocks to write.
Whoever owns the store then decodes and checks each of these blocks and moves it into the store.
The levels are not a part of the format: a block is taken by its file name, 64 hex digits, wherever it lies below
`.blocks`, and files with other names are not blocks.

The owner takes the blocks of a session in this order:

1. Read every file below `.blocks`, decode it and compare it with its name, which needs the key of an encrypted store.
   If one is not the block of its name, or has no name of a block, none of them goes into the store.
   Files that end in `.tmp` are what the writer did not finish, and are removed.
2. Flush the blocks, as a writer of the store does before it names a block.
3. Rename each block to its place in the store.
   A name that the store has already is left as it is, and the copy of the session is removed.
4. Remove the folder `.blocks` of the session.

Until then the backups of the session cannot be read, since their blocks are not in the store.
A run that was broken off is run again, and goes on where it stopped.

## Keys

An encrypted store has one key, the **store key**: 32 random bytes, made when the store is made.
It never changes, and every other key of the store is derived from it.

**Wrapping.** The store key is stored in the description, wrapped with a key derived from the user's secret:

1. `KEK = Argon2id(secret, salt = key_salt)`, 32 bytes, with `key_memory` MiB and `key_passes` passes.
   The secret is taken as raw bytes.
   Argon2id is version 1.3 as in RFC 9106, with one lane, no secret value and no associated data.
2. `wrapped_key, wrapped_key_tag = AES-256-GCM(KEK, nonce, store key)`.
   The nonce is bytes 0 to 11 of `key_salt`.
   The additional authenticated data is bytes 0 to 47 of the description with `header_crc32c` set to zero: the
   signature, the version, the two algorithms, the block size, the kind, the costs, the creation time and the store ID.

The tag tells whether a secret is the right one.
It also ties the fixed fields of the description to the secret, so a description of an encrypted store cannot be given
another block size or another ID by someone who does not know the secret.
A reader refuses costs outside the accepted range before it derives anything.
One Argon2id run opens a store for a whole run of a tool, whatever it reads.

**Derived keys.** Each is 32 bytes, made with HKDF-SHA-256 (RFC 5869) from the store key as input key material, the 16
bytes of `store_id` as salt, and an ASCII label as info:

| Key | Label | Used for |
| --- | --- | --- |
| names key | `abr2 names` | HMAC-SHA-256 of a block's content, which is its name |
| blocks key | `abr2 blocks` | HMAC-SHA-256 of a name, which is the key of that block |
| nonces key | `abr2 nonces` | HMAC-SHA-256 of a header and payload, whose first 12 bytes are the nonce |
| index key | `abr2 index` | HMAC-SHA-256 of an index, see [IndexHeader](#indexheader-4096-bytes) |

The names depend on the store key and not on the secret.
A store that gets a new secret by having its key wrapped again keeps every name.
Two stores never share a name for a content, since each has its own key.

## Index file (.abri)

All integers are **little-endian**.
The header is written as its in-memory image on x86-64, with natural alignment, and the offsets below are the on-disk
contract.

```text
offset 0       +------------------------------+
               | IndexHeader       4096 bytes |
offset 4096    +------------------------------+  <- records_offset
               | records, packed              |  records_size bytes
               +------------------------------+  file size = 4096 + records_size
```

### IndexHeader (4096 bytes)

The first 16 bytes have the layout of version 1, so a reader of either version can tell the other's index.

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `signature` | ASCII `abrindex`, not NUL-terminated. |
| 8 | 2 | `version` | Format version, `2`. |
| 10 | 1 | `compression` | The level the writer of this backup was set to for the blocks it stored, as a signed byte, see `level` in the [block object](#block-object). Information: a block that was stored before keeps its own. |
| 11 | 1 | `encryption` | `0` means none, `1` means AES-256-GCM. It equals the `encryption` of the store. |
| 12 | 4 | `header_crc32c` | CRC32C of all 4096 header bytes, computed with this field set to zero. Readers always check it. |
| 16 | 8 | `image_size` | Size of the original disk in bytes, a multiple of `sector_size`. |
| 24 | 2 | `sector_size` | Logical sector size, `512` or `4096`. |
| 26 | 2 | `phy_sector_size` | Physical sector size, a non-zero multiple of `sector_size`. |
| 28 | 4 | `block_size` | Block size in bytes. It equals the block size of the store. |
| 32 | 8 | `record_count` | Number of records. It can be `0`, for an empty disk or an incremental without changes. |
| 40 | 8 | `records_size` | Length of the packed records in the file. `0` when there are no records. |
| 48 | 4 | `records_offset` | Offset of the packed records from the start of the file. Always `4096`. |
| 52 | 4 | `records_crc32c` | CRC32C of the `records_size` packed bytes. `0` when there are none. |
| 56 | 1 | `kind` | `0` means full, `1` means incremental, `2` means merged full. Readers refuse other values. |
| 57 | 1 | `name_algorithm` | `0` means SHA-256, `1` means HMAC-SHA-256. It equals that of the store. |
| 58 | 1 | `records_compression` | `0` means the records are stored as they are, `1` means as Zstd frames. Writers store `1`. |
| 59 | 5 | `reserved0` | Must be zero. Readers refuse a header that has a bit set here. |
| 64 | 8 | `orig_data_size` | The bytes of disk data the records stand for: the length of its block for every record with a name, nothing for a record of zeros. Readers refuse an index whose records add up to another number. |
| 72 | 8 | `new_blocks` | How many blocks the writer of this backup put into the store. Information. |
| 80 | 8 | `new_stored_size` | The size of these block objects in bytes, headers and tags included. Information. |
| 88 | 8 | `reserved1` | Must be zero. |
| 96 | 16 | `store_id` | The ID of the store that holds the blocks. |
| 112 | 32 | `parent_digest` | The [index digest](#index-digest) of the parent as 32 raw bytes, when `kind` is `1`. For `kind` `2`, the digest of the newest index it was merged from. Otherwise zero. |
| 144 | 32 | `index_mac` | HMAC-SHA-256 of the index, in an encrypted store. Otherwise zero. See below. |
| 176 | 64 | `writer` | NUL-terminated UTF-8, the name and version of the program that wrote the index. Information. |
| 240 | 336 | `reserved2` | Must be zero. Readers refuse a header that has a bit set here. |
| 576 | 256 | `store` | NUL-terminated UTF-8, the folder of the store as a path relative to the folder of this index, see [Paths in a header](#paths-in-a-header). Its last part is the text form of `store_id`. |
| 832 | 3264 | `parent` | NUL-terminated UTF-8, the parent's index without its extension, as a path relative to the folder of this index, when `kind` is `1`. For `kind` `2`, the newest index it was merged from. Otherwise empty. |

**`index_mac`.** The HMAC-SHA-256 under the index key of the 4096 header bytes, taken with `header_crc32c` and
`index_mac` set to zero, followed by the `records_size` packed bytes.
A reader that holds the key of the store refuses an index whose value does not match.
It says that a holder of the key wrote the index, which a digest kept elsewhere cannot say about an index that is met
for the first time, as on an import.

#### Paths in a header

`store` and `parent` are relative to the folder the index lies in, with `/` between their parts.
They may start with parts `..` and hold none after their first other part, of which there is at least one.
No part is empty or `.`, and none holds a backslash or a control character.
A reader resolves them in the repository it has opened and refuses a path that leaves it.

`store` is any number of parts `..`, then `.blocks`, then the ID of the store, and nothing else.
So the store lies in the folder `.blocks` of the folder of the index or of one above it, and every index that names
a store lies below the folder that holds its `.blocks`.
Whoever removes blocks relies on that to find all of them.
Writers and readers refuse an index with another path.

With the layout above, an index in `<job>/<VM>/<session>` has the store `../../.blocks/<store ID>`, or
`../../../.blocks/<store ID>` for a common store, and the parent `../<session of the parent>/<name>`.
So a chain opens from its newest backup alone, and a job folder or a whole repository can be moved or copied as it is.

### IndexRecord (40 bytes)

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | `block` | Bits 0 to 62 are the number of the block on the disk, which covers the image from `number × block_size`. Bit 63 is the `zeros` flag: the block holds zeros. |
| 8 | 32 | `name` | Name of the block. 32 zero bytes in a record of zeros, which has no name. |

Records are sorted by the number of the block, without the flag, and a block has at most one record.
A **record of zeros** is one with the `zeros` flag.
It stands for a block that held data in an earlier backup of the chain and holds zeros now.

Readers refuse an index in which a record

- has a number at or past the end of the image, `number × block_size ≥ image_size`,
- has a number that is not greater than that of the record before it,
- is one of zeros while `kind` is not `1`,
- is one of zeros and has a name, or is not and has a name of 32 zero bytes.

A block number takes 48 bits at most, so the first rule also refuses every other high bit of `block`.
A later version can give such a bit a meaning, and a reader that does not know it will refuse the index.

**Packing.** With `records_compression = 1` the records are stored as Zstd frames, one after the other, which together
hold the `record_count × 40` bytes of the records.
Writers put 65,536 records into a frame, the last one holding the rest, at level 3.
A reader decodes the frames as one stream and checks the records as they come, so it never holds the packed records of
a whole index.
It refuses an index whose frames hold more or fewer bytes than its records take, and a frame that asks for a window of
more than 8 MiB.
Names are hashes and do not compress; block numbers do, so the packed records take about 33 bytes each.

A block without a record reads as zeros in a full backup, and as *unchanged* in an incremental one.

### Kinds of backups

| `kind` | Name | Records | Parent |
| ---: | --- | --- | --- |
| `0` | Full | Every block of the disk that holds data | None |
| `1` | Incremental | Every block that changed since the parent, a block that turned to zeros included | Required |
| `2` | Merged full | As a full. Made from the indexes of a chain: for every block the record of the newest index that has one, without the records of zeros | None; `parent` and `parent_digest` name what it was merged from, and a reader does not open that |

A merged full reads and writes no block, so it is made in the time it takes to read the indexes.
Readers treat it as a full.

### Parent

An incremental names its parent in two ways: by place, in `parent`, and by content, in `parent_digest`.
The parent is a full, a merged full or an incremental of version 2.

A reader refuses a chain in which a parent

- is missing, or is not an index of version 2,
- has another digest than the child records,
- has another `store_id`, `block_size`, `image_size` or `sector_size` than the child.

So a chain can be opened from its newest backup without anything outside of the repository, and an index that was
changed, replaced by that of another chain or removed is told by the backups made after it.
A chain is as long as the caller lets it grow; a merged full starts a new one.

## Integrity

| Check | Covers | When it runs |
| --- | --- | --- |
| `header_crc32c` | The 4096-byte index header, the 512-byte store description | When an index or a store is opened |
| `records_crc32c` | The packed records | When the records are read |
| Record check | Order, range and number of the records, `orig_data_size` | When the records are read |
| `index_mac` | The whole index, for who holds the key of the store | When an index of an encrypted store is opened with the key |
| Index digest | The whole index | Where the caller has the digest of the backup it wants |
| `parent_digest` | The whole index of the parent | When a chain is opened |
| Tag of the wrapped key | The store key and the fixed fields of the description | When an encrypted store is opened |
| GCM tag of a block | Header and payload of a block, for authenticity | On every decrypt |
| Zstd size check | The decompressed length must equal `orig_length` | On every decompress |
| Block name | The content of a block | On every block that is decoded |
| Stored checksum | The object of a block as the storage received it | Before a stored block is reused on S3 |

The CRCs tell accidental damage only.
What cannot be met by someone who changes the repository are the block names, the digests and, in an encrypted store,
the MAC and the tags.

### Index digest

The **index digest** is the SHA-256 of the whole `.abri` file, header and packed records, in lower case hex, as in
version 1.
An index holds the name of every block, and a name is a hash of the content, so the digest of an index stands for all
data of the backup, in unencrypted stores too.
The digest of the newest index of a chain stands for the whole chain, through the `parent_digest` of each index.
It is not stored in the backup itself.
A caller records it with the job, and has a later restore, copy or check compare it.

## Writing a backup

1. Open the store: read the description, and unwrap the key of an encrypted store.
   Refuse a block size other than the one the caller wants.
2. For an incremental, open the chain the backup continues, and learn for every block of the disk the name the chain
   has there.
3. For each block that was read, compute its name.
   - A block of zeros gets no object.
   - If the chain has the same name at the same place, nothing is to do: an incremental leaves the record out, and a
     full takes it as it is.
   - Otherwise the block is stored, unless the store holds the name already, as the two sections below describe.

   A full backup may be given the backup before it as well.
   Blocks that are the same at the same place are then known to be stored without a question to the storage, and the
   full names no parent all the same.
   Data comes in the order of the disk.
   What does not come holds zeros in a full backup; an incremental is given whole blocks.
4. Write the index last, see [Commit](#commit).

A backup that fails leaves the blocks it stored.
They are in no index, so they belong to no backup: the next backup finds and reuses them, and what nobody uses is
removed with the other unused blocks.
Nothing a failed backup leaves behind has to be cleaned up for the store to stay right.

### Blocks on S3

A block is one `PutObject` with these headers:

| Header | Value |
| --- | --- |
| `If-None-Match` | `*`, so that the write fails with `412` when the name is stored |
| `x-amz-checksum-sha256` | SHA-256 of the object, which the storage keeps and refuses data against |
| `x-amz-meta-abr-level` | `level` of the block header, in decimal |
| `x-amz-meta-abr-encoding` | `encoding` of the block header, in decimal |

The two metadata values repeat the block header, so that one `HEAD` tells them together with the checksum.

**Reuse.** Before a writer relies on a block that is stored, it makes sure that the stored object is the block:

1. `HEAD` the name with `x-amz-checksum-mode: ENABLED`.
   `404` says that the name is not stored, or hidden: the block is written.
2. Make the object from the own content at the `level` the stored object names, if the `encoding` it names is the
   writer's own.
3. If the SHA-256 of that object is the checksum the storage keeps, the block is reused.
   The level the writer is set to plays no part in that.
4. If it is not, or the stored object names no level, another encoding, or has no SHA-256, the writer does not trust
   the stored object.
   It writes its own object to the name without `If-None-Match`, which in a bucket with versions lands on top of the
   stored one.

So nobody relies on a block for its name alone, and no block is downloaded to find that out.
A writer that gets `412` on a write treats the name as stored and goes through the same steps.
Storage that ignores `If-None-Match`, or keeps no versions, replaces a stored object on a write: there a writer is
as much to be trusted as anyone who can write to the bucket.

### Blocks on the file backend

A block is a file, written beside its place under a temporary name that ends in `.tmp`, and given its own name once
it is whole.
Every writer has temporary names of its own, so two writers of one block do not write into one file.
A name that exists is not written again, and not replaced.

- A writer that shares the repository puts its blocks into the folder `.blocks` beside its index, see
  [New blocks of a session](#new-blocks-of-a-session), and reuses a block that is in the store without a look at its
  content: a store on the file backend holds only blocks that its owner has checked.
- A writer that owns the store writes into it directly.

**A block gets its name in the store only once it is on stable storage.**
A later backup relies on a name in the store without a look at the block, and after a crash a file that was renamed and
not flushed can be empty under its new name.
A flush for each block would take too long, so a writer keeps a batch of blocks under their temporary names, flushes the
file system once, and gives them their names then.
That works on a local file system only.
Over SMB the client of Linux accepts a flush of the whole file system and sends the server nothing, so there each block
is flushed before it gets its name.
Whoever moves the blocks of a session into the store does the same: check, flush, rename.
A writer that is killed leaves files that end in `.tmp`.
They are no blocks, and whoever removes unused blocks removes them once they are old.

The blocks of a session get their names at once, since the owner of the store looks at each of them.

### Commit

A backup becomes visible atomically, through its index:

1. Flush the blocks, on the file backend, so that they are there before the index that names them.
2. Read `.counter` when the run starts and again once every block is stored.
   If it was raised in between, ask the store again for every block that was reused without a write, and fail the
   backup if one is gone.
3. Sort the records, pack them, fill in the header, the MAC and the checksums.
4. Write the whole index in one piece.
   On S3 this is a single `PutObject` with `If-None-Match: *`.
   On the file backend the index is written as `<name>.abri.tmp`, flushed, renamed to `<name>.abri`, and its folder is
   flushed, as in version 1.

### Merging a chain

A merged full is made from the newest backup of a chain, and may lie in another folder than that backup:

1. Open the chain from that backup down to its full, by the rules under [Parent](#parent), and unwrap the key of an
   encrypted store.
2. Read `.counter`.
3. Take for every block of the disk the record of the newest index that has one, and leave out the records of
   zeros.
4. Fill in the header as that of the newest backup, with `kind` `2`, `new_blocks` and `new_stored_size` of zero,
   `store` and `parent` relative to the folder of the new index, and the digest of the newest backup in
   `parent_digest`.
5. Read `.counter` again.
   If it was raised, ask the store for every block the records name, and fail if one is gone.
6. Write the index as a backup does, and fail if the name is taken.

No block is read, written or flushed, and the chain is left as it is.
Once the merged full is there, the backups of the chain can be removed, and the blocks that only they name go with
the other unused blocks.

## Reading a backup

1. Read the first 4096 bytes of `<name>.abri`.
   Check the signature, `version == 2` and `header_crc32c`, then the fields: sector sizes, a block size of the seven,
   a known `kind`, `name_algorithm`, `encryption` and `records_compression`, zero reserved bytes, and valid paths.
2. Read and unpack the records frame by frame, check `records_crc32c` and the rules under
   [IndexRecord](#indexrecord-40-bytes).
   Make sure that the file is as long as `4096 + records_size` before reserving memory for the records.
   Compare the [index digest](#index-digest) with the one that was recorded, where there is one.
3. Open the store that `store` names.
   Refuse it if its `store_id`, `block_size`, `name_algorithm` or `encryption` differ from the header.
   Unwrap the key of an encrypted store, and check `index_mac`.
4. For an incremental, open the parent in the same way, and its parent, until a full is reached.
   Refuse the chain by the rules under [Parent](#parent).
5. For every block of the disk, the name is that of the newest backup of the chain that has a record for it.
   A block without a record in the whole chain, or whose newest record is one of zeros, reads as zeros.
6. Fetch each block by its name and decode it, see
   [Decoding and the check of a block](#decoding-and-the-check-of-a-block).
   Blocks are independent of each other, so many can be fetched and decoded at a time, and a name that occurs twice
   is fetched once.
7. On S3 in a bucket with versions, a block whose newest version fails its check is tried in its older versions, from
   the newest on, and the first one that matches the name is used.
   So is a block whose name is hidden behind a delete marker.
   A write to a stored name puts a version on top there and replaces nothing, so what anyone wrote to the name of a
   block since, or a deletion of it, does not take the block away from a reader.

## Removing blocks

Blocks are not removed with a backup.
Whoever owns a store removes what no backup names, in runs of three steps:

1. **Mark.** List every backup below the folder that holds the `.blocks` folder of the store, read the index of each
   one that names the store, and collect the names in use.
   Indexes of version 1 and of other stores name nothing here.
2. **Purge.** A hidden block that an index names now is put back, unless it is noted as
   [damaged](#damaged-blocks).
   A hidden block that no index names and that has been hidden for the waiting time is deleted for good.
   So is the hidden copy of a block that was stored again meanwhile.
   A block that the storage holds under a lock stays hidden until a later run.
3. **Hide.** Every stored block that no index names and that was stored longer ago than the waiting time is hidden,
   with `.counter` raised before and after.

A block is deleted one run after it was hidden at the earliest, and not before the waiting time has passed again.
The waiting time, a day by default, is what a backup has to name the blocks it stored or relied on: blocks are in no
index while their backup is written.

An index that cannot be read may name any block.
A run that meets one below the folder puts blocks back and hides and deletes none, until the index is repaired or
removed.

The format only fixes what these steps leave in the store, see [Hidden blocks](#hidden-blocks),
[Damaged blocks](#damaged-blocks) and [.counter](#counter).
Blocks are not hidden while a writer runs on the store.
The counter tells a writer that they were, so that it does not rely on a block that was hidden under it, and a block
that a backup came to name all the same is put back by the next run.

## Checking a store

A store is checked as a whole, against the backups that name it:

- **Without a read of the blocks.** The names in the indexes are compared with a listing of the store.
  A named block that is not stored is missing, a hidden one included, and a stored object that is shorter than a block
  header or longer than the largest block of the store is damaged.
  This needs no key.
- **With a read of every block.** Each stored block is also read, decoded and compared with its name, which needs the
  key of an encrypted store.
  A block that fails is hidden and noted as damaged, with the counter raised as for any hidden block.
  Where the bucket keeps versions and an older version of the name is the block, what was put on top of it is deleted
  instead, and the block is the newest version again.

Both tell, for each block they find missing or damaged, the backups that name it.
A single backup is checked by reading the blocks its index names.

## Immutability (S3 Object Lock)

Retention is a property of the storage and not of the format, as in version 1.
On a bucket with Object Lock every block, index and metadata object is held on its own, with a mode and a
retain-until date.

- **A held backup holds every block it names**, until the moment its index is held until.
  A block that its writer stores gets the hold with the write.
  A block that it finds stored gets its hold moved forward, by one request that asks for the hold it has and one
  that sets the new one, where that is needed.
- **A hold of a block is only ever moved forward**: to the later of two moments and the stricter of two modes.
  Other backups name the block as well, so it is held until the latest date of all of them.
- **An incremental holds the blocks it names itself.**
  The blocks it leaves out are those of the backups before it, which hold them, so the backups of a chain are held
  until one date to be of use.
- **The hold of a stored backup is changed** for its blocks first and for its index then, so that a held index never
  stands for blocks that are not held.
  A block that is not stored fails the change before the index is touched.
- **A merged full** names every block of its chain and is held as any other stored backup, which holds all of them.
- **A held block that no backup names** can be hidden at once, since a delete marker deletes no version.
  It is purged when its date has passed, and stays hidden until then.

A writer whose key may not set a hold writes without one, and whoever owns the store holds the backup afterwards.
The file backend holds nothing, and refuses a backup that asks for a hold.

## Limitations and compatibility notes

- **Readers of version 1 refuse an index of version 2**, since they accept `version == 1` only.
  They do not enter folders whose names start with a dot.
- **A chain has one version.**
  An incremental of version 2 has a parent of version 2.
  A chain of version 1 is continued by a full of version 2, which can be made from it by a copy.
- **The block size of a store is fixed.**
  Another block size needs another store.
- **A new secret with the same store key** only needs the description written again, which the format allows and no
  writer does today.
- **The records of a chain are held in memory** while it is read or continued: 40 bytes for every block of the disk that
  holds data.
  For a disk with 1 TiB of data that is 40 MiB in 1 MiB blocks and 640 MiB in 64 KiB blocks.
- **An index has at most 268,435,456 records**, which is 16 TiB of data in 64 KiB blocks, 64 TiB in 256 KiB blocks and
  256 TiB in 1 MiB blocks.
  A writer that needs more fails, and readers refuse a header that claims more.
  A disk with more data than that needs a larger block size.
- **Byte order and layout** are the x86-64 little-endian struct image, as in version 1.
- **Two objects of one block** can come to be on S3, when writers with different Zstd versions store the same content.
  That costs space and never data.
- **Versioning.** Readers accept exactly version 2 of the index, version 1 of the store and version 1 of the block
  object.
  Readers refuse set reserved bits, so that an addition is told as such.

## Source references

- [inc/abr_block_format.h](../inc/abr_block_format.h): the on-disk structures and constants of version 2
- [src/block_codec.cpp](../src/block_codec.cpp): block names, the derived keys, and the objects blocks are stored as
- [src/store_description.cpp](../src/store_description.cpp): the store description and the wrapped key of a store
- [src/index2.cpp](../src/index2.cpp): the index, its records, paths, parent check and the merge of a chain
- [src/block_store.h](../src/block_store.h), [src/file_block_store.cpp](../src/file_block_store.cpp),
  [src/s3_block_store.cpp](../src/s3_block_store.cpp): a block store as a backup and a restore see it, and the
  stores in a file repository and in an S3 bucket
- [src/block_restore.cpp](../src/block_restore.cpp): the reader of a backup, which the chain reader works with as it
  does with one of version 1
- [src/block_backup.cpp](../src/block_backup.cpp): the writer, which stores blocks on several threads
- [src/block_chain.cpp](../src/block_chain.cpp): a chain opened from its newest backup, the merged full, and the
  making of a store
- [src/block_collector.cpp](../src/block_collector.cpp): the removal of blocks that no backup names, the checks
  of a store, and the blocks of a session on their way into the store
- [src/open_store.cpp](../src/open_store.cpp): a store with its keys, derived once for a whole run
- [src/block_crypto.cpp](../src/block_crypto.cpp): the OpenSSL calls behind them
- [test/unit/test_block_format.cpp](../test/unit/test_block_format.cpp): tests that pin the binary layouts
- [test/unit/test_block_codec.cpp](../test/unit/test_block_codec.cpp),
  [test/unit/test_store_description.cpp](../test/unit/test_store_description.cpp),
  [test/unit/test_index2.cpp](../test/unit/test_index2.cpp): tests that rebuild names, keys, nonces, objects and MACs
  with OpenSSL alone
