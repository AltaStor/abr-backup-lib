// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor backup format version 2: block objects, the description of a block store and the index of block names.
// The layouts are described in doc/abr-backup-format-v2.md.
//
#pragma once

#include <stdint.h>

#include "abr_backup_format.h"

namespace Abr
{
    const uint16_t INDEX_FILE_VERSION_2 = 2;
    const uint32_t INDEX_RECORD_SIZE_2 = 40;

    const char *const STORE_FILE_NAME = ".store.abrs";
    const char *const STORE_COUNTER_NAME = ".counter";
    const char *const STORE_TRASH_FOLDER = ".trash";
    const char *const STORE_DAMAGED_FOLDER = ".damaged";
    const char *const BLOCKS_FOLDER = ".blocks";

    const char *const BLOCK_SIGNATURE = "abrb";
    const uint8_t BLOCK_VERSION = 1;
    const uint32_t BLOCK_HEADER_SIZE = 32;
    const uint32_t BLOCK_TAG_SIZE = 16;
    const uint32_t BLOCK_NAME_SIZE = 32;

    const char *const STORE_SIGNATURE = "abrstore";
    const uint16_t STORE_VERSION = 1;
    const uint32_t STORE_DESCRIPTION_SIZE = 512;

    // The bytes of a store description that the tag of the wrapped key covers: everything up to the key material
    const uint32_t STORE_AUTHENTICATED_SIZE = 48;

    // The block sizes a store may have: the powers of two from 64 KiB to 4 MiB
    const uint32_t BLOCK_SIZE_MIN = 64 * 1024;
    const uint32_t BLOCK_SIZE_MAX = 4 * 1024 * 1024;

    constexpr bool isBlockSize(uint32_t size)
    {
        return size >= BLOCK_SIZE_MIN && size <= BLOCK_SIZE_MAX && (size & (size - 1)) == 0;
    }

    // The compression levels a writer may be set to: none, Zstd's own 1 to 22, and its fast levels down to -7
    const int BLOCK_LEVEL_MIN = -7;
    const int BLOCK_LEVEL_MAX = 22;

    // The records of an index are packed into Zstd frames of this many records each, at this level.
    // A reader refuses a frame that asks for a larger window than 2 to the power of INDEX_FRAME_WINDOW_LOG_MAX bytes.
    const uint32_t INDEX_FRAME_RECORDS = 65536;
    const int INDEX_FRAME_LEVEL = 3;

    // The most records an index holds: they are kept in memory, 40 bytes each, while a backup is written or read.
    // A disk with more blocks of data than that needs a larger block size.
    const uint64_t INDEX_MAX_RECORDS = 1ull << 28;
    const int INDEX_FRAME_WINDOW_LOG_MAX = 23;

    // How the blocks of a store are named
    enum NameAlgorithm : uint8_t {
        NAME_SHA256 = 0,     // SHA-256 of the content
        NAME_HMAC_SHA256 = 1 // HMAC-SHA-256 of the content under the names key of the store
    };

    enum BlockCompression : uint8_t {
        BLOCK_RAW = 0,
        BLOCK_ZSTD = 1
    };

    enum StoreKind : uint8_t {
        STORE_OF_JOB = 0,
        STORE_COMMON = 1
    };

    enum IndexKind : uint8_t {
        INDEX_FULL = 0,
        INDEX_INCREMENTAL = 1,
        INDEX_MERGED_FULL = 2
    };

    // The header of a block object. The payload follows it and, in an encrypted store, the 16-byte GCM tag.
    struct BlockHeader
    {
        uint8_t signature[4]; // "abrb"

        uint8_t version; // BLOCK_VERSION

        uint8_t compression; // a BlockCompression value: how the payload is packed

        uint8_t encryption; // 0 - none, 1 - AES-256-GCM

        int8_t level; // the compression level the writer was set to, also where the payload stayed raw

        uint32_t orig_length; // length of the content

        uint32_t encoding; // the Zstd version the writer packed with, 0 with level 0

        uint8_t nonce[12]; // GCM nonce of the payload (if encrypted)

        uint8_t reserved[4]; // must be zeroed
    };

    // The bytes of a block header that go into the nonce and are authenticated with the payload
    const uint32_t BLOCK_HEADER_AUTHENTICATED_SIZE = 16;

    // The description of a block store, the file .store.abrs. It is written once.
    struct StoreDescription
    {
        uint8_t signature[8]; // "abrstore"

        uint16_t version; // STORE_VERSION

        uint8_t name_algorithm; // a NameAlgorithm value

        uint8_t encryption; // 0 - none, 1 - AES-256-GCM

        uint32_t header_crc32c; // counted for the whole description with zeroed crc32c field

        uint32_t block_size; // size of the blocks of the store in bytes

        uint8_t kind; // a StoreKind value

        uint8_t key_passes; // Argon2id passes (if encrypted)

        uint16_t key_memory; // Argon2id memory in MiB (if encrypted)

        int64_t created; // seconds since the Unix epoch (UTC)

        uint8_t store_id[16]; // the UUID of the store, as its text form spells the bytes

        uint8_t key_salt[16]; // Argon2id salt, whose first 12 bytes are the nonce of the wrapped key (if encrypted)

        uint8_t wrapped_key[32]; // the encrypted key of the store (if encrypted)

        uint8_t wrapped_key_tag[16]; // AES-GCM tag of wrapped_key (if encrypted)

        char owner[80]; // zero terminated ID of the server that made the store (UTF-8)

        uint8_t reserved[320]; // must be zeroed
    };

    // The bit of a record's block field that says that the block holds zeros. Such a record has no name.
    const uint64_t RECORD_ZEROS = 1ull << 63;

    // Records are written to storage byte for byte, so every field starts out zeroed.
    struct BlockRecord
    {
        uint64_t block = 0; // number of the block on the disk, and in its highest bit the RECORD_ZEROS flag

        uint8_t name[32] = {}; // name of the block, all zero in a record of zeros

        // The number of the block without the flag, which is what records are sorted and compared by
        constexpr uint64_t number() const { return block & ~RECORD_ZEROS; }

        // Whether the record says that the block holds zeros
        constexpr bool zeros() const { return (block & RECORD_ZEROS) != 0; }
    };

    // The header of an index of version 2. Its first 16 bytes have the layout of version 1.
    struct IndexHeader2
    {
        uint8_t signature[8]; // "abrindex"

        uint16_t version; // INDEX_FILE_VERSION_2

        int8_t compression; // the level the writer was set to for the blocks it stored

        uint8_t encryption; // 0 - none, 1 - AES-256-GCM

        uint32_t header_crc32c; // counted for whole header with zeroed crc32c field

        uint64_t image_size; // total size of the original image in bytes

        uint16_t sector_size; // sector size of the original image

        uint16_t phy_sector_size; // physical sector size of the original image

        uint32_t block_size; // size of a block in bytes

        uint64_t record_count; // number of records

        uint64_t records_size; // length of the packed records in the file

        uint32_t records_offset; // offset of the packed records from the beginning of the header

        uint32_t records_crc32c; // counted for the packed records

        uint8_t kind; // an IndexKind value

        uint8_t name_algorithm; // a NameAlgorithm value

        uint8_t records_compression; // 0 - records as they are, 1 - Zstd frames

        uint8_t reserved0[5]; // must be zeroed

        uint64_t orig_data_size; // bytes of disk data the records stand for

        uint64_t new_blocks; // blocks the writer of this backup put into the store

        uint64_t new_stored_size; // size of these block objects in bytes

        uint8_t reserved1[8]; // must be zeroed

        uint8_t store_id[16]; // the UUID of the store that holds the blocks

        uint8_t parent_digest[32]; // SHA-256 of the parent's index (if incremental), or of what a merged full came from

        uint8_t index_mac[32]; // HMAC-SHA-256 of the index under the index key of the store (if encrypted)

        char writer[64]; // zero terminated name and version of the program that wrote the index (UTF-8)

        uint8_t reserved2[336]; // must be zeroed

        char store[256]; // zero terminated path of the store's folder, relative to the folder of this index (UTF-8)

        char parent[3264]; // zero terminated path of the parent's index without extension, relative likewise (UTF-8)
    };
}
