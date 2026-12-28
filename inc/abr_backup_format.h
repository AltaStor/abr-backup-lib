// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor backup index file format
//
#pragma once

#include <stdint.h>

namespace Abr
{
    const char *const INDEX_FILE_EXT = ".abri";
    const char *const DATA_FILE_EXT = ".abrd";
    const char *const META_FILE_EXT = ".abrm";

    const char *const INDEX_FILE_SIGNATURE = "abrindex";
    const uint32_t INDEX_FILE_VERSION = 0x00000001;
    const uint32_t INDEX_FILE_HEADER_SIZE = 4096;
    const uint32_t INDEX_FILE_RECORD_SIZE = 32;
    const uint32_t INDEX_FILE_MAX_FILES = 256;

    // The size of an index's records in bytes, which does not fit into 32 bits for every number of them
    constexpr uint64_t indexRecordsSize(uint64_t count)
    {
        return count * INDEX_FILE_RECORD_SIZE;
    }

    // The most records a backup is written with. The records of one more would take 4 GiB, and versions of the software
    // up to 26.12 computed that size in 32 bits, so they would open the backup as one without most of its data.
    const uint32_t INDEX_FILE_MAX_RECORDS = 0x7FFFFFF;

    // Costs of the Argon2id key derivation that new encrypted backups are written with: the memory in MiB and
    // the passes over it.
    // A reader takes the costs from the header of the backup, so that they can be raised without a new format.
    const uint16_t KEY_DERIVATION_MEMORY = 64;
    const uint8_t KEY_DERIVATION_PASSES = 3;

    // The highest costs a reader accepts, so that a damaged or hostile header cannot take a host's memory.
    const uint16_t KEY_DERIVATION_MAX_MEMORY = 1024;
    const uint8_t KEY_DERIVATION_MAX_PASSES = 16;

    // Records are written to storage byte for byte, so every field starts out zeroed, the reserved bytes included.
    struct IndexRecord
    {
        IndexRecord() = default;

        IndexRecord(uint64_t offset, uint32_t length)
            : orig_offset(offset)
            , orig_length(length)
        {}

        uint64_t chunk_offset = 0; // offset of the chunk in data file

        uint32_t chunk_length = 0; // length of the chunk in data file

        uint32_t chunk_crc32c = 0; // crc32c of the chunk in data file

        uint64_t orig_offset = 0; // offset of the data in the original image

        uint32_t orig_length = 0; // length of the data in the original image

        uint8_t file_id = 0; // data file index

        uint8_t reserved[3] = {}; // must be zeroed
    };

    struct IndexHeader {
        uint8_t signature[8]; // "abrindex"

        uint16_t version; // 0x00000001

        uint8_t compression; // 0 - raw, 1-9 - Zstd compression level

        uint8_t encryption; // 0 - none, 1 - AES-256-GCM encryption

        uint32_t header_crc32c; // counted for whole header with zeroed crc32c field

        uint64_t image_size; // total size of the original image in bytes

        uint16_t sector_size; // sector size of the original image

        uint16_t phy_sector_size; // physical sector size of the original image

        uint32_t index_count; // number of index records

        uint32_t index_offset; // offset of index data from the beginning of the header

        uint32_t index_crc32c; // counted for all index records

        uint32_t min_data_block; // min data block size

        uint32_t max_data_block; // max data block size

        uint32_t data_file_names_offset; // offset of data file names from the beginning of the header

        uint8_t incremental : 1; // 0 - full, 1 - incremental (changed blocks only)
        uint8_t key_wrap : 1; // how encryption_key is encrypted: 0 - AES-256-CTR with SHA-256 of the secret,
                              // 1 - AES-256-GCM with an Argon2id key of the secret
        uint8_t reserved0 : 6; // must be zeroed

        uint8_t key_passes; // Argon2id passes (if key_wrap is 1)

        uint16_t key_memory; // Argon2id memory in MiB (if key_wrap is 1)

        uint8_t reserved[8]; // must be zeroed

        uint8_t encryption_key[32]; // encrypted key for data blocks (if encryption is used)

        uint8_t encryption_iv[16]; // random initial vector for encryption, also the Argon2id salt

        uint64_t orig_data_size; // total size of the original data in bytes

        uint64_t stored_data_size; // total size of the stored and optionally compressed data in bytes

        uint8_t encryption_key_tag[16]; // AES-GCM tag of encryption_key (if key_wrap is 1)

        uint8_t reserved1[432]; // must be zeroed

        uint8_t data_file_names[3520]; // zero terminated list of data file names (UFT-8)
    };
}