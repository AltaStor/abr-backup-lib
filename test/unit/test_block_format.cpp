// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the on-disk layouts of backup format version 2
//
// Block headers, store descriptions and the index of version 2 are written to storage byte for byte and read back by
// every later version of this library. Their sizes, their field offsets and the constants that describe them are the
// format, so these tests fail the moment a field is added, moved or resized.
//

#include <gtest/gtest.h>

#include <cstddef>

#include "abr_block_format.h"

using Abr::BlockHeader;
using Abr::BlockRecord;
using Abr::IndexHeader2;
using Abr::StoreDescription;

TEST(BlockFormat, BlockHeaderFieldsAreAtTheirFormatOffsets)
{
    EXPECT_EQ(sizeof(BlockHeader), 32u);
    EXPECT_EQ(sizeof(BlockHeader), Abr::BLOCK_HEADER_SIZE);

    EXPECT_EQ(offsetof(BlockHeader, signature), 0u);
    EXPECT_EQ(offsetof(BlockHeader, version), 4u);
    EXPECT_EQ(offsetof(BlockHeader, compression), 5u);
    EXPECT_EQ(offsetof(BlockHeader, encryption), 6u);
    EXPECT_EQ(offsetof(BlockHeader, level), 7u);
    EXPECT_EQ(offsetof(BlockHeader, orig_length), 8u);
    EXPECT_EQ(offsetof(BlockHeader, encoding), 12u);
    EXPECT_EQ(offsetof(BlockHeader, nonce), 16u);
    EXPECT_EQ(offsetof(BlockHeader, reserved), 28u);

    // What is authenticated with the payload ends where the nonce starts
    EXPECT_EQ(Abr::BLOCK_HEADER_AUTHENTICATED_SIZE, 16u);
}

TEST(BlockFormat, StoreDescriptionFieldsAreAtTheirFormatOffsets)
{
    EXPECT_EQ(sizeof(StoreDescription), 512u);
    EXPECT_EQ(sizeof(StoreDescription), Abr::STORE_DESCRIPTION_SIZE);

    EXPECT_EQ(offsetof(StoreDescription, signature), 0u);
    EXPECT_EQ(offsetof(StoreDescription, version), 8u);
    EXPECT_EQ(offsetof(StoreDescription, name_algorithm), 10u);
    EXPECT_EQ(offsetof(StoreDescription, encryption), 11u);
    EXPECT_EQ(offsetof(StoreDescription, header_crc32c), 12u);
    EXPECT_EQ(offsetof(StoreDescription, block_size), 16u);
    EXPECT_EQ(offsetof(StoreDescription, kind), 20u);
    EXPECT_EQ(offsetof(StoreDescription, key_passes), 21u);
    EXPECT_EQ(offsetof(StoreDescription, key_memory), 22u);
    EXPECT_EQ(offsetof(StoreDescription, created), 24u);
    EXPECT_EQ(offsetof(StoreDescription, store_id), 32u);
    EXPECT_EQ(offsetof(StoreDescription, key_salt), 48u);
    EXPECT_EQ(offsetof(StoreDescription, wrapped_key), 64u);
    EXPECT_EQ(offsetof(StoreDescription, wrapped_key_tag), 96u);
    EXPECT_EQ(offsetof(StoreDescription, owner), 112u);
    EXPECT_EQ(offsetof(StoreDescription, reserved), 192u);

    // The tag of the wrapped key covers everything before the key material
    EXPECT_EQ(Abr::STORE_AUTHENTICATED_SIZE, offsetof(StoreDescription, key_salt));
}

TEST(BlockFormat, IndexHeaderFieldsAreAtTheirFormatOffsets)
{
    EXPECT_EQ(sizeof(IndexHeader2), 4096u);
    EXPECT_EQ(sizeof(IndexHeader2), Abr::INDEX_FILE_HEADER_SIZE);

    EXPECT_EQ(offsetof(IndexHeader2, signature), 0u);
    EXPECT_EQ(offsetof(IndexHeader2, version), 8u);
    EXPECT_EQ(offsetof(IndexHeader2, compression), 10u);
    EXPECT_EQ(offsetof(IndexHeader2, encryption), 11u);
    EXPECT_EQ(offsetof(IndexHeader2, header_crc32c), 12u);
    EXPECT_EQ(offsetof(IndexHeader2, image_size), 16u);
    EXPECT_EQ(offsetof(IndexHeader2, sector_size), 24u);
    EXPECT_EQ(offsetof(IndexHeader2, phy_sector_size), 26u);
    EXPECT_EQ(offsetof(IndexHeader2, block_size), 28u);
    EXPECT_EQ(offsetof(IndexHeader2, record_count), 32u);
    EXPECT_EQ(offsetof(IndexHeader2, records_size), 40u);
    EXPECT_EQ(offsetof(IndexHeader2, records_offset), 48u);
    EXPECT_EQ(offsetof(IndexHeader2, records_crc32c), 52u);
    EXPECT_EQ(offsetof(IndexHeader2, kind), 56u);
    EXPECT_EQ(offsetof(IndexHeader2, name_algorithm), 57u);
    EXPECT_EQ(offsetof(IndexHeader2, records_compression), 58u);
    EXPECT_EQ(offsetof(IndexHeader2, reserved0), 59u);
    EXPECT_EQ(offsetof(IndexHeader2, orig_data_size), 64u);
    EXPECT_EQ(offsetof(IndexHeader2, new_blocks), 72u);
    EXPECT_EQ(offsetof(IndexHeader2, new_stored_size), 80u);
    EXPECT_EQ(offsetof(IndexHeader2, reserved1), 88u);
    EXPECT_EQ(offsetof(IndexHeader2, store_id), 96u);
    EXPECT_EQ(offsetof(IndexHeader2, parent_digest), 112u);
    EXPECT_EQ(offsetof(IndexHeader2, index_mac), 144u);
    EXPECT_EQ(offsetof(IndexHeader2, writer), 176u);
    EXPECT_EQ(offsetof(IndexHeader2, reserved2), 240u);
    EXPECT_EQ(offsetof(IndexHeader2, store), 576u);
    EXPECT_EQ(offsetof(IndexHeader2, parent), 832u);
}

TEST(BlockFormat, BothIndexVersionsStartAlike)
{
    // A reader of either version tells the index of the other by these fields, so they stay where version 1 has them
    EXPECT_EQ(offsetof(IndexHeader2, signature), offsetof(Abr::IndexHeader, signature));
    EXPECT_EQ(offsetof(IndexHeader2, version), offsetof(Abr::IndexHeader, version));
    EXPECT_EQ(offsetof(IndexHeader2, header_crc32c), offsetof(Abr::IndexHeader, header_crc32c));
    EXPECT_EQ(Abr::INDEX_FILE_VERSION, 1u);
    EXPECT_EQ(Abr::INDEX_FILE_VERSION_2, 2u);
}

TEST(BlockFormat, RecordIsABlockNumberAndAName)
{
    EXPECT_EQ(sizeof(BlockRecord), 40u);
    EXPECT_EQ(sizeof(BlockRecord), Abr::INDEX_RECORD_SIZE_2);
    EXPECT_EQ(offsetof(BlockRecord, block), 0u);
    EXPECT_EQ(offsetof(BlockRecord, name), 8u);
}

TEST(BlockFormat, TheHighestBitOfARecordsBlockSaysThatTheBlockHoldsZeros)
{
    EXPECT_EQ(Abr::RECORD_ZEROS, 0x8000000000000000ull);

    BlockRecord record;
    record.block = 0x8000000000001234ull;
    EXPECT_TRUE(record.zeros());
    EXPECT_EQ(record.number(), 0x1234u);

    record.block = 0x1234;
    EXPECT_FALSE(record.zeros());
    EXPECT_EQ(record.number(), 0x1234u);
}

TEST(BlockFormat, ConstantsAreTheOnesOfTheFormat)
{
    EXPECT_STREQ(Abr::BLOCK_SIGNATURE, "abrb");
    EXPECT_STREQ(Abr::STORE_SIGNATURE, "abrstore");
    EXPECT_STREQ(Abr::STORE_FILE_NAME, ".store.abrs");
    EXPECT_STREQ(Abr::STORE_COUNTER_NAME, ".counter");
    EXPECT_STREQ(Abr::STORE_TRASH_FOLDER, ".trash");
    EXPECT_STREQ(Abr::BLOCKS_FOLDER, ".blocks");

    EXPECT_EQ(Abr::BLOCK_VERSION, 1u);
    EXPECT_EQ(Abr::STORE_VERSION, 1u);
    EXPECT_EQ(Abr::BLOCK_TAG_SIZE, 16u);
    EXPECT_EQ(Abr::BLOCK_NAME_SIZE, 32u);

    EXPECT_EQ(Abr::NAME_SHA256, 0);
    EXPECT_EQ(Abr::NAME_HMAC_SHA256, 1);
    EXPECT_EQ(Abr::BLOCK_RAW, 0);
    EXPECT_EQ(Abr::BLOCK_ZSTD, 1);
    EXPECT_EQ(Abr::STORE_OF_JOB, 0);
    EXPECT_EQ(Abr::STORE_COMMON, 1);
    EXPECT_EQ(Abr::INDEX_FULL, 0);
    EXPECT_EQ(Abr::INDEX_INCREMENTAL, 1);
    EXPECT_EQ(Abr::INDEX_MERGED_FULL, 2);

    EXPECT_EQ(Abr::INDEX_FRAME_RECORDS, 65536u);
    EXPECT_EQ(Abr::INDEX_FRAME_WINDOW_LOG_MAX, 23);
    EXPECT_EQ(Abr::INDEX_MAX_RECORDS, 268435456u);
}

TEST(BlockFormat, AStoreHasOneOfSevenBlockSizes)
{
    for (const uint32_t size : {65536u, 131072u, 262144u, 524288u, 1048576u, 2097152u, 4194304u}) {
        EXPECT_TRUE(Abr::isBlockSize(size)) << size;
    }
    for (const uint32_t size : {0u, 4096u, 32768u, 65535u, 65537u, 196608u, 1000000u, 8388608u}) {
        EXPECT_FALSE(Abr::isBlockSize(size)) << size;
    }
}
