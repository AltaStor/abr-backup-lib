// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the on-disk index format
//
// IndexHeader and IndexRecord are written to storage byte for byte and read back
// by every other version of this library, so their size, their field offsets and
// the constants describing them are part of the format, not implementation
// detail. These tests fail the moment a field is added, moved or resized.
//

#include <gtest/gtest.h>

#include <cstddef>
#include <cstring>
#include <new>

#include "abr_backup_format.h"

using Abr::IndexHeader;
using Abr::IndexRecord;

TEST(IndexFormat, HeaderHasTheDeclaredSize)
{
    EXPECT_EQ(sizeof(IndexHeader), Abr::INDEX_FILE_HEADER_SIZE);
    EXPECT_EQ(sizeof(IndexHeader), 4096u);
}

TEST(IndexFormat, RecordHasTheDeclaredSize)
{
    // finalizeBackup() writes the records as a flat array and sizes the index by
    // INDEX_FILE_RECORD_SIZE, so a mismatch would produce an unreadable index.
    EXPECT_EQ(sizeof(IndexRecord), Abr::INDEX_FILE_RECORD_SIZE);
    EXPECT_EQ(sizeof(IndexRecord), 32u);
}

TEST(IndexFormat, HeaderFieldsAreAtTheirFormatOffsets)
{
    EXPECT_EQ(offsetof(IndexHeader, signature), 0u);
    EXPECT_EQ(offsetof(IndexHeader, version), 8u);
    EXPECT_EQ(offsetof(IndexHeader, compression), 10u);
    EXPECT_EQ(offsetof(IndexHeader, encryption), 11u);
    EXPECT_EQ(offsetof(IndexHeader, header_crc32c), 12u);
    EXPECT_EQ(offsetof(IndexHeader, image_size), 16u);
    EXPECT_EQ(offsetof(IndexHeader, sector_size), 24u);
    EXPECT_EQ(offsetof(IndexHeader, phy_sector_size), 26u);
    EXPECT_EQ(offsetof(IndexHeader, index_count), 28u);
    EXPECT_EQ(offsetof(IndexHeader, index_offset), 32u);
    EXPECT_EQ(offsetof(IndexHeader, index_crc32c), 36u);
    EXPECT_EQ(offsetof(IndexHeader, min_data_block), 40u);
    EXPECT_EQ(offsetof(IndexHeader, max_data_block), 44u);
    EXPECT_EQ(offsetof(IndexHeader, data_file_names_offset), 48u);
    EXPECT_EQ(offsetof(IndexHeader, key_passes), 53u);
    EXPECT_EQ(offsetof(IndexHeader, key_memory), 54u);
    EXPECT_EQ(offsetof(IndexHeader, reserved), 56u);
    EXPECT_EQ(offsetof(IndexHeader, encryption_key), 64u);
    EXPECT_EQ(offsetof(IndexHeader, encryption_iv), 96u);
    EXPECT_EQ(offsetof(IndexHeader, orig_data_size), 112u);
    EXPECT_EQ(offsetof(IndexHeader, stored_data_size), 120u);
    EXPECT_EQ(offsetof(IndexHeader, encryption_key_tag), 128u);
    EXPECT_EQ(offsetof(IndexHeader, reserved1), 144u);
    EXPECT_EQ(offsetof(IndexHeader, data_file_names), 576u);
}

TEST(IndexFormat, HeaderFlagsAreTheDocumentedBitsOfOneByte)
{
    // Bit fields have no offsetof, so each flag is set alone in a zeroed header and looked up by its byte.
    // The flags sit between the name list offset and the key derivation costs.
    const size_t flagsOffset = offsetof(IndexHeader, data_file_names_offset) + sizeof(uint32_t);
    ASSERT_EQ(flagsOffset, 52u);
    ASSERT_EQ(flagsOffset + 1, offsetof(IndexHeader, key_passes));

    const auto flagsByte = [&](const IndexHeader &header) {
        return static_cast<unsigned>(reinterpret_cast<const unsigned char *>(&header)[flagsOffset]);
    };

    IndexHeader incremental{};
    incremental.incremental = 1;
    EXPECT_EQ(flagsByte(incremental), 0x01u);

    IndexHeader keyWrap{};
    keyWrap.key_wrap = 1;
    EXPECT_EQ(flagsByte(keyWrap), 0x02u);

    // What is left is reserved: six bits, the first of them bit 2.
    IndexHeader reserved{};
    reserved.reserved0 = 0x3f;
    EXPECT_EQ(flagsByte(reserved), 0xfcu);
}

TEST(IndexFormat, RecordFieldsAreAtTheirFormatOffsets)
{
    EXPECT_EQ(offsetof(IndexRecord, chunk_offset), 0u);
    EXPECT_EQ(offsetof(IndexRecord, chunk_length), 8u);
    EXPECT_EQ(offsetof(IndexRecord, chunk_crc32c), 12u);
    EXPECT_EQ(offsetof(IndexRecord, orig_offset), 16u);
    EXPECT_EQ(offsetof(IndexRecord, orig_length), 24u);
    EXPECT_EQ(offsetof(IndexRecord, file_id), 28u);
    EXPECT_EQ(offsetof(IndexRecord, reserved), 29u);
}

TEST(IndexFormat, DataFileNamesFillTheRestOfTheHeader)
{
    // The name list is written with strcpy() into the tail of the header, so its
    // size has to be exactly what is left after the fixed fields.
    EXPECT_EQ(offsetof(IndexHeader, data_file_names) + sizeof(IndexHeader{}.data_file_names),
              Abr::INDEX_FILE_HEADER_SIZE);
    EXPECT_EQ(sizeof(IndexHeader{}.data_file_names), 3520u);
}

TEST(IndexFormat, ConstantsAreTheDocumentedOnes)
{
    EXPECT_STREQ(Abr::INDEX_FILE_SIGNATURE, "abrindex");
    EXPECT_STREQ(Abr::INDEX_FILE_EXT, ".abri");
    EXPECT_STREQ(Abr::DATA_FILE_EXT, ".abrd");
    EXPECT_STREQ(Abr::META_FILE_EXT, ".abrm");
    EXPECT_EQ(Abr::INDEX_FILE_VERSION, 1u);
    EXPECT_EQ(Abr::INDEX_FILE_MAX_FILES, 256u);
}

TEST(IndexFormat, KeyDerivationCostsAreTheDocumentedOnes)
{
    // What new backups are written with, and the most a reader takes from a header.
    EXPECT_EQ(Abr::KEY_DERIVATION_MEMORY, 64u);
    EXPECT_EQ(Abr::KEY_DERIVATION_PASSES, 3u);
    EXPECT_EQ(Abr::KEY_DERIVATION_MAX_MEMORY, 1024u);
    EXPECT_EQ(Abr::KEY_DERIVATION_MAX_PASSES, 16u);

    EXPECT_LE(Abr::KEY_DERIVATION_MEMORY, Abr::KEY_DERIVATION_MAX_MEMORY);
    EXPECT_LE(Abr::KEY_DERIVATION_PASSES, Abr::KEY_DERIVATION_MAX_PASSES);
}

TEST(IndexFormat, RecordConstructorSetsTheOriginalExtent)
{
    const IndexRecord record(0x4000, 0x1000);

    EXPECT_EQ(record.orig_offset, 0x4000u);
    EXPECT_EQ(record.orig_length, 0x1000u);

    // The writer fills in the chunk later; until then it is zero.
    EXPECT_EQ(record.chunk_offset, 0u);
    EXPECT_EQ(record.chunk_length, 0u);
    EXPECT_EQ(record.chunk_crc32c, 0u);
    EXPECT_EQ(record.file_id, 0u);
}

TEST(IndexFormat, RecordsLeaveNothingOfTheMemoryTheyAreBuiltIn)
{
    // A record is written with its reserved bytes, so whatever the memory under
    // it held before must not survive into the index file. The memory is filled
    // with a pattern first, so the check holds in every build, not only where the
    // stack happens to be clean.
    alignas(IndexRecord) unsigned char memory[sizeof(IndexRecord)];

    std::memset(memory, 0xA5, sizeof(memory));
    const auto *extent = new (memory) IndexRecord(0x4000, 0x1000);
    EXPECT_EQ(extent->chunk_offset, 0u);
    EXPECT_EQ(extent->chunk_length, 0u);
    EXPECT_EQ(extent->reserved[0], 0u);
    EXPECT_EQ(extent->reserved[1], 0u);
    EXPECT_EQ(extent->reserved[2], 0u);

    std::memset(memory, 0xA5, sizeof(memory));
    const auto *empty = new (memory) IndexRecord;
    const unsigned char zeros[sizeof(IndexRecord)] = {};
    EXPECT_EQ(std::memcmp(empty, zeros, sizeof(IndexRecord)), 0) << "a default record is all zeros";
}

TEST(IndexFormat, TheSizeOfTheRecordsIsCountedIn64Bits)
{
    // 134,217,727 records are the most whose size fits into 32 bits. One more takes 4 GiB, which is 0 in 32 bits.
    EXPECT_EQ(Abr::indexRecordsSize(134'217'727), 0xFFFFFFE0u);
    EXPECT_EQ(Abr::indexRecordsSize(134'217'728), uint64_t(1) << 32);
    EXPECT_EQ(Abr::indexRecordsSize(UINT32_MAX), 32 * uint64_t(UINT32_MAX));

    EXPECT_EQ(Abr::INDEX_FILE_MAX_RECORDS, 134'217'727u);
}
