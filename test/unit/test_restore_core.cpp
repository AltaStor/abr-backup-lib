// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::RestoreCore
//
// The restore side is what stands between a damaged repository and a silently
// wrong restore, so most of these tests damage a backup on purpose - a flipped
// byte in the header, in an index record or in the stored data - and assert
// that opening or loading it fails instead of returning something plausible.
//

#include <gtest/gtest.h>

#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "crc32c/crc32c.h"

#include "core_fixture.h"
#include "memory_backend.h"
#include "test_support.h"

namespace
{
    class RestoreCoreTest : public ut::CoreTest
    {
    protected:
        // The backup most of these tests restore from: two full blocks of
        // distinct data, so a mix-up between ranges shows up as a comparison
        // failure rather than as a coincidence.
        void buildDefaultBackup()
        {
            writeBackup(ut::defaultInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000, 'A') },
                                             { 0x8000, ut::patternBuffer(0x1000, 0x1000, 'N') } });
        }

        // Rewrites one stored index record and repairs the index and header
        // checksums over it, but not the chunk checksum, so the change reaches
        // whatever validation the test aims at.
        void rewriteRecord(uint32_t recordIndex, const std::function<void(Abr::IndexRecord &)> &change)
        {
            auto *index = repo.find(indexFile());
            ASSERT_NE(index, nullptr);

            auto records = readRecords();
            ASSERT_LT(recordIndex, records.size());

            change(records[recordIndex]);

            const size_t recordBytes = records.size() * sizeof(Abr::IndexRecord);
            memcpy(index->data() + Abr::INDEX_FILE_HEADER_SIZE, records.data(), recordBytes);

            patchHeader<uint32_t>(offsetof(Abr::IndexHeader, index_crc32c),
                crc32c::Crc32c(reinterpret_cast<const uint8_t *>(records.data()), recordBytes));
            resealHeader();
        }
    };

    //
    // Opening
    //

    TEST_F(RestoreCoreTest, OpenRestoresTheBackupInfo)
    {
        auto info = ut::defaultInfo();
        info.sectors = 0x40000;
        info.minDataBlock = 0x1000;
        info.maxDataBlock = 0x8000;

        writeBackup(info, { { 0, ut::patternBuffer(0x2000, 0x2000) } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        const auto &restored = restore->getInfo();
        EXPECT_EQ(restored.sectors, info.sectors);
        EXPECT_EQ(restored.sectorSize, info.sectorSize);
        EXPECT_EQ(restored.phySectorSize, info.phySectorSize);
        EXPECT_EQ(restored.minDataBlock, info.minDataBlock);
        EXPECT_EQ(restored.maxDataBlock, info.maxDataBlock);
        EXPECT_EQ(restored.compression, 0u);
        EXPECT_EQ(restored.encryption, 0u);
        EXPECT_EQ(restored.keyWrap, Abr::KEY_WRAP_SHA256);
        EXPECT_EQ(restored.incremental, 0u);
        EXPECT_EQ(restored.orig_data_size, 0x2000u);
        EXPECT_EQ(restored.stored_data_size, 0x2000u);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, OpenReportsTheIncrementalFlag)
    {
        auto info = ut::defaultInfo();
        info.incremental = 1;

        writeBackup(info, { { 0, ut::patternBuffer(0x1000, 0x1000) } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        // An incremental is not restorable on its own, so a caller has to be able
        // to tell one apart from a full backup.
        EXPECT_EQ(restore->getInfo().incremental, 1u);
        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenTheIndexIsMissing)
    {
        ut::CerrCapture cerr;

        EXPECT_FALSE(newRestore()->open(kPath, "no-such-backup"));
        EXPECT_TRUE(cerr.contains("Failed to open index file")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsOnAForeignSignature)
    {
        buildDefaultBackup();
        patchHeader<char>(0, 'X');

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Invalid index file signature")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsOnAnUnknownFormatVersion)
    {
        buildDefaultBackup();
        patchHeader<uint16_t>(offsetof(Abr::IndexHeader, version), 3);

        ut::CerrCapture cerr;
        auto restore = newRestore();
        EXPECT_FALSE(restore->open(kPath, kName));
        EXPECT_FALSE(restore->isVersion2());
        EXPECT_TRUE(cerr.contains("Invalid index file version")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenLeavesAnIndexOfVersionTwoToItsOwnReaderWithoutAReport)
    {
        buildDefaultBackup();
        patchHeader<uint16_t>(offsetof(Abr::IndexHeader, version), 2);

        ut::CerrCapture cerr;
        auto restore = newRestore();
        EXPECT_FALSE(restore->open(kPath, kName));
        EXPECT_TRUE(restore->isVersion2());
        EXPECT_EQ(cerr.text(), "");
    }

    TEST_F(RestoreCoreTest, OpenFailsOnHeaderFlagsItDoesNotKnow)
    {
        buildDefaultBackup();

        // The flags share one byte: bit 0 says incremental, bit 1 how the data key is wrapped, the rest is reserved.
        // A set reserved bit means a newer writer stored something this reader cannot follow.
        const size_t flagsOffset = offsetof(Abr::IndexHeader, key_passes) - 1;

        for (const uint8_t flag : { 0x04, 0x20, 0x80 }) {
            patchHeader<uint8_t>(flagsOffset, flag);
            resealHeader();

            ut::CerrCapture cerr;
            EXPECT_FALSE(newRestore()->open(kPath, kName)) << "flag " << static_cast<int>(flag);
            EXPECT_TRUE(cerr.contains("newer version")) << cerr.text();
            EXPECT_EQ(repo.openHandles, 0) << "the index file handle was leaked";
        }

        patchHeader<uint8_t>(flagsOffset, 0);
        resealHeader();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));
        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenTheHeaderChecksumDoesNotMatch)
    {
        buildDefaultBackup();

        // Changing the recorded image size without resealing is exactly the
        // damage the header checksum exists to catch.
        patchHeader<uint64_t>(offsetof(Abr::IndexHeader, image_size), 0x1234);

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Header CRC32C mismatch")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenTheHeaderChecksumIsZeroed)
    {
        buildDefaultBackup();

        // Zero is not a marker for "no checksum": every writer stores one, so a
        // zeroed field is damage like any other.
        patchHeader<uint32_t>(offsetof(Abr::IndexHeader, header_crc32c), 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Header CRC32C mismatch")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenTheIndexChecksumIsZeroed)
    {
        buildDefaultBackup();
        patchHeader<uint32_t>(offsetof(Abr::IndexHeader, index_crc32c), 0);
        resealHeader();

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Index records CRC32C mismatch")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenRefusesARecordInAnotherDataFile)
    {
        buildDefaultBackup();

        // Only the backup's single data file is opened, so a record that points
        // into another one would be read from the wrong place.
        rewriteRecord(1, [](Abr::IndexRecord &record) { record.file_id = 1; });

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("refers to data file 1")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenAnIndexRecordIsCorrupted)
    {
        buildDefaultBackup();

        // The record area sits past the header, so the header checksum still
        // matches and only the index checksum can catch this.
        ASSERT_TRUE(repo.corrupt(indexFile(), Abr::INDEX_FILE_HEADER_SIZE + 4));

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Index records CRC32C mismatch")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsOnAnInvalidSectorSize)
    {
        buildDefaultBackup();

        patchHeader<uint16_t>(offsetof(Abr::IndexHeader, sector_size), 1024);
        resealHeader();

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Invalid sector size")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenTheDataFileIsMissing)
    {
        buildDefaultBackup();
        repo.files.erase(dataFile());

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Failed to open data file")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenSucceedsForABackupWithoutAnyRecords)
    {
        // A backup whose data was entirely empty has no index record, but it is
        // a backup like any other: its data file is empty, not absent, and it is
        // opened the same way.
        writeBackup(ut::defaultInfo(), { { 0, std::vector<char>(0x2000, 0) } });
        ASSERT_TRUE(repo.has(dataFile()));
        ASSERT_EQ(repo.sizeOf(dataFile()), 0u);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<Abr::Range> ranges;
        EXPECT_TRUE(restore->getDataRanges(ranges));
        EXPECT_TRUE(ranges.empty());
        EXPECT_EQ(restore->indexRecordCount(), 0u);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, OpenFailsWhenTheDataFileOfAnEmptyBackupIsMissing)
    {
        // The empty data file is part of the backup, so a repository that lost it
        // is as broken as one that lost the data of a backup that stored something.
        writeBackup(ut::defaultInfo(), { { 0, std::vector<char>(0x2000, 0) } });
        repo.files.erase(dataFile());

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Failed to open data file")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, LoadAndCheckAreRefusedForABackupWithoutAnyRecords)
    {
        // There is no range to ask for, so both the restore and the verify path
        // have to turn the request down instead of reading the empty data file.
        writeBackup(ut::defaultInfo(), { { 0, std::vector<char>(0x2000, 0) } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> loaded(0x1000, 0);
        std::vector<char> tempBuf;

        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_FALSE(restore->checkDataRange(0, tempBuf));

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, RemoveDeletesTheEmptyDataFileOfABackupWithoutAnyRecords)
    {
        writeBackup(ut::defaultInfo(), { { 0, std::vector<char>(0x2000, 0) } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        EXPECT_TRUE(restore->remove());
        EXPECT_FALSE(repo.has(indexFile()));
        EXPECT_FALSE(repo.has(dataFile()));
    }

    //
    // Enumerating ranges
    //

    TEST_F(RestoreCoreTest, DataRangesDescribeTheOriginalExtents)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<Abr::Range> ranges;
        ASSERT_TRUE(restore->getDataRanges(ranges));

        ASSERT_EQ(ranges.size(), 2u);
        EXPECT_EQ(ranges[0].offset, 0u);
        EXPECT_EQ(ranges[0].length, 0x1000u);
        EXPECT_EQ(ranges[1].offset, 0x8000u);
        EXPECT_EQ(ranges[1].length, 0x1000u);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, DataRangesRefuseToAppendToANonEmptyVector)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        // The range index a caller passes to loadDataRange() is a position in
        // this vector, so appending to a vector that already holds something
        // would silently shift every index.
        std::vector<Abr::Range> ranges{ Abr::Range(0, 0) };
        EXPECT_FALSE(restore->getDataRanges(ranges));

        EXPECT_TRUE(restore->close());
    }

    //
    // Loading data
    //

    TEST_F(RestoreCoreTest, LoadReturnsTheOriginalBytes)
    {
        const auto first = ut::patternBuffer(0x1000, 0x1000, 'A');
        const auto second = ut::patternBuffer(0x1000, 0x1000, 'N');

        writeBackup(ut::defaultInfo(), { { 0, first }, { 0x8000, second } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> loaded(0x1000, 0);

        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, first);

        ASSERT_TRUE(restore->loadDataRange(1, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, second);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadReturnsASliceOfAChunk)
    {
        const auto original = ut::patternBuffer(0x1000, 0x1000);
        writeBackup(ut::defaultInfo(), { { 0, original } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        // A partial read has to land on the right bytes of the chunk, not on its
        // beginning.
        std::vector<char> loaded(0x200, 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0x100));

        EXPECT_EQ(memcmp(loaded.data(), original.data() + 0x100, loaded.size()), 0);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadRejectsARangeIndexBeyondTheIndex)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(2, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("Invalid range index")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadRejectsAReadPastTheEndOfTheChunk)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> loaded(0x1000, 0);

        // The chunk is 0x1000 bytes, so 0x100 bytes from offset 0xf80 runs past
        // its end and must be refused rather than served from the next chunk.
        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), 0x100, 0xf80));
        EXPECT_TRUE(cerr.contains("Invalid data len")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadRejectsALengthAndOffsetThatWrapAround)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> loaded(0x1000, 0);

        // length + offset wraps to zero in 32 bits. Compared as a sum that reads
        // as a request for nothing and reaches the copy with a length of nearly
        // 4GB; it has to be refused on its own terms instead.
        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), 0xffffffffu, 1));
        EXPECT_TRUE(cerr.contains("Invalid data len")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadAcceptsAReadEndingExactlyAtTheChunkEnd)
    {
        const auto original = ut::patternBuffer(0x1000, 0x1000);
        writeBackup(ut::defaultInfo(), { { 0, original } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        // The boundary the tightened check must still let through.
        std::vector<char> loaded(0x100, 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0xf00));

        EXPECT_EQ(memcmp(loaded.data(), original.data() + 0xf00, loaded.size()), 0);
        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadFailsWhenTheStoredChunkIsCorrupted)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        // A single flipped byte in the data file has to surface as a failure, not
        // as a restore that quietly returns wrong data.
        ASSERT_TRUE(repo.corrupt(dataFile(), 0x40));

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("CRC32C mismatch")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadFailsWhenTheChunkChecksumIsZeroed)
    {
        buildDefaultBackup();
        rewriteRecord(1, [](Abr::IndexRecord &record) { record.chunk_crc32c = 0; });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> loaded(0x1000, 0);

        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0)) << "the first chunk is untouched";

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(1, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("CRC32C mismatch")) << cerr.text();

        // A partial read takes the other path through the loader and must check
        // the chunk all the same.
        EXPECT_FALSE(restore->loadDataRange(1, loaded.data(), 0x100, 0x100));

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, LoadFailsWhenTheDataFileIsTruncated)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        repo.find(dataFile())->resize(0x100);

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("Failed to read from data file")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    //
    // Verifying without restoring
    //

    TEST_F(RestoreCoreTest, CheckAcceptsAnIntactChunk)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> tempBuf;
        EXPECT_TRUE(restore->checkDataRange(0, tempBuf));
        EXPECT_TRUE(restore->checkDataRange(1, tempBuf));

        // The buffer is grown as needed and reused across calls.
        EXPECT_GE(tempBuf.size(), 0x1000u);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, CheckRejectsACorruptedChunk)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        ASSERT_TRUE(repo.corrupt(dataFile(), 0x1080));

        std::vector<char> tempBuf;
        EXPECT_TRUE(restore->checkDataRange(0, tempBuf)) << "the first chunk is untouched";
        EXPECT_FALSE(restore->checkDataRange(1, tempBuf));

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, CheckRejectsAChunkWhoseChecksumIsZeroed)
    {
        buildDefaultBackup();
        rewriteRecord(1, [](Abr::IndexRecord &record) { record.chunk_crc32c = 0; });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> tempBuf;
        EXPECT_TRUE(restore->checkDataRange(0, tempBuf)) << "the first chunk is untouched";
        EXPECT_FALSE(restore->checkDataRange(1, tempBuf));

        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, CheckRejectsARangeIndexBeyondTheIndex)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        std::vector<char> tempBuf;
        EXPECT_FALSE(restore->checkDataRange(99, tempBuf));

        EXPECT_TRUE(restore->close());
    }

    //
    // Closing and removing
    //

    TEST_F(RestoreCoreTest, CloseCanBeCalledTwice)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        EXPECT_TRUE(restore->close());
        EXPECT_TRUE(restore->close());
    }

    TEST_F(RestoreCoreTest, RemoveDeletesBothFiles)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        EXPECT_TRUE(restore->remove());
        EXPECT_FALSE(repo.has(indexFile()));
        EXPECT_FALSE(repo.has(dataFile()));
    }

    TEST_F(RestoreCoreTest, RemoveFailsWhenTheDataFileIsAlreadyGone)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        restore->close();
        repo.files.erase(dataFile());

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->remove());
        EXPECT_TRUE(cerr.contains("Failed to delete data file")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, RemoveReportsAFailedDelete)
    {
        buildDefaultBackup();

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        repo.failDeleteOf = indexFile();

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->remove());
        EXPECT_TRUE(cerr.contains("Failed to delete index file")) << cerr.text();

        // The index goes first, so the backup is still whole.
        EXPECT_TRUE(repo.has(dataFile()));
        repo.failDeleteOf.clear();
    }

    //
    // A rejected backup must not cost a file handle: open() validates the header
    // after opening the index file, so every one of those checks has to close it
    // on the way out.
    //

    TEST_F(RestoreCoreTest, OpenClosesTheIndexWhenTheCompressionIsUnsupported)
    {
        buildDefaultBackup();

        patchHeader<uint8_t>(offsetof(Abr::IndexHeader, compression), 23);
        resealHeader();

        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_EQ(repo.openHandles, 0) << "the index file handle was leaked";
    }

    TEST_F(RestoreCoreTest, OpenClosesTheIndexWhenTheEncryptionIsUnsupported)
    {
        buildDefaultBackup();

        patchHeader<uint8_t>(offsetof(Abr::IndexHeader, encryption), 2);
        resealHeader();

        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_EQ(repo.openHandles, 0) << "the index file handle was leaked";
    }

    //
    // The index as a whole.
    // Whoever changes an index can also write the checksums that match, so these tests do.
    //

    TEST_F(RestoreCoreTest, OpenTellsTheDigestOfTheIndex)
    {
        writeBackup(ut::defaultInfo(), {});
        auto empty = newRestore();
        ASSERT_TRUE(empty->open(kPath, kName));
        EXPECT_EQ(empty->getInfo().indexDigest, indexSha256());
        empty->close();

        std::vector<NamedRange> ranges;
        for (uint32_t i = 0; i < 7; ++i) {
            ranges.push_back({ i * 0x10000, ut::randomBuffer(0x1000, i + 1) });
        }
        writeBackup(ut::defaultInfo(), ranges, "", "seven");

        // However many reads it takes
        for (uint32_t recordsPerRead : { 1, 3, 7, 1000 }) {
            auto restore = newRestore();
            restore->setRecordsPerRead(recordsPerRead);
            ASSERT_TRUE(restore->open(kPath, "seven")) << recordsPerRead;
            EXPECT_EQ(restore->getInfo().indexDigest, indexSha256("seven")) << recordsPerRead;
            for (uint32_t i = 0; i < ranges.size(); ++i) {
                std::vector<char> data(0x1000);
                ASSERT_TRUE(restore->loadDataRange(i, data.data(), 0x1000, 0));
                EXPECT_EQ(data, ranges[i].second) << recordsPerRead << ", range " << i;
            }
            restore->close();
        }
    }

    TEST_F(RestoreCoreTest, AnIndexCutShortIsRefusedInAnyPiece)
    {
        buildDefaultBackup();
        repo.find(indexFile())->pop_back();

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Failed to read index records from file " + indexFile())) << cerr.text();

        auto restore = newRestore();
        restore->setRecordsPerRead(1);
        EXPECT_FALSE(restore->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("the last of 2 index records in file " + indexFile() + " cannot be read"))
            << cerr.text();
        EXPECT_EQ(repo.openHandles, 0);
    }

    TEST_F(RestoreCoreTest, MoreRecordsThanTheIndexHoldsAreRefusedBeforeTheyTakeMemory)
    {
        buildDefaultBackup();

        // One more than a piece has, and the most a backup can have, which take 64 MiB and 4 GiB
        for (const uint32_t count : { 0x200001u, Abr::INDEX_FILE_MAX_RECORDS }) {
            SCOPED_TRACE(count);
            patchHeader<uint32_t>(offsetof(Abr::IndexHeader, index_count), count);
            resealHeader();

            std::vector<std::pair<uint64_t, uint32_t>> reads;
            repo.beforeRead = [&](const std::string &, uint64_t offset, uint32_t length) {
                reads.emplace_back(offset, length);
                return true;
            };

            ut::CerrCapture cerr;
            auto restore = newRestore();
            EXPECT_FALSE(restore->open(kPath, kName));
            EXPECT_TRUE(cerr.contains("the last of " + std::to_string(count) + " index records in file " + indexFile()))
                << cerr.text();
            EXPECT_EQ(restore->indexRecords(), nullptr);
            EXPECT_EQ(repo.openHandles, 0);

            // The header and the end of the last record, and none of the records
            const uint64_t end = Abr::INDEX_FILE_HEADER_SIZE + uint64_t(count) * Abr::INDEX_FILE_RECORD_SIZE;
            ASSERT_EQ(reads.size(), 2u);
            EXPECT_EQ(reads[1], std::make_pair(end - 1, uint32_t(1)));
        }
    }

    TEST_F(RestoreCoreTest, MoreRecordsThanABackupCanHaveAreRefusedByTheHeader)
    {
        buildDefaultBackup();

        // The second number has the size of one record in 32 bits, and the last one takes 128 GiB
        for (const uint32_t count : { Abr::INDEX_FILE_MAX_RECORDS + 1, 0x8000001u, UINT32_MAX }) {
            SCOPED_TRACE(count);
            patchHeader<uint32_t>(offsetof(Abr::IndexHeader, index_count), count);
            resealHeader();

            ut::CerrCapture cerr;
            const int before = repo.reads;
            auto restore = newRestore();
            EXPECT_FALSE(restore->open(kPath, kName));
            EXPECT_TRUE(cerr.contains("the header of file " + indexFile() + " claims " + std::to_string(count)
                                      + " index records")) << cerr.text();
            EXPECT_EQ(repo.reads - before, 1) << "the header";
            EXPECT_EQ(restore->indexRecords(), nullptr);
            EXPECT_EQ(repo.openHandles, 0);
        }
    }

    // As a sparse file has it: the length is right, and there is nothing behind the records of the backup
    TEST_F(RestoreCoreTest, ALongIndexIsReadNoFurtherThanItHoldsRecords)
    {
        buildDefaultBackup();
        patchHeader<uint32_t>(offsetof(Abr::IndexHeader, index_count), 1000);
        resealHeader();
        repo.find(indexFile())->resize(Abr::INDEX_FILE_HEADER_SIZE + 1000 * Abr::INDEX_FILE_RECORD_SIZE);

        ut::CerrCapture cerr;
        const int before = repo.reads;
        auto restore = newRestore();
        restore->setRecordsPerRead(1);
        EXPECT_FALSE(restore->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("index record 2 in file " + indexFile() + " has no length")) << cerr.text();
        EXPECT_EQ(repo.reads - before, 5) << "the header, the end, two records and the first that is empty";
        EXPECT_EQ(restore->indexRecords(), nullptr);
        EXPECT_EQ(repo.openHandles, 0);
    }

    TEST_F(RestoreCoreTest, AnIndexOfOnePieceTakesOneRead)
    {
        buildDefaultBackup();
        const int before = repo.reads;
        auto restore = newRestore();
        restore->setRecordsPerRead(2);
        ASSERT_TRUE(restore->open(kPath, kName));
        EXPECT_EQ(repo.reads - before, 2) << "the header and the records";
        restore->close();
    }

    TEST_F(RestoreCoreTest, TheHeaderAloneGivesNoDigest)
    {
        buildDefaultBackup();
        auto restore = newRestore();
        ASSERT_TRUE(restore->readInfo(kPath, kName));
        EXPECT_EQ(restore->getInfo().indexDigest, "");
    }

    TEST_F(RestoreCoreTest, TheDigestOfAnIndexIsReadWhateverItHolds)
    {
        buildDefaultBackup();
        const std::string intact = indexSha256();
        std::string digest;
        ASSERT_TRUE(newRestore()->readIndexDigest(kPath, kName, digest));
        EXPECT_EQ(digest, intact);

        const auto index = *repo.find(ut::indexName(kPath, kName));
        const auto refused = [&](const std::string &what) {
            SCOPED_TRACE(what);
            ut::CerrCapture cerr;
            EXPECT_FALSE(newRestore()->open(kPath, kName));
            EXPECT_TRUE(newRestore()->readIndexDigest(kPath, kName, digest));
            EXPECT_EQ(digest, indexSha256());
            EXPECT_NE(digest, intact);
            *repo.find(ut::indexName(kPath, kName)) = index;
        };

        rewriteRecord(0, [](Abr::IndexRecord &record) { record.orig_length = 0; });
        refused("a record without a length");
        repo.find(ut::indexName(kPath, kName))->front() ^= 1;
        refused("another signature");
        repo.find(ut::indexName(kPath, kName))->back() ^= 1;
        refused("a checksum that is wrong");
        repo.find(ut::indexName(kPath, kName))->resize(100);
        refused("a part of the header");
        repo.find(ut::indexName(kPath, kName))->clear();
        refused("an empty file");
        EXPECT_EQ(repo.openHandles, 0);
    }

    TEST_F(RestoreCoreTest, AnIndexThatIsNotReadToItsEndHasNoDigest)
    {
        buildDefaultBackup();
        ut::CerrCapture cerr;
        std::string digest = "as before";

        repo.beforeRead = [](const std::string &, uint64_t, uint32_t) { return false; };
        EXPECT_FALSE(newRestore()->readIndexDigest(kPath, kName, digest));
        repo.beforeRead = nullptr;

        repo.stateUnknown = true;
        EXPECT_FALSE(newRestore()->readIndexDigest(kPath, kName, digest));
        repo.stateUnknown = false;

        EXPECT_FALSE(newRestore()->readIndexDigest(kPath, "no-such-backup", digest));
        EXPECT_EQ(digest, "as before");
        EXPECT_EQ(repo.openHandles, 0);
    }

    TEST_F(RestoreCoreTest, OnlyTheDigestTellsRecordsThatChangedPlaces)
    {
        buildDefaultBackup();
        const std::string digest = indexSha256();

        // Each block goes to the place of the other one, which breaks no rule of the format
        rewriteRecord(0, [](Abr::IndexRecord &record) { record.orig_offset = 0x8000; });
        rewriteRecord(1, [](Abr::IndexRecord &record) { record.orig_offset = 0; });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));
        EXPECT_NE(restore->getInfo().indexDigest, digest);
        restore->close();
    }

    TEST_F(RestoreCoreTest, OpenRefusesRecordsThatDoNotDescribeTheDisk)
    {
        struct Case {
            const char *what;
            uint32_t record;
            std::function<void(Abr::IndexRecord &)> change;
            const char *message;
        };
        // The backup has 4 KiB at 0 and 4 KiB at 32 KiB of a disk of 32 MiB
        const std::vector<Case> cases = {
            { "no data of the disk", 1, [](auto &r) { r.orig_length = 0; }, "Error: index record 1 in file" },
            { "no stored data", 0, [](auto &r) { r.chunk_length = 0; }, "has no length" },
            { "starts after the disk", 1, [](auto &r) { r.orig_offset = 0x2000000; }, "lies outside of the disk" },
            { "ends after the disk", 1, [](auto &r) { r.orig_offset = 0x1FFF001; }, "lies outside of the disk" },
            { "wraps around", 1, [](auto &r) { r.orig_offset = ~uint64_t(0) - 0xFFF; }, "lies outside of the disk" },
            { "leaves a gap in the data", 1, [](auto &r) { r.chunk_offset = 0x1001; }, "ends at 4096" },
            { "has the data of another", 1, [](auto &r) { r.chunk_offset = 0; }, "at offset 0 of the data file" },
            { "starts within the data", 0, [](auto &r) { r.chunk_offset = 0x10; }, "ends at 0" },
            { "the same place", 1, [](auto &r) { r.orig_offset = 0; }, "hold the same part of the disk" },
            { "overlaps by a byte", 1, [](auto &r) { r.orig_offset = 0xFFF; }, "records 0 and 1" },
            { "more of the disk", 1, [](auto &r) { r.orig_length = 0x2000; }, "hold 12288 bytes stored in 8192" },
            { "less stored data", 1, [](auto &r) { r.chunk_length = 0xFFF; }, "the header says 8192 stored in 8192" },
        };

        buildDefaultBackup();
        const auto intact = *repo.find(indexFile());

        for (const Case &item : cases) {
            *repo.find(indexFile()) = intact;
            rewriteRecord(item.record, item.change);

            ut::CerrCapture cerr;
            EXPECT_FALSE(newRestore()->open(kPath, kName)) << item.what;
            EXPECT_TRUE(cerr.contains(item.message)) << item.what << ": " << cerr.text();
            EXPECT_TRUE(cerr.contains(indexFile())) << item.what << ": " << cerr.text();
        }
    }

    TEST_F(RestoreCoreTest, OpenTakesRecordsInAnyOrderOfTheDisk)
    {
        const auto first = ut::randomBuffer(0x1000, 1);
        const auto second = ut::randomBuffer(0x1000, 2);
        const auto third = ut::randomBuffer(0x1000, 3);
        writeBackup(ut::defaultInfo(), { { 0x2000, first }, { 0x0, second }, { 0x1000, third } });

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));
        std::vector<char> data(0x1000);
        ASSERT_TRUE(restore->loadDataRange(1, data.data(), 0x1000, 0));
        EXPECT_EQ(data, second);
        restore->close();

        // The third block now has a byte of the second and one of the first
        rewriteRecord(2, [](Abr::IndexRecord &record) { record.orig_offset = 0xFFF; });
        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("index records 1 and 2")) << cerr.text();
    }

    TEST_F(RestoreCoreTest, OpenTakesReservedBytesThatAreNotZero)
    {
        // The first versions stored whatever their memory held there
        buildDefaultBackup();
        rewriteRecord(0, [](Abr::IndexRecord &record) { record.reserved[1] = 0x5A; });

        auto restore = newRestore();
        EXPECT_TRUE(restore->open(kPath, kName));
        restore->close();
    }
}
