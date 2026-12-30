// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::checkDataRanges and Abr::MergedRead
//
// The check runs over one backup of 40 chunks, on storage that takes several chunks with one request and on storage
// that does not, and has to report the same either way.
//

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "abr_check.h"
#include "merged_read.h"

#include "core_fixture.h"
#include "memory_backend.h"
#include "test_support.h"

namespace
{
    constexpr uint32_t kChunk = 0x1000;
    constexpr uint32_t kChunks = 40;

    TEST(MergedReadTest, TakesNeighboursUpToTheLimit)
    {
        Abr::MergedRead read(Abr::Range(1000, 500));
        EXPECT_TRUE(read.add(Abr::Range(1500, 300), 900));
        EXPECT_FALSE(read.add(Abr::Range(1800, 101), 900));
        EXPECT_TRUE(read.add(Abr::Range(1800, 100), 900));
        EXPECT_EQ(read.offset(), 1000u);
        EXPECT_EQ(read.length(), 900u);
    }

    TEST(MergedReadTest, ReachesOverASmallGapOnly)
    {
        const uint32_t gap = Abr::MergedRead::kMaxGap;
        Abr::MergedRead read(Abr::Range(0, 100));
        EXPECT_FALSE(read.add(Abr::Range(100 + gap + 1, 100), 1 << 20));
        EXPECT_TRUE(read.add(Abr::Range(100 + gap, 100), 1 << 20));
        EXPECT_EQ(read.length(), 200 + gap);
    }

    TEST(MergedReadTest, RefusesWhatLiesBeforeOrOverlaps)
    {
        Abr::MergedRead read(Abr::Range(1000, 500));
        EXPECT_FALSE(read.add(Abr::Range(500, 100), 1 << 20));
        EXPECT_FALSE(read.add(Abr::Range(1400, 200), 1 << 20));

        // An offset at the end of the 64 bits, as only a forged index has it
        Abr::MergedRead last(Abr::Range(~uint64_t(0) - 99, 200));
        EXPECT_FALSE(last.add(Abr::Range(100, 100), 1 << 20));
    }

    class BackupCheckTest : public ut::CoreTest
    {
    protected:
        void SetUp() override
        {
            Abr::BackupInfo info = ut::defaultInfo();
            info.maxDataBlock = kChunk;

            std::vector<NamedRange> ranges;
            for (uint32_t c = 0; c < kChunks; ++c) {
                ranges.push_back({uint64_t(c) * kChunk, ut::randomBuffer(kChunk, 100 + c)});
            }
            writeBackup(info, ranges);
            m_records = readRecords();
            ASSERT_EQ(m_records.size(), kChunks);
        }

        struct Result
        {
            std::vector<uint32_t> order;
            std::set<uint32_t> damaged;
            std::string log;
            bool finished = false;
        };

        // Checks the backup, and ends the check after the given number of chunks.
        Result check(uint32_t mergedRead, uint32_t threads, uint32_t stopAfter = kChunks + 1)
        {
            repo.maxMergedRead = mergedRead;
            auto restore = newRestore();
            EXPECT_TRUE(restore->open(kPath, kName));
            repo.reads = ut::SharedCount();

            Result result;
            const auto caller = std::this_thread::get_id();
            ut::CerrCapture log;
            const auto stop = [&] { return result.order.size() >= stopAfter; };
            result.finished = Abr::checkDataRanges(*restore, threads, stop, [&](uint32_t i, bool intact) {
                EXPECT_EQ(std::this_thread::get_id(), caller);
                result.order.push_back(i);
                if (!intact) {
                    result.damaged.insert(i);
                    std::cerr << "range " << i << " is damaged\n";
                }
            });
            result.log = log.text();
            restore->close();
            return result;
        }

        std::vector<Abr::IndexRecord> m_records;
    };

    TEST_F(BackupCheckTest, AnIntactBackupPassesInOrder)
    {
        std::vector<uint32_t> all(kChunks);
        for (uint32_t i = 0; i < kChunks; ++i) {
            all[i] = i;
        }

        for (const uint32_t threads : {0u, 1u, 4u, 64u}) {
            const Result result = check(10 * kChunk, threads);
            EXPECT_TRUE(result.finished);
            EXPECT_EQ(result.order, all);
            EXPECT_TRUE(result.damaged.empty());
            EXPECT_EQ(result.log, "");
            EXPECT_EQ(repo.reads, 4) << threads << " threads";
        }

        // Storage that does not merge reads
        EXPECT_EQ(check(0, 4).order, all);
        EXPECT_EQ(repo.reads, int(kChunks));
    }

    TEST_F(BackupCheckTest, ADamagedChunkIsReportedAloneWithItsReason)
    {
        ASSERT_TRUE(repo.corrupt(dataFile(), m_records[7].chunk_offset));
        ASSERT_TRUE(repo.corrupt(dataFile(), m_records[25].chunk_offset + 10));

        // What is wrong with a chunk stands right before its report, as callers read it from there.
        const std::string expected = "CRC32C mismatch for restored chunk 7!\nrange 7 is damaged\n"
                                     "CRC32C mismatch for restored chunk 25!\nrange 25 is damaged\n";

        for (const uint32_t mergedRead : {0u, 10 * kChunk}) {
            for (const uint32_t threads : {0u, 4u}) {
                const Result result = check(mergedRead, threads);
                EXPECT_TRUE(result.finished);
                EXPECT_EQ(result.damaged, (std::set<uint32_t>{7, 25}));
                EXPECT_EQ(result.log, expected);
                EXPECT_EQ(result.order.size(), kChunks);
            }
        }
    }

    TEST_F(BackupCheckTest, AFailedReadOfSeveralChunksDamagesNone)
    {
        repo.beforeRead = [&](const std::string &name, uint64_t, uint32_t length) {
            return name != dataFile() || length <= kChunk;
        };

        const Result result = check(10 * kChunk, 4);
        EXPECT_TRUE(result.finished);
        EXPECT_TRUE(result.damaged.empty());
        EXPECT_EQ(result.log, "");
    }

    TEST_F(BackupCheckTest, ADataFileCutShortDamagesWhatItLacks)
    {
        repo.find(dataFile())->resize(m_records[38].chunk_offset);

        const Result merged = check(10 * kChunk, 4);
        EXPECT_EQ(merged.damaged, (std::set<uint32_t>{38, 39}));
        EXPECT_EQ(merged.log, check(0, 4).log);
    }

    TEST_F(BackupCheckTest, AChunkThatIsReadTogetherIsNotReportedForAnother)
    {
        // Every read fails, so every chunk is named, each after the failure of its own read.
        repo.beforeRead = [&](const std::string &name, uint64_t, uint32_t) { return name != dataFile(); };

        const Result merged = check(10 * kChunk, 4);
        EXPECT_EQ(merged.damaged.size(), kChunks);
        EXPECT_EQ(merged.log, check(0, 4).log);
    }

    TEST_F(BackupCheckTest, TheCallerEndsTheCheck)
    {
        for (const uint32_t threads : {0u, 4u}) {
            const Result result = check(4 * kChunk, threads, 5);
            EXPECT_FALSE(result.finished);
            EXPECT_EQ(result.order.size(), 5u);
        }
    }

    TEST_F(BackupCheckTest, AStopEndsTheReadsUnderWay)
    {
        // No read comes back until the caller is asked whether to stop, as on a storage that is slow.
        std::atomic<bool> asked{false};
        repo.beforeRead = [&](const std::string &name, uint64_t, uint32_t) {
            while (name == dataFile() && !asked) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            // Time for the check to end and to tell the threads
            std::this_thread::sleep_for(std::chrono::milliseconds(name == dataFile() ? 100 : 0));
            return true;
        };
        repo.maxMergedRead = 10 * kChunk;
        repo.stoppedReads = ut::SharedCount();
        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));

        int reported = 0;
        const auto stop = [&] { asked = true; return true; };
        EXPECT_FALSE(Abr::checkDataRanges(*restore, 4, stop, [&](uint32_t, bool) { ++reported; }));
        EXPECT_EQ(reported, 0);
        EXPECT_GE(repo.stoppedReads, 1);
        restore->close();
    }

    TEST_F(BackupCheckTest, ABackupWithoutDataPasses)
    {
        writeBackup(ut::defaultInfo(), {}, "", "empty");
        repo.maxMergedRead = 10 * kChunk;
        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, "empty"));
        EXPECT_TRUE(Abr::checkDataRanges(*restore, 4, [] { return true; }, [](uint32_t, bool) { FAIL(); }));
        restore->close();
    }

    //
    // The check of the data file by what its storage tells about it
    //

    class DataFileCheckTest : public BackupCheckTest
    {
    protected:
        Abr::DataFileCheck checkFile()
        {
            auto restore = newRestore();
            EXPECT_TRUE(restore->open(kPath, kName));
            repo.reads = ut::SharedCount();
            m_reason.clear();
            const auto result = restore->checkDataFile(m_reason);
            EXPECT_EQ(repo.reads, 0) << "the data file was read";
            restore->close();
            return result;
        }

        uint32_t crcOfDataFile()
        {
            const auto *data = repo.find(dataFile());
            return crc32c::Crc32c(reinterpret_cast<const uint8_t *>(data->data()), data->size());
        }

        std::string m_reason;
    };

    TEST_F(DataFileCheckTest, TheChecksumOfTheWholeFileMatches)
    {
        repo.storedCrc = crcOfDataFile();
        repo.storedCrcOfWholeFile = true;
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::MATCHES);

        // Some storage does not say what its value is of. The right value is proof enough.
        repo.storedCrcOfWholeFile = false;
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::MATCHES);
    }

    TEST_F(DataFileCheckTest, AnotherChecksumOfTheWholeFileDiffers)
    {
        repo.storedCrc = crcOfDataFile() ^ 1;
        repo.storedCrcOfWholeFile = true;
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::DIFFERS);
        EXPECT_NE(m_reason.find("checksum"), std::string::npos) << m_reason;
    }

    TEST_F(DataFileCheckTest, AChecksumThatMayBeOfThePartsProvesNothing)
    {
        repo.storedCrc = crcOfDataFile() ^ 1;
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::NOT_CHECKED);

        repo.storedCrc.reset();
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::NOT_CHECKED);
        EXPECT_EQ(m_reason, "the storage has no checksum of the whole data file");
    }

    TEST_F(DataFileCheckTest, AFileOfAnotherSizeDiffersWithoutAChecksum)
    {
        repo.find(dataFile())->pop_back();
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::DIFFERS);
        EXPECT_EQ(m_reason, "the data file has 163839 bytes, and its index describes 163840");
    }

    TEST_F(DataFileCheckTest, AnEmptyFileMatchesABackupWithoutData)
    {
        writeBackup(ut::defaultInfo(), {}, "", "empty");
        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, "empty"));
        EXPECT_EQ(restore->checkDataFile(m_reason), Abr::DataFileCheck::MATCHES);

        // A restore of it reads nothing, so nothing is lost with the file
        repo.files.erase(dataFile("empty"));
        EXPECT_EQ(restore->checkDataFile(m_reason), Abr::DataFileCheck::NOT_CHECKED);
        EXPECT_EQ(m_reason, "the data file '" + dataFile("empty") + "' is missing, but the backup stored no data");
        restore->close();
    }

    TEST_F(DataFileCheckTest, AMissingFileDiffers)
    {
        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));
        repo.files.erase(dataFile());
        EXPECT_EQ(restore->checkDataFile(m_reason), Abr::DataFileCheck::DIFFERS);
        EXPECT_EQ(m_reason, "the data file '" + dataFile() + "' is missing");
        restore->close();
    }

    TEST_F(DataFileCheckTest, StorageThatDoesNotAnswerGivesNoVerdict)
    {
        repo.stateUnknown = true;
        EXPECT_EQ(checkFile(), Abr::DataFileCheck::FAILED);
        EXPECT_EQ(m_reason, "the storage does not answer");
    }
}
