// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The sizes of the parts a data file is uploaded to S3 in, and the buffer that collects them
//

#include "core_fixture.h"
#include "s3_part_plan.h"

#include <numeric>

namespace
{
    using Abr::S3PartPlan;

    constexpr uint64_t kMiB = 1ull << 20;
    constexpr uint64_t kGiB = 1ull << 30;
    constexpr uint64_t kTiB = 1ull << 40;

    S3PartPlan planFor(uint64_t diskBytes)
    {
        S3PartPlan plan;
        EXPECT_TRUE(S3PartPlan::make(diskBytes, plan)) << diskBytes;
        return plan;
    }

    // The number of the part that is being filled once this much is stored
    int partAfter(const S3PartPlan &plan, uint64_t storedBytes)
    {
        int number = 1;
        for (uint64_t sent = plan.size(1); sent < storedBytes; sent += plan.size(number)) {
            ++number;
        }
        return number;
    }

    class S3PartPlanTest : public testing::TestWithParam<uint64_t>
    {
    };

    TEST_P(S3PartPlanTest, TenThousandPartsHoldTheWholeDisk)
    {
        const S3PartPlan plan = planFor(GetParam());

        uint64_t held = 0;
        uint64_t previous = S3PartPlan::kSmallestPart;
        for (int number = 1; number <= S3PartPlan::kMaxParts; ++number) {
            const uint64_t size = plan.size(number);
            ASSERT_GE(size, previous) << "part " << number;
            ASSERT_LE(size + S3PartPlan::kPartRoom, 5 * kGiB) << "part " << number;
            held += size;
            previous = size;
        }

        EXPECT_GE(held, S3PartPlan::largestDataFile(GetParam()));
    }

    TEST_P(S3PartPlanTest, NoPartIsMoreThanTwiceWhatPartsOfOneSizeWouldNeed)
    {
        const S3PartPlan plan = planFor(GetParam());
        const uint64_t even = S3PartPlan::largestDataFile(GetParam()) / S3PartPlan::kMaxParts;

        EXPECT_LE(plan.size(S3PartPlan::kMaxParts), std::max(S3PartPlan::kSmallestPart, 2 * even + kMiB));
    }

    INSTANTIATE_TEST_SUITE_P(Disks, S3PartPlanTest,
                             testing::Values(512, kGiB, 40 * kGiB, 47 * kGiB, 48 * kGiB, 100 * kGiB, 625 * kGiB,
                                             2 * kTiB, 10 * kTiB, 24 * kTiB, 25 * kTiB, 40 * kTiB, 47 * kTiB,
                                             S3PartPlan::largestDisk()));

    TEST(S3PartPlan, ADiskThatFitsIntoTheSmallestPartsKeepsThem)
    {
        EXPECT_EQ(planFor(47 * kGiB).size(S3PartPlan::kMaxParts), 5 * kMiB);
    }

    TEST(S3PartPlan, ASmallBackupOfALargeDiskKeepsSmallParts)
    {
        const S3PartPlan plan = planFor(4 * kTiB);

        EXPECT_EQ(plan.size(1), 5 * kMiB);
        EXPECT_LT(plan.size(partAfter(plan, 20 * kGiB)), 64 * kMiB);
        EXPECT_LT(plan.size(partAfter(plan, 200 * kGiB)), 200 * kMiB);
    }

    TEST(S3PartPlan, ADiskOverTheLimitOfOneUploadIsRefused)
    {
        S3PartPlan plan;

        EXPECT_FALSE(S3PartPlan::make(S3PartPlan::largestDisk() + 1, plan));
        EXPECT_FALSE(S3PartPlan::make(48 * kTiB, plan));
        EXPECT_FALSE(S3PartPlan::make(64 * kTiB, plan));
        EXPECT_FALSE(S3PartPlan::make(UINT64_MAX, plan));
    }

    TEST(S3PartPlan, TheLargestDataFileLeavesRoomForChunksThatDoNotCompress)
    {
        // The smallest chunk grows the most: what zstd allows itself for 4 KiB, and the tag of the encryption
        const uint64_t chunk = 4096, grown = chunk + (chunk >> 8) + ((0x20000 - chunk) >> 11) + 16;

        EXPECT_GE(S3PartPlan::largestDataFile(kGiB), kGiB / chunk * grown);
    }

    // Writes as the S3 backend does: every piece of the data file may be larger than the one before it
    class GrowingBackup : public ut::MemoryBackup
    {
    public:
        using ut::MemoryBackup::MemoryBackup;

        std::vector<uint64_t> pieces;

    protected:
        bool writeFile(Handle hFile, void *pDataBuf, uint64_t dataLength) override
        {
            if (static_cast<ut::MemoryHandle *>(hFile)->name.ends_with(Abr::DATA_FILE_EXT)) {
                pieces.push_back(dataLength);
                m_minWriteSize += 0x1800;
                m_maxWriteSize = m_minWriteSize + 0x400;
            }
            return ut::MemoryBackup::writeFile(hFile, pDataBuf, dataLength);
        }
    };

    class GrowingWriteTest : public ut::CoreTest
    {
    };

    TEST_F(GrowingWriteTest, PiecesThatGrowHoldTheSameDataFile)
    {
        auto buf = ut::patternBuffer(0x21000, 0x21000);
        {
            ut::MemoryBackup direct(repo, manager);
            ASSERT_TRUE(direct.create(kPath, "direct", ut::defaultInfo()));
            ASSERT_TRUE(direct.saveDataRange(buf.data(), static_cast<uint32_t>(buf.size()), 0));
            ASSERT_TRUE(direct.finalizeBackup());
        }

        GrowingBackup growing(repo, manager);
        growing.setWriteSizes(0x1000, 0x1400);
        ASSERT_TRUE(growing.create(kPath, kName, ut::defaultInfo()));
        for (size_t offset = 0; offset < buf.size(); offset += 0x3000) {
            const auto length = std::min<size_t>(0x3000, buf.size() - offset);
            ASSERT_TRUE(growing.saveDataRange(buf.data() + offset, static_cast<uint32_t>(length), offset));
        }
        ASSERT_TRUE(growing.finalizeBackup());

        EXPECT_EQ(*repo.find(dataFile("direct")), *repo.find(dataFile()));
        EXPECT_EQ(std::accumulate(growing.pieces.begin(), growing.pieces.end(), uint64_t{0}), buf.size());
        ASSERT_GE(growing.pieces.size(), 4u);
        for (size_t i = 0; i + 1 < growing.pieces.size(); ++i) {
            EXPECT_GE(growing.pieces[i], 0x1000 + 0x1800 * i) << "piece " << i;
            EXPECT_LE(growing.pieces[i], 0x1400 + 0x1800 * i) << "piece " << i;
        }
    }
}
