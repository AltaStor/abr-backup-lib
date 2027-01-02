// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for reading backups of format version 2
//
// A restore must give back what was on the disk or fail: a block that is damaged, missing or not the one its name
// says, an index that was changed, and a backup that does not belong before the one that follows it are all refused.
// The backups are put together by hand, in a folder and in the S3 storage in memory, plain and encrypted.
//

#include <gtest/gtest.h>

#include <algorithm>

#include "abr_chain.h"
#include "abr_check.h"
#include "block_repository.h"

using Abr::BlockRecord;
using bt::Bytes;
using bt::kBlock;

namespace
{
    const std::string kFirst = "job/vm/session-1";
    const std::string kSecond = "job/vm/session-2";
    const std::string kThird = "job/vm/session-3";

    class BlockRestoreTest : public bt::BlockRepositoryTest
    {
    protected:
        // A disk of six blocks and a short seventh: blocks 0, 1, 3, 4 and 6 hold data in the full backup.
        // The incremental changes block 1, writes block 2, turns block 3 to zeros and leaves the rest.
        static constexpr uint64_t kImage = 6ull * kBlock + 4096;

        void writeChain()
        {
            content = {{0, bt::text(kBlock, 1)}, {1, bt::noise(kBlock, 2)}, {3, bt::text(kBlock, 3)},
                       {4, bt::text(kBlock, 1)}, {6, bt::noise(4096, 4)}};
            std::vector<BlockRecord> full;
            for (const auto &each : content) {
                full.push_back(block(each.first, each.second));
            }
            fullDigest = writeIndex(kFirst, "disk", header(kFirst, kImage), full);

            changed = {{1, bt::text(kBlock, 5)}, {2, bt::noise(kBlock, 6)}};
            incremental = {block(1, changed[1]), block(2, changed[2]), zeros(3)};
            incDigest = writeIndex(kSecond, "disk", header(kSecond, kImage), incremental, kFirst + "/disk", fullDigest);
        }

        Bytes imageOf(const std::map<uint64_t, Bytes> &blocksOfDisk) const
        {
            Bytes image(kImage, 0);
            for (const auto &each : blocksOfDisk) {
                std::copy(each.second.begin(), each.second.end(), image.begin() + each.first * kBlock);
            }
            return image;
        }

        Bytes imageOfChain() const
        {
            std::map<uint64_t, Bytes> all = content;
            all[1] = changed.at(1);
            all[2] = changed.at(2);
            all.erase(3);
            return imageOf(all);
        }

        // Reads a chain as the disk it restores to. Nothing when the chain or a block of it is refused.
        Bytes readChain(const std::vector<std::pair<std::string, std::string>> &backups, uint32_t step = 100000)
        {
            std::vector<std::shared_ptr<Abr::IRestore>> opened;
            std::vector<std::string> names;
            for (const auto &each : backups) {
                opened.push_back(open(each.first, each.second, secret()));
                names.push_back(each.first + "/" + each.second);
                if (!opened.back()) {
                    return {};
                }
            }
            Abr::ChainDecoder decoder;
            if (!decoder.open(opened, names)) {
                return {};
            }
            Bytes image(decoder.size());
            for (uint64_t at = 0; at < image.size(); at += step) {
                const uint32_t length = static_cast<uint32_t>(std::min<uint64_t>(step, image.size() - at));
                if (!decoder.read(at, length, image.data() + at)) {
                    return {};
                }
            }
            return image;
        }

        // Which data ranges of a backup the check finds damaged
        std::vector<uint32_t> damagedRanges(Abr::IRestore &restore)
        {
            std::vector<uint32_t> damaged;
            EXPECT_TRUE(Abr::checkDataRanges(restore, 2, [] { return false; }, [&](uint32_t range, bool intact) {
                if (!intact) {
                    damaged.push_back(range);
                }
            }));
            return damaged;
        }

        std::map<uint64_t, Bytes> content;
        std::map<uint64_t, Bytes> changed;
        std::vector<BlockRecord> incremental;
        std::string fullDigest;
        std::string incDigest;
    };
}

INSTANTIATE_TEST_SUITE_P(Repositories, BlockRestoreTest, bt::everywhere, bt::nameOf);

TEST_P(BlockRestoreTest, AFullBackupTellsWhatItIsAndGivesItsBlocks)
{
    writeChain();
    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);

    const Abr::BackupInfo &info = restore->getInfo();
    EXPECT_EQ(info.formatVersion, 2);
    EXPECT_EQ(info.sectors * info.sectorSize, kImage);
    EXPECT_EQ(info.blockSize, kBlock);
    EXPECT_EQ(info.maxDataBlock, kBlock);
    EXPECT_EQ(info.compression, 3);
    EXPECT_EQ(info.encryption, GetParam().encrypted ? 1 : 0);
    EXPECT_EQ(info.incremental, 0);
    EXPECT_EQ(info.orig_data_size, 4ull * kBlock + 4096);
    EXPECT_EQ(info.store, storePath);
    EXPECT_EQ(info.parent, "");
    EXPECT_EQ(info.indexDigest, fullDigest);

    std::vector<Abr::Range> ranges;
    ASSERT_TRUE(restore->getDataRanges(ranges));
    ASSERT_EQ(ranges.size(), content.size());
    uint32_t index = 0;
    for (const auto &each : content) {
        EXPECT_EQ(ranges[index].offset, each.first * kBlock);
        ASSERT_EQ(ranges[index].length, each.second.size());
        Bytes read(each.second.size());
        EXPECT_TRUE(restore->loadDataRange(index, read.data(), ranges[index].length, 0));
        EXPECT_EQ(read, each.second) << "block " << each.first;
        ++index;
    }
}

TEST_P(BlockRestoreTest, APartOfABlockIsReadAndNothingBeyondIt)
{
    writeChain();
    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);

    Bytes part(1000);
    EXPECT_TRUE(restore->loadDataRange(1, part.data(), 1000, 5000));
    EXPECT_EQ(part, Bytes(content[1].begin() + 5000, content[1].begin() + 6000));

    ut::CerrCapture cerr;
    EXPECT_FALSE(restore->loadDataRange(1, part.data(), 1000, kBlock - 999));
    EXPECT_FALSE(restore->loadDataRange(4, part.data(), 1000, 4000)) << "past the end of the short last block";
    EXPECT_FALSE(restore->loadDataRange(5, part.data(), 1000, 0)) << "no such range";
}

TEST_P(BlockRestoreTest, AChainReadsAsTheDiskOfItsNewestBackup)
{
    writeChain();

    EXPECT_EQ(readChain({{kFirst, "disk"}}), imageOf(content));
    EXPECT_EQ(readChain({{kFirst, "disk"}, {kSecond, "disk"}}), imageOfChain());
    EXPECT_EQ(readChain({{kFirst, "disk"}, {kSecond, "disk"}}, 777), imageOfChain());

    const auto restore = open(kSecond, "disk", secret());
    ASSERT_TRUE(restore);
    EXPECT_EQ(restore->getInfo().incremental, 1);
    EXPECT_EQ(restore->getInfo().parent, kFirst + "/disk");
}

TEST_P(BlockRestoreTest, AMergedFullReadsAsItsChain)
{
    writeChain();
    std::vector<BlockRecord> full;
    for (const auto &each : content) {
        full.push_back(block(each.first, each.second));
    }
    std::vector<BlockRecord> merged;
    Abr::mergeChain({&full, &incremental}, merged);
    Abr::Index2Info info = header(kThird, kImage);
    info.kind = Abr::INDEX_MERGED_FULL;
    writeIndex(kThird, "disk", info, merged);

    EXPECT_EQ(readChain({{kThird, "disk"}}), imageOfChain());
}

TEST_P(BlockRestoreTest, TheHeaderAloneTellsWhatABackupIs)
{
    writeChain();
    Abr::BackupInfo info = {};
    ASSERT_TRUE(manager->readBackupInfo(kSecond, "disk", info));
    EXPECT_EQ(info.formatVersion, 2);
    EXPECT_EQ(info.incremental, 1);
    EXPECT_EQ(info.parent, kFirst + "/disk");
    EXPECT_EQ(info.sectors * info.sectorSize, kImage);

    std::string digest;
    if (!GetParam().s3) {
        ASSERT_TRUE(manager->readIndexDigest(kSecond, "disk", digest));
        EXPECT_EQ(digest, incDigest);
    }
}

TEST_P(BlockRestoreTest, AnIncrementalIsReadOnlyAfterTheBackupItWasMadeFrom)
{
    writeChain();
    // A full backup of the same disk in the same store, but another one than the incremental was made from
    writeIndex(kThird, "disk", header(kThird, kImage), {block(0, bt::text(kBlock, 9))});

    ut::CerrCapture cerr;
    EXPECT_EQ(readChain({{kThird, "disk"}, {kSecond, "disk"}}), Bytes());
    EXPECT_TRUE(cerr.contains("does not build on")) << cerr.text();
    EXPECT_TRUE(cerr.contains("another digest")) << cerr.text();
    EXPECT_EQ(readChain({{kFirst, "disk"}, {kThird, "disk"}}), Bytes()) << "a full backup builds on nothing";
}

TEST_P(BlockRestoreTest, AChainHasOneFormatVersion)
{
    writeChain();
    for (const bool incrementalBackup : {false, true}) {
        Abr::BackupInfo info = {};
        info.sectors = kImage / 512;
        info.sectorSize = info.phySectorSize = 512;
        info.incremental = incrementalBackup ? 1 : 0;
        std::shared_ptr<Abr::IBackup> backup;
        Bytes data = bt::text(4096, 7);
        ASSERT_TRUE(manager->createBackup("old", incrementalBackup ? "inc" : "full", info, backup));
        ASSERT_TRUE(backup->saveDataRange(data.data(), 4096, 0));
        ASSERT_TRUE(backup->finalizeBackup());
    }
    EXPECT_EQ(readChain({{"old", "full"}, {"old", "inc"}}).size(), kImage) << "a chain of version 1 reads as before";

    ut::CerrCapture cerr;
    EXPECT_EQ(readChain({{"old", "full"}, {kSecond, "disk"}}), Bytes());
    EXPECT_EQ(readChain({{kFirst, "disk"}, {"old", "inc"}}), Bytes());
    EXPECT_TRUE(cerr.contains("another format version")) << cerr.text();
}

TEST_P(BlockRestoreTest, TheKeyOfAnEncryptedStoreIsNeededForItsData)
{
    writeChain();
    if (!GetParam().encrypted) {
        EXPECT_EQ(open(kFirst, "disk", "")->keyCheck(), Abr::KeyCheck::NOT_CHECKED);
        EXPECT_FALSE(open(kFirst, "disk", "")->checksNeedKey());
        return;
    }
    Bytes data(kBlock);
    const auto right = open(kFirst, "disk", bt::kSecret);
    ASSERT_TRUE(right);
    EXPECT_EQ(right->keyCheck(), Abr::KeyCheck::MATCHES);
    EXPECT_FALSE(right->checksNeedKey());

    for (const std::string &key : {std::string("another secret"), std::string()}) {
        // The backup stays open for what its index says, and gives out no data
        const auto restore = open(kFirst, "disk", key);
        ASSERT_TRUE(restore) << key;
        EXPECT_EQ(restore->keyCheck(), key.empty() ? Abr::KeyCheck::NOT_CHECKED : Abr::KeyCheck::DOES_NOT_MATCH);
        EXPECT_EQ(restore->getInfo().indexDigest, fullDigest);
        EXPECT_TRUE(restore->checksNeedKey());
        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, data.data(), kBlock, 0));
        EXPECT_TRUE(cerr.contains("key")) << cerr.text();
        EXPECT_TRUE(damagedRanges(*restore).empty());
    }
}

TEST_P(BlockRestoreTest, WithoutTheKeyACheckStillMissesNoBlockThatIsGone)
{
    writeChain();
    erase(keyOf(block(1, content[1])));
    ut::CerrCapture cerr;
    EXPECT_EQ(damagedRanges(*open(kFirst, "disk", "")), std::vector<uint32_t>{1});
}

TEST_P(BlockRestoreTest, ADamagedAMissingAndAnExchangedBlockAreFoundAndNamed)
{
    writeChain();
    const BlockRecord damaged = block(1, content[1]);
    const BlockRecord missing = block(3, content[3]);
    const BlockRecord exchanged = block(6, content[6]);

    Bytes object = fileBytes(keyOf(damaged));
    object[object.size() / 2] ^= 1;
    plant(keyOf(damaged), object);
    erase(keyOf(missing));
    // A whole and valid block of the store, under the name of another one
    plant(keyOf(exchanged), fileBytes(keyOf(block(0, content[0]))));

    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);
    ut::CerrCapture cerr;
    EXPECT_EQ(damagedRanges(*restore), (std::vector<uint32_t>{1, 2, 4}));
    EXPECT_TRUE(cerr.contains(Abr::blockNameText(nameIn(damaged)))) << cerr.text();
    EXPECT_TRUE(cerr.contains("does not hold it")) << cerr.text();

    Bytes data(kBlock);
    EXPECT_FALSE(restore->loadDataRange(1, data.data(), kBlock, 0));
    EXPECT_FALSE(restore->loadDataRange(2, data.data(), kBlock, 0));
    EXPECT_FALSE(restore->loadDataRange(4, data.data(), 4096, 0));
    EXPECT_TRUE(restore->loadDataRange(0, data.data(), kBlock, 0)) << "an intact block is still given out";
    EXPECT_EQ(readChain({{kFirst, "disk"}}), Bytes());
}

TEST_P(BlockRestoreTest, AShortBlockDoesNotPassForAWholeOne)
{
    // The content matches its name, and is not as long as the place on the disk it is recorded for
    const BlockRecord record = block(0, bt::text(4096, 1));
    writeIndex(kFirst, "disk", header(kFirst, kImage), {record});
    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);

    Bytes data(kBlock);
    ut::CerrCapture cerr;
    EXPECT_FALSE(restore->loadDataRange(0, data.data(), kBlock, 0));
    EXPECT_TRUE(cerr.contains("not the length")) << cerr.text();
}

TEST_P(BlockRestoreTest, AnIndexThatIsDamagedOrOfAnotherStoreDoesNotOpen)
{
    writeChain();
    const std::string key = kFirst + "/disk.abri";
    const Bytes good = fileBytes(key);

    ut::CerrCapture cerr;
    Bytes changedByte = good;
    changedByte[changedByte.size() - 20] ^= 1;
    plant(key, changedByte);
    EXPECT_FALSE(open(kFirst, "disk", secret()));

    plant(key, Bytes(good.begin(), good.end() - 1));
    EXPECT_FALSE(open(kFirst, "disk", secret()));

    plant(key, Bytes(good.begin(), good.begin() + 2000));
    EXPECT_FALSE(open(kFirst, "disk", secret()));

    plant(key, good);
    EXPECT_TRUE(open(kFirst, "disk", secret()));
    erase(storePath + "/.store.abrs");
    EXPECT_FALSE(open(kFirst, "disk", secret()));
    EXPECT_TRUE(cerr.contains(".store.abrs")) << cerr.text();
}

TEST_P(BlockRestoreTest, AnIndexMovedToAnotherDepthDoesNotReachOutOfTheRepository)
{
    writeChain();
    plant("disk.abri", fileBytes(kFirst + "/disk.abri"));

    ut::CerrCapture cerr;
    EXPECT_FALSE(open("", "disk", secret()));
    EXPECT_TRUE(cerr.contains("outside of the repository")) << cerr.text();
}

TEST_P(BlockRestoreTest, AnIndexLargerThanOneReadOpensAndACutOneDoesNot)
{
    // 60,000 names take about 2 MB, and no block has to be stored for them
    std::vector<BlockRecord> records(60000);
    for (size_t i = 0; i < records.size(); ++i) {
        records[i].block = 2 * i;
        const Bytes name = bt::noise(32, static_cast<uint32_t>(i));
        std::copy(name.begin(), name.end(), records[i].name);
    }
    const std::string digest = writeIndex(kFirst, "large", header(kFirst, 120000ull * kBlock), records);

    const auto restore = open(kFirst, "large", secret());
    ASSERT_TRUE(restore);
    EXPECT_EQ(restore->getInfo().indexDigest, digest);
    std::vector<Abr::Range> ranges;
    ASSERT_TRUE(restore->getDataRanges(ranges));
    ASSERT_EQ(ranges.size(), records.size());
    EXPECT_EQ(ranges.back().offset, 2ull * 59999 * kBlock);

    Bytes file = fileBytes(kFirst + "/large.abri");
    ASSERT_GT(file.size(), 1024u * 1024);
    file.pop_back();
    plant(kFirst + "/large.abri", file);
    ut::CerrCapture cerr;
    EXPECT_FALSE(open(kFirst, "large", secret()));
    EXPECT_TRUE(cerr.contains("shorter")) << cerr.text();
}

TEST_P(BlockRestoreTest, DeletingABackupLeavesItsBlocks)
{
    writeChain();
    ASSERT_TRUE(manager->deleteBackup(kSecond, "disk"));

    ut::CerrCapture cerr;
    EXPECT_FALSE(open(kSecond, "disk", secret()));
    EXPECT_EQ(readChain({{kFirst, "disk"}}), imageOf(content));
    EXPECT_FALSE(fileBytes(keyOf(incremental[0])).empty());
}

TEST_P(BlockRestoreTest, AListingOfAllFoldersLeavesBlockStoresOut)
{
    writeChain();
    // Names that would be listed anywhere else, in a store of the job and in one at the top of the repository
    plant("job/.blocks/x/00/hidden.abri", Bytes(1));
    plant(".blocks/y/hidden.abri", Bytes(1));
    plant("job/vm/session-2/.blocks/3f/hidden.abrm", Bytes(1));
    // Names right behind a store in the order of a listing
    plant("job/.blocks-not/after.abri", Bytes(1));
    plant("job/.blocks1.abri", Bytes(1));
    storage->listedAtOnce = 3;

    std::vector<Abr::StoredName> names;
    ASSERT_TRUE(manager->listNames("", true, names));
    std::vector<std::string> listed;
    for (const Abr::StoredName &each : names) {
        listed.push_back(each.name);
    }
    EXPECT_EQ(listed, (std::vector<std::string>{"job/.blocks-not/after", "job/.blocks1", kFirst + "/disk",
                                                kSecond + "/disk"}));
}

TEST_P(BlockRestoreTest, AListingDoesNotGoThroughTheBlocksOfAStore)
{
    if (!GetParam().s3) {
        GTEST_SKIP() << "counted in requests";
    }
    writeChain();
    for (int i = 0; i < 500; ++i) {
        plant(storePath + "/aa/bb/" + std::to_string(i), Bytes(1));
    }
    storage->listedAtOnce = 10;
    storage->listings = 0;

    std::vector<Abr::StoredName> names;
    ASSERT_TRUE(manager->listNames("", true, names));
    EXPECT_EQ(names.size(), 2u);
    EXPECT_LE(storage->listings, 3) << "one request to meet the store, and one or two for what is behind it";
}

// A bucket that keeps versions: a write to a stored name puts a version on top, and the block below it stays
class BlockVersionsTest : public BlockRestoreTest
{
};

INSTANTIATE_TEST_SUITE_P(Repositories, BlockVersionsTest,
                         testing::Values(bt::Where{true, false, true}, bt::Where{true, true, true}), bt::nameOf);

TEST_P(BlockVersionsTest, WhatWasPutOnTopOfABlockDoesNotTakeItAwayFromAReader)
{
    writeChain();
    const BlockRecord damaged = block(1, content[1]);
    const BlockRecord exchanged = block(3, content[3]);
    const BlockRecord buried = block(6, content[6]);
    const BlockRecord hiddenOne = block(0, content[0]);

    // A changed copy of the block, a whole block of another name, two wrong versions one on the other, and a mark
    // that hides the name
    Bytes object = fileBytes(keyOf(damaged));
    object[object.size() / 2] ^= 1;
    plant(keyOf(damaged), object);
    plant(keyOf(exchanged), fileBytes(keyOf(hiddenOne)));
    plant(keyOf(buried), bt::text(100, 9));
    plant(keyOf(buried), Bytes(8 << 20, 7));
    storage->hide(keyOf(hiddenOne));

    ut::CerrCapture cerr;
    EXPECT_TRUE(readChain({{kFirst, "disk"}}) == imageOf(content)) << cerr.text();
    EXPECT_FALSE(cerr.contains("Error:")) << cerr.text();
    EXPECT_TRUE(cerr.contains("an older version of it is read")) << cerr.text();
    EXPECT_TRUE(cerr.contains(Abr::blockNameText(nameIn(damaged)))) << cerr.text();

    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);
    EXPECT_TRUE(damagedRanges(*restore).empty()) << "every block of the backup is there";
}

TEST_P(BlockVersionsTest, ABlockWithNoGoodVersionIsStillFoundDamaged)
{
    writeChain();
    const BlockRecord damaged = block(1, content[1]);

    // The block itself was never right, and what lies on top of it is not either
    storage->body(keyOf(damaged))[40] ^= 1;
    plant(keyOf(damaged), bt::text(200, 3));

    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);
    ut::CerrCapture cerr;
    EXPECT_EQ(damagedRanges(*restore), std::vector<uint32_t>{1});
    EXPECT_EQ(readChain({{kFirst, "disk"}}), Bytes());
}
