// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for writing backups of format version 2
//
// What a backup is given has to come back from a restore, whatever the store held before, and nothing may be stored
// twice. A backup that fails leaves no index, and one that relies on a block makes sure that it is there and is the
// block. The tests write through the manager, as the tools do, in a folder and in the S3 storage in memory.
//

#include <gtest/gtest.h>

#include <algorithm>
#include <random>

#include "abr_chain.h"
#include "block_backup.h"
#include "block_repository.h"

using bt::Bytes;
using bt::kBlock;

namespace
{
    const std::string kFirst = "job/vm/session-1";
    const std::string kSecond = "job/vm/session-2";
    const std::string kThird = "job/vm/session-3";

    class BlockBackupTest : public bt::BlockRepositoryTest
    {
    protected:
        struct Result
        {
            bool created = false;
            bool saved = true;
            bool done = false;
            uint64_t newBlocks = 0;
            Abr::BackupInfo info = {};
        };

        Abr::BackupInfo infoFor(size_t imageSize, const std::string &parent, bool incremental) const
        {
            Abr::BackupInfo info = {};
            info.formatVersion = 2;
            info.sectors = imageSize / 512;
            info.sectorSize = info.phySectorSize = 512;
            info.compression = 3;
            info.encryption = GetParam().encrypted ? 1 : 0;
            info.incremental = incremental ? 1 : 0;
            info.store = storePath;
            info.parent = parent;
            return info;
        }

        // Writes the given parts of a disk image as a backup, each part in steps of the given size
        Result write(const std::string &path, const Abr::BackupInfo &info, const Bytes &image,
                     const std::vector<std::pair<uint64_t, uint64_t>> &parts, uint32_t step = 150000)
        {
            Result result;
            std::shared_ptr<Abr::IBackup> backup;
            result.created = manager->createBackup(path, "disk", info, backup, secret());
            if (!result.created) {
                return result;
            }
            Bytes buffer;
            for (const auto &part : parts) {
                for (uint64_t at = part.first; result.saved && at < part.second; at += step) {
                    buffer.assign(image.begin() + at, image.begin() + std::min<uint64_t>(at + step, part.second));
                    result.saved = backup->saveDataRange(buffer.data(), static_cast<uint32_t>(buffer.size()), at);
                }
            }
            result.done = backup->finalizeBackup();
            result.newBlocks = static_cast<Abr::BlockBackup &>(*backup).newBlocks();
            result.info = backup->getInfo();
            return result;
        }

        Result writeFull(const std::string &path, const Bytes &image, const std::string &parent = "")
        {
            return write(path, infoFor(image.size(), parent, false), image, {{0, image.size()}});
        }

        // An incremental of whole blocks, as the blocks a hypervisor reports are rounded to them
        Result writeIncremental(const std::string &path, const Bytes &image, const std::string &parent,
                                const std::vector<uint64_t> &changedBlocks)
        {
            std::vector<std::pair<uint64_t, uint64_t>> parts;
            for (const uint64_t block : changedBlocks) {
                parts.push_back({block * kBlock, std::min<uint64_t>((block + 1) * kBlock, image.size())});
            }
            return write(path, infoFor(image.size(), parent, true), image, parts);
        }

        Bytes readChain(const std::vector<std::string> &paths)
        {
            std::vector<std::shared_ptr<Abr::IRestore>> opened;
            for (const std::string &path : paths) {
                opened.push_back(open(path, "disk", secret()));
                if (!opened.back()) {
                    return {};
                }
            }
            Abr::ChainDecoder decoder;
            if (!decoder.open(opened, paths)) {
                return {};
            }
            Bytes image(decoder.size());
            const uint32_t step = 1 << 20;
            for (uint64_t at = 0; at < image.size(); at += step) {
                if (!decoder.read(at, static_cast<uint32_t>(std::min<uint64_t>(step, image.size() - at)),
                                  image.data() + at)) {
                    return {};
                }
            }
            return image;
        }

        // The records of a stored backup by block number, and true for one of zeros
        std::map<uint64_t, bool> recordsOf(const std::string &path)
        {
            std::map<uint64_t, bool> records;
            const Bytes file = fileBytes(path + "/disk.abri");
            Abr::IndexScanner scanner;
            std::vector<Abr::BlockRecord> read;
            std::string digest;
            std::string error;
            EXPECT_TRUE(scanner.begin(file.data(), nullptr, error)
                        && scanner.feed(file.data() + 4096, file.size() - 4096, read, error)
                        && scanner.finish(digest, error))
                << error;
            for (const Abr::BlockRecord &each : read) {
                records[each.number()] = each.zeros();
            }
            return records;
        }

        bool indexExists(const std::string &path)
        {
            char byte;
            size_t got = 0;
            bool found = false;
            std::string error;
            EXPECT_TRUE(io->readPiece(path + "/disk.abri", 0, 1, &byte, got, found, error)) << error;
            return found;
        }

        static void setBlock(Bytes &image, uint64_t block, const Bytes &content)
        {
            std::copy(content.begin(), content.end(), image.begin() + block * kBlock);
        }

        // Ten blocks and a short one: text, noise, zeros in blocks 2 and 7, and block 5 the same as block 0
        static Bytes diskImage()
        {
            Bytes image(10 * kBlock + 4096, 0);
            for (const uint64_t block : {0, 3, 4, 8}) {
                setBlock(image, block, bt::text(kBlock, static_cast<uint32_t>(block)));
            }
            for (const uint64_t block : {1, 6, 9}) {
                setBlock(image, block, bt::noise(kBlock, static_cast<uint32_t>(block)));
            }
            setBlock(image, 5, bt::text(kBlock, 0));
            setBlock(image, 10, bt::noise(4096, 10));
            return image;
        }
    };
}

INSTANTIATE_TEST_SUITE_P(Repositories, BlockBackupTest, bt::everywhere, bt::nameOf);

TEST_P(BlockBackupTest, AFullBackupComesBackAndStoresEachBlockOnce)
{
    const Bytes image = diskImage();
    const Result result = writeFull(kFirst, image);
    ASSERT_TRUE(result.done);

    EXPECT_EQ(readChain({kFirst}), image);
    EXPECT_EQ(result.newBlocks, 8u) << "nine blocks with data, two of them the same";
    EXPECT_EQ(result.info.orig_data_size, 8ull * kBlock + 4096);
    EXPECT_EQ(result.info.formatVersion, 2);
    EXPECT_EQ(result.info.blockSize, kBlock);
    EXPECT_EQ(result.info.newBlocks, 8u);
    EXPECT_FALSE(result.info.merged);

    const auto records = recordsOf(kFirst);
    EXPECT_EQ(records.size(), 9u);
    EXPECT_EQ(records.count(2) + records.count(7), 0u) << "blocks of zeros have no record in a full backup";

    const auto restore = open(kFirst, "disk", secret());
    ASSERT_TRUE(restore);
    EXPECT_EQ(restore->getInfo().indexDigest, result.info.indexDigest);
    EXPECT_EQ(restore->getInfo().stored_data_size, result.info.stored_data_size);
}

TEST_P(BlockBackupTest, ASecondFullOfTheSameDiskStoresNothing)
{
    const Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);

    const Result again = writeFull(kSecond, image);
    ASSERT_TRUE(again.done);
    EXPECT_EQ(again.newBlocks, 0u);
    EXPECT_EQ(again.info.stored_data_size, 0u);

    // One that knows the backup before it stands on its own all the same
    const Result known = writeFull(kThird, image, kFirst + "/disk");
    ASSERT_TRUE(known.done);
    EXPECT_EQ(known.newBlocks, 0u);
    EXPECT_EQ(known.info.parent, "");
    ASSERT_TRUE(manager->deleteBackup(kFirst, "disk"));
    EXPECT_EQ(readChain({kThird}), image);
    EXPECT_EQ(open(kThird, "disk", secret())->getInfo().parent, "");
}

TEST_P(BlockBackupTest, AnIncrementalHoldsWhatChangedAndNothingElse)
{
    Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);

    setBlock(image, 1, bt::text(kBlock, 12));   // new content
    setBlock(image, 3, Bytes(kBlock, 0));       // turned to zeros
    setBlock(image, 7, bt::text(kBlock, 4));    // the content of block 4, which is stored
    setBlock(image, 10, bt::noise(4096, 99));   // the short last block
    // Blocks 2 and 4 are reported as changed and are as they were: zeros and data
    const Result result = writeIncremental(kSecond, image, kFirst + "/disk", {1, 2, 3, 4, 7, 10});
    ASSERT_TRUE(result.done);

    EXPECT_EQ(result.newBlocks, 2u);
    EXPECT_EQ(recordsOf(kSecond), (std::map<uint64_t, bool>{{1, false}, {3, true}, {7, false}, {10, false}}));
    EXPECT_EQ(readChain({kFirst, kSecond}), image);

    // And one that builds on the incremental: block 3 stays zeros, block 1 goes back to what it was
    setBlock(image, 1, bt::noise(kBlock, 1));
    const Result third = writeIncremental(kThird, image, kSecond + "/disk", {1, 3});
    ASSERT_TRUE(third.done);
    EXPECT_EQ(third.newBlocks, 0u);
    EXPECT_EQ(recordsOf(kThird), (std::map<uint64_t, bool>{{1, false}}));
    EXPECT_EQ(readChain({kFirst, kSecond, kThird}), image);
}

TEST_P(BlockBackupTest, ADiskThatDidNotChangeGetsAnIncrementalWithoutRecords)
{
    const Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    ASSERT_TRUE(writeIncremental(kSecond, image, kFirst + "/disk", {}).done);

    EXPECT_TRUE(recordsOf(kSecond).empty());
    EXPECT_EQ(readChain({kFirst, kSecond}), image);
}

TEST_P(BlockBackupTest, WhatAFullBackupIsNotGivenReadsAsZeros)
{
    // A source reports the parts of a disk that are in use, in units of its own that are no blocks
    const Bytes image = diskImage();
    const std::vector<std::pair<uint64_t, uint64_t>> parts = {{4096, 70000}, {kBlock + 50000, 2 * kBlock + 512},
                                                              {6 * kBlock + 100, 6 * kBlock + 200}};
    Bytes expected(image.size(), 0);
    for (const auto &part : parts) {
        std::copy(image.begin() + part.first, image.begin() + part.second, expected.begin() + part.first);
    }
    ASSERT_TRUE(write(kFirst, infoFor(image.size(), "", false), image, parts, 999).done);
    EXPECT_EQ(readChain({kFirst}), expected);
}

TEST_P(BlockBackupTest, AnIncrementalIsNotGivenAPartOfABlock)
{
    const Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    for (const auto &part : std::vector<std::pair<uint64_t, uint64_t>>{
             {kBlock, kBlock + 4096}, {kBlock + 4096, 2 * kBlock}, {10 * kBlock, 10 * kBlock + 512}}) {
        ut::CerrCapture cerr;
        const Result result = write(kSecond, infoFor(image.size(), kFirst + "/disk", true), image, {part});
        EXPECT_FALSE(result.done);
        EXPECT_TRUE(cerr.contains("came in part")) << cerr.text();
        EXPECT_FALSE(indexExists(kSecond));
    }
}

TEST_P(BlockBackupTest, DataComesInTheOrderOfTheDiskAndInsideOfIt)
{
    const Bytes image = diskImage();
    ut::CerrCapture cerr;
    EXPECT_FALSE(write(kFirst, infoFor(image.size(), "", false), image, {{2 * kBlock, 3 * kBlock}, {0, kBlock}}).done);
    EXPECT_TRUE(cerr.contains("came after")) << cerr.text();
    EXPECT_FALSE(write(kFirst, infoFor(image.size() - 4096, "", false), image, {{0, image.size()}}).done);
    EXPECT_TRUE(cerr.contains("past the end")) << cerr.text();
    EXPECT_FALSE(indexExists(kFirst));
}

TEST_P(BlockBackupTest, ABackupOfAnExistingNameIsRefusedBeforeAnythingIsRead)
{
    const Bytes image = diskImage();
    const Result first = writeFull(kFirst, image);
    ASSERT_TRUE(first.done);

    ut::CerrCapture cerr;
    EXPECT_FALSE(writeFull(kFirst, Bytes(image.size(), 1)).created);
    EXPECT_TRUE(cerr.contains("exists")) << cerr.text();
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupTest, WhatDoesNotFitTheStoreIsRefused)
{
    const Bytes image = diskImage();
    ut::CerrCapture cerr;
    std::shared_ptr<Abr::IBackup> backup;
    const auto refused = [&](Abr::BackupInfo info, const std::string &key) {
        return !manager->createBackup(kFirst, "disk", info, backup, key);
    };
    const Abr::BackupInfo good = infoFor(image.size(), "", false);

    Abr::BackupInfo info = good;
    info.blockSize = 2 * kBlock;
    EXPECT_TRUE(refused(info, secret()));
    info = good;
    info.store = "job/.blocks/11111111-2222-4333-8444-555555555555";
    EXPECT_TRUE(refused(info, secret()));
    info = good;
    info.store = "../outside";
    EXPECT_TRUE(refused(info, secret()));
    info = good;
    info.encryption = GetParam().encrypted ? 0 : 1;
    EXPECT_TRUE(refused(info, bt::kSecret));
    info = good;
    info.incremental = 1;
    EXPECT_TRUE(refused(info, secret())) << "an incremental without a parent";
    info.parent = kThird + "/disk";
    EXPECT_TRUE(refused(info, secret())) << "a parent that is not there";
    if (GetParam().encrypted) {
        EXPECT_TRUE(refused(good, "another secret"));
        EXPECT_TRUE(refused(good, ""));
    }
    EXPECT_FALSE(indexExists(kFirst));
}

TEST_P(BlockBackupTest, AnIncrementalOfADiskOfAnotherSizeIsRefused)
{
    Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    image.resize(image.size() + kBlock);

    ut::CerrCapture cerr;
    EXPECT_FALSE(writeIncremental(kSecond, image, kFirst + "/disk", {0}).created);
    EXPECT_TRUE(cerr.contains("another size")) << cerr.text();
}

TEST_P(BlockBackupTest, ABackupThatIsGivenUpLeavesItsBlocksToTheNextOne)
{
    const Bytes image = diskImage();
    for (const bool dropped : {false, true}) {
        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kFirst, "disk", infoFor(image.size(), "", false), backup, secret()));
        Bytes data(image.begin(), image.begin() + 2 * kBlock);
        EXPECT_TRUE(backup->saveDataRange(data.data(), static_cast<uint32_t>(data.size()), 0));
        if (dropped) {
            backup.reset();
        } else {
            EXPECT_TRUE(backup->finalizeBackup(true));
        }
        EXPECT_FALSE(indexExists(kFirst));
    }
    EXPECT_TRUE(writeFull(kFirst, image).done);
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupTest, BlocksThatWereRemovedWhileABackupRanFailItWhenItNeedsThem)
{
    const Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    for (const bool needed : {false, true}) {
        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kSecond, "disk", infoFor(image.size(), "", false), backup, secret()));
        Bytes data = image;
        ASSERT_TRUE(backup->saveDataRange(data.data(), static_cast<uint32_t>(data.size()), 0));
        // The test has to know that the blocks were looked for before one is taken away
        static_cast<Abr::BlockBackup &>(*backup).waitForBlocks();

        const Abr::BlockRecord gone = block(1, Bytes(image.begin() + kBlock, image.begin() + 2 * kBlock));
        plant(storePath + "/.counter", needed ? Bytes{'2', '\n'} : Bytes{'1', '\n'});
        if (needed) {
            erase(keyOf(gone));
        }
        ut::CerrCapture cerr;
        EXPECT_EQ(backup->finalizeBackup(), !needed) << cerr.text();
        EXPECT_EQ(indexExists(kSecond), !needed);
        EXPECT_EQ(cerr.contains("were removed from the store"), needed) << cerr.text();
        if (!needed) {
            ASSERT_TRUE(manager->deleteBackup(kSecond, "disk"));
        }
    }
}

TEST_P(BlockBackupTest, AWriterThatSharesTheRepositoryLeavesItsBlocksBesideItsIndex)
{
    const Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, Bytes(image.begin(), image.begin() + 2 * kBlock)).done);
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.blocksBesideIndex = true;
    const Result result = write(kSecond, info, image, {{0, image.size()}});
    ASSERT_TRUE(result.done);
    EXPECT_EQ(result.newBlocks, 6u) << "two of the eight are in the store";

    Abr::AcceptedBlocks accepted;
    if (GetParam().s3) {
        EXPECT_EQ(readChain({kSecond}), image) << "on S3 every writer writes into the store";
        ASSERT_TRUE(manager->acceptBlocks(storePath, kSecond, secret(), 2, accepted));
        EXPECT_EQ(accepted.movedBlocks + accepted.storedBlocks, 0u) << "and the owner has nothing to take";
        return;
    }
    const auto beside = [&](const std::string &session) {
        std::vector<std::filesystem::path> files;
        std::error_code ec;
        for (std::filesystem::recursive_directory_iterator each(folder.path() / session / ".blocks", ec), end;
             !ec && each != end; each.increment(ec)) {
            if (each->is_regular_file()) {
                files.push_back(each->path());
            }
        }
        return files;
    };
    const auto inStore = [&](const std::filesystem::path &file) {
        const std::string name = file.filename().string();
        return std::filesystem::exists(folder.path() / storePath / name.substr(0, 2) / name.substr(2, 2) / name);
    };
    const auto files = beside(kSecond);
    ASSERT_EQ(files.size(), 6u);
    for (const auto &file : files) {
        EXPECT_FALSE(inStore(file));
    }

    // What the owner of the store does after a session: each block is checked and goes into the store
    ASSERT_TRUE(manager->acceptBlocks(storePath, kSecond, secret(), 2, accepted));
    EXPECT_TRUE(accepted.refused.empty());
    EXPECT_EQ(accepted.movedBlocks, 6u);
    EXPECT_GT(accepted.movedBytes, 0u);
    EXPECT_EQ(accepted.storedBlocks, 0u);
    for (const auto &file : files) {
        EXPECT_TRUE(inStore(file));
    }
    EXPECT_FALSE(std::filesystem::exists(folder.path() / kSecond / ".blocks"));
    EXPECT_EQ(readChain({kSecond}), image);

    // A second call finds nothing left to take
    ASSERT_TRUE(manager->acceptBlocks(storePath, kSecond, secret(), 2, accepted));
    EXPECT_EQ(accepted.movedBlocks + accepted.storedBlocks, 0u);
}

TEST_P(BlockBackupTest, ABlockOfASessionThatIsNotWhatItsNameSaysKeepsAllOfThemOut)
{
    if (GetParam().s3) {
        GTEST_SKIP() << "in a bucket every writer writes into the store";
    }
    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.blocksBesideIndex = true;
    ASSERT_TRUE(write(kFirst, info, image, {{0, image.size()}}).done);

    const std::filesystem::path blocksFolder = folder.path() / kFirst / ".blocks";
    std::vector<std::filesystem::path> files;
    for (const auto &each : std::filesystem::recursive_directory_iterator(blocksFolder)) {
        if (each.is_regular_file()) {
            files.push_back(each.path());
        }
    }
    ASSERT_EQ(files.size(), 8u);

    // One block with a changed byte, a file that is no block, and a file the writer did not finish
    const std::string victim = std::filesystem::relative(files[3], folder.path()).generic_string();
    const Bytes good = fileBytes(victim);
    Bytes changed = good;
    changed[changed.size() / 2] ^= 0x10;
    plant(victim, changed);
    plant(kFirst + "/.blocks/aa/notes.txt", bt::text(20, 1));
    plant(victim + ".77aa-1.tmp", bt::text(20, 2));

    Abr::AcceptedBlocks accepted;
    ASSERT_TRUE(manager->acceptBlocks(storePath, kFirst, secret(), 3, accepted));
    ASSERT_EQ(accepted.refused.size(), 2u);
    const std::string both = accepted.refused[0] + "\n" + accepted.refused[1];
    EXPECT_NE(both.find(files[3].filename().string() + ": "), std::string::npos) << both;
    EXPECT_NE(both.find("aa/notes.txt: it has no name of a block"), std::string::npos) << both;
    EXPECT_EQ(accepted.movedBlocks, 0u);
    EXPECT_EQ(accepted.leftovers, 1u);
    for (const auto &file : files) {
        EXPECT_TRUE(std::filesystem::exists(file)) << "no block of the session went into the store";
    }

    // Put right, the session goes in whole
    plant(victim, good);
    erase(kFirst + "/.blocks/aa/notes.txt");
    ASSERT_TRUE(manager->acceptBlocks(storePath, kFirst, secret(), 3, accepted));
    EXPECT_TRUE(accepted.refused.empty());
    EXPECT_EQ(accepted.movedBlocks, 8u);
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupTest, ABlockThatTwoSessionsWroteGoesIntoTheStoreOnce)
{
    if (GetParam().s3) {
        GTEST_SKIP() << "in a bucket every writer writes into the store";
    }
    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.blocksBesideIndex = true;
    const Result first = write(kFirst, info, image, {{0, image.size()}});
    const Result second = write(kSecond, info, image, {{0, image.size()}});
    ASSERT_TRUE(first.done && second.done);
    EXPECT_EQ(second.newBlocks, 8u) << "a session does not see the blocks of another";

    Abr::AcceptedBlocks accepted;
    ASSERT_TRUE(manager->acceptBlocks(storePath, kFirst, secret(), 2, accepted));
    EXPECT_EQ(accepted.movedBlocks, 8u);
    ASSERT_TRUE(manager->acceptBlocks(storePath, kSecond, secret(), 2, accepted));
    EXPECT_TRUE(accepted.refused.empty());
    EXPECT_EQ(accepted.movedBlocks, 0u);
    EXPECT_EQ(accepted.storedBlocks, 8u);
    EXPECT_FALSE(std::filesystem::exists(folder.path() / kSecond / ".blocks"));
    EXPECT_EQ(readChain({kFirst}), image);
    EXPECT_EQ(readChain({kSecond}), image);
}

TEST_P(BlockBackupTest, TheBlocksOfASessionAreCheckedWithTheKeyOfTheStore)
{
    if (GetParam().s3 || !GetParam().encrypted) {
        GTEST_SKIP() << "only a name of an encrypted store in a folder takes a key to compute";
    }
    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.blocksBesideIndex = true;
    ASSERT_TRUE(write(kFirst, info, image, {{0, image.size()}}).done);

    ut::CerrCapture cerr;
    Abr::AcceptedBlocks accepted;
    EXPECT_FALSE(manager->acceptBlocks(storePath, kFirst, "", 2, accepted));
    EXPECT_TRUE(cerr.contains("only with the key")) << cerr.text();
    EXPECT_FALSE(manager->acceptBlocks(storePath, kFirst, "another passphrase", 2, accepted));
    EXPECT_TRUE(cerr.contains("not the one of the block store")) << cerr.text();
    EXPECT_TRUE(std::filesystem::exists(folder.path() / kFirst / ".blocks"));

    ASSERT_TRUE(manager->acceptBlocks(storePath, kFirst, secret(), 2, accepted));
    EXPECT_EQ(accepted.movedBlocks, 8u);
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupTest, ManyBackupsAtRandomComeBackAsTheDiskWas)
{
    std::mt19937 random(20270102);
    const auto pick = [&](uint32_t count) { return static_cast<uint32_t>(random() % count); };
    Bytes image(40 * kBlock + 8192, 0);
    const auto change = [&](uint64_t block) {
        const size_t length = std::min<size_t>(kBlock, image.size() - block * kBlock);
        switch (pick(4)) {
        case 0: setBlock(image, block, Bytes(length, 0)); break;
        case 1: setBlock(image, block, bt::noise(length, pick(6))); break; // one of few contents, so blocks repeat
        case 2: setBlock(image, block, bt::text(length, pick(6))); break;
        default: image[block * kBlock + pick(static_cast<uint32_t>(length))] ^= 1; break;
        }
    };
    for (uint64_t block = 0; block < 41; ++block) {
        change(block);
    }

    std::vector<std::string> chain;
    for (int day = 0; day < 8; ++day) {
        const std::string path = "job/vm/day-" + std::to_string(day);
        if (day % 5 == 0) {
            chain.clear();
            ASSERT_TRUE(writeFull(path, image, day ? "job/vm/day-4/disk" : "").done) << day;
        } else {
            std::set<uint64_t> changed;
            for (uint32_t i = pick(12); i > 0; --i) {
                changed.insert(pick(41));
            }
            for (const uint64_t block : changed) {
                change(block);
            }
            // Some are reported that did not change
            changed.insert({pick(41), pick(41)});
            ASSERT_TRUE(writeIncremental(path, image, chain.back() + "/disk", {changed.begin(), changed.end()}).done);
        }
        chain.push_back(path);
        ASSERT_EQ(readChain(chain), image) << "day " << day;
    }
}

TEST_P(BlockBackupTest, FewBuffersAndThreadsWriteTheSame)
{
    const Bytes image = diskImage();
    auto *bucket = dynamic_cast<Abr::S3BackupManager *>(manager.get());
    std::unique_ptr<Abr::IRepositoryIo> repository;
    if (bucket) {
        repository = std::make_unique<Abr::S3RepositoryIo>(*bucket);
    } else {
        repository = std::make_unique<Abr::FileRepositoryIo>(folder.path().string());
    }
    Abr::OpenStores stores;
    Abr::BlockBackup backup(manager, *repository, stores);
    backup.setLimits({1, 1, 1});
    ASSERT_TRUE(backup.create(kFirst, "disk", infoFor(image.size(), "", false), secret()));
    Bytes data = image;
    ASSERT_TRUE(backup.saveDataRange(data.data(), static_cast<uint32_t>(data.size()), 0));
    ASSERT_TRUE(backup.finalizeBackup());
    EXPECT_FALSE(backup.finalizeBackup()) << "a backup ends once";
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupTest, ANameWithAFolderInItIsTheSameBackup)
{
    // The server gives the folder of the session with the name, as it lists them
    const Bytes image = diskImage();
    Bytes changed = image;
    setBlock(changed, 4, bt::text(kBlock, 12));
    std::shared_ptr<Abr::IBackup> backup;
    Bytes data = image;
    ASSERT_TRUE(manager->createBackup("job/vm", "session-1/disk", infoFor(image.size(), "", false), backup, secret()));
    ASSERT_TRUE(backup->saveDataRange(data.data(), static_cast<uint32_t>(data.size()), 0));
    ASSERT_TRUE(backup->finalizeBackup());
    ASSERT_TRUE(writeIncremental(kSecond, changed, kFirst + "/disk", {4}).done);

    for (const auto &[path, prefix] : std::vector<std::pair<std::string, std::string>>{
             {"", "job/vm/"}, {"job", "vm/"}, {"job/vm", ""}}) {
        std::vector<std::shared_ptr<Abr::IRestore>> chain;
        for (const std::string &session : {std::string("session-1"), std::string("session-2")}) {
            chain.emplace_back();
            ASSERT_TRUE(manager->openBackup(path, prefix + session + "/disk", chain.back(), secret())) << path;
        }
        EXPECT_EQ(chain[1]->getInfo().parent, kFirst + "/disk");
        EXPECT_EQ(chain[0]->getInfo().store, storePath);
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(decoder.open(chain, {"1", "2"}));
        Bytes read(image.size());
        ASSERT_TRUE(decoder.read(0, static_cast<uint32_t>(read.size()), read.data()));
        EXPECT_EQ(read, changed);
        Abr::BackupInfo info = {};
        EXPECT_TRUE(manager->readBackupInfo(path, prefix + "session-2/disk", info));
        EXPECT_EQ(info.parent, kFirst + "/disk");
    }
}

TEST_P(BlockBackupTest, AMergedFullStandsForItsChainAndStoresNothing)
{
    Bytes image = diskImage();
    const Bytes first = image;
    ASSERT_TRUE(writeFull(kFirst, image).done);
    setBlock(image, 1, bt::text(kBlock, 12));
    setBlock(image, 3, Bytes(kBlock, 0));
    ASSERT_TRUE(writeIncremental(kSecond, image, kFirst + "/disk", {1, 3}).done);
    setBlock(image, 2, bt::noise(kBlock, 50));
    ASSERT_TRUE(writeIncremental(kThird, image, kSecond + "/disk", {2}).done);

    Abr::BackupInfo info = {};
    ASSERT_TRUE(manager->mergeBackups("job/vm", "session-3/disk", "merged/disk", secret(), info));
    EXPECT_EQ(info.incremental, 0);
    EXPECT_EQ(info.formatVersion, 2);
    EXPECT_EQ(info.stored_data_size, 0u);
    EXPECT_EQ(info.newBlocks, 0u);
    EXPECT_EQ(info.orig_data_size, 8ull * kBlock + 4096);
    EXPECT_TRUE(info.merged);
    EXPECT_EQ(info.parent, kThird + "/disk");
    const auto merged = open("job/vm/merged", "disk", secret());
    ASSERT_TRUE(merged);
    EXPECT_EQ(merged->getInfo().indexDigest, info.indexDigest);

    // It needs none of the backups it was made from, and the next incremental builds on it
    for (const std::string &path : {kFirst, kSecond, kThird}) {
        ASSERT_TRUE(manager->deleteBackup(path, "disk"));
    }
    EXPECT_EQ(readChain({"job/vm/merged"}), image);
    setBlock(image, 0, bt::noise(kBlock, 51));
    ASSERT_TRUE(writeIncremental("job/vm/next", image, "job/vm/merged/disk", {0}).done);
    EXPECT_EQ(readChain({"job/vm/merged", "job/vm/next"}), image);
    EXPECT_NE(first, image);
}

TEST_P(BlockBackupTest, AChainThatIsBrokenOrANameThatIsTakenIsNotMerged)
{
    Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    ASSERT_TRUE(writeIncremental(kSecond, image, kFirst + "/disk", {}).done);
    Abr::BackupInfo info = {};
    ut::CerrCapture cerr;
    EXPECT_FALSE(manager->mergeBackups("", kSecond + "/disk", kFirst + "/disk", secret(), info));
    EXPECT_TRUE(cerr.contains("exists")) << cerr.text();
    EXPECT_FALSE(manager->mergeBackups("", kThird + "/disk", "merged", secret(), info));
    if (GetParam().encrypted) {
        EXPECT_FALSE(manager->mergeBackups("", kSecond + "/disk", "merged", "", info));
        EXPECT_TRUE(cerr.contains("key")) << cerr.text();
    }

    // Another full backup in the place of the one the incremental was made from
    ASSERT_TRUE(manager->deleteBackup(kFirst, "disk"));
    setBlock(image, 0, bt::noise(kBlock, 60));
    ASSERT_TRUE(writeFull(kFirst, image).done);
    EXPECT_FALSE(manager->mergeBackups("", kSecond + "/disk", "merged", secret(), info));
    EXPECT_TRUE(cerr.contains("another digest")) << cerr.text();
}

TEST_P(BlockBackupTest, AStoreThatTheManagerMakesTakesBackups)
{
    Abr::BlockStoreParams params;
    params.folder = "job/vm";
    params.blockSize = 128 * 1024;
    params.owner = "server-1";
    std::string store;
    ASSERT_TRUE(manager->createBlockStore(params, secret(), store));
    EXPECT_EQ(store.compare(0, 15, "job/vm/.blocks/"), 0) << store;
    EXPECT_EQ(store.size(), 15u + 36) << store;

    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.store = store;
    const Result result = write(kFirst, info, image, {{0, image.size()}});
    ASSERT_TRUE(result.done);
    EXPECT_EQ(result.info.blockSize, 128u * 1024);
    EXPECT_EQ(readChain({kFirst}), image);

    // A backup names a store of its own folder or of one above it, where whoever removes blocks looks for backups
    ut::CerrCapture cerr;
    const Result outside = write("job/other/session-1", info, image, {{0, image.size()}});
    EXPECT_FALSE(outside.created);
    EXPECT_TRUE(cerr.contains("does not lie in the folder .blocks")) << cerr.text();

    params.blockSize = 100000;
    EXPECT_FALSE(manager->createBlockStore(params, secret(), store));
    EXPECT_TRUE(cerr.contains("block size")) << cerr.text();
}

// What only a storage that others write to has to be asked
class BlockBackupS3Test : public BlockBackupTest
{
};

INSTANTIATE_TEST_SUITE_P(Repositories, BlockBackupS3Test,
                         testing::Values(bt::Where{true, false}, bt::Where{true, true}), bt::nameOf);

TEST_P(BlockBackupS3Test, ABlockStoredAtAnotherLevelIsReused)
{
    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.compression = 9;
    ASSERT_TRUE(write(kFirst, info, image, {{0, image.size()}}).done);

    const Result result = writeFull(kSecond, image);
    ASSERT_TRUE(result.done);
    EXPECT_EQ(result.newBlocks, 0u);
}

TEST_P(BlockBackupS3Test, AWrongObjectUnderTheNameOfABlockIsWrittenOver)
{
    // Someone who can write to the bucket stored other data, or data that says it was made in a way it was not
    storage->versioned = true;
    const Bytes image = diskImage();
    const Abr::BlockRecord wrong = block(0, bt::text(kBlock, 0));
    const Abr::BlockRecord unnamed = block(1, bt::noise(kBlock, 1));
    plant(keyOf(wrong), fileBytes(keyOf(unnamed)));
    storage->metadata(keyOf(unnamed)).clear();

    const Result result = writeFull(kFirst, image);
    ASSERT_TRUE(result.done);
    EXPECT_EQ(result.newBlocks, 8u) << "both are written again, on top of what is there";
    EXPECT_EQ(storage->versionsOf(keyOf(wrong)), 3u);
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupS3Test, AStorageThatStaysBusyFailsTheBackupAndTheNextRunGoesOn)
{
    const Bytes image = diskImage();
    Abr::S3BackupManagerParams params;
    params.m_size = sizeof(params);
    params.m_folder = ut::MemoryS3::BUCKET;
    params.m_serverUrl = "http://s3.test";
    params.m_region = "us-east-1";
    params.m_accessKey = "access";
    params.m_secretKey = "secret";
    params.m_pathStyle = true;
    params.m_retryTimes.firstPause = std::chrono::milliseconds(1);
    params.m_retryTimes.total = std::chrono::milliseconds(5);
    auto impatient = std::make_shared<Abr::S3BackupManager>();
    ASSERT_TRUE(impatient->initialize(params));
    const auto patient = manager;
    manager = impatient;

    storage->refusedPuts = 1000000;
    {
        ut::CerrCapture cerr;
        EXPECT_FALSE(writeFull(kFirst, image).done);
        EXPECT_TRUE(cerr.contains("failed to store")) << cerr.text();
    }
    EXPECT_FALSE(indexExists(kFirst));

    storage->refusedPuts = 0;
    manager = patient;
    EXPECT_TRUE(writeFull(kFirst, image).done);
    EXPECT_EQ(readChain({kFirst}), image);
}

TEST_P(BlockBackupS3Test, ABucketWithoutObjectLockRefusesAHeldBackup)
{
    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.m_immutabilityMode = Abr::ImmutabilityMode::GOVERNANCE;
    info.m_immutabilityDays = 7;
    ut::CerrCapture cerr;
    EXPECT_FALSE(write(kFirst, info, image, {{0, image.size()}}).created);
    EXPECT_TRUE(cerr.contains("does not support governance immutability")) << cerr.text();
    EXPECT_FALSE(indexExists(kFirst));
}

// A bucket with Object Lock, in which a backup and the blocks it names are held until a moment
class BlockHoldTest : public BlockBackupTest
{
protected:
    void SetUp() override
    {
        BlockBackupTest::SetUp();
        // A hold is asked for by the clock here, so the storage goes by the same one
        storage->now = static_cast<int64_t>(time(nullptr));
    }

    Abr::BackupInfo heldInfo(size_t imageSize, int64_t until, const std::string &parent = "", bool incremental = false)
    {
        Abr::BackupInfo info = infoFor(imageSize, parent, incremental);
        info.m_immutabilityMode = Abr::ImmutabilityMode::GOVERNANCE;
        info.m_immutabilityUntil = until;
        return info;
    }

    int64_t indexUntil(const std::string &path) const { return storage->heldUntil(path + "/disk.abri"); }

    // The records of a backup that name a block
    std::vector<Abr::BlockRecord> namedIn(const std::string &path)
    {
        const Bytes file = fileBytes(path + "/disk.abri");
        Abr::IndexScanner scanner;
        std::vector<Abr::BlockRecord> read;
        std::string digest;
        std::string error;
        EXPECT_TRUE(scanner.begin(file.data(), nullptr, error)
                    && scanner.feed(file.data() + 4096, file.size() - 4096, read, error)
                    && scanner.finish(digest, error))
            << error;
        read.erase(std::remove_if(read.begin(), read.end(), [](const Abr::BlockRecord &each) { return each.zeros(); }),
                   read.end());
        return read;
    }

    // The moments the blocks of a backup are held until, each once
    std::set<int64_t> blocksUntil(const std::string &path)
    {
        std::set<int64_t> moments;
        for (const Abr::BlockRecord &record : namedIn(path)) {
            moments.insert(storage->heldUntil(keyOf(record)));
        }
        return moments;
    }

    const int64_t kDay = 24 * 3600;
};

INSTANTIATE_TEST_SUITE_P(Repositories, BlockHoldTest,
                         testing::Values(bt::Where{true, false, true}, bt::Where{true, true, true}), bt::nameOf);

TEST_P(BlockHoldTest, AHeldBackupHoldsItsIndexAndEveryBlockItNames)
{
    Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    EXPECT_EQ(indexUntil(kFirst), 0);
    EXPECT_EQ(blocksUntil(kFirst), std::set<int64_t>{0});

    // One new block, which is stored with the hold, and seven that are found stored and get theirs moved forward
    const int64_t later = storage->now + 20 * kDay;
    setBlock(image, 1, bt::noise(kBlock, 70));
    Result result = write(kSecond, heldInfo(image.size(), later), image, {{0, image.size()}});
    ASSERT_TRUE(result.done);
    EXPECT_EQ(result.newBlocks, 1u);
    EXPECT_EQ(indexUntil(kSecond), later);
    EXPECT_EQ(storage->holdMode(kSecond + "/disk.abri"), "GOVERNANCE");
    EXPECT_EQ(blocksUntil(kSecond), std::set<int64_t>{later});
    EXPECT_EQ(storage->holds, 7);
    EXPECT_EQ(result.info.m_immutabilityUntil, later);

    // A backup that is held for less leaves the blocks as they are: other backups rely on them for longer.
    // It knows the backup before it, and so asks about none of them for its data.
    const int64_t sooner = storage->now + 10 * kDay;
    result = write(kThird, heldInfo(image.size(), sooner, kSecond + "/disk"), image, {{0, image.size()}});
    ASSERT_TRUE(result.done);
    EXPECT_EQ(indexUntil(kThird), sooner);
    EXPECT_EQ(blocksUntil(kThird), std::set<int64_t>{later});
    EXPECT_EQ(storage->holds, 7);

    // One that is held for longer moves every block forward
    const int64_t latest = storage->now + 30 * kDay;
    result = write("job/vm/session-4", heldInfo(image.size(), latest, kThird + "/disk"), image, {{0, image.size()}});
    ASSERT_TRUE(result.done);
    EXPECT_EQ(blocksUntil("job/vm/session-4"), std::set<int64_t>{latest});
    EXPECT_EQ(readChain({"job/vm/session-4"}), image);
}

TEST_P(BlockHoldTest, AnIncrementalHoldsTheBlocksItNames)
{
    Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);

    // A block that is new to the store, and one that takes the content of a stored block
    const int64_t until = storage->now + 20 * kDay;
    setBlock(image, 1, bt::noise(kBlock, 71));
    setBlock(image, 3, Bytes(image.begin(), image.begin() + kBlock));
    const Result result = write(kSecond, heldInfo(image.size(), until, kFirst + "/disk", true), image,
                                {{kBlock, 2 * kBlock}, {3 * kBlock, 4 * kBlock}});
    ASSERT_TRUE(result.done);
    EXPECT_EQ(result.newBlocks, 1u);
    EXPECT_EQ(indexUntil(kSecond), until);
    EXPECT_EQ(blocksUntil(kSecond), std::set<int64_t>{until});

    // The blocks that only the full names are as they were, apart from the one the incremental took over
    std::set<int64_t> ofFull = blocksUntil(kFirst);
    EXPECT_EQ(ofFull, (std::set<int64_t>{0, until}));
    EXPECT_EQ(readChain({kFirst, kSecond}), image);
}

TEST_P(BlockHoldTest, TheHoldOfAStoredBackupCoversItsBlocks)
{
    const Bytes image = diskImage();
    ASSERT_TRUE(writeFull(kFirst, image).done);
    Bytes changed = image;
    setBlock(changed, 1, bt::noise(kBlock, 72));
    ASSERT_TRUE(writeFull(kSecond, changed).done);

    const int64_t until = storage->now + 20 * kDay;
    ASSERT_TRUE(manager->updateRetentionUntil(kFirst, "disk", Abr::ImmutabilityMode::GOVERNANCE, until));
    EXPECT_EQ(indexUntil(kFirst), until);
    EXPECT_EQ(blocksUntil(kFirst), std::set<int64_t>{until});
    EXPECT_EQ(blocksUntil(kSecond), (std::set<int64_t>{0, until})) << "the block that only it names is not held";

    // A later moment for the other backup moves the blocks they share forward, and none back
    const int64_t later = storage->now + 40 * kDay;
    ASSERT_TRUE(manager->updateRetentionUntil(kSecond, "disk", Abr::ImmutabilityMode::GOVERNANCE, later));
    EXPECT_EQ(blocksUntil(kSecond), std::set<int64_t>{later});
    EXPECT_EQ(blocksUntil(kFirst), (std::set<int64_t>{until, later}));

    // A backup that lacks a block is not given a hold it could not keep
    ASSERT_TRUE(writeFull(kThird, image).done);
    for (const Abr::BlockRecord &record : namedIn(kFirst)) {
        if (storage->heldUntil(keyOf(record)) == until) {
            storage->hide(keyOf(record));
        }
    }
    ut::CerrCapture cerr;
    EXPECT_FALSE(manager->updateRetentionUntil(kThird, "disk", Abr::ImmutabilityMode::GOVERNANCE, later));
    EXPECT_TRUE(cerr.contains("cannot be held")) << cerr.text();
    EXPECT_EQ(indexUntil(kThird), 0);
}

TEST_P(BlockBackupTest, AStorageWithoutHoldsRefusesAHeldBackup)
{
    if (GetParam().s3) {
        GTEST_SKIP() << "a bucket without Object Lock says so when it is opened";
    }
    const Bytes image = diskImage();
    Abr::BackupInfo info = infoFor(image.size(), "", false);
    info.m_immutabilityMode = Abr::ImmutabilityMode::GOVERNANCE;
    info.m_immutabilityUntil = static_cast<int64_t>(time(nullptr)) + 3600;
    ut::CerrCapture cerr;
    const Result result = write(kFirst, info, image, {{0, image.size()}});
    EXPECT_FALSE(result.created);
    EXPECT_TRUE(cerr.contains("holds no block against deletion")) << cerr.text();
    EXPECT_FALSE(indexExists(kFirst));
}
