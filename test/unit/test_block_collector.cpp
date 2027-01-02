// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests of the tasks on a whole block store: the removal of blocks that no backup names, in its two steps, and the
// checks of the store without and with a read of its blocks
//

#include "block_repository.h"

#include <set>

namespace
{
    using bt::Bytes;
    using bt::kBlock;

    const int64_t kDay = 24 * 3600;

    class BlockCollectorTest : public bt::BlockRepositoryTest
    {
    protected:
        // Stores a block with content of its own and gives its record for a place of the disk
        Abr::BlockRecord stored(uint64_t number, int seed)
        {
            return block(number, bt::noise(kBlock, seed));
        }

        // Writes a full backup of a disk with ten blocks into a session of its own
        void backup(const std::string &session, const std::vector<Abr::BlockRecord> &records)
        {
            const std::string path = "job/vm/" + session;
            writeIndex(path, "disk", header(path, 10ull * kBlock), records);
        }

        Abr::StoreReport run(Abr::StoreTask task, bool reportOnly = false, const std::string *key = nullptr)
        {
            Abr::StoreTaskParams params;
            params.task = task;
            params.store = storePath;
            params.waitingSeconds = kDay;
            params.reportOnly = reportOnly;
            params.threads = 3;
            params.now = storageTime();
            Abr::StoreReport report;
            ran = manager->runStoreTask(params, key ? *key : secret(), report);
            return report;
        }

        Abr::StoreReport collect(bool reportOnly = false) { return run(Abr::StoreTask::COLLECT, reportOnly); }

        bool isStored(const Abr::BlockRecord &record)
        {
            Abr::BlockState state;
            std::string error;
            EXPECT_TRUE(blocks->ask(nameIn(record), state, error)) << error;
            return state.stored;
        }

        size_t hiddenCount()
        {
            size_t count = 0;
            std::string error;
            EXPECT_TRUE(blocks->listHidden([&](const Abr::BlockEntry &) { return ++count > 0; }, error)) << error;
            return count;
        }

        size_t notedCount()
        {
            size_t count = 0;
            std::string error;
            EXPECT_TRUE(blocks->listDamaged([&](const Abr::BlockName &) { return ++count > 0; }, error)) << error;
            return count;
        }

        uint64_t counter()
        {
            uint64_t value = 0;
            std::string error;
            EXPECT_TRUE(blocks->readCounter(value, error)) << error;
            return value;
        }

        // Whether every block of a backup reads as the block of its name
        bool reads(const std::string &session)
        {
            const auto restore = open("job/vm/" + session, "disk", secret());
            if (!restore) {
                return false;
            }
            std::vector<Abr::Range> ranges;
            EXPECT_TRUE(restore->getDataRanges(ranges));
            std::vector<char> room;
            bool all = true;
            for (uint32_t i = 0; i < ranges.size(); ++i) {
                all = restore->checkDataRange(i, room) && all;
            }
            restore->close();
            return all;
        }

        bool ran = false;
    };

    INSTANTIATE_TEST_SUITE_P(Storages, BlockCollectorTest, bt::everyStorage, bt::nameOf);
}

TEST_P(BlockCollectorTest, BlocksThatNoBackupNamesAreHiddenAndDeletedARunLater)
{
    const auto a = stored(0, 1);
    const auto b = stored(1, 2);
    const auto c = stored(2, 3);
    const auto orphan = stored(3, 4);
    backup("s1", {a, b});
    backup("s2", {b, c});
    age(2 * kDay);
    const auto young = stored(4, 5);

    // What a failed backup left long ago is hidden, and what one that may still run stored is not
    Abr::StoreReport report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.backups, 2u);
    EXPECT_EQ(report.namedBlocks, 3u);
    EXPECT_EQ(report.storedBlocks, 5u);
    EXPECT_EQ(report.unnamedBlocks, 2u);
    EXPECT_EQ(report.hiddenBlocks, 1u);
    EXPECT_GT(report.hiddenBytes, kBlock / 2);
    EXPECT_EQ(report.purgedBlocks, 0u);
    EXPECT_EQ(report.missingBlocks, 0u);
    EXPECT_FALSE(isStored(orphan));
    EXPECT_TRUE(isStored(young));
    EXPECT_EQ(report.counter, 2u) << "raised before the first block was hidden and after the last";
    EXPECT_EQ(counter(), 2u);

    // A backup is removed: its blocks that no other backup names follow, and the block that was hidden waits
    erase("job/vm/s1/disk.abri");
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.hiddenBlocks, 1u);
    EXPECT_EQ(report.purgedBlocks, 0u);
    EXPECT_FALSE(isStored(a));
    EXPECT_TRUE(isStored(b));
    EXPECT_EQ(hiddenCount(), 2u);
    EXPECT_EQ(counter(), 4u);

    // A run that finds nothing to hide leaves the counter alone, and hidden blocks their time
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.hiddenBlocks + report.purgedBlocks, 0u);
    EXPECT_EQ(report.hiddenBefore, 2u);
    EXPECT_EQ(counter(), 4u);

    age(2 * kDay);
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.purgedBlocks, 2u);
    EXPECT_GT(report.purgedBytes, kBlock);
    EXPECT_EQ(report.hiddenBlocks, 1u) << "the block that was young is old now";
    EXPECT_EQ(hiddenCount(), 1u);
    EXPECT_TRUE(reads("s2"));
    if (GetParam().s3) {
        EXPECT_EQ(storage->versionsOf(keyOf(a)), 0u);
        EXPECT_EQ(storage->versionsOf(keyOf(orphan)), 0u);
    }
}

TEST_P(BlockCollectorTest, ABlockThatABackupNamesByTheNextRunIsPutBack)
{
    const auto a = stored(0, 1);
    const auto b = stored(1, 2);
    backup("s1", {a});
    age(2 * kDay);
    ASSERT_EQ(collect().hiddenBlocks, 1u);
    ASSERT_FALSE(isStored(b));

    // A backup that was on its way when the block was hidden, and relied on it
    backup("s2", {a, b});
    age(2 * kDay);

    // A check tells that a reader does not get the block now, and leaves it to the next removal
    const Abr::StoreReport check = run(Abr::StoreTask::CHECK);
    ASSERT_TRUE(ran);
    ASSERT_EQ(check.missingBlocks, 1u);
    EXPECT_NE(check.missing[0].reason.find("puts it back"), std::string::npos) << check.missing[0].reason;
    EXPECT_EQ(check.missing[0].backups, std::vector<std::string>{"job/vm/s2/disk"});
    EXPECT_FALSE(isStored(b));

    const Abr::StoreReport report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.putBackBlocks, 1u);
    EXPECT_EQ(report.purgedBlocks, 0u);
    EXPECT_EQ(report.missingBlocks, 0u);
    EXPECT_TRUE(isStored(b));
    EXPECT_TRUE(reads("s2"));
    EXPECT_EQ(hiddenCount(), 0u);
}

TEST_P(BlockCollectorTest, AHiddenBlockThatWasStoredAgainLeavesNothingBehind)
{
    const auto a = stored(0, 1);
    const auto b = stored(1, 2);
    const Bytes object = fileBytes(keyOf(b));
    backup("s1", {a});
    age(2 * kDay);
    ASSERT_EQ(collect().hiddenBlocks, 1u);

    // The next backup of this content does not find the block, stores it again and names it
    Abr::BlockWrite written = Abr::BlockWrite::ALREADY_STORED;
    std::string error;
    ASSERT_TRUE(blocks->put(nameIn(b), object.data(), object.size(), written, error)) << error;
    ASSERT_TRUE(blocks->flush(error)) << error;
    ASSERT_EQ(written, Abr::BlockWrite::WRITTEN);
    backup("s2", {a, b});

    const Abr::StoreReport report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.putBackBlocks, 0u);
    EXPECT_EQ(report.missingBlocks, 0u);
    EXPECT_EQ(hiddenCount(), 0u);
    EXPECT_TRUE(isStored(b));
    EXPECT_TRUE(reads("s2"));
    if (GetParam().s3 && !GetParam().versions) {
        EXPECT_TRUE(storage->keysBelow(storePath + "/.trash/").empty());
    }
}

TEST_P(BlockCollectorTest, ARunThatOnlyReportsChangesNothing)
{
    const auto a = stored(0, 1);
    const auto orphan = stored(1, 2);
    const auto hiddenOne = stored(2, 3);
    backup("s1", {a});
    age(2 * kDay);
    ASSERT_EQ(collect().hiddenBlocks, 2u);
    backup("s2", {a, hiddenOne});
    const auto another = stored(3, 4);
    age(2 * kDay);

    const uint64_t before = counter();
    const Abr::StoreReport report = collect(true);
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.hiddenBlocks, 1u);
    EXPECT_EQ(report.purgedBlocks, 1u);
    EXPECT_EQ(report.putBackBlocks, 1u);
    EXPECT_EQ(report.missingBlocks, 0u) << "the block would be put back";
    EXPECT_TRUE(isStored(another));
    EXPECT_FALSE(isStored(hiddenOne));
    EXPECT_FALSE(isStored(orphan));
    EXPECT_EQ(hiddenCount(), 2u);
    EXPECT_EQ(counter(), before);
}

TEST_P(BlockCollectorTest, ABackupThatCannotBeReadKeepsEveryBlock)
{
    const auto a = stored(0, 1);
    const auto orphan = stored(1, 2);
    backup("s1", {a});
    age(2 * kDay);
    ASSERT_EQ(collect().hiddenBlocks, 1u);
    const auto second = stored(2, 3);
    age(2 * kDay);

    // An index that is damaged may have named any block
    Bytes damaged = fileBytes("job/vm/s1/disk.abri");
    damaged[damaged.size() - 3] ^= 0x40;
    plant("job/vm/s3/disk.abri", damaged);
    plant("job/vm/s4/disk.abri", bt::noise(300, 9));

    Abr::StoreReport report = collect();
    ASSERT_TRUE(ran);
    ASSERT_EQ(report.unreadBackups.size(), 2u);
    EXPECT_EQ(report.unreadBackups[0].rfind("job/vm/s3/disk: ", 0), 0u) << report.unreadBackups[0];
    EXPECT_NE(report.unreadBackups[1].find("no index of a backup"), std::string::npos) << report.unreadBackups[1];
    EXPECT_TRUE(report.removalsSkipped);
    EXPECT_EQ(report.hiddenBlocks + report.purgedBlocks, 0u);
    EXPECT_TRUE(isStored(second));
    EXPECT_EQ(hiddenCount(), 1u);

    // Once they are gone the run goes on
    erase("job/vm/s3/disk.abri");
    erase("job/vm/s4/disk.abri");
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_FALSE(report.removalsSkipped);
    EXPECT_EQ(report.hiddenBlocks, 1u);
    EXPECT_EQ(report.purgedBlocks, 1u);
    EXPECT_FALSE(isStored(orphan));
}

TEST_P(BlockCollectorTest, BackupsOfVersionOneAndOfOtherStoresNameNothingHere)
{
    const auto a = stored(0, 1);
    backup("s1", {a});

    // A backup of format version 1, as far as its first bytes tell
    Bytes old(4096, 0);
    const std::string signature = "abrindex";
    std::copy(signature.begin(), signature.end(), old.begin());
    old[8] = 1;
    plant("job/vm/s0/disk.abri", old);

    // A backup of another store of the same folder, with a block of that name in neither store
    Abr::StoreDescription other = {};
    uint8_t otherKey[32] = {};
    std::string error;
    ASSERT_TRUE(Abr::makeStoreDescription(kBlock, Abr::STORE_OF_JOB, "", secret(), 0, other, otherKey, error)) << error;
    const std::string otherPath = "job/.blocks/" + Abr::storeIdText(other.store_id);
    ASSERT_TRUE(createStore(otherPath, other, error)) << error;
    Abr::Index2Info info = header("job/vm/s5", 10ull * kBlock);
    std::copy(std::begin(other.store_id), std::end(other.store_id), info.storeId);
    info.store = Abr::makeHeaderPath("job/vm/s5", otherPath);
    Abr::BlockRecord elsewhere = a;
    elsewhere.name[0] ^= 0xff;
    Bytes file;
    std::string digest;
    Abr::StoreKeys otherKeys = {};
    ASSERT_TRUE(otherKeys.derive(otherKey, other.store_id));
    ASSERT_TRUE(Abr::buildIndex(info, {elsewhere}, info.encrypted ? otherKeys.index : nullptr, file, digest, error))
        << error;
    plant("job/vm/s5/disk.abri", file);

    const Abr::StoreReport report = run(Abr::StoreTask::CHECK);
    ASSERT_TRUE(ran);
    EXPECT_TRUE(report.unreadBackups.empty()) << report.unreadBackups[0];
    EXPECT_EQ(report.backups, 1u);
    EXPECT_EQ(report.namedBlocks, 1u);
    EXPECT_EQ(report.missingBlocks, 0u);
}

TEST_P(BlockCollectorTest, ACheckTellsTheBlocksThatAreMissingAndTheBackupsThatNameThem)
{
    const auto a = stored(0, 1);
    const auto b = stored(1, 2);
    const auto c = stored(2, 3);
    backup("s1", {a, b});
    backup("s2", {b, c});
    backup("s3", {c});
    erase(keyOf(b));
    plant(keyOf(c), bt::text(10, 1));

    const Abr::StoreReport report = run(Abr::StoreTask::CHECK);
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.storedBlocks, 2u);
    ASSERT_EQ(report.missingBlocks, 1u);
    ASSERT_EQ(report.missing.size(), 1u);
    EXPECT_EQ(report.missing[0].block, Abr::blockNameText(nameIn(b)));
    EXPECT_EQ(report.missing[0].backups, (std::vector<std::string>{"job/vm/s1/disk", "job/vm/s2/disk"}));
    EXPECT_EQ(report.missing[0].backupCount, 2u);

    // A block of ten bytes is none, which its size tells without a read
    ASSERT_EQ(report.damagedBlocks, 1u);
    EXPECT_EQ(report.damaged[0].block, Abr::blockNameText(nameIn(c)));
    EXPECT_EQ(report.damaged[0].backups, (std::vector<std::string>{"job/vm/s2/disk", "job/vm/s3/disk"}));
    EXPECT_TRUE(isStored(c)) << "a check changes nothing";
    EXPECT_EQ(counter(), 0u);
}

TEST_P(BlockCollectorTest, AReadOfEveryBlockFindsTheOnesThatAreNotWhatTheirNamesSay)
{
    const auto a = stored(0, 1);
    const auto b = stored(1, 2);
    const auto c = stored(2, 3);
    const auto unnamed = stored(3, 4);
    backup("s1", {a, b});
    backup("s2", {b, c});
    const Bytes good = fileBytes(keyOf(b));

    // One block with a changed byte, and one that is another block whole
    Bytes changed = good;
    changed[changed.size() / 2] ^= 0x01;
    plant(keyOf(b), changed);
    plant(keyOf(unnamed), fileBytes(keyOf(a)));

    // First without a change of the store
    uint64_t told = 0;
    Abr::StoreTaskParams params;
    params.task = Abr::StoreTask::VERIFY;
    params.store = storePath;
    params.reportOnly = true;
    params.now = storageTime();
    params.progress = [&](uint64_t done, uint64_t total) {
        EXPECT_EQ(total, 4u);
        told = std::max(told, done);
    };
    Abr::StoreReport report;
    ASSERT_TRUE(manager->runStoreTask(params, secret(), report));
    EXPECT_EQ(told, 4u);
    EXPECT_EQ(report.damagedBlocks, 2u);
    EXPECT_TRUE(isStored(b));
    EXPECT_EQ(notedCount(), 0u);

    // A bucket with versions has the blocks still, below what was put on top of them: they are the newest versions
    // again after the read, and nothing has to be hidden
    if (GetParam().versions) {
        EXPECT_EQ(report.restoredBlocks, 2u) << "told by the run that changes nothing as well";
        EXPECT_EQ(storage->versionsOf(keyOf(b)), 2u);
        report = run(Abr::StoreTask::VERIFY);
        ASSERT_TRUE(ran);
        EXPECT_EQ(report.damagedBlocks, 2u);
        EXPECT_EQ(report.restoredBlocks, 2u);
        EXPECT_EQ(report.hiddenBlocks, 0u);
        EXPECT_NE(report.damaged[0].reason.find("is the newest one again"), std::string::npos)
            << report.damaged[0].reason;
        EXPECT_EQ(storage->versionsOf(keyOf(b)), 1u);
        EXPECT_EQ(fileBytes(keyOf(b)), good);
        EXPECT_EQ(notedCount(), 0u);
        EXPECT_EQ(counter(), 0u);
        EXPECT_TRUE(reads("s1"));
        EXPECT_TRUE(reads("s2"));
        EXPECT_EQ(run(Abr::StoreTask::VERIFY).damagedBlocks, 0u);
        return;
    }

    report = run(Abr::StoreTask::VERIFY);
    ASSERT_TRUE(ran);
    ASSERT_EQ(report.damagedBlocks, 2u);
    ASSERT_EQ(report.damaged.size(), 2u);
    for (const Abr::StoreBlockProblem &problem : report.damaged) {
        EXPECT_FALSE(problem.reason.empty());
        if (problem.block == Abr::blockNameText(nameIn(b))) {
            EXPECT_EQ(problem.backups, (std::vector<std::string>{"job/vm/s1/disk", "job/vm/s2/disk"}));
        } else {
            EXPECT_EQ(problem.block, Abr::blockNameText(nameIn(unnamed)));
            EXPECT_EQ(problem.backupCount, 0u);
        }
    }
    EXPECT_EQ(report.hiddenBlocks, 2u);
    EXPECT_EQ(report.counter, 2u) << "a writer that relies on one of the blocks learns that it is gone";
    EXPECT_EQ(counter(), 2u);
    EXPECT_FALSE(isStored(b)) << "the next backup of this content stores it again";
    EXPECT_FALSE(isStored(unnamed));
    EXPECT_TRUE(isStored(a));
    EXPECT_EQ(notedCount(), 2u);
    EXPECT_TRUE(reads("s1") == false);

    // A damaged block is not put back, although backups name it, and a check counts it as missing
    age(2 * kDay);
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.putBackBlocks, 0u);
    EXPECT_EQ(report.purgedBlocks, 1u) << "the damaged block that no backup names";
    ASSERT_EQ(report.missingBlocks, 1u);
    EXPECT_NE(report.missing[0].reason.find("damaged"), std::string::npos);
    EXPECT_FALSE(isStored(b));
    EXPECT_EQ(notedCount(), 1u);

    // The next backup stores the block again, and nothing of the damaged one is left
    Abr::BlockWrite written = Abr::BlockWrite::ALREADY_STORED;
    std::string error;
    ASSERT_TRUE(blocks->put(nameIn(b), good.data(), good.size(), written, error)) << error;
    ASSERT_TRUE(blocks->flush(error)) << error;
    EXPECT_EQ(written, Abr::BlockWrite::WRITTEN);
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.missingBlocks, 0u);
    EXPECT_EQ(notedCount(), 0u);
    EXPECT_TRUE(reads("s1"));
    EXPECT_TRUE(reads("s2"));
    EXPECT_EQ(run(Abr::StoreTask::VERIFY).damagedBlocks, 0u);
}

TEST_P(BlockCollectorTest, AReadOfAnEncryptedStoreNeedsItsKey)
{
    if (!GetParam().encrypted) {
        GTEST_SKIP() << "a store without encryption has no key";
    }
    const auto a = stored(0, 1);
    backup("s1", {a});
    ut::CerrCapture cerr;

    const std::string none;
    const std::string wrong = "another passphrase";
    run(Abr::StoreTask::VERIFY, false, &none);
    EXPECT_FALSE(ran);
    EXPECT_TRUE(cerr.contains("only with the key")) << cerr.text();
    run(Abr::StoreTask::VERIFY, false, &wrong);
    EXPECT_FALSE(ran);
    EXPECT_TRUE(cerr.contains("not the one of the block store")) << cerr.text();
    EXPECT_TRUE(isStored(a));

    // Names are compared without it
    const Abr::StoreReport report = run(Abr::StoreTask::CHECK, false, &none);
    EXPECT_TRUE(ran);
    EXPECT_EQ(report.namedBlocks, 1u);
    EXPECT_EQ(report.missingBlocks, 0u);
}

TEST_P(BlockCollectorTest, ABlockUnderALockWaitsForItsDate)
{
    if (!GetParam().versions) {
        GTEST_SKIP() << "only a bucket with versions holds an object under a lock";
    }
    // What a held backup that failed leaves: blocks under a hold that no index names
    const auto a = stored(0, 1);
    const auto held = stored(1, 2);
    backup("s1", {a});
    std::string error;
    ASSERT_TRUE(blocks->holdBlock(nameIn(held), {Abr::ImmutabilityMode::GOVERNANCE, storage->now + 10 * kDay}, error))
        << error;
    age(2 * kDay);
    ASSERT_EQ(collect().hiddenBlocks, 1u) << "hidden at once, since a delete marker deletes nothing";
    age(2 * kDay);

    Abr::StoreReport report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.heldBlocks, 1u);
    EXPECT_EQ(report.purgedBlocks, 0u);
    EXPECT_EQ(hiddenCount(), 1u);
    EXPECT_FALSE(isStored(held));

    // Its date has passed
    age(10 * kDay);
    report = collect();
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.heldBlocks, 0u);
    EXPECT_EQ(report.purgedBlocks, 1u);
    EXPECT_EQ(hiddenCount(), 0u);
    EXPECT_EQ(storage->versionsOf(keyOf(held)), 0u);
}

TEST_P(BlockCollectorTest, WhatKilledWritersLeftGoesWithARun)
{
    if (GetParam().s3) {
        GTEST_SKIP() << "a block is one request in a bucket, which leaves nothing half done";
    }
    const auto a = stored(0, 1);
    backup("s1", {a});
    const std::string unfinished = keyOf(a) + ".1a2b-7.tmp";
    plant(unfinished, bt::text(500, 1));

    EXPECT_EQ(collect().leftovers, 0u) << "a writer may still be at it";
    age(2 * kDay);
    EXPECT_EQ(collect(true).leftovers, 0u);
    EXPECT_EQ(collect().leftovers, 1u);
    EXPECT_FALSE(std::filesystem::exists(folder.path() / unfinished));
    EXPECT_TRUE(isStored(a));
}

TEST_P(BlockCollectorTest, AFolderThatIsNoStoreIsRefused)
{
    ut::CerrCapture cerr;
    Abr::StoreTaskParams params;
    params.store = "job/vm";
    Abr::StoreReport report;
    EXPECT_FALSE(manager->runStoreTask(params, secret(), report));
    EXPECT_TRUE(cerr.contains("a store lies in a folder .blocks")) << cerr.text();

    params.store = "job/.blocks/0a0b0c0d-0000-4000-8000-000000000000";
    EXPECT_FALSE(manager->runStoreTask(params, secret(), report));
    params.store = storePath;
    params.waitingSeconds = -1;
    EXPECT_FALSE(manager->runStoreTask(params, secret(), report));
}

TEST_P(BlockCollectorTest, ABlockWithNoRightVersionIsHiddenAlsoWhereVersionsAreKept)
{
    if (!GetParam().versions) {
        GTEST_SKIP() << "the other storages keep one version of a block";
    }
    const auto a = stored(0, 1);
    const auto b = stored(1, 2);
    backup("s1", {a, b});

    // The block was damaged where it lay, and something else was put on top of it
    storage->body(keyOf(b))[50] ^= 1;
    plant(keyOf(b), bt::text(300, 2));
    // Another one has its right version below a wrong one that is held under a lock
    plant(keyOf(a), bt::text(300, 3));
    storage->hold(keyOf(a));

    const Abr::StoreReport report = run(Abr::StoreTask::VERIFY);
    ASSERT_TRUE(ran);
    EXPECT_EQ(report.damagedBlocks, 2u);
    EXPECT_EQ(report.restoredBlocks, 0u);
    EXPECT_EQ(report.hiddenBlocks, 2u);
    EXPECT_FALSE(isStored(b));
    EXPECT_EQ(notedCount(), 2u);
    bool lockTold = false;
    for (const Abr::StoreBlockProblem &problem : report.damaged) {
        lockTold = lockTold || problem.reason.find("held under a lock") != std::string::npos;
    }
    EXPECT_TRUE(lockTold);

    // A reader still finds the right version of the one that has it
    const auto restore = open("job/vm/s1", "disk", secret());
    ASSERT_TRUE(restore);
    std::vector<char> room;
    EXPECT_TRUE(restore->checkDataRange(0, room));
    EXPECT_FALSE(restore->checkDataRange(1, room));
}
