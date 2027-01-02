// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests of what only the owner of a block store does: the passes over it, hidden blocks, the counter and the notes
// of damaged blocks, in a folder, in a bucket without versions and in one with them
//

#include "block_repository.h"

#include <set>

namespace
{
    using bt::Bytes;
    using bt::kBlock;

    const int64_t kDay = 24 * 3600;

    class BlockStoreOwnerTest : public bt::BlockRepositoryTest
    {
    protected:
        using Entries = std::map<Abr::BlockName, Abr::BlockEntry>;

        // Stores a block with its own content and gives its name
        Abr::BlockName store(int seed)
        {
            contents.push_back(bt::noise(kBlock, seed));
            return nameIn(block(contents.size(), contents.back()));
        }

        Entries stored()
        {
            Entries entries;
            std::string error;
            EXPECT_TRUE(blocks->listBlocks([&](const Abr::BlockEntry &entry) {
                EXPECT_TRUE(entries.emplace(entry.name, entry).second) << "a block came twice";
                return true;
            }, error)) << error;
            return entries;
        }

        Entries hidden()
        {
            Entries entries;
            std::string error;
            EXPECT_TRUE(blocks->listHidden([&](const Abr::BlockEntry &entry) {
                EXPECT_TRUE(entries.emplace(entry.name, entry).second) << "a block came twice";
                return true;
            }, error)) << error;
            return entries;
        }

        std::set<Abr::BlockName> damaged()
        {
            std::set<Abr::BlockName> names;
            std::string error;
            EXPECT_TRUE(blocks->listDamaged([&](const Abr::BlockName &name) {
                names.insert(name);
                return true;
            }, error)) << error;
            return names;
        }

        bool isStored(const Abr::BlockName &name)
        {
            Abr::BlockState state;
            std::string error;
            EXPECT_TRUE(blocks->ask(name, state, error)) << error;
            return state.stored;
        }

        // What a reader gets for a name, empty for one that is not stored
        Bytes objectOf(const Abr::BlockName &name)
        {
            Bytes object;
            bool found = false;
            std::string error;
            EXPECT_TRUE(blocks->get(name, codec->maxObjectSize(), object, found, error)) << error;
            return found ? object : Bytes();
        }

        void hide(const Abr::BlockName &name)
        {
            std::string error;
            ASSERT_TRUE(blocks->hide(name, error)) << error;
        }

        bool putBack(const Abr::BlockName &name)
        {
            bool back = false;
            std::string error;
            EXPECT_TRUE(blocks->putBack(name, back, error)) << error;
            return back;
        }

        std::vector<Bytes> contents;
    };

    INSTANTIATE_TEST_SUITE_P(Storages, BlockStoreOwnerTest, bt::everyStorage, bt::nameOf);
}

TEST_P(BlockStoreOwnerTest, APassGivesEveryBlockOnceAndNothingElse)
{
    storage->listedAtOnce = 2;
    std::set<Abr::BlockName> names;
    for (int seed = 1; seed <= 5; ++seed) {
        names.insert(store(seed));
    }
    // What lies beside the blocks and is none: a file of another name, an unfinished one, and a block in the folder
    // of another name
    const std::string text = Abr::blockNameText(*names.begin());
    plant(storePath + "/3f/a9/notes.txt", bt::text(10, 1));
    plant(storePath + "/3f/a9/" + text + ".1234-5.tmp", bt::text(10, 2));
    plant(storePath + "/" + (text.compare(0, 2, "00") == 0 ? "11" : "00") + "/" + text.substr(2, 2) + "/" + text,
          bt::text(10, 3));

    const Entries entries = stored();
    ASSERT_EQ(entries.size(), names.size());
    for (const auto &entry : entries) {
        EXPECT_TRUE(names.count(entry.first));
        EXPECT_EQ(entry.second.size, objectOf(entry.first).size());
        EXPECT_NEAR(static_cast<double>(entry.second.time), static_cast<double>(storageTime()), 5);
    }
    EXPECT_TRUE(hidden().empty());

    // A pass that is told to stop goes no further
    int seen = 0;
    std::string error;
    EXPECT_TRUE(blocks->listBlocks([&](const Abr::BlockEntry &) { return ++seen < 2; }, error)) << error;
    EXPECT_EQ(seen, 2);
}

TEST_P(BlockStoreOwnerTest, AHiddenBlockIsNotStoredForAWriterAndCanBePutBack)
{
    const Abr::BlockName kept = store(1);
    const Abr::BlockName name = store(2);
    const Bytes object = objectOf(name);
    age(3 * kDay);

    hide(name);
    EXPECT_FALSE(isStored(name));
    EXPECT_TRUE(objectOf(name).empty());
    EXPECT_EQ(stored().count(name), 0u);
    EXPECT_EQ(stored().count(kept), 1u);

    // The hidden block tells when it was hidden, and not when it was stored
    const Entries entries = hidden();
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries.begin()->first, name);
    EXPECT_EQ(entries.begin()->second.size, object.size());
    EXPECT_NEAR(static_cast<double>(entries.begin()->second.time), static_cast<double>(storageTime()), 5);

    EXPECT_TRUE(putBack(name));
    EXPECT_TRUE(isStored(name));
    EXPECT_EQ(objectOf(name), object);
    EXPECT_TRUE(hidden().empty());
    EXPECT_FALSE(putBack(name)) << "there is nothing to put back a second time";

    // Hiding a name that is not stored stores nothing. A bucket with versions takes a delete marker for any key,
    // and the marker goes with a purge.
    Abr::BlockName absent = name;
    absent[5] ^= 0xff;
    hide(absent);
    EXPECT_FALSE(isStored(absent));
    EXPECT_FALSE(putBack(absent));
    bool gone = false;
    bool held = false;
    std::string error;
    ASSERT_TRUE(blocks->purge(absent, gone, held, error)) << error;
    EXPECT_TRUE(hidden().empty());
    EXPECT_TRUE(isStored(name));
}

TEST_P(BlockStoreOwnerTest, ABlockThatWasStoredAgainStaysWhateverHappensToTheHiddenOne)
{
    const Abr::BlockName name = store(1);
    const Bytes object = objectOf(name);
    hide(name);

    // A writer does not find the block, and stores it again
    Abr::BlockWrite written = Abr::BlockWrite::ALREADY_STORED;
    std::string error;
    ASSERT_TRUE(blocks->put(name, object.data(), object.size(), written, error)) << error;
    ASSERT_TRUE(blocks->flush(error)) << error;
    EXPECT_EQ(written, Abr::BlockWrite::WRITTEN);

    EXPECT_FALSE(putBack(name));
    EXPECT_EQ(objectOf(name), object);

    hide(name);
    ASSERT_TRUE(blocks->put(name, object.data(), object.size(), written, error)) << error;
    ASSERT_TRUE(blocks->flush(error)) << error;
    bool gone = false;
    bool held = false;
    ASSERT_TRUE(blocks->purge(name, gone, held, error)) << error;
    EXPECT_FALSE(held);
    EXPECT_TRUE(isStored(name));
    EXPECT_EQ(objectOf(name), object);
    EXPECT_TRUE(hidden().empty());
}

TEST_P(BlockStoreOwnerTest, APurgedBlockIsGoneWithAllItHad)
{
    const Abr::BlockName name = store(1);
    const Abr::BlockName kept = store(2);
    const Bytes object = objectOf(name);
    hide(name);

    bool gone = false;
    bool held = true;
    std::string error;
    ASSERT_TRUE(blocks->purge(name, gone, held, error)) << error;
    EXPECT_TRUE(gone);
    EXPECT_FALSE(held);
    EXPECT_TRUE(hidden().empty());
    EXPECT_FALSE(isStored(name));
    EXPECT_FALSE(putBack(name));
    EXPECT_TRUE(isStored(kept));
    if (GetParam().s3) {
        EXPECT_EQ(storage->versionsOf(storePath + "/" + Abr::blockPath(name)), 0u);
        EXPECT_TRUE(storage->keysBelow(storePath + "/.trash/").empty());
    }

    // A purge of a block that is not hidden deletes nothing
    ASSERT_TRUE(blocks->purge(kept, gone, held, error)) << error;
    EXPECT_FALSE(gone);
    EXPECT_TRUE(isStored(kept));

    // The name is free for the same block again
    Abr::BlockWrite written = Abr::BlockWrite::ALREADY_STORED;
    ASSERT_TRUE(blocks->put(name, object.data(), object.size(), written, error)) << error;
    EXPECT_EQ(written, Abr::BlockWrite::WRITTEN);
}

TEST_P(BlockStoreOwnerTest, ABlockUnderALockIsLeftHidden)
{
    if (!GetParam().versions) {
        GTEST_SKIP() << "only a bucket with versions holds an object under a lock";
    }
    const Abr::BlockName name = store(1);
    const Bytes object = objectOf(name);
    storage->hold(storePath + "/" + Abr::blockPath(name));
    hide(name);

    bool gone = true;
    bool held = false;
    std::string error;
    ASSERT_TRUE(blocks->purge(name, gone, held, error)) << error;
    EXPECT_TRUE(held);
    EXPECT_FALSE(gone);
    EXPECT_EQ(hidden().count(name), 1u);
    EXPECT_FALSE(isStored(name));

    EXPECT_TRUE(putBack(name));
    EXPECT_EQ(objectOf(name), object);
}

TEST_P(BlockStoreOwnerTest, AStorageThatDoesNotTellOfItsVersionsGetsCopiesSetAside)
{
    if (!GetParam().versions) {
        GTEST_SKIP() << "a bucket with versions that keeps it to itself";
    }
    storage->hidesVersioning = true;
    const Abr::BlockName name = store(1);
    const Bytes object = objectOf(name);

    hide(name);
    EXPECT_EQ(storage->copies, 1);
    EXPECT_EQ(storage->keysBelow(storePath + "/.trash/").size(), 1u);
    EXPECT_FALSE(isStored(name));
    EXPECT_EQ(hidden().count(name), 1u);

    EXPECT_TRUE(putBack(name));
    EXPECT_EQ(objectOf(name), object);
    EXPECT_TRUE(hidden().empty());
}

TEST_P(BlockStoreOwnerTest, TheCounterGoesUpByOne)
{
    uint64_t counter = 7;
    std::string error;
    ASSERT_TRUE(blocks->readCounter(counter, error)) << error;
    EXPECT_EQ(counter, 0u);
    ASSERT_TRUE(blocks->raiseCounter(counter, error)) << error;
    EXPECT_EQ(counter, 1u);
    ASSERT_TRUE(blocks->raiseCounter(counter, error)) << error;
    EXPECT_EQ(counter, 2u);

    // As any writer reads it
    uint64_t read = 0;
    ASSERT_TRUE(io->openBlockStore(storePath, "")->readCounter(read, error)) << error;
    EXPECT_EQ(read, 2u);
    EXPECT_EQ(fileBytes(storePath + "/.counter"), Bytes({'2', '\n'}));
    if (GetParam().versions) {
        EXPECT_EQ(storage->versionsOf(storePath + "/.counter"), 1u) << "the values before are of no use";
    }
}

TEST_P(BlockStoreOwnerTest, ADamagedBlockIsNotedBesideTheBlocks)
{
    const Abr::BlockName name = store(1);
    const Abr::BlockName other = store(2);
    std::string error;
    ASSERT_TRUE(blocks->noteDamaged(name, true, error)) << error;
    ASSERT_TRUE(blocks->noteDamaged(name, true, error)) << "a second note of the same block: " << error;

    EXPECT_EQ(damaged(), std::set<Abr::BlockName>{name});
    EXPECT_EQ(stored().size(), 2u) << "a note is no block";
    EXPECT_TRUE(hidden().empty());

    ASSERT_TRUE(blocks->noteDamaged(name, false, error)) << error;
    ASSERT_TRUE(blocks->noteDamaged(other, false, error)) << "a note that is not there: " << error;
    EXPECT_TRUE(damaged().empty());
}

TEST_P(BlockStoreOwnerTest, WhatKilledWritersLeftIsRemovedOnceItIsOld)
{
    if (GetParam().s3) {
        GTEST_SKIP() << "a block is one request in a bucket, which leaves nothing half done";
    }
    const Abr::BlockName name = store(1);
    const std::string text = Abr::blockNameText(name);
    const std::string folderOfBlock = storePath + "/" + text.substr(0, 2) + "/" + text.substr(2, 2) + "/";
    plant(folderOfBlock + text + ".aaaa-1.tmp", bt::text(100, 1));
    plant(storePath + "/.counter.bbbb-2.tmp", bt::text(2, 2));
    age(2 * kDay);
    plant(folderOfBlock + text + ".cccc-3.tmp", bt::text(100, 3));

    uint64_t removed = 0;
    std::string error;
    ASSERT_TRUE(blocks->removeLeftovers(storageTime() - kDay, removed, error)) << error;
    EXPECT_EQ(removed, 2u);
    EXPECT_TRUE(std::filesystem::exists(folder.path() / (folderOfBlock + text + ".cccc-3.tmp")));
    EXPECT_FALSE(std::filesystem::exists(folder.path() / (folderOfBlock + text + ".aaaa-1.tmp")));
    EXPECT_TRUE(isStored(name)) << "the block itself is as old and stays";
}

TEST_P(BlockStoreOwnerTest, AWriterWithASessionOfItsOwnDoesNoneOfThis)
{
    if (GetParam().s3) {
        GTEST_SKIP() << "in a bucket every writer has the store itself";
    }
    const Abr::BlockName name = store(1);
    const auto session = io->openBlockStore(storePath, "job/vm/session-1");
    std::string error;
    bool flag = false;
    uint64_t counter = 0;
    EXPECT_FALSE(session->listBlocks([](const Abr::BlockEntry &) { return true; }, error));
    EXPECT_NE(error.find("only the owner"), std::string::npos) << error;
    EXPECT_FALSE(session->hide(name, error));
    EXPECT_FALSE(session->purge(name, flag, flag, error));
    EXPECT_FALSE(session->raiseCounter(counter, error));
    EXPECT_TRUE(isStored(name));
}
