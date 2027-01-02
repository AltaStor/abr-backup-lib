// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the block store in a file repository
//
// A store on files is a layout that other programs rely on: the server that checks and moves the blocks of a session,
// the collector, and a copy of the repository made with any tool. So the tests look at the files themselves, and at
// what must hold when several writers store the same block at the same time.
//

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "block_test_support.h"
#include "file_block_store.h"
#include "store_description.h"
#include "test_support.h"

using Abr::BlockName;
using Abr::BlockState;
using Abr::BlockWrite;
using Abr::FileBlockStore;
using bt::Bytes;
namespace fs = std::filesystem;

namespace
{
    const uint32_t kBlockSize = 64 * 1024;
    const size_t kMaxObject = kBlockSize + 48;

    class FileBlockStoreTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            uint8_t key[32];
            std::string error;
            ASSERT_TRUE(Abr::makeStoreDescription(kBlockSize, Abr::STORE_OF_JOB, "server-1", "", 1798848000,
                                                  m_description, key, error))
                << error;
            m_storePath = "job/.blocks/" + Abr::storeIdText(m_description.store_id);
            ASSERT_TRUE(Abr::createFileBlockStore(repository(), m_storePath, m_description, error)) << error;
        }

        std::string repository() const { return m_repository.path().string(); }

        fs::path storeFolder() const { return m_repository.path() / m_storePath; }

        // A store as the writer that owns it has it, and as a reader has it
        FileBlockStore owner() const { return FileBlockStore({repository(), m_storePath, ""}); }

        // A store as a writer has it that shares the repository, with its own folder for new blocks
        FileBlockStore session(const std::string &folder = "job/vm/session-1") const
        {
            return FileBlockStore({repository(), m_storePath, folder});
        }

        static BlockName nameOf(uint32_t seed)
        {
            BlockName name;
            const Bytes bytes = bt::noise(32, seed);
            std::copy(bytes.begin(), bytes.end(), name.begin());
            return name;
        }

        static BlockWrite put(FileBlockStore &store, const BlockName &name, const Bytes &object)
        {
            BlockWrite written = BlockWrite::WRITTEN;
            std::string error;
            EXPECT_TRUE(store.put(name, object.data(), object.size(), written, error)) << error;
            EXPECT_TRUE(store.flush(error)) << error;
            return written;
        }

        static BlockState ask(FileBlockStore &store, const BlockName &name)
        {
            BlockState state;
            std::string error;
            EXPECT_TRUE(store.ask(name, state, error)) << error;
            return state;
        }

        // The stored object of a name, or nothing for a name that is not stored
        static Bytes get(FileBlockStore &store, const BlockName &name, bool *found = nullptr)
        {
            Bytes object;
            bool there = false;
            std::string error;
            EXPECT_TRUE(store.get(name, kMaxObject, object, there, error)) << error;
            if (found) {
                *found = there;
            }
            return object;
        }

        static Bytes fileBytes(const fs::path &path)
        {
            std::ifstream file(path, std::ios::binary);
            return Bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        }

        static void writeFile(const fs::path &path, const std::string &content)
        {
            fs::create_directories(path.parent_path());
            std::ofstream(path, std::ios::binary) << content;
        }

        // Every file below a folder, as paths from it with '/' between their parts
        static std::vector<std::string> filesBelow(const fs::path &folder)
        {
            std::vector<std::string> files;
            std::error_code ec;
            const fs::recursive_directory_iterator end;
            for (auto it = fs::recursive_directory_iterator(folder, ec); !ec && it != end; ++it) {
                if (it->is_regular_file()) {
                    files.push_back(fs::relative(it->path(), folder).generic_string());
                }
            }
            std::sort(files.begin(), files.end());
            return files;
        }

        static unsigned modeOf(const fs::path &path)
        {
            return static_cast<unsigned>(fs::status(path).permissions() & fs::perms::all);
        }

        ut::TempDir m_repository;
        Abr::StoreDescription m_description;
        std::string m_storePath;
    };
}

TEST_F(FileBlockStoreTest, ANewStoreIsAFolderWithItsDescription)
{
    const fs::path file = storeFolder() / ".store.abrs";

    EXPECT_EQ(fileBytes(file), bt::bytesOf(m_description));
    EXPECT_EQ(filesBelow(storeFolder()), std::vector<std::string>{".store.abrs"});
    if (ut::kPosixModes) {
        EXPECT_EQ(modeOf(storeFolder()), 0750u);
        EXPECT_EQ(modeOf(storeFolder().parent_path()), 0750u);
        EXPECT_EQ(modeOf(file), 0640u);
    }

    Abr::StoreDescription read;
    std::string error;
    FileBlockStore store = owner();
    ASSERT_TRUE(store.readDescription(read, error)) << error;
    EXPECT_EQ(bt::bytesOf(read), bt::bytesOf(m_description));
    EXPECT_TRUE(store.holdsCheckedBlocks());
}

TEST_F(FileBlockStoreTest, AStoreIsNotMadeTwice)
{
    Abr::StoreDescription other = m_description;
    other.created += 1;

    std::string error;
    EXPECT_FALSE(Abr::createFileBlockStore(repository(), m_storePath, m_description, error));
    EXPECT_NE(error.find("already"), std::string::npos) << error;

    EXPECT_EQ(fileBytes(storeFolder() / ".store.abrs"), bt::bytesOf(m_description));
    EXPECT_EQ(filesBelow(storeFolder()), std::vector<std::string>{".store.abrs"});
}

TEST_F(FileBlockStoreTest, AStoreIsMadeOnlyInAFolderNamedByItsId)
{
    std::string error;

    EXPECT_FALSE(Abr::createFileBlockStore(repository(), "job/.blocks/another-name", m_description, error));
    EXPECT_NE(error.find("ID of the store"), std::string::npos) << error;

    const std::string id = Abr::storeIdText(m_description.store_id);
    for (const std::string &path : {"../" + id, "job//" + id, "/" + id, "job/./" + id, std::string()}) {
        EXPECT_FALSE(Abr::createFileBlockStore(repository(), path, m_description, error)) << path;
    }

    Abr::StoreDescription damaged = m_description;
    damaged.block_size = 12345;
    EXPECT_FALSE(Abr::createFileBlockStore(repository(), "other/.blocks/" + id, damaged, error));
    EXPECT_FALSE(fs::exists(m_repository.path() / "other"));
}

TEST_F(FileBlockStoreTest, AFolderWithoutADescriptionIsNoStore)
{
    fs::create_directories(m_repository.path() / "job/.blocks/empty");
    FileBlockStore store({repository(), "job/.blocks/empty", ""});

    Abr::StoreDescription read;
    std::string error;
    EXPECT_FALSE(store.readDescription(read, error));
    EXPECT_NE(error.find(".store.abrs"), std::string::npos) << error;

    writeFile(m_repository.path() / "job/.blocks/short/.store.abrs", "too short");
    FileBlockStore shortStore({repository(), "job/.blocks/short", ""});
    EXPECT_FALSE(shortStore.readDescription(read, error));
}

TEST_F(FileBlockStoreTest, TheCounterIsADecimalNumberAndAStoreWithoutOneCountsZero)
{
    FileBlockStore store = owner();
    uint64_t counter = 99;
    std::string error;

    ASSERT_TRUE(store.readCounter(counter, error)) << error;
    EXPECT_EQ(counter, 0u);

    writeFile(storeFolder() / ".counter", "7\n");
    ASSERT_TRUE(store.readCounter(counter, error)) << error;
    EXPECT_EQ(counter, 7u);

    writeFile(storeFolder() / ".counter", "18446744073709551615\n");
    ASSERT_TRUE(store.readCounter(counter, error)) << error;
    EXPECT_EQ(counter, UINT64_MAX);
}

TEST_F(FileBlockStoreTest, AnythingElseInTheCounterFileIsRefused)
{
    FileBlockStore store = owner();

    for (const std::string &content : {"", "7", "\n", "x\n", " 7\n", "7\n\n", "7 \n", "-1\n", "18446744073709551616\n",
                                       "123456789012345678901234567890123\n"}) {
        writeFile(storeFolder() / ".counter", content);
        uint64_t counter = 0;
        std::string error;
        EXPECT_FALSE(store.readCounter(counter, error)) << "'" << content << "'";
    }
}

TEST_F(FileBlockStoreTest, TheOwnerWritesABlockIntoTheTwoFolderLevelsOfTheStore)
{
    FileBlockStore store = owner();
    const BlockName name = nameOf(1);
    const Bytes object = bt::noise(5000, 11);

    EXPECT_FALSE(ask(store, name).stored);
    EXPECT_EQ(put(store, name, object), BlockWrite::WRITTEN);

    const std::string text = Abr::blockNameText(name);
    const fs::path file = storeFolder() / text.substr(0, 2) / text.substr(2, 2) / text;
    EXPECT_EQ(fileBytes(file), object);
    EXPECT_EQ(filesBelow(storeFolder()), (std::vector<std::string>{".store.abrs", Abr::blockPath(name)}));
    if (ut::kPosixModes) {
        EXPECT_EQ(modeOf(file), 0640u);
        EXPECT_EQ(modeOf(file.parent_path()), 0750u);
        EXPECT_EQ(modeOf(file.parent_path().parent_path()), 0750u);
    }

    const BlockState state = ask(store, name);
    EXPECT_TRUE(state.stored);
    EXPECT_EQ(state.size, object.size());
    EXPECT_FALSE(state.hasChecksum);
    EXPECT_FALSE(state.hasEncoding);

    bool found = false;
    EXPECT_EQ(get(store, name, &found), object);
    EXPECT_TRUE(found);
}

TEST_F(FileBlockStoreTest, AStoredBlockIsNotReplaced)
{
    FileBlockStore store = owner();
    const BlockName name = nameOf(2);
    const Bytes first = bt::noise(3000, 21);
    const Bytes second = bt::noise(4000, 22);

    EXPECT_EQ(put(store, name, first), BlockWrite::WRITTEN);
    EXPECT_EQ(put(store, name, second), BlockWrite::ALREADY_STORED);

    EXPECT_EQ(get(store, name), first);
    EXPECT_EQ(filesBelow(storeFolder()).size(), 2u);
}

TEST_F(FileBlockStoreTest, ANameThatIsNotStoredIsAnAnswerAndNoFailure)
{
    FileBlockStore store = owner();
    const BlockName name = nameOf(3);

    EXPECT_FALSE(ask(store, name).stored);

    bool found = true;
    EXPECT_TRUE(get(store, name, &found).empty());
    EXPECT_FALSE(found);
}

TEST_F(FileBlockStoreTest, AnUnfinishedFileIsNoBlock)
{
    // What a writer that was killed leaves: a part of a block under its temporary name
    FileBlockStore store = owner();
    const BlockName name = nameOf(4);
    writeFile(storeFolder() / (Abr::blockPath(name) + ".0123abcd-7.tmp"), "half a block");

    EXPECT_FALSE(ask(store, name).stored);
    bool found = true;
    get(store, name, &found);
    EXPECT_FALSE(found);

    // The name is still free for the block
    EXPECT_EQ(put(store, name, bt::noise(100, 41)), BlockWrite::WRITTEN);
}

TEST_F(FileBlockStoreTest, AnObjectLongerThanABlockOfTheStoreCanBeIsNotRead)
{
    FileBlockStore store = owner();
    const BlockName name = nameOf(5);
    put(store, name, bt::noise(kMaxObject + 1, 51));

    Bytes object;
    bool found = false;
    std::string error;
    EXPECT_FALSE(store.get(name, kMaxObject, object, found, error));
    EXPECT_NE(error.find("longer"), std::string::npos) << error;

    // One byte less is as long as a block may be
    const BlockName largest = nameOf(6);
    put(store, largest, bt::noise(kMaxObject, 52));
    EXPECT_EQ(get(store, largest).size(), kMaxObject);
}

TEST_F(FileBlockStoreTest, ASessionLeavesItsNewBlocksBesideItsIndexAndNotInTheStore)
{
    FileBlockStore store = session();
    const BlockName name = nameOf(7);
    const Bytes object = bt::noise(5000, 71);

    EXPECT_EQ(put(store, name, object), BlockWrite::WRITTEN);

    const std::string text = Abr::blockNameText(name);
    const fs::path blocks = m_repository.path() / "job/vm/session-1/.blocks";
    EXPECT_EQ(fileBytes(blocks / text.substr(0, 2) / text), object);
    EXPECT_EQ(filesBelow(blocks), std::vector<std::string>{text.substr(0, 2) + "/" + text});
    EXPECT_EQ(filesBelow(storeFolder()), std::vector<std::string>{".store.abrs"});
    if (ut::kPosixModes) {
        EXPECT_EQ(modeOf(blocks), 0750u);
        EXPECT_EQ(modeOf(blocks / text.substr(0, 2) / text), 0640u);
    }

    // The session finds its own block again, and does not write it twice
    EXPECT_TRUE(ask(store, name).stored);
    EXPECT_EQ(get(store, name), object);
    EXPECT_EQ(put(store, name, object), BlockWrite::ALREADY_STORED);
}

TEST_F(FileBlockStoreTest, ASessionSeesTheBlocksOfTheStoreAndAReaderSeesOnlyThose)
{
    FileBlockStore writer = owner();
    FileBlockStore first = session("job/vm/session-1");
    FileBlockStore second = session("job/vm/session-2");
    const BlockName inStore = nameOf(8);
    const BlockName inSession = nameOf(9);
    put(writer, inStore, bt::noise(100, 81));
    put(first, inSession, bt::noise(200, 82));

    EXPECT_TRUE(ask(first, inStore).stored);
    EXPECT_EQ(get(first, inStore), bt::noise(100, 81));
    EXPECT_TRUE(ask(first, inSession).stored);

    // What one session has not handed over yet is not there for another session, and not for a reader of the store
    EXPECT_FALSE(ask(second, inSession).stored);
    EXPECT_FALSE(ask(writer, inSession).stored);
}

TEST_F(FileBlockStoreTest, ASessionFindsItsBlocksUnderOneFolderLevelAndUnderTwo)
{
    // A tool with many blocks to write spreads them over two levels; blocks are taken by their names either way
    FileBlockStore store = session();
    const BlockName name = nameOf(10);
    const std::string text = Abr::blockNameText(name);
    writeFile(m_repository.path() / "job/vm/session-1/.blocks" / text.substr(0, 2) / text.substr(2, 2) / text, "deep");

    EXPECT_TRUE(ask(store, name).stored);
    const Bytes object = get(store, name);
    EXPECT_EQ(std::string(object.begin(), object.end()), "deep");
}

TEST_F(FileBlockStoreTest, ASessionWritesOnAfterItsFolderOfBlocksWasTakenAway)
{
    // The owner of the store moves the blocks of a session in and removes the emptied folder
    FileBlockStore store = session();
    put(store, nameOf(11), bt::noise(100, 111));
    fs::remove_all(m_repository.path() / "job/vm/session-1/.blocks");

    EXPECT_EQ(put(store, nameOf(11), bt::noise(100, 111)), BlockWrite::WRITTEN);
    EXPECT_EQ(put(store, nameOf(12), bt::noise(100, 112)), BlockWrite::WRITTEN);
    EXPECT_EQ(filesBelow(m_repository.path() / "job/vm/session-1/.blocks").size(), 2u);
}

TEST_F(FileBlockStoreTest, ManyWritersOfOneBlockLeaveOneBlockAndNothingElse)
{
    const BlockName name = nameOf(13);
    const Bytes object = bt::noise(kBlockSize, 131);
    std::atomic<int> wrote{0};
    std::atomic<int> found{0};

    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            // Each thread has a store of its own, as each tool of a backup has
            FileBlockStore store({repository(), m_storePath, ""});
            BlockWrite written = BlockWrite::WRITTEN;
            std::string error;
            if (store.put(name, object.data(), object.size(), written, error) && store.flush(error)) {
                ++(written == BlockWrite::WRITTEN ? wrote : found);
            }
        });
    }
    for (std::thread &thread : threads) {
        thread.join();
    }

    // Writers at the same moment do not see each other's blocks, and only the first one gives its block the name
    EXPECT_GE(wrote.load(), 1);
    EXPECT_EQ(wrote.load() + found.load(), 8);
    EXPECT_EQ(fileBytes(storeFolder() / Abr::blockPath(name)), object);
    EXPECT_EQ(filesBelow(storeFolder()), (std::vector<std::string>{".store.abrs", Abr::blockPath(name)}));
}

TEST_F(FileBlockStoreTest, ThreadsOfOneStoreWriteDifferentBlocksAtATime)
{
    FileBlockStore store = owner();
    std::atomic<int> failed{0};

    std::vector<std::thread> threads;
    for (int thread = 0; thread < 8; ++thread) {
        threads.emplace_back([&, thread] {
            for (uint32_t i = 0; i < 50; ++i) {
                const uint32_t seed = 1000 + thread * 100 + i;
                const Bytes object = bt::noise(300, seed);
                BlockWrite written = BlockWrite::ALREADY_STORED;
                std::string error;
                if (!store.put(nameOf(seed), object.data(), object.size(), written, error)
                    || written != BlockWrite::WRITTEN) {
                    ++failed;
                }
            }
        });
    }
    for (std::thread &each : threads) {
        each.join();
    }

    std::string error;
    EXPECT_TRUE(store.flush(error)) << error;
    EXPECT_EQ(failed.load(), 0);
    EXPECT_EQ(filesBelow(storeFolder()).size(), 401u);
    EXPECT_EQ(get(store, nameOf(1000 + 7 * 100 + 49)), bt::noise(300, 1000 + 7 * 100 + 49));
}

TEST_F(FileBlockStoreTest, ABlockGetsItsNameOnlyOnceItWasFlushed)
{
    // After a crash a file that was not flushed can be empty under its name, and a later backup would rely on it
    FileBlockStore store = owner();
    FileBlockStore another = owner();
    const BlockName name = nameOf(16);
    const Bytes object = bt::noise(5000, 161);
    BlockWrite written;
    std::string error;
    ASSERT_TRUE(store.put(name, object.data(), object.size(), written, error)) << error;
    EXPECT_EQ(written, BlockWrite::WRITTEN);

    // Where each block is flushed on its own, as on a share, it has its name at once
    EXPECT_EQ(fs::exists(storeFolder() / Abr::blockPath(name)), !store.waitsForFlush());
    EXPECT_EQ(ask(another, name).stored, !store.waitsForFlush());

    // Its own writer knows it all the same
    EXPECT_TRUE(ask(store, name).stored);
    EXPECT_EQ(ask(store, name).size, object.size());
    EXPECT_EQ(get(store, name), object);
    ASSERT_TRUE(store.put(name, object.data(), object.size(), written, error)) << error;
    EXPECT_EQ(written, BlockWrite::ALREADY_STORED);

    ASSERT_TRUE(store.flush(error)) << error;
    EXPECT_EQ(fileBytes(storeFolder() / Abr::blockPath(name)), object);
    EXPECT_TRUE(ask(another, name).stored);
    EXPECT_EQ(filesBelow(storeFolder()).size(), 2u);
}

TEST_F(FileBlockStoreTest, ABlockThatIsFlushedOnItsOwnHasItsNameAtOnce)
{
    // As on a share, where a flush of the whole file system does not reach the server
    FileBlockStore store({repository(), m_storePath, "", true});
    FileBlockStore another = owner();
    const Bytes object = bt::noise(5000, 181);
    BlockWrite written;
    std::string error;
    ASSERT_TRUE(store.put(nameOf(18), object.data(), object.size(), written, error)) << error;
    EXPECT_EQ(written, BlockWrite::WRITTEN);
    EXPECT_FALSE(store.waitsForFlush());
    EXPECT_TRUE(ask(another, nameOf(18)).stored);
    EXPECT_EQ(fileBytes(storeFolder() / Abr::blockPath(nameOf(18))), object);

    ASSERT_TRUE(store.put(nameOf(18), object.data(), object.size(), written, error)) << error;
    EXPECT_EQ(written, BlockWrite::ALREADY_STORED);
    EXPECT_TRUE(store.flush(error)) << error;
    EXPECT_EQ(filesBelow(storeFolder()).size(), 2u);
}

TEST_F(FileBlockStoreTest, AWriterThatGoesAwayBeforeAFlushLeavesNothing)
{
    {
        FileBlockStore store = owner();
        const Bytes object = bt::noise(100, 171);
        BlockWrite written;
        std::string error;
        ASSERT_TRUE(store.put(nameOf(17), object.data(), object.size(), written, error)) << error;
        EXPECT_EQ(filesBelow(storeFolder()).size(), 2u);
        if (!store.waitsForFlush()) {
            GTEST_SKIP() << "blocks have their names at once here";
        }
    }
    EXPECT_EQ(filesBelow(storeFolder()), std::vector<std::string>{".store.abrs"});
}

TEST_F(FileBlockStoreTest, AStoreOrASessionOutsideOfTheRepositoryServesNothing)
{
    const BlockName name = nameOf(14);
    const Bytes object = bt::noise(100, 141);

    for (const Abr::FileBlockStoreParams &params :
         {Abr::FileBlockStoreParams{repository(), "../outside", ""},
          Abr::FileBlockStoreParams{repository(), "job/../../outside", ""},
          Abr::FileBlockStoreParams{repository(), "", ""},
          Abr::FileBlockStoreParams{repository(), m_storePath, "../session"},
          Abr::FileBlockStoreParams{repository(), m_storePath, "job\\vm"}}) {
        FileBlockStore store(params);
        BlockState state;
        BlockWrite written;
        Bytes read;
        bool found = false;
        uint64_t counter = 0;
        Abr::StoreDescription description;
        std::string error;

        EXPECT_FALSE(store.ask(name, state, error)) << params.store << " " << params.session;
        EXPECT_FALSE(store.put(name, object.data(), object.size(), written, error));
        EXPECT_FALSE(store.get(name, kMaxObject, read, found, error));
        EXPECT_FALSE(store.readCounter(counter, error));
        EXPECT_FALSE(store.readDescription(description, error));
        EXPECT_FALSE(error.empty());
    }
    EXPECT_FALSE(fs::exists(m_repository.path().parent_path() / "outside"));
    EXPECT_FALSE(fs::exists(m_repository.path().parent_path() / "session"));
}

TEST_F(FileBlockStoreTest, ABlockGoesThroughTheStoreAndComesBackAsItsContent)
{
    // The whole way of a block: named, packed, stored, read and checked against its name
    FileBlockStore store = owner();
    const Abr::BlockCodec codec(kBlockSize);
    const Bytes content = bt::text(kBlockSize, 15);

    BlockName name;
    ASSERT_TRUE(codec.name(content.data(), kBlockSize, name));
    Bytes object;
    std::string error;
    ASSERT_TRUE(codec.encode(name, content.data(), kBlockSize, 3, object, error)) << error;
    EXPECT_EQ(put(store, name, object), BlockWrite::WRITTEN);

    const Bytes stored = get(store, name);
    Bytes restored(kBlockSize);
    uint32_t length = 0;
    ASSERT_TRUE(codec.decode(name, stored.data(), stored.size(), restored.data(), length, error)) << error;
    EXPECT_EQ(length, kBlockSize);
    EXPECT_EQ(restored, content);
    EXPECT_LE(stored.size(), codec.maxObjectSize());
}
