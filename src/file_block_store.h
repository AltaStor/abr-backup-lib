// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in a file repository
//
#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "block_store.h"
#include "repository_io.h"

namespace Abr
{
    // Where the blocks of a file store lie, and where a writer puts new ones
    struct FileBlockStoreParams
    {
        // The folder of the repository
        std::string repository;

        // The folder of the store in the repository, with '/' between its parts
        std::string store;

        // The folder of a writer that shares the repository with others, in the repository: its new blocks go below
        // the folder .blocks there, and whoever owns the store checks them and moves them in.
        // Empty for a writer that owns the store and writes into it, and for a reader that looks into the store alone.
        std::string session;

        // Flushes each block on its own also where one flush would serve many
        bool flushEach = false;
    };

    // Makes a store: its folder and its description, which is written once and flushed.
    // A store that is there already is left as it is, and the call fails.
    bool createFileBlockStore(const std::string &repository, const std::string &store,
                              const StoreDescription &description, std::string &error);

    //
    // One file per block, in the two folder levels of the store.
    // A block is written under a temporary name and gets its own name once it is whole, so a name never stands for
    // a part of a block, and a block that is stored is never replaced.
    //
    // A later backup relies on a name in the store without a look at the block. After a crash, though, a file that
    // was not flushed can be empty under the name it was given. So a writer of the store gives its blocks their names
    // only once they are on stable storage. On a local file system one flush serves a batch of blocks, since a flush
    // for each would take too long. A share has no such flush: the SMB client of Linux takes one for the whole file
    // system and tells the server nothing of it. There, and wherever it is not known to work, each block is flushed.
    // The blocks of a session get their names at once, as the owner of the store looks at each of them.
    //
    class FileBlockStore : public IBlockStore
    {
    public:
        explicit FileBlockStore(const FileBlockStoreParams &params);

        // Removes what was put and not flushed
        ~FileBlockStore() override;

        bool flush(std::string &error) override;

        // Whether blocks wait for a common flush before they get their names. Known once a block was put.
        bool waitsForFlush() const { return !m_flushEach; }

        bool readDescription(StoreDescription &description, std::string &error) override;

        bool readCounter(uint64_t &counter, std::string &error) override;

        // A file store holds the blocks its owner has checked, and the blocks a session wrote itself
        bool holdsCheckedBlocks() const override { return true; }

        bool ask(const BlockName &name, BlockState &state, std::string &error) override;

        bool put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                 std::string &error) override;

        bool get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                 std::string &error) override;

        bool listBlocks(const BlockVisitor &visit, std::string &error) override;

        bool listHidden(const BlockVisitor &visit, std::string &error) override;

        bool hide(const BlockName &name, std::string &error) override;

        bool putBack(const BlockName &name, bool &back, std::string &error) override;

        bool purge(const BlockName &name, bool &gone, bool &held, std::string &error) override;

        bool noteDamaged(const BlockName &name, bool damaged, std::string &error) override;

        bool listDamaged(const std::function<bool(const BlockName &)> &visit, std::string &error) override;

        bool raiseCounter(uint64_t &counter, std::string &error) override;

        bool acceptFrom(const std::string &session, size_t maxLength, uint32_t threads, const BlockCheck &check,
                        AcceptedBlocks &result, std::string &error) override;

        bool removeLeftovers(int64_t before, uint64_t &removed, std::string &error) override;

    private:
        // The places a block may lie at: in the store, and in the folder of the session with one folder level or two
        std::vector<std::filesystem::path> placesOf(const BlockName &name) const;

        // Where a hidden block lies, and the note of a damaged one: in a folder of the store, in the levels of its name
        std::filesystem::path sidePlace(const char *folder, const BlockName &name) const;

        // Whether this is the store as its owner has it, and not as a session does
        bool ownsStore(std::string &error) const;

        // Makes a folder for new blocks unless this store has made or seen it
        bool haveFolder(const std::filesystem::path &folder, std::string &error);

        std::string m_repository;
        std::filesystem::path m_store;
        std::filesystem::path m_sessionBlocks; // empty without a session

        // Set when the store or the session was given a path that may not stand in a repository; every call fails
        // with it then
        std::string m_problem;

        std::mutex m_foldersLock;
        std::set<std::filesystem::path> m_folders;

        // A block that is written and has not got its name yet
        struct Pending
        {
            std::filesystem::path written;
            uint64_t size = 0;
        };

        // Flushes the blocks that wait for their names and gives them out
        bool settle(std::string &error);

        // Opens the folder the storage is flushed through, and finds out whether one flush serves many blocks there
        bool prepareFlush(std::string &error);

        // Has the file system write everything it was given to the disks, unless blocks were flushed one by one
        bool syncStorage(std::string &error);

        // Blocks wait for a flush until they take this much
        static constexpr uint64_t BATCH_BYTES = 256ull << 20;
        static constexpr size_t BATCH_BLOCKS = 8192;

        std::mutex m_pendingLock;
        std::map<BlockName, Pending> m_pending;
        uint64_t m_pendingBytes = 0;
        std::mutex m_settleLock; // one batch at a time
        bool m_neverBatch = false;
        int m_syncFd = -1;       // opened before the first block, so that no write error is missed
        bool m_flushEach = true; // each block is flushed when it is written
    };

    //
    // The files of a repository in a folder.
    // A file is written under the name it has with ".tmp" after it, flushed, and given its own name only then, as
    // the index of a backup of version 1 is. So a second writer of the same file finds the first one at work.
    //
    class FileRepositoryIo : public IRepositoryIo
    {
    public:
        explicit FileRepositoryIo(const std::string &repository)
            : m_repository(repository)
        {}

        bool readPiece(const std::string &name, uint64_t offset, size_t length, void *buffer, size_t &got, bool &found,
                       std::string &error) override;

        bool writeNew(const std::string &name, const void *data, size_t length, bool &exists,
                      std::string &error) override;

        bool remove(const std::string &name, std::string &error) override;

        std::shared_ptr<IBlockStore> openBlockStore(const std::string &store, const std::string &session) override;

        bool createBlockStore(const std::string &store, const StoreDescription &description,
                              std::string &error) override;

    private:
        std::string m_repository;
    };
}
