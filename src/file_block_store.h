// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in a file repository
//
#pragma once

#include <filesystem>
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
    };

    // Makes a store: its folder and its description, which is written once and flushed.
    // A store that is there already is left as it is, and the call fails.
    bool createFileBlockStore(const std::string &repository, const std::string &store,
                              const StoreDescription &description, std::string &error);

    //
    // One file per block, in the two folder levels of the store.
    // A block is written under a temporary name and gets its own name once it is whole, so a name never stands for
    // a part of a block, and a block that is stored is never replaced.
    // Blocks are not flushed one by one: whoever ends the backup flushes the storage before the index is committed.
    //
    class FileBlockStore : public IBlockStore
    {
    public:
        explicit FileBlockStore(const FileBlockStoreParams &params);

        bool readDescription(StoreDescription &description, std::string &error) override;

        bool readCounter(uint64_t &counter, std::string &error) override;

        // A file store holds the blocks its owner has checked, and the blocks a session wrote itself
        bool holdsCheckedBlocks() const override { return true; }

        bool ask(const BlockName &name, BlockState &state, std::string &error) override;

        bool put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                 std::string &error) override;

        bool get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                 std::string &error) override;

    private:
        // The places a block may lie at: in the store, and in the folder of the session with one folder level or two
        std::vector<std::filesystem::path> placesOf(const BlockName &name) const;

        // Makes a folder for new blocks unless this store has made or seen it
        bool haveFolder(const std::filesystem::path &folder, std::string &error);

        std::filesystem::path m_store;
        std::filesystem::path m_sessionBlocks; // empty without a session

        // Set when the store or the session was given a path that may not stand in a repository; every call fails
        // with it then
        std::string m_problem;

        std::mutex m_foldersLock;
        std::set<std::filesystem::path> m_folders;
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

    private:
        std::string m_repository;
    };
}
