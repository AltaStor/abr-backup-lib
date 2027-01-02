// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in an S3 bucket
//
#pragma once

#include <string>

#include "block_store.h"
#include "repository_io.h"
#include "s3_backup.h"

namespace Abr
{
    // Where the blocks of an S3 store lie, and what reaches them
    struct S3BlockStoreParams
    {
        // The client and the retry rules of the manager of the bucket, which outlives the store
        Aws::S3::S3Client *client = nullptr;
        RequestRetry *retry = nullptr;

        std::string bucket;

        // The folder of the store in the bucket, with '/' between its parts
        std::string store;

        // The hold new blocks are written with, by a writer whose key may set one. None otherwise: whoever owns
        // the store holds the blocks of a backup after it.
        ObjectLockRetention retention;
    };

    // Makes a store: writes its description, unless the store has one.
    bool createS3BlockStore(const S3BlockStoreParams &params, const StoreDescription &description,
                            std::string &error);

    //
    // One object per block, with the two folder levels of the store in its key.
    // A block is one request that the storage takes only for a name that is not stored, with the SHA-256 of the
    // object, which the storage checks and keeps, and the level and encoding of the block as its metadata.
    // So a writer can tell from one answer whether a stored object is the block it would write itself.
    //
    class S3BlockStore : public IBlockStore
    {
    public:
        explicit S3BlockStore(const S3BlockStoreParams &params);

        bool readDescription(StoreDescription &description, std::string &error) override;

        bool readCounter(uint64_t &counter, std::string &error) override;

        // Whoever may write to the bucket may have written a block, so none is taken for its name alone
        bool holdsCheckedBlocks() const override { return false; }

        bool ask(const BlockName &name, BlockState &state, std::string &error) override;

        bool put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                 std::string &error) override;

        bool putOver(const BlockName &name, const void *object, size_t length, std::string &error) override;

        bool get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                 std::string &error) override;

    private:
        enum class Sent { STORED, NAME_TAKEN, FAILED };

        // Sends one object. With onlyIfAbsent the storage takes it only for a key that is not stored.
        Sent send(const std::string &key, const void *object, size_t length, bool onlyIfAbsent, bool withEncoding,
                  std::string &error);

        // Reads a whole object of up to maxLength bytes
        bool read(const std::string &key, size_t maxLength, std::vector<uint8_t> &content, bool &found,
                  std::string &error);

        std::string keyOf(const BlockName &name) const;

        S3BlockStoreParams m_params;

        // Set when the store was given a path that may not stand in a bucket; every call fails with it then
        std::string m_problem;

        friend bool createS3BlockStore(const S3BlockStoreParams &, const StoreDescription &, std::string &);
        friend class S3RepositoryIo;
    };

    //
    // The files of a repository in an S3 bucket. A file is one object, written with one request that the storage
    // takes only where there is none, with its SHA-256.
    //
    class S3RepositoryIo : public IRepositoryIo
    {
    public:
        // The manager of the bucket outlives the object
        explicit S3RepositoryIo(S3BackupManager &manager)
            : m_manager(manager)
        {}

        bool readPiece(const std::string &name, uint64_t offset, size_t length, void *buffer, size_t &got, bool &found,
                       std::string &error) override;

        bool writeNew(const std::string &name, const void *data, size_t length, bool &exists,
                      std::string &error) override;

        bool remove(const std::string &name, std::string &error) override;

        // Every writer of a bucket writes into the store, so the session has no folder of its own for blocks
        std::shared_ptr<IBlockStore> openBlockStore(const std::string &store, const std::string &session) override;

        bool createBlockStore(const std::string &store, const StoreDescription &description,
                              std::string &error) override;

    private:
        S3BlockStoreParams paramsFor(const std::string &store);

        S3BackupManager &m_manager;
    };
}
