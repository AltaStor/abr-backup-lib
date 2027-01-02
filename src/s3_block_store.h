// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in an S3 bucket
//
#pragma once

#include <mutex>
#include <string>
#include <vector>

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

        bool getOlder(const BlockName &name, size_t maxLength,
                      const std::function<bool(const std::vector<uint8_t> &)> &take, bool &found,
                      std::string &error) override;

        // A block is hidden by a delete marker where the bucket keeps versions, and by a copy into the folder
        // .trash of the store elsewhere. Every version of a purged block is deleted.
        bool listBlocks(const BlockVisitor &visit, std::string &error) override;

        bool listHidden(const BlockVisitor &visit, std::string &error) override;

        bool hide(const BlockName &name, std::string &error) override;

        bool putBack(const BlockName &name, bool &back, std::string &error) override;

        bool purge(const BlockName &name, bool &gone, bool &held, std::string &error) override;

        bool noteDamaged(const BlockName &name, bool damaged, std::string &error) override;

        bool listDamaged(const std::function<bool(const BlockName &)> &visit, std::string &error) override;

        bool raiseCounter(uint64_t &counter, std::string &error) override;

        bool restoreOlder(const BlockName &name, size_t maxLength,
                          const std::function<bool(const std::vector<uint8_t> &)> &check, bool &restored, bool &held,
                          std::string &error) override;

        // A hold is the Object Lock retention of the newest version of a block
        bool holdNewBlocks(const BlockHold &hold, std::string &error) override;

        bool holdBlock(const BlockName &name, const BlockHold &hold, std::string &error) override;

    private:
        enum class Sent { STORED, NAME_TAKEN, FAILED };

        // One version of a key, or a delete marker on it
        struct KeyVersion
        {
            std::string key;
            std::string id;
            bool marker = false;
            bool latest = false;
            int64_t time = 0;
            uint64_t size = 0;
        };

        bool ready(std::string &error) const;

        // What the storage tells about a key without a read of the object
        bool askKey(const std::string &key, BlockState &state, std::string &error);

        // The key of a hidden block or of the note of a damaged one, in a folder of the store
        std::string sideKey(const char *folder, const BlockName &name) const;

        // Whether the bucket keeps the versions of its objects, which is asked once
        bool keepsVersions(bool &versions, std::string &error);

        // Visits the blocks whose keys lie below a folder and after a key
        bool listKeys(const std::string &folder, const std::string &after, const BlockVisitor &visit,
                      std::string &error);

        // Visits the versions and the delete markers of the keys with a prefix, after a key
        // pageDone is called after the entries of each answer of the storage, in which the versions of all its keys
        // come before their markers. The pass ends early when it returns false.
        bool listVersions(const std::string &prefix, const std::string &after,
                          const std::function<bool(const KeyVersion &)> &visit, std::string &error,
                          const std::function<bool()> &pageDone = nullptr);

        bool versionsOf(const std::string &key, std::vector<KeyVersion> &versions, std::string &error);

        // Deletes a key, or one version of it. refused tells a version that the storage holds under a lock.
        bool deleteKey(const std::string &key, const std::string &versionId, bool &refused, std::string &error);

        // Copies an object inside the bucket. found is false when there is none to copy.
        bool copyKey(const std::string &from, const std::string &to, bool &found, std::string &error);

        // Deletes a key with every version it has
        bool removeWithVersions(const std::string &key, bool versions, std::string &error);

        // Sends one object. With onlyIfAbsent the storage takes it only for a key that is not stored.
        Sent send(const std::string &key, const void *object, size_t length, bool onlyIfAbsent, bool withEncoding,
                  std::string &error);

        // Reads a whole object of up to maxLength bytes: its newest version, or the one that is named
        bool read(const std::string &key, size_t maxLength, std::vector<uint8_t> &content, bool &found,
                  std::string &error, const std::string &versionId = "");

        std::string keyOf(const BlockName &name) const;

        S3BlockStoreParams m_params;

        // Set when the store was given a path that may not stand in a bucket; every call fails with it then
        std::string m_problem;

        std::mutex m_versionsLock;
        int m_versions = -1; // whether the bucket keeps versions: not asked yet, no, yes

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

        bool writeNewHeld(const std::string &name, const void *data, size_t length, const BlockHold &hold,
                          bool &exists, std::string &error) override;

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
