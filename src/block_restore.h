// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A stored backup of format version 2, read through the interface the backups of version 1 are read through
//
#pragma once

#include <memory>
#include <string>
#include <vector>

#include "abr_backup.h"
#include "block_codec.h"
#include "index2.h"
#include "open_store.h"
#include "repository_io.h"

namespace Abr
{
    //
    // One index of version 2 with the store that holds its blocks. Every record is a data range of one block.
    // A record of zeros is a range that reads as zeros, since it covers what an earlier backup of the chain stored.
    //
    class BlockRestore : public IRestore
    {
    public:
        // The manager is kept for as long as the backup is open, since the repository and the stores are its own
        BlockRestore(std::shared_ptr<IBackupManager> manager, IRepositoryIo &io, OpenStores &stores)
            : m_manager(std::move(manager))
            , m_io(io)
            , m_stores(stores)
        {}

        virtual ~BlockRestore() = default;

        bool open(const std::string &path, const std::string &name, const std::string &key);

        // Reads and checks the header alone, which is all getInfo() needs
        bool readInfo(const std::string &path, const std::string &name);

        // The same two, for a caller that tells of a failure in its own way
        bool open(const std::string &path, const std::string &name, const std::string &key, std::string &error);
        bool readInfo(const std::string &path, const std::string &name, std::string &error);

        void setImmutability(ImmutabilityMode mode, int days, int64_t until)
        {
            m_info.m_immutabilityMode = mode;
            m_info.m_immutabilityDays = days;
            m_info.m_immutabilityUntil = until;
        }

        const BackupInfo &getInfo() override { return m_info; }

        bool getDataRanges(std::vector<Range> &ranges) override;

        bool loadDataRange(uint32_t rangeIndex, void *pDataBuf, uint32_t length, uint32_t offset) override;

        bool checkDataRange(uint32_t rangeIndex, std::vector<char> &tempBuf) override;

        DataFileCheck checkDataFile(std::string &reason) override;

        KeyCheck keyCheck() override { return m_store ? m_store->keyCheck : KeyCheck::NOT_CHECKED; }

        bool checksNeedKey() override { return m_store && !m_store->hasKeys(); }

        bool buildsOn(IRestore &parent, std::string &reason) override;

        bool close() override;

        bool remove() override;

        const Index2Info &index() const { return m_index; }

        const std::vector<BlockRecord> &records() const { return m_records; }

    private:
        // Reads the start of the index file, which holds its header and often all of it
        bool readStart(std::vector<uint8_t> &start, std::string &error);

        // Takes what getInfo() reports from the header
        bool takeInfo(std::string &error);

        bool openStore(const std::string &key, std::string &error);

        bool readRecords(const std::vector<uint8_t> &start, std::string &error);

        // Reads the block of a record and checks it. content takes a whole block.
        bool loadBlock(uint32_t rangeIndex, void *content, std::string &error);

        // Says on std::cerr what is wrong with a block
        void report(uint32_t rangeIndex, const std::string &error) const;

        std::shared_ptr<IBackupManager> m_manager;
        IRepositoryIo &m_io;
        OpenStores &m_stores;

        std::string m_path;
        std::string m_name;

        BackupInfo m_info = {};
        Index2Info m_index;
        std::vector<BlockRecord> m_records;

        std::shared_ptr<const OpenStore> m_store;
    };
}
