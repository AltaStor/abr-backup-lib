// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A backup of format version 2 while it is written
//
#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <semaphore>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "abr_backup.h"
#include "index2.h"
#include "open_store.h"

namespace Abr
{
    //
    // Cuts what it is given into the blocks of the store, and stores those that are not there.
    //
    // The caller's thread only puts blocks together. Other threads name them, look whether they are stored, pack them
    // and store them, each thread one block from start to end, so many requests are on their way at a time. No more
    // than a few threads compute at once, and the number of buffers bounds the memory: a caller that reads faster than
    // blocks are stored waits for one.
    //
    // The data has to come in the order of the disk. In a full backup what does not come holds zeros. In an
    // incremental whole blocks have to come, since a part of a block cannot be given a name.
    //
    // A backup that fails or is given up leaves the blocks it stored. No index names them, and the next run finds them.
    //
    class BlockBackup : public IBackup
    {
    public:
        struct Limits
        {
            uint32_t storageThreads = 16;
            uint32_t cpuThreads = 4;
            uint64_t bufferBytes = 64ull << 20;
        };

        BlockBackup(std::shared_ptr<IBackupManager> manager, IRepositoryIo &io, OpenStores &stores)
            : m_manager(std::move(manager))
            , m_io(io)
            , m_stores(stores)
        {}

        virtual ~BlockBackup();

        bool create(const std::string &path, const std::string &name, const BackupInfo &info, const std::string &key);

        // For a test that wants few threads or little memory. Takes effect with create().
        void setLimits(const Limits &limits) { m_limits = limits; }

        const BackupInfo &getInfo() override { return m_info; }

        bool saveDataRange(void *pDataBuf, uint32_t dataLength, uint64_t origOffset) override;

        bool finalizeBackup(bool abort = false) override;

        // Waits until the threads have nothing left to do, for a test that changes the store under a running backup
        void waitForBlocks();

        // How many blocks this backup put into the store
        uint64_t newBlocks() const { return m_newBlocks; }

    private:
        struct Job
        {
            uint64_t block = 0;
            uint32_t length = 0;
            std::vector<uint8_t> content;
        };

        // A record of the index, and whether this run wrote the block or relies on one that was stored
        struct Made
        {
            BlockRecord record;
            bool reused = false;
        };

        bool prepare(const std::string &key, std::string &error);
        bool readParents(const std::string &key, std::string &error);
        const BlockRecord *knownAt(uint64_t block) const;

        // Hands the block that is being put together to the threads
        bool finishBlock(std::string &error);
        bool takeBuffer(std::vector<uint8_t> &buffer);
        void work();
        bool storeBlock(const Job &job, std::vector<uint8_t> &object, std::string &error);
        bool ensureStored(const BlockName &name, const Job &job, std::vector<uint8_t> &object, bool &reused,
                          std::string &error);
        bool encode(const BlockName &name, const Job &job, int level, std::vector<uint8_t> &object, std::string &error);
        void addRecord(uint64_t block, const BlockName *name, bool reused);

        // Has a block that the backup relies on and did not write held as the backup is
        bool holdReused(const BlockName &name, std::string &error);

        bool stopThreads();
        void fail(const std::string &error);
        bool checkReused(std::string &error);
        bool commit(std::string &error);

        std::shared_ptr<IBackupManager> m_manager;
        IRepositoryIo &m_io;
        OpenStores &m_stores;
        Limits m_limits;

        std::string m_path;
        std::string m_name;
        BackupInfo m_info = {};
        Index2Info m_index;
        std::shared_ptr<const OpenStore> m_store;
        std::shared_ptr<IBlockStore> m_blocks; // the store as this writer has it
        uint64_t m_counter = 0;
        BlockHold m_hold;               // what the backup and every block it names are held under
        std::set<BlockName> m_held;     // the blocks this run has held, or stored with the hold
        std::vector<BlockRecord> m_known; // what the chain before this backup holds, sorted by block

        // The block that is being put together, by the caller's thread alone
        Job m_current;
        bool m_assembling = false;
        uint32_t m_covered = 0;
        uint64_t m_nextOffset = 0;

        std::mutex m_lock;
        std::condition_variable m_jobReady;
        std::condition_variable m_bufferFree;
        std::deque<Job> m_jobs;
        std::vector<std::vector<uint8_t>> m_buffers;
        bool m_ending = false;
        std::atomic<bool> m_failed{false};
        std::string m_error; // the first one
        std::vector<Made> m_made;
        std::set<BlockName> m_onTheirWay;
        std::atomic<uint64_t> m_newBlocks{0};
        std::atomic<uint64_t> m_newStoredSize{0};

        std::unique_ptr<std::counting_semaphore<>> m_cpu;
        std::vector<std::thread> m_threads;
        bool m_open = false;
    };
}
