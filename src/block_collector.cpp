// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What the owner of a block store does with it as a whole: the removal of blocks that no backup names, and its checks
//

#include "block_collector.h"
#include "abr_backup_format.h"
#include "backup_core.h"
#include "block_restore.h"
#include "parallel.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace
{
    using Abr::BlockEntry;
    using Abr::BlockName;
    using Abr::forEach;

    // How many blocks with a problem a report names, and how many backups for each of them
    const size_t kListedBlocks = 100;
    const size_t kListedBackups = 10;

    BlockName nameOf(const Abr::BlockRecord &record)
    {
        BlockName name;
        std::copy(std::begin(record.name), std::end(record.name), name.begin());
        return name;
    }

    // The task as it goes: what the backups name, what the store holds, and what follows from the two
    class Task
    {
    public:
        Task(const std::shared_ptr<Abr::IBackupManager> &manager, Abr::IRepositoryIo &io, Abr::OpenStores &stores,
             const Abr::StoreTaskParams &params, const std::string &key, Abr::StoreReport &report)
            : m_manager(manager)
            , m_io(io)
            , m_stores(stores)
            , m_params(params)
            , m_key(key)
            , m_report(report)
            , m_now(params.now ? params.now : static_cast<int64_t>(time(nullptr)))
        {}

        bool run(std::string &error);

    private:
        bool stopped() const { return m_params.stopRequested && m_params.stopRequested(); }

        bool isNamed(const BlockName &name, size_t &at) const
        {
            const auto found = std::lower_bound(m_named.begin(), m_named.end(), name);
            at = static_cast<size_t>(found - m_named.begin());
            return found != m_named.end() && *found == name;
        }

        // Reads one index. ours tells a backup of format version 2 that names the store.
        bool readIndex(const std::string &name, bool &ours, std::vector<Abr::BlockRecord> &records,
                       std::string &problem);

        bool readIndexes(std::string &error);
        bool passOverStore(std::string &error);
        bool passOverHidden(std::string &error);
        bool readBlocks(std::string &error);
        bool removeBlocks(std::string &error);
        bool nameBackups(std::string &error);
        void addProblem(std::vector<Abr::StoreBlockProblem> &list, uint64_t &count, const BlockName &name,
                        const std::string &reason);

        std::shared_ptr<Abr::IBackupManager> m_manager;
        Abr::IRepositoryIo &m_io;
        Abr::OpenStores &m_stores;
        const Abr::StoreTaskParams &m_params;
        const std::string &m_key;
        Abr::StoreReport &m_report;
        int64_t m_now;

        std::string m_scope;
        std::shared_ptr<const Abr::OpenStore> m_store;
        std::vector<std::string> m_backups; // the backups that name the store, from the folder of the store on

        std::vector<BlockName> m_named;  // sorted
        std::vector<bool> m_found;       // for each of them, whether the store holds it or it was put back
        std::set<BlockName> m_noted;     // noted as damaged

        std::vector<BlockEntry> m_stored;   // every stored block, for a task that reads them
        std::vector<BlockEntry> m_toHide;
        std::vector<BlockEntry> m_toPutBack;
        std::vector<BlockEntry> m_toPurge;
        std::vector<BlockName> m_staleNotes; // noted as damaged, and stored again since

        std::mutex m_lock;
    };

    bool Task::readIndex(const std::string &name, bool &ours, std::vector<Abr::BlockRecord> &records,
                         std::string &problem)
    {
        ours = false;
        const std::string place = join_backup_path(m_scope, name);

        // The first bytes tell the version in both formats
        uint8_t start[16] = {};
        size_t got = 0;
        bool found = false;
        if (!m_io.readPiece(place + Abr::INDEX_FILE_EXT, 0, sizeof(start), start, got, found, problem)) {
            return false;
        }
        // A backup that was removed since the listing names nothing any more
        if (!found) {
            return true;
        }
        uint16_t version = 0;
        memcpy(&version, start + 8, sizeof(version));
        if (got != sizeof(start) || memcmp(start, Abr::INDEX_FILE_SIGNATURE, 8) != 0) {
            problem = "it is no index of a backup";
            return false;
        }
        // A backup of version 1 has its own data file and names no store
        if (version == 1) {
            return true;
        }
        if (version != Abr::INDEX_FILE_VERSION_2) {
            problem = "it has format version " + std::to_string(version) + ", which this program does not read";
            return false;
        }

        Abr::BlockRestore backup(m_manager, m_io, m_stores);
        if (!backup.readInfo("", place, problem)) {
            return false;
        }
        if (backup.getInfo().store != m_params.store) {
            return true;
        }
        if (memcmp(backup.index().storeId, m_store->info.idBytes, sizeof(m_store->info.idBytes)) != 0) {
            problem = "it names the folder of the store with the ID of another store";
            return false;
        }
        if (!backup.open("", place, m_key, problem)) {
            return false;
        }
        ours = true;
        records = backup.records();
        return true;
    }

    bool Task::readIndexes(std::string &error)
    {
        std::vector<Abr::StoredName> names;
        if (!m_manager->listNames(m_scope, true, names)) {
            error = "the backups below '" + m_scope + "' cannot be listed";
            return false;
        }
        const auto isNoBackup = [](const Abr::StoredName &name) { return !name.backup; };
        names.erase(std::remove_if(names.begin(), names.end(), isNoBackup), names.end());

        size_t sorted = 0;
        std::string unused;
        forEach(names.size(), m_params.threads, m_params.stopRequested, [&](size_t i, std::string &) {
            bool ours = false;
            std::vector<Abr::BlockRecord> records;
            std::string problem;
            const bool read = readIndex(names[i].name, ours, records, problem);

            std::lock_guard<std::mutex> oneAtATime(m_lock);
            if (!read) {
                m_report.unreadBackups.push_back(join_backup_path(m_scope, names[i].name) + ": " + problem);
                return true;
            }
            if (!ours) {
                return true;
            }
            m_backups.push_back(names[i].name);
            for (const Abr::BlockRecord &record : records) {
                if (!record.zeros()) {
                    m_named.push_back(nameOf(record));
                }
            }
            // Backups of one store name the same blocks over and over, so each name is kept once as they come
            if (m_named.size() > 2 * sorted + (1u << 20)) {
                std::sort(m_named.begin(), m_named.end());
                m_named.erase(std::unique(m_named.begin(), m_named.end()), m_named.end());
                sorted = m_named.size();
            }
            return true;
        }, unused);

        std::sort(m_named.begin(), m_named.end());
        m_named.erase(std::unique(m_named.begin(), m_named.end()), m_named.end());
        m_named.shrink_to_fit();
        m_found.assign(m_named.size(), false);
        std::sort(m_backups.begin(), m_backups.end());
        std::sort(m_report.unreadBackups.begin(), m_report.unreadBackups.end());
        m_report.backups = m_backups.size();
        m_report.namedBlocks = m_named.size();
        return true;
    }

    void Task::addProblem(std::vector<Abr::StoreBlockProblem> &list, uint64_t &count, const BlockName &name,
                          const std::string &reason)
    {
        ++count;
        if (list.size() < kListedBlocks) {
            Abr::StoreBlockProblem problem;
            problem.block = Abr::blockNameText(name);
            problem.reason = reason;
            list.push_back(problem);
        }
    }

    bool Task::passOverStore(std::string &error)
    {
        const bool keepAll = m_params.task == Abr::StoreTask::VERIFY;
        const size_t largest = m_store->codec->maxObjectSize();

        return m_store->blocks->listBlocks([&](const BlockEntry &entry) {
            ++m_report.storedBlocks;
            m_report.storedBytes += entry.size;
            if (keepAll) {
                m_stored.push_back(entry);
            }
            if (m_noted.count(entry.name)) {
                m_staleNotes.push_back(entry.name);
            }
            size_t at = 0;
            if (isNamed(entry.name, at)) {
                m_found[at] = true;
                // What can be told of a block without a read: no block is shorter than its header or longer than
                // the largest the store takes. A task that reads the blocks finds the same, and more.
                if (!keepAll && (entry.size < Abr::BLOCK_HEADER_SIZE || entry.size > largest)) {
                    addProblem(m_report.damaged, m_report.damagedBlocks, entry.name,
                               "it is stored with " + std::to_string(entry.size) + " bytes, which no block has");
                }
            } else {
                ++m_report.unnamedBlocks;
                m_report.unnamedBytes += entry.size;
                if (entry.time <= m_now - m_params.waitingSeconds) {
                    m_toHide.push_back(entry);
                }
            }
            return !stopped();
        }, error);
    }

    bool Task::passOverHidden(std::string &error)
    {
        return m_store->blocks->listHidden([&](const BlockEntry &entry) {
            ++m_report.hiddenBefore;
            size_t at = 0;
            if (!isNamed(entry.name, at)) {
                if (entry.time <= m_now - m_params.waitingSeconds) {
                    m_toPurge.push_back(entry);
                }
            } else if (m_found[at]) {
                // A writer stored the block again, and the hidden one is of no use to anyone
                m_toPurge.push_back(entry);
            } else if (!m_noted.count(entry.name)) {
                // A backup names the block after all. A damaged one stays where it is: put back, it would keep the
                // next backup from storing the block again.
                m_toPutBack.push_back(entry);
            }
            return !stopped();
        }, error);
    }

    bool Task::removeBlocks(std::string &error)
    {
        Abr::IBlockStore &blocks = *m_store->blocks;
        if (m_params.task != Abr::StoreTask::COLLECT) {
            return true;
        }

        // Blocks that are in use go back whatever else is wrong, since that loses nothing
        const bool changes = !m_params.reportOnly;
        if (!forEach(m_toPutBack.size(), m_params.threads, m_params.stopRequested, [&](size_t i, std::string &problem) {
                bool back = true;
                if (changes && !blocks.putBack(m_toPutBack[i].name, back, problem)) {
                    return false;
                }
                std::lock_guard<std::mutex> oneAtATime(m_lock);
                size_t at = 0;
                if (back && isNamed(m_toPutBack[i].name, at)) {
                    m_found[at] = true;
                    ++m_report.putBackBlocks;
                }
                return true;
            }, error)) {
            return false;
        }

        // An index that cannot be read may name any of these blocks
        if (!m_report.unreadBackups.empty()) {
            m_report.removalsSkipped = true;
            return true;
        }

        if (!forEach(m_toPurge.size(), m_params.threads, m_params.stopRequested, [&](size_t i, std::string &problem) {
                bool gone = true;
                bool held = false;
                if (changes && !blocks.purge(m_toPurge[i].name, gone, held, problem)) {
                    return false;
                }
                std::lock_guard<std::mutex> oneAtATime(m_lock);
                if (gone) {
                    ++m_report.purgedBlocks;
                    m_report.purgedBytes += m_toPurge[i].size;
                } else if (held) {
                    ++m_report.heldBlocks;
                }
                // The note of a damaged block goes with the block
                return !changes || !gone || !m_noted.count(m_toPurge[i].name)
                    || blocks.noteDamaged(m_toPurge[i].name, false, problem);
            }, error)) {
            return false;
        }

        // Writers go by the counter: it is raised before the first block is hidden, for those that end meanwhile, and
        // after the last, for those that end later
        if (!m_toHide.empty() && changes && !blocks.raiseCounter(m_report.counter, error)) {
            return false;
        }
        if (!forEach(m_toHide.size(), m_params.threads, m_params.stopRequested, [&](size_t i, std::string &problem) {
                if (changes && !blocks.hide(m_toHide[i].name, problem)) {
                    return false;
                }
                std::lock_guard<std::mutex> oneAtATime(m_lock);
                ++m_report.hiddenBlocks;
                m_report.hiddenBytes += m_toHide[i].size;
                return true;
            }, error)) {
            return false;
        }
        if (!m_toHide.empty() && changes && !blocks.raiseCounter(m_report.counter, error)) {
            return false;
        }
        if (!changes) {
            return true;
        }

        // A block that was stored again is as good as new, and what was kept of the damaged one is of no use
        for (const BlockName &name : m_staleNotes) {
            bool gone = false;
            bool held = false;
            if (!blocks.purge(name, gone, held, error) || !blocks.noteDamaged(name, false, error)) {
                return false;
            }
        }
        return blocks.removeLeftovers(m_now - m_params.waitingSeconds, m_report.leftovers, error);
    }

    bool Task::readBlocks(std::string &error)
    {
        if (!m_store->hasKeys()) {
            error = m_store->keyCheck == Abr::KeyCheck::DOES_NOT_MATCH
                        ? "the key is not the one of the block store"
                        : "the block store is encrypted, and its blocks are compared with their names only with "
                          "the key";
            return false;
        }
        Abr::IBlockStore &blocks = *m_store->blocks;
        const Abr::BlockCodec &codec = *m_store->codec;
        std::atomic<uint64_t> done{0};
        bool raised = false;

        const auto readOne = [&](size_t i, std::string &problem) {
            const BlockName &name = m_stored[i].name;
            std::vector<uint8_t> object;
            std::vector<uint8_t> content(codec.blockSize());
            bool found = false;
            uint32_t length = 0;
            std::string reason;
            if (!blocks.get(name, codec.maxObjectSize(), object, found, reason)) {
                // An object of a size that no block has is damage, and a storage that does not answer is not
                if (reason.find("longer than") == std::string::npos) {
                    problem = reason;
                    return false;
                }
            } else if (!found) {
                // Removed by someone else since the pass, which is not for this task to judge
                reason.clear();
            } else if (codec.decode(name, object.data(), object.size(), content.data(), length, reason)) {
                reason.clear();
            }

            if (!reason.empty()) {
                // Where the storage keeps versions, the block may lie below what was put on top of it. It is made the
                // newest version again then, and nothing is lost.
                const auto isTheBlock = [&](const std::vector<uint8_t> &candidate) {
                    std::string why;
                    uint32_t size = 0;
                    return codec.decode(name, candidate.data(), candidate.size(), content.data(), size, why);
                };
                bool restored = false;
                bool held = false;
                if (m_params.reportOnly) {
                    if (!blocks.getOlder(name, codec.maxObjectSize(), isTheBlock, restored, problem)) {
                        return false;
                    }
                } else if (!blocks.restoreOlder(name, codec.maxObjectSize(), isTheBlock, restored, held, problem)) {
                    return false;
                }

                std::lock_guard<std::mutex> oneAtATime(m_lock);
                if (restored) {
                    addProblem(m_report.damaged, m_report.damagedBlocks, name,
                               reason + "; an older version of it is the block"
                                   + (m_params.reportOnly ? "" : ", and is the newest one again"));
                    ++m_report.restoredBlocks;
                } else {
                    // A writer that relies on the block has to learn that it is gone, as when unused blocks are hidden
                    if (!m_params.reportOnly) {
                        if (!raised && !blocks.raiseCounter(m_report.counter, problem)) {
                            return false;
                        }
                        raised = true;
                        if (!blocks.noteDamaged(name, true, problem) || !blocks.hide(name, problem)) {
                            return false;
                        }
                    }
                    addProblem(m_report.damaged, m_report.damagedBlocks, name,
                               reason + (held ? "; what lies on top of an older version is held under a lock" : ""));
                    if (!m_params.reportOnly) {
                        ++m_report.hiddenBlocks;
                        m_report.hiddenBytes += m_stored[i].size;
                    }
                }
            }
            const uint64_t count = ++done;
            if (m_params.progress) {
                std::lock_guard<std::mutex> oneAtATime(m_lock);
                m_params.progress(count, m_stored.size());
            }
            return true;
        };
        return forEach(m_stored.size(), m_params.threads, m_params.stopRequested, readOne, error)
            && (!raised || blocks.raiseCounter(m_report.counter, error));
    }

    // Finds the backups that name the blocks a report lists, with a second read of the indexes
    bool Task::nameBackups(std::string &error)
    {
        std::map<std::string, Abr::StoreBlockProblem *> listed;
        for (auto *list : {&m_report.missing, &m_report.damaged}) {
            for (Abr::StoreBlockProblem &problem : *list) {
                listed[problem.block] = &problem;
            }
        }
        if (listed.empty()) {
            return true;
        }
        return forEach(m_backups.size(), m_params.threads, m_params.stopRequested, [&](size_t i, std::string &) {
            bool ours = false;
            std::vector<Abr::BlockRecord> records;
            std::string problem;
            if (!readIndex(m_backups[i], ours, records, problem) || !ours) {
                return true;
            }
            std::set<std::string> here;
            for (const Abr::BlockRecord &record : records) {
                if (!record.zeros()) {
                    const std::string block = Abr::blockNameText(nameOf(record));
                    if (listed.count(block)) {
                        here.insert(block);
                    }
                }
            }
            std::lock_guard<std::mutex> oneAtATime(m_lock);
            for (const std::string &block : here) {
                Abr::StoreBlockProblem &entry = *listed[block];
                ++entry.backupCount;
                if (entry.backups.size() < kListedBackups) {
                    entry.backups.push_back(join_backup_path(m_scope, m_backups[i]));
                }
            }
            return true;
        }, error);
    }

    bool Task::run(std::string &error)
    {
        if (!Abr::storeScope(m_params.store, m_scope)) {
            error = "'" + m_params.store + "' is no folder of a block store: a store lies in a folder .blocks";
            return false;
        }
        if (m_params.waitingSeconds < 0) {
            error = "the waiting time cannot be less than nothing";
            return false;
        }
        m_store = m_stores.open(m_io, m_params.store, m_key, error);
        if (!m_store) {
            return false;
        }
        Abr::IBlockStore &blocks = *m_store->blocks;
        if (!blocks.readCounter(m_report.counter, error) || !readIndexes(error)
            || !blocks.listDamaged([&](const BlockName &name) { return m_noted.insert(name).second || true; }, error)
            || !passOverStore(error) || !passOverHidden(error)) {
            return false;
        }
        if (stopped()) {
            error = "stopped";
            return false;
        }

        if (!removeBlocks(error) || (m_params.task == Abr::StoreTask::VERIFY && !readBlocks(error))) {
            return false;
        }
        if (stopped()) {
            error = "stopped";
            return false;
        }

        for (size_t i = 0; i < m_named.size(); ++i) {
            if (!m_found[i]) {
                const bool hidden = std::any_of(m_toPutBack.begin(), m_toPutBack.end(),
                                                [&](const BlockEntry &entry) { return entry.name == m_named[i]; });
                addProblem(m_report.missing, m_report.missingBlocks, m_named[i],
                           m_noted.count(m_named[i]) ? "it was found damaged and is hidden"
                           : hidden ? "it is hidden, and the next removal of unused blocks puts it back"
                                    : "the store does not hold it");
            }
        }
        for (auto *list : {&m_report.missing, &m_report.damaged}) {
            for (Abr::StoreBlockProblem &problem : *list) {
                problem.backups.clear();
                problem.backupCount = 0;
            }
        }
        if (!nameBackups(error)) {
            return false;
        }
        for (auto *list : {&m_report.missing, &m_report.damaged}) {
            for (Abr::StoreBlockProblem &problem : *list) {
                std::sort(problem.backups.begin(), problem.backups.end());
            }
        }
        return true;
    }
}

bool Abr::runStoreTask(const std::shared_ptr<IBackupManager> &manager, IRepositoryIo &io, OpenStores &stores,
                       const StoreTaskParams &params, const std::string &key, StoreReport &report, std::string &error)
{
    report = StoreReport();
    Task task(manager, io, stores, params, key, report);
    return task.run(error);
}

bool Abr::acceptSessionBlocks(IRepositoryIo &io, OpenStores &stores, const std::string &store,
                              const std::string &session, const std::string &key, uint32_t threads,
                              AcceptedBlocks &result, std::string &error)
{
    result = AcceptedBlocks();
    const auto open = stores.open(io, store, key, error);
    if (!open) {
        return false;
    }
    // A block of a host is taken for the block of its name only by someone who can compute the name
    if (!open->hasKeys()) {
        error = open->keyCheck == KeyCheck::DOES_NOT_MATCH
                    ? "the key is not the one of the block store"
                    : "the block store is encrypted, and new blocks are compared with their names only with the key";
        return false;
    }
    const BlockCodec &codec = *open->codec;
    const BlockCheck check = [&codec](const BlockName &name, const std::vector<uint8_t> &object, std::string &reason) {
        std::vector<uint8_t> content(codec.blockSize());
        uint32_t length = 0;
        return codec.decode(name, object.data(), object.size(), content.data(), length, reason);
    };
    return open->blocks->acceptFrom(session, codec.maxObjectSize(), threads, check, result, error);
}
