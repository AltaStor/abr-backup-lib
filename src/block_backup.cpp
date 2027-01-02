// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A backup of format version 2 while it is written
//

#include "block_backup.h"
#include "backup_core.h"
#include "block_crypto.h"
#include "block_restore.h"

#include <algorithm>
#include <cstring>
#include <iostream>

namespace
{
    // What an index says wrote it
    const char *const kWriterName = "abr-backup-lib";

    // A chain is as long as its jobs let it grow. One longer than this leads round in a circle.
    const size_t kLongestChain = 10000;

    void splitName(const std::string &place, std::string &path, std::string &name)
    {
        const size_t slash = place.rfind('/');
        path = slash == std::string::npos ? "" : place.substr(0, slash);
        name = slash == std::string::npos ? place : place.substr(slash + 1);
    }

    // Holds one of the few places for threads that compute
    class CpuPlace
    {
    public:
        explicit CpuPlace(std::counting_semaphore<> &places)
            : m_places(places)
        {
            m_places.acquire();
        }

        ~CpuPlace() { m_places.release(); }

        CpuPlace(const CpuPlace &) = delete;
        CpuPlace &operator=(const CpuPlace &) = delete;

    private:
        std::counting_semaphore<> &m_places;
    };
}

Abr::BlockBackup::~BlockBackup()
{
    if (m_open) {
        finalizeBackup(true);
    }
}

bool Abr::BlockBackup::create(const std::string &path, const std::string &name, const BackupInfo &info,
                              const std::string &key)
{
    m_path = path;
    m_name = name;
    m_info = info;

    std::string error;
    if (!prepare(key, error)) {
        std::cerr << "Error: the backup '" << join_backup_path(path, name) << "' cannot be written: " << error
                  << std::endl;
        return false;
    }

    // As many buffers as the memory allows, and at least one for each step a block may be in
    const uint64_t buffers = std::clamp<uint64_t>(m_limits.bufferBytes / m_index.blockSize, 2, 1024);
    const uint64_t threads = std::clamp<uint64_t>(m_limits.storageThreads, 1, buffers);
    m_buffers.resize(static_cast<size_t>(buffers));
    m_cpu = std::make_unique<std::counting_semaphore<>>(std::max<uint32_t>(m_limits.cpuThreads, 1));
    m_open = true;
    for (uint64_t i = 0; i < threads; ++i) {
        m_threads.emplace_back([this] { work(); });
    }
    return true;
}

bool Abr::BlockBackup::prepare(const std::string &key, std::string &error)
{
    if (!isRepositoryPath(m_info.store)) {
        error = "it names no block store";
        return false;
    }
    if (m_info.compression > BLOCK_LEVEL_MAX) {
        error = "unsupported compression level " + std::to_string(m_info.compression);
        return false;
    }
    if ((m_info.sectorSize != 512 && m_info.sectorSize != 4096) || m_info.phySectorSize == 0
        || m_info.phySectorSize % m_info.sectorSize != 0) {
        error = "unsupported sector sizes " + std::to_string(m_info.sectorSize) + " and "
            + std::to_string(m_info.phySectorSize);
        return false;
    }
    if (m_info.incremental && m_info.parent.empty()) {
        error = "an incremental backup needs the backup it builds on";
        return false;
    }

    // The index is written last, and only where there is none. Better to know before the disk is read.
    char byte;
    size_t got = 0;
    bool exists = false;
    if (!m_io.readPiece(join_backup_path(m_path, m_name) + INDEX_FILE_EXT, 0, 1, &byte, got, exists, error)) {
        return false;
    }
    if (exists) {
        error = "a backup of this name exists";
        return false;
    }

    m_store = m_stores.open(m_io, m_info.store, key, error);
    if (!m_store) {
        return false;
    }
    const StoreInfo &store = m_store->info;
    if (store.encrypted != (m_info.encryption != 0)) {
        error = store.encrypted ? "the block store is encrypted, and the backup is not to be"
                                : "the backup is to be encrypted, and the block store is not";
        return false;
    }
    if (!m_store->hasKeys()) {
        error = key.empty() ? "the block store is encrypted, and no key was given"
                            : "the key is not the one of the block store";
        return false;
    }
    if (m_info.blockSize != 0 && m_info.blockSize != store.blockSize) {
        error = "the block store has blocks of " + std::to_string(store.blockSize) + " bytes, and not of "
            + std::to_string(m_info.blockSize);
        return false;
    }

    m_index.imageSize = m_info.sectors * m_info.sectorSize;
    m_index.sectorSize = m_info.sectorSize;
    m_index.phySectorSize = m_info.phySectorSize;
    m_index.blockSize = store.blockSize;
    m_index.kind = m_info.incremental ? INDEX_INCREMENTAL : INDEX_FULL;
    m_index.nameAlgorithm = store.nameAlgorithm;
    m_index.encrypted = store.encrypted;
    m_index.level = m_info.compression;
    memcpy(m_index.storeId, store.idBytes, sizeof(m_index.storeId));
    m_index.store = makeHeaderPath(m_path, m_info.store);
    m_index.writer = kWriterName;

    m_info.formatVersion = INDEX_FILE_VERSION_2;
    m_info.blockSize = store.blockSize;
    m_info.maxDataBlock = store.blockSize;
    m_info.keyWrap = store.encrypted ? KEY_WRAP_ARGON2ID : KEY_WRAP_SHA256;
    m_info.orig_data_size = 0;
    m_info.stored_data_size = 0;
    m_info.indexDigest.clear();

    // Before anything is found stored: a removal of blocks that comes later raises the counter
    m_blocks = m_io.openBlockStore(m_info.store, m_info.blocksBesideIndex ? m_path : "");
    if (!m_blocks->readCounter(m_counter, error)) {
        return false;
    }
    return m_info.parent.empty() || readParents(key, error);
}

bool Abr::BlockBackup::readParents(const std::string &key, std::string &error)
{
    std::vector<std::unique_ptr<BlockRestore>> chain; // the newest first
    std::string place = m_info.parent;
    while (true) {
        std::string path;
        std::string name;
        splitName(place, path, name);
        auto backup = std::make_unique<BlockRestore>(m_manager, m_io, m_stores);
        if (!backup->open(path, name, key)) {
            error = "the chain it continues cannot be read";
            return false;
        }
        std::string reason;
        if (!chain.empty() && !chain.back()->buildsOn(*backup, reason)) {
            error = "the chain it continues is broken at '" + place + "': " + reason;
            return false;
        }
        chain.push_back(std::move(backup));
        if (chain.back()->index().kind != INDEX_INCREMENTAL) {
            break;
        }
        place = chain.back()->getInfo().parent;
        if (chain.size() > kLongestChain) {
            error = "the chain it continues has no beginning";
            return false;
        }
    }

    // The backup before this one has to be of the same disk in the same store, also for a full backup, which
    // only takes from it which blocks are stored
    Index2Info child = m_index;
    child.kind = INDEX_INCREMENTAL;
    Crypto::fromHex(chain.front()->getInfo().indexDigest, child.parentDigest, sizeof(child.parentDigest));
    std::string reason;
    if (!checkParent(child, chain.front()->index(), chain.front()->getInfo().indexDigest, reason)) {
        error = "it does not fit '" + m_info.parent + "': " + reason;
        return false;
    }
    if (m_info.incremental) {
        memcpy(m_index.parentDigest, child.parentDigest, sizeof(m_index.parentDigest));
        m_index.parent = makeHeaderPath(m_path, m_info.parent);
    }

    std::vector<const std::vector<BlockRecord> *> records;
    for (auto each = chain.rbegin(); each != chain.rend(); ++each) {
        records.push_back(&(*each)->records());
    }
    mergeChain(records, m_known);
    return true;
}

const Abr::BlockRecord *Abr::BlockBackup::knownAt(uint64_t block) const
{
    const auto found = std::lower_bound(m_known.begin(), m_known.end(), block,
                                        [](const BlockRecord &record, uint64_t number) {
                                            return record.number() < number;
                                        });
    return found != m_known.end() && found->number() == block ? &*found : nullptr;
}

void Abr::BlockBackup::fail(const std::string &error)
{
    std::lock_guard<std::mutex> lock(m_lock);
    if (!m_failed) {
        m_failed = true;
        m_error = error;
        std::cerr << "Error: writing the backup '" << join_backup_path(m_path, m_name) << "' failed: " << error
                  << std::endl;
    }
    m_jobReady.notify_all();
    m_bufferFree.notify_all();
}

bool Abr::BlockBackup::takeBuffer(std::vector<uint8_t> &buffer)
{
    std::unique_lock<std::mutex> lock(m_lock);
    m_bufferFree.wait(lock, [this] { return m_failed || !m_buffers.empty(); });
    if (m_failed) {
        return false;
    }
    buffer = std::move(m_buffers.back());
    m_buffers.pop_back();
    return true;
}

bool Abr::BlockBackup::finishBlock(std::string &error)
{
    if (!m_assembling) {
        return true;
    }
    m_assembling = false;
    if (m_info.incremental && m_covered != m_current.length) {
        error = "block " + std::to_string(m_current.block) + " of the disk came in part: " + std::to_string(m_covered)
            + " of " + std::to_string(m_current.length) + " bytes. An incremental backup is given whole blocks of "
            + std::to_string(m_index.blockSize) + " bytes";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(m_lock);
        m_jobs.push_back(std::move(m_current));
    }
    m_current = Job();
    m_jobReady.notify_one();
    return true;
}

bool Abr::BlockBackup::saveDataRange(void *pDataBuf, uint32_t dataLength, uint64_t origOffset)
{
    if (!m_open || m_failed) {
        return false;
    }
    if (origOffset < m_nextOffset) {
        fail("data at offset " + std::to_string(origOffset) + " came after data at a higher one");
        return false;
    }
    if (origOffset > m_index.imageSize || dataLength > m_index.imageSize - origOffset) {
        fail("data at offset " + std::to_string(origOffset) + " goes past the end of the disk");
        return false;
    }

    const uint8_t *data = static_cast<const uint8_t *>(pDataBuf);
    while (dataLength) {
        const uint64_t block = origOffset / m_index.blockSize;
        const uint32_t inside = static_cast<uint32_t>(origOffset % m_index.blockSize);
        const uint32_t whole = blockLength(m_index.imageSize, m_index.blockSize, block);
        const uint32_t count = std::min(dataLength, whole - inside);
        std::string error;

        if (m_assembling && m_current.block != block && !finishBlock(error)) {
            fail(error);
            return false;
        }
        if (!m_assembling) {
            if (!takeBuffer(m_current.content)) {
                return false;
            }
            m_current.block = block;
            m_current.length = whole;
            m_current.content.resize(m_index.blockSize);
            // What does not come holds zeros in a full backup, and the buffer held another block before
            if (count != whole) {
                std::fill(m_current.content.begin(), m_current.content.end(), uint8_t(0));
            }
            m_covered = 0;
            m_assembling = true;
        }
        memcpy(m_current.content.data() + inside, data, count);
        m_covered += count;
        data += count;
        origOffset += count;
        dataLength -= count;
        m_nextOffset = origOffset;

        if (inside + count == whole && !finishBlock(error)) {
            fail(error);
            return false;
        }
    }
    return !m_failed;
}

void Abr::BlockBackup::work()
{
    std::vector<uint8_t> object;
    while (true) {
        Job job;
        {
            std::unique_lock<std::mutex> lock(m_lock);
            m_jobReady.wait(lock, [this] { return m_failed || m_ending || !m_jobs.empty(); });
            if (m_failed || m_jobs.empty()) {
                return;
            }
            job = std::move(m_jobs.front());
            m_jobs.pop_front();
        }
        std::string error;
        if (!storeBlock(job, object, error)) {
            fail("block " + std::to_string(job.block) + " of the disk: " + error);
            return;
        }
        {
            std::lock_guard<std::mutex> lock(m_lock);
            m_buffers.push_back(std::move(job.content));
        }
        m_bufferFree.notify_one();
    }
}

void Abr::BlockBackup::addRecord(uint64_t block, const BlockName *name, bool reused)
{
    Made made;
    made.reused = reused;
    made.record.block = name ? block : block | RECORD_ZEROS;
    if (name) {
        std::copy(name->begin(), name->end(), made.record.name);
    }
    std::lock_guard<std::mutex> lock(m_lock);
    m_made.push_back(made);
}

bool Abr::BlockBackup::encode(const BlockName &name, const Job &job, int level, std::vector<uint8_t> &object,
                              std::string &error)
{
    const CpuPlace place(*m_cpu);
    return m_store->codec->encode(name, job.content.data(), job.length, level, object, error);
}

bool Abr::BlockBackup::storeBlock(const Job &job, std::vector<uint8_t> &object, std::string &error)
{
    const BlockRecord *known = knownAt(job.block);
    BlockName name = {};
    bool zeros = false;
    {
        const CpuPlace place(*m_cpu);
        zeros = isZeroContent(job.content.data(), job.length);
        if (!zeros && !m_store->codec->name(job.content.data(), job.length, name)) {
            error = "its name could not be computed";
            return false;
        }
    }

    // A full backup leaves zeros out. An incremental records them where the chain holds data.
    if (zeros) {
        if (m_info.incremental && known) {
            addRecord(job.block, nullptr, false);
        }
        return true;
    }
    if (known && std::equal(name.begin(), name.end(), known->name)) {
        if (!m_info.incremental) {
            addRecord(job.block, &name, true);
        }
        return true;
    }

    {
        // Another thread has the same block in hand. When it fails, the whole backup does.
        std::unique_lock<std::mutex> lock(m_lock);
        if (!m_onTheirWay.insert(name).second) {
            lock.unlock();
            addRecord(job.block, &name, true);
            return true;
        }
    }
    bool reused = false;
    const bool stored = ensureStored(name, job, object, reused, error);
    {
        std::lock_guard<std::mutex> lock(m_lock);
        m_onTheirWay.erase(name);
    }
    if (stored) {
        addRecord(job.block, &name, reused);
    }
    return stored;
}

bool Abr::BlockBackup::ensureStored(const BlockName &name, const Job &job, std::vector<uint8_t> &object, bool &reused,
                                    std::string &error)
{
    const auto written = [&] {
        ++m_newBlocks;
        m_newStoredSize += object.size();
        reused = false;
        return true;
    };

    // A second round is for a name that another writer stored between the question and the write
    for (int round = 0; round < 3; ++round) {
        BlockState state;
        if (!m_blocks->ask(name, state, error)) {
            return false;
        }

        if (!state.stored) {
            BlockWrite result = BlockWrite::WRITTEN;
            if (!encode(name, job, m_index.level, object, error)
                || !m_blocks->put(name, object.data(), object.size(), result, error)) {
                return false;
            }
            if (result == BlockWrite::WRITTEN) {
                return written();
            }
            continue;
        }

        if (m_blocks->holdsCheckedBlocks()) {
            reused = true;
            return true;
        }

        // Anyone who writes to the storage may have stored something else under the name. The object this writer
        // makes of its own block, at the level the stored one names, has to have the checksum the storage keeps.
        const uint32_t encoding = state.level ? BlockCodec::ownEncoding() : 0;
        if (state.hasChecksum && state.hasEncoding && state.encoding == encoding) {
            uint8_t digest[Crypto::DIGEST_SIZE];
            if (!encode(name, job, state.level, object, error)) {
                return false;
            }
            bool same = false;
            {
                const CpuPlace place(*m_cpu);
                same = object.size() == state.size && Crypto::sha256({{object.data(), object.size()}}, digest)
                    && memcmp(digest, state.checksum, sizeof(digest)) == 0;
            }
            if (same) {
                reused = true;
                return true;
            }
        }
        return encode(name, job, m_index.level, object, error)
            && m_blocks->putOver(name, object.data(), object.size(), error) && written();
    }
    error = "the block store gives other answers each time it is asked for " + blockNameText(name);
    return false;
}

void Abr::BlockBackup::waitForBlocks()
{
    // A buffer comes back once its block is stored, and the block that is being put together has one
    std::unique_lock<std::mutex> lock(m_lock);
    const size_t all = static_cast<size_t>(std::clamp<uint64_t>(m_limits.bufferBytes / m_index.blockSize, 2, 1024));
    m_bufferFree.wait(lock, [&] { return m_failed || m_buffers.size() + (m_assembling ? 1 : 0) == all; });
}

bool Abr::BlockBackup::stopThreads()
{
    {
        std::lock_guard<std::mutex> lock(m_lock);
        m_ending = true;
    }
    m_jobReady.notify_all();
    for (std::thread &thread : m_threads) {
        thread.join();
    }
    m_threads.clear();
    return !m_failed;
}

bool Abr::BlockBackup::checkReused(std::string &error)
{
    uint64_t counter = 0;
    if (!m_blocks->readCounter(counter, error)) {
        return false;
    }
    if (counter == m_counter) {
        return true;
    }
    // Blocks were hidden while this backup ran, and it may rely on one of them
    for (const Made &made : m_made) {
        if (!made.reused) {
            continue;
        }
        BlockName name;
        std::copy(std::begin(made.record.name), std::end(made.record.name), name.begin());
        BlockState state;
        if (!m_blocks->ask(name, state, error)) {
            return false;
        }
        if (!state.stored) {
            error = "blocks were removed from the store while it was written, and it needs one of them: "
                + blockNameText(name);
            return false;
        }
    }
    return true;
}

bool Abr::BlockBackup::commit(std::string &error)
{
    // The blocks are on stable storage before the index that names them is there
    if (!m_blocks->flush(error) || !checkReused(error)) {
        return false;
    }

    std::vector<BlockRecord> records;
    records.reserve(m_made.size());
    for (const Made &made : m_made) {
        records.push_back(made.record);
    }
    m_made.clear();
    m_made.shrink_to_fit();
    std::sort(records.begin(), records.end(), [](const BlockRecord &left, const BlockRecord &right) {
        return left.number() < right.number();
    });

    m_index.newBlocks = m_newBlocks;
    m_index.newStoredSize = m_newStoredSize;
    for (const BlockRecord &record : records) {
        m_info.orig_data_size += record.zeros() ? 0
                                                : blockLength(m_index.imageSize, m_index.blockSize, record.number());
    }
    m_info.stored_data_size = m_newStoredSize;

    std::vector<uint8_t> file;
    std::string digest;
    bool exists = false;
    if (!buildIndex(m_index, records, m_index.encrypted ? m_store->keys.index : nullptr, file, digest, error)
        || !m_io.writeNew(join_backup_path(m_path, m_name) + INDEX_FILE_EXT, file.data(), file.size(), exists, error)) {
        return false;
    }
    m_info.indexDigest = digest;
    return true;
}

bool Abr::BlockBackup::finalizeBackup(bool abort)
{
    if (!m_open) {
        return false;
    }
    m_open = false;

    std::string error;
    if (!abort && !m_failed && !finishBlock(error)) {
        fail(error);
    }
    if (abort) {
        // What waits is given up, and what is on its way is finished, for the next run to find
        std::lock_guard<std::mutex> lock(m_lock);
        m_jobs.clear();
    }
    bool done = stopThreads();
    if (abort) {
        m_blocks->flush(error);
        return true;
    }
    if (done && !commit(error)) {
        fail(error);
        done = false;
    }
    return done;
}
