// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A chain of backups read as the disk it restores to, its stored chunks fetched and decoded on several threads
//
#include "abr_chain.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <iostream>
#include <iterator>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <unordered_map>

#include "merged_read.h"

namespace
{
    // The part of the image already claimed for a newer backup, as non-overlapping [begin, end) intervals kept in
    // ascending order.
    class CoveredRanges
    {
    public:
        struct Gap {
            uint64_t begin;
            uint64_t end;
        };

        // Adds [begin, end) and reports the parts of it that nothing had taken yet, in ascending order.
        // Those are what still has to be read from the backup the interval came from.
        void add(uint64_t begin, uint64_t end, std::vector<Gap>& gaps)
        {
            if (begin >= end) {
                return;
            }

            auto it = m_ranges.upper_bound(begin);

            // The interval before the first one starting past begin may still reach into it, or end exactly where it
            // starts. Merging those two keeps the map from growing an entry per data range.
            if (it != m_ranges.begin() && std::prev(it)->second >= begin) {
                --it;
            }

            uint64_t cursor = begin;
            uint64_t mergedBegin = begin;
            uint64_t mergedEnd = end;

            // Everything from here up to end is absorbed into one interval, and what lies between those intervals is
            // what is left to read.
            while (it != m_ranges.end() && it->first <= end) {
                if (it->first > cursor) {
                    gaps.push_back({cursor, it->first});
                }

                mergedBegin = std::min(mergedBegin, it->first);
                mergedEnd = std::max(mergedEnd, it->second);
                cursor = std::max(cursor, it->second);

                it = m_ranges.erase(it);
            }

            if (cursor < end) {
                gaps.push_back({cursor, end});
            }

            m_ranges[mergedBegin] = mergedEnd;
        }

    private:
        std::map<uint64_t, uint64_t> m_ranges; // begin -> end
    };

    std::string backupName(const std::vector<std::string>& names, size_t index)
    {
        return index < names.size() ? names[index] : "#" + std::to_string(index);
    }
}

bool Abr::buildChainPlan(const std::vector<std::shared_ptr<IRestore>>& backups, const std::vector<std::string>& names,
                         std::vector<ChainPiece>& plan, uint64_t& total)
{
    plan.clear();
    total = 0;

    // A backup that records what it was made from refuses any other one before it
    for (size_t i = 1; i < backups.size(); ++i) {
        std::string reason;
        if (!backups[i]->buildsOn(*backups[i - 1], reason)) {
            std::cerr << "Error: backup '" << backupName(names, i) << "' does not build on '"
                      << backupName(names, i - 1) << "': " << reason << "\n";
            return false;
        }
    }

    CoveredRanges covered;
    std::vector<CoveredRanges::Gap> gaps;

    // Newest backup first, and within it the last data range first: both are the order a restore applies them in, so
    // the block that wins here is the one a restore of the whole chain would have left on the disk.
    for (size_t i = backups.size(); i-- > 0;) {
        std::vector<Range> ranges;

        if (!backups[i]->getDataRanges(ranges)) {
            std::cerr << "Error: failed to read the data ranges of backup '" << backupName(names, i) << "'\n";
            return false;
        }

        for (size_t j = ranges.size(); j-- > 0;) {
            gaps.clear();
            covered.add(ranges[j].offset, ranges[j].offset + ranges[j].length, gaps);

            for (const auto& gap : gaps) {
                ChainPiece piece = {};
                piece.origOffset = gap.begin;
                piece.backup = static_cast<uint32_t>(i);
                piece.range = static_cast<uint32_t>(j);
                piece.offset = static_cast<uint32_t>(gap.begin - ranges[j].offset);
                piece.length = static_cast<uint32_t>(gap.end - gap.begin);

                plan.push_back(piece);
                total += piece.length;
            }
        }
    }

    // The image is read front to back, the way a backup of a disk is written.
    std::sort(plan.begin(), plan.end(), [](const ChainPiece& left, const ChainPiece& right) {
        return left.origOffset < right.origOffset;
    });

    return true;
}

//
// The chunks the plan reads from are numbered in the order the plan first uses them, so that the chunks ahead of
// a reader that follows the plan are simply the next numbers. Each chunk is in one of three states: queued for
// a thread, being loaded by a thread or by the caller, or ready. A ready chunk the caller has not read yet sits
// in the ahead list; once read it moves to the LRU list, from which it is evicted.
//
// Chunks are fetched ahead in batches, each read from the storage at once. Which neighbours can share a read is
// worked out at open; storage that does not merge reads has batches of one chunk.
//
// What changes after open is guarded by the mutex; loads run without it.
//
struct Abr::ChainDecoder::State
{
    struct Chunk {
        uint32_t backup;
        uint32_t range;
        uint32_t length;    // decoded size
        uint32_t lastPiece; // the last piece of the plan that reads from it
        Range stored;       // where it lies in the data file
        uint64_t before;    // decoded size of the chunks numbered before it
        uint32_t batchEnd;  // the chunk after the last one that can share a read with it
    };

    // Chunks to fetch ahead with one read, from first up to end.
    struct Batch {
        uint32_t first;
        uint32_t end;
        uint32_t readBytes; // counted for the stored data, which a read of several chunks holds until they are decoded
    };

    enum class Status { Queued, Loading, Ready };
    enum class List { None, Lru, Ahead };

    struct Entry {
        Status status = Status::Queued;
        List list = List::None;
        bool unread = false; // fetched ahead and not read yet
        std::list<uint32_t>::iterator pos;
        std::shared_ptr<const std::vector<uint8_t>> data;
    };

    std::vector<std::shared_ptr<IRestore>> backups;
    std::vector<std::string> names;
    ChainReadOptions options;
    bool opened = false;

    std::vector<ChainPiece> plan;
    std::vector<uint32_t> chunkOfPiece;
    std::vector<Chunk> chunks;
    std::vector<uint32_t> mergeLimits; // by backup, the most bytes one read of its neighbouring chunks takes, or 0
    uint64_t total = 0;
    uint64_t size = 0;
    uint32_t maxChunk = 0;
    uint64_t budgetBytes = 0;
    uint32_t budgetChunks = 0;
    uint32_t depth = 0; // chunks to fetch ahead, none without threads
    bool byBytes = false; // the budget alone bounds what is fetched ahead, not the number of chunks

    // Where the last read ended, how many reads in a row started near it, and the furthest chunk the run has
    // reached. The window ahead counts from there, so that a chunk split by a newer one, read again, does not queue
    // the chunks after it that were read and dropped already.
    uint64_t nextOffset = 0;
    uint32_t run = 0;
    int64_t frontier = -1;

    // New chunks the run has reached, each further than all before it. Small files that lie near each other make a run
    // too, but it stays in one chunk or goes back and forth between a few, and so it reaches hardly any new ones.
    // In BlockCache mode the window ahead starts with the second new chunk and doubles with each.
    uint32_t runChunks = 0;

    // A run in BlockCache mode counts as one pass over a large file once its new chunks held twice the size of
    // the largest chunk. Until then they are noted here, with their decoded size.
    bool largeFile = false;
    std::vector<uint32_t> passStart;
    uint64_t passBytes = 0;

    std::mutex mutex;
    std::condition_variable loaded; // a chunk got ready or was given up, or the reads were cancelled
    std::condition_variable work;   // a chunk was queued, or the threads have to stop

    std::unordered_map<uint32_t, Entry> entries;
    std::list<uint32_t> lru;    // chunks read at least once, the most recent first
    std::list<uint32_t> ahead;  // chunks fetched ahead and not read yet, the oldest first
    std::deque<Batch> queue;    // batches to fetch ahead, in order; entries no longer queued are skipped
    uint64_t heldBytes = 0;     // of every entry, whatever its state, and of the reads of several chunks
    uint32_t heldChunks = 0;
    int64_t current = -1;       // the chunk being read, never evicted, since the next read may want more of it
    int64_t scheduledFrom = -1; // the chunk the window ahead was last counted from, and its width
    uint32_t scheduledWindow = 0;
    uint32_t scheduledEnd = 0;  // the chunk after the last one queued since then, for a budget by bytes
    bool stopping = false;
    std::atomic<bool> cancelled{false};
    std::atomic<bool> giveUp{false}; // cancelled or stopping, for the reads that are under way
    ChainReadStats stats;

    std::vector<std::thread> threads;
    bool started = false;

    // Works out which neighbours are fetched with one read, where the storage gains by it.
    // A batch is small enough that the threads have one each and that several fit the budget.
    void planBatches()
    {
        const uint32_t limit = *std::max_element(mergeLimits.begin(), mergeLimits.end());
        if (!limit) {
            return;
        }

        const uint32_t block = std::max(maxChunk, limit);
        uint64_t batchBytes = uint64_t(depth) * block / std::max<uint32_t>(options.threads, 2);
        uint32_t batchChunks = std::numeric_limits<uint32_t>::max();

        if (options.mode == ChainReadMode::ReadAhead) {
            // The memory bounds what is ahead, so that small chunks fill the threads' reads as well as large ones do.
            byBytes = true;
            budgetBytes = uint64_t(budgetChunks) * block;
            budgetChunks = std::numeric_limits<uint32_t>::max();
        } else {
            batchBytes = std::min(batchBytes, budgetBytes / 4);
            batchChunks = std::max<uint32_t>(std::min(depth / 2, budgetChunks / 4), 1);
        }

        for (uint32_t first = 0; first < chunks.size();) {
            const Chunk& head = chunks[first];
            MergedRead read(head.stored);

            uint32_t end = first + 1;
            while (end < chunks.size() && end - first < batchChunks && chunks[end].backup == head.backup
                   && chunks[end].before + chunks[end].length - head.before <= batchBytes
                   && read.add(chunks[end].stored, mergeLimits[head.backup])) {
                ++end;
            }
            for (; first < end; ++first) {
                chunks[first].batchEnd = end;
            }
        }
    }

    // Starts the threads, on the first read rather than at open: threads do not survive a fork.
    bool start()
    {
        started = true;
        try {
            for (uint32_t t = 0; t < options.threads && depth; ++t) {
                threads.emplace_back([this] { worker(); });
            }
        } catch (const std::system_error& e) {
            std::cerr << "Error: failed to start a thread to read the chain: " << e.what() << "\n";
            return false;
        }
        return true;
    }

    bool fits(uint64_t bytes, uint32_t count = 1) const
    {
        return heldBytes + bytes <= budgetBytes && uint64_t(heldChunks) + count <= budgetChunks;
    }

    Entry& add(uint32_t k, Status status)
    {
        Entry& entry = entries[k];
        entry.status = status;
        heldBytes += chunks[k].length;
        ++heldChunks;
        return entry;
    }

    void detach(Entry& entry)
    {
        if (entry.list == List::Lru) {
            lru.erase(entry.pos);
        } else if (entry.list == List::Ahead) {
            ahead.erase(entry.pos);
        }
        entry.list = List::None;
    }

    void place(uint32_t k, Entry& entry, List list, bool front)
    {
        detach(entry);
        std::list<uint32_t>& target = (list == List::Lru) ? lru : ahead;
        entry.pos = front ? target.insert(target.begin(), k) : target.insert(target.end(), k);
        entry.list = list;
    }

    void erase(uint32_t k)
    {
        auto it = entries.find(k);
        if (it == entries.end()) {
            return;
        }
        if (it->second.unread) {
            ++stats.prefetchUnused;
        }
        detach(it->second);
        heldBytes -= chunks[k].length;
        --heldChunks;
        entries.erase(it);
        if (current == static_cast<int64_t>(k)) {
            current = -1;
        }
    }

    // Evicts read chunks, the least recently used first, until the given bytes and chunks fit, keeping the chunk
    // read last and the one given. With passedOnly, as in ReadAhead mode, only chunks whose last piece lies behind
    // the given piece go: a chunk split by a newer backup's chunk is read again further on.
    bool evict(uint64_t bytes, uint32_t count, int64_t keep, bool passedOnly, uint64_t piece)
    {
        auto it = lru.end();
        while (!fits(bytes, count) && it != lru.begin()) {
            --it;
            const int64_t k = *it;
            if (k == current || k == keep || (passedOnly && chunks[k].lastPiece >= piece)) {
                continue;
            }
            it = std::next(it);
            erase(static_cast<uint32_t>(k));
        }

        // What was fetched ahead and then jumped over, which would hold its room for good
        while (passedOnly && !fits(bytes, count) && !ahead.empty() && chunks[ahead.front()].lastPiece < piece) {
            erase(ahead.front());
        }
        return fits(bytes, count);
    }

    // Drops the chunks of a batch that no thread and no caller has taken yet, and what was counted for its read.
    void drop(const Batch& batch)
    {
        for (uint32_t k = batch.first; k < batch.end; ++k) {
            auto entry = entries.find(k);
            if (entry != entries.end() && entry->second.status == Status::Queued) {
                erase(k);
            }
        }
        heldBytes -= batch.readBytes;
    }

    // Room for a chunk the caller needs now. What was fetched ahead and not read goes after the read chunks, the
    // oldest first, and then what is still queued, the farthest first. The caller's chunk is loaded even when
    // nothing more can go: the budget is exceeded by it rather than the read refused.
    void makeRoom(uint32_t length)
    {
        evict(length, 1, -1, false, 0);

        while (!fits(length) && !ahead.empty()) {
            erase(ahead.front());
        }

        while (!fits(length) && !queue.empty()) {
            scheduledEnd = std::min(scheduledEnd, queue.back().first);
            drop(queue.back());
            queue.pop_back();
        }
    }

    void dropQueued()
    {
        for (const Batch& batch : queue) {
            drop(batch);
        }
        queue.clear();
        scheduledFrom = -1;
        scheduledEnd = 0;
    }

    // A read away from the run: what was queued for it goes. What was fetched ahead stays as if it had been read, since
    // a read of the file system's metadata often comes in between, and the run goes on after it.
    void breakRun()
    {
        frontier = -1;
        dropQueued();
        while (!ahead.empty()) {
            const uint32_t k = ahead.front();
            place(k, entries[k], List::Lru, true);
        }
    }

    // Counts a new chunk of the run. Once the run turns out to pass over a large file, the chunks it began with
    // are the first to be evicted as well.
    void advanceRun(uint32_t k)
    {
        ++runChunks;
        if (largeFile) {
            return;
        }
        if (passBytes < 2ull * maxChunk) {
            passStart.push_back(k);
            passBytes += chunks[k].length;
            return;
        }

        largeFile = true;
        for (const uint32_t n : passStart) {
            auto it = entries.find(n);
            if (it != entries.end() && it->second.list == List::Lru) {
                place(n, it->second, List::Lru, false);
            }
        }
        passStart.clear();
    }

    void startRun()
    {
        runChunks = 0;
        largeFile = false;
        passStart.clear();
        passBytes = 0;
    }

    // Queues the chunks that follow k in the plan for the threads, as many as the window and the budget take.
    // Chunk k and the caller's current chunk stay.
    // A batch waits until there is room for all of it. Otherwise each step of the caller would make room for one more
    // chunk, and each chunk would be a read of its own.
    void schedule(uint32_t k, uint32_t window, uint64_t piece)
    {
        if (!window || (scheduledFrom == static_cast<int64_t>(k) && scheduledWindow >= window)) {
            return;
        }
        scheduledFrom = k;
        scheduledWindow = window;

        const bool readAhead = (options.mode == ChainReadMode::ReadAhead);
        const uint32_t count = static_cast<uint32_t>(chunks.size());
        const uint32_t windowEnd =
            byBytes ? count : static_cast<uint32_t>(std::min<uint64_t>(count, uint64_t(k) + 1 + window));

        // The caller loads the chunk it came to itself when nothing fetched it, and that one has to fit too.
        const uint64_t reserved = (readAhead && current >= 0 && !entries.count(static_cast<uint32_t>(current)))
            ? chunks[static_cast<uint32_t>(current)].length : 0;

        bool queued = false;
        uint32_t next = byBytes ? std::max(k + 1, scheduledEnd) : k + 1;

        while (next < windowEnd) {
            if (entries.count(next)) {
                ++next;
                continue;
            }

            Batch batch = {next, chunks[next].batchEnd, 0};
            if (batch.end > windowEnd) {
                if (uint64_t(next - k - 1) * 2 >= window) {
                    break;
                }
                batch.end = windowEnd;
            }

            const uint64_t bytes = measure(batch);
            if (!fits(bytes + reserved, batch.end - batch.first)
                && !evict(bytes + reserved, batch.end - batch.first, k, readAhead, piece)) {
                break;
            }

            // It ends before a chunk that is there already.
            for (uint32_t n = batch.first + 1; n < batch.end; ++n) {
                if (entries.count(n)) {
                    batch.end = n;
                    measure(batch);
                }
            }

            for (uint32_t n = batch.first; n < batch.end; ++n) {
                add(n, Status::Queued);
            }
            heldBytes += batch.readBytes;
            queue.push_back(batch);
            queued = true;
            next = batch.end;
        }
        scheduledEnd = next;

        if (queued) {
            work.notify_all();
        }
    }

    // The memory a batch takes until its chunks are decoded, and the part of it that its read takes.
    // A chunk read alone counts with its decoded size only, wherever it is loaded.
    uint64_t measure(Batch& batch) const
    {
        const Chunk& first = chunks[batch.first];
        const Chunk& last = chunks[batch.end - 1];

        batch.readBytes = 0;
        if (batch.end - batch.first > 1) {
            batch.readBytes = static_cast<uint32_t>(last.stored.offset + last.stored.length - first.stored.offset);
        }
        return last.before + last.length - first.before + batch.readBytes;
    }

    // Reads and decodes one chunk, without the lock. A thread fetching ahead leaves the report to backuplib's own
    // message and to the caller, which loads the chunk again when it needs it.
    std::shared_ptr<const std::vector<uint8_t>> load(uint32_t k, bool report)
    {
        const Chunk& chunk = chunks[k];
        std::shared_ptr<std::vector<uint8_t>> data;

        try {
            data = std::make_shared<std::vector<uint8_t>>(chunk.length);
        } catch (const std::bad_alloc&) {
            std::cerr << "Error: no memory for a chunk of " << chunk.length << " bytes\n";
            return nullptr;
        }

        if (!backups[chunk.backup]->loadDataRange(chunk.range, data->data(), chunk.length, 0)) {
            if (report) {
                std::cerr << "Error: failed to load data range " << chunk.range << " of backup '"
                          << backupName(names, chunk.backup) << "'\n";
            }
            return nullptr;
        }
        return data;
    }

    // Reads several chunks at once, without the lock. Gives nothing when that fails.
    std::unique_ptr<char[]> loadStored(const std::vector<uint32_t>& taken, const Range& stored)
    {
        const Chunk& first = chunks[taken.front()];
        std::unique_ptr<char[]> data(new (std::nothrow) char[stored.length]);
        std::string error = "Error: no memory for a read of " + std::to_string(stored.length) + " bytes";

        if (data && backups[first.backup]->readStored(stored.offset, stored.length, data.get(), error,
                                                        giveUp)) {
            return data;
        }
        if (giveUp) {
            return nullptr;
        }
        std::cerr << error + "\nWarning: failed to read data ranges " + std::to_string(first.range) + " to "
                         + std::to_string(chunks[taken.back()].range) + " of backup '"
                         + backupName(names, first.backup) + "' at once, each is read again when it is needed\n";
        return nullptr;
    }

    // Decodes a chunk from what loadStored() read, without the lock.
    std::shared_ptr<const std::vector<uint8_t>> decode(uint32_t k, const char* pStored)
    {
        try {
            auto data = std::make_shared<std::vector<uint8_t>>(chunks[k].length);
            if (backups[chunks[k].backup]->decodeStored(chunks[k].range, pStored, data->data())) {
                return data;
            }
        } catch (const std::bad_alloc&) {
        }
        return nullptr;
    }

    // Puts a chunk loaded ahead where the caller finds it. One that failed goes, so that the caller loads it itself.
    void settle(uint32_t k, std::shared_ptr<const std::vector<uint8_t>> data)
    {
        // A loading entry is removed by its loader alone, so it is still there.
        if (!data || stopping) {
            erase(k);
        } else {
            Entry& entry = entries.find(k)->second;
            entry.status = Status::Ready;
            entry.data = std::move(data);
            entry.unread = true;
            place(k, entry, List::Ahead, false);
            ++stats.chunkLoads;
            ++stats.prefetched;
            stats.bytesDecoded += chunks[k].length;
        }
        loaded.notify_all();
    }

    void worker()
    {
        std::unique_lock<std::mutex> lock(mutex);

        for (;;) {
            work.wait(lock, [this] { return stopping || !queue.empty(); });
            if (stopping) {
                return;
            }

            const Batch batch = queue.front();
            queue.pop_front();

            // The caller may have taken chunks over, or dropped them, since they were queued.
            std::vector<uint32_t> taken;
            for (uint32_t k = batch.first; k < batch.end; ++k) {
                auto it = entries.find(k);
                if (it != entries.end() && it->second.status == Status::Queued) {
                    it->second.status = Status::Loading;
                    taken.push_back(k);
                }
            }

            if (taken.size() == 1) {
                const uint32_t k = taken.front();
                countRead(chunks[k].stored.length);

                lock.unlock();
                auto data = load(k, false);
                lock.lock();

                settle(k, std::move(data));
            } else if (!taken.empty()) {
                Range stored = chunks[taken.front()].stored;
                const Range& last = chunks[taken.back()].stored;
                stored.length = static_cast<uint32_t>(last.offset + last.length - stored.offset);
                countRead(stored.length);

                lock.unlock();
                const auto data = loadStored(taken, stored);

                // Each chunk is there for the caller as soon as it is decoded.
                for (uint32_t k : taken) {
                    std::shared_ptr<const std::vector<uint8_t>> decoded;
                    if (data && !giveUp) {
                        decoded = decode(k, data.get() + (chunks[k].stored.offset - stored.offset));
                    }
                    lock.lock();
                    settle(k, std::move(decoded));
                    lock.unlock();
                }
                lock.lock();
            }
            heldBytes -= batch.readBytes;
        }
    }

    // A fetch of several chunks may take long, so the caller looks for a request to stop meanwhile.
    void waitForLoad(std::unique_lock<std::mutex>& lock)
    {
        if (!options.stopRequested) {
            loaded.wait(lock);
        } else if (loaded.wait_for(lock, std::chrono::milliseconds(200)) == std::cv_status::timeout
                   && options.stopRequested()) {
            cancelled = true;
            giveUp = true;
            dropQueued();
        }
    }

    void countRead(uint32_t bytes)
    {
        ++stats.storageReads;
        stats.bytesRead += bytes;
    }

    // The decoded chunk k, from memory, from a thread that is fetching it, or loaded here. With passing, the read is
    // part of a pass over a large file; with again, the read before it read the same chunk.
    std::shared_ptr<const std::vector<uint8_t>> acquire(uint32_t k, bool passing, bool again)
    {
        std::unique_lock<std::mutex> lock(mutex);
        bool waited = false;

        for (;;) {
            if (cancelled) {
                std::cerr << "Error: the read was cancelled\n";
                return nullptr;
            }

            auto it = entries.find(k);

            if (it == entries.end() || it->second.status == Status::Queued) {
                if (it == entries.end()) {
                    makeRoom(chunks[k].length);
                    add(k, Status::Loading);
                } else {
                    // Still in the queue: a thread that comes to it skips it.
                    it->second.status = Status::Loading;
                }
                countRead(chunks[k].stored.length);

                lock.unlock();
                auto data = load(k, true);
                lock.lock();

                if (!data) {
                    erase(k);
                    loaded.notify_all();
                    return nullptr;
                }

                Entry& entry = entries[k];
                entry.status = Status::Ready;
                entry.data = data;
                // A chunk of a large file goes in cold, so that a file read once does not push out what random reads
                // keep coming back to.
                place(k, entry, List::Lru, !passing);
                ++stats.chunkLoads;
                stats.bytesDecoded += chunks[k].length;
                return data;
            }

            Entry& entry = it->second;
            if (entry.status == Status::Loading) {
                if (!waited) {
                    ++stats.waits;
                    waited = true;
                }
                waitForLoad(lock);
                continue;
            }

            ++stats.hits;
            entry.unread = false;
            if (passing) {
                // Part of a large file: read once, it is the first to go.
                place(k, entry, List::Lru, false);
            } else if (!again || entry.list == List::Ahead) {
                place(k, entry, List::Lru, true);
            }
            return entry.data;
        }
    }

    void stop()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            stopping = true;
            giveUp = true;
            dropQueued();
        }
        work.notify_all();
        loaded.notify_all();

        for (std::thread& thread : threads) {
            thread.join();
        }
        threads.clear();
    }
};

Abr::ChainDecoder::ChainDecoder() = default;

Abr::ChainDecoder::~ChainDecoder()
{
    close();
}

bool Abr::ChainDecoder::open(const std::vector<std::shared_ptr<IRestore>>& backups,
                             const std::vector<std::string>& names, const ChainReadOptions& options)
{
    close();

    if (backups.empty()) {
        std::cerr << "Error: no backup to read\n";
        return false;
    }

    auto state = std::make_unique<State>();
    state->backups = backups;
    state->names = names;
    state->options = options;

    if (!buildChainPlan(backups, names, state->plan, state->total)) {
        return false;
    }

    // The plan names data ranges by index; their lengths say how much one decode yields.
    std::vector<std::vector<Range>> ranges(backups.size());
    std::vector<std::vector<Range>> stored(backups.size());
    for (size_t i = 0; i < backups.size(); ++i) {
        if (!backups[i]->getDataRanges(ranges[i])) {
            std::cerr << "Error: failed to read the data ranges of backup '" << backupName(names, i) << "'\n";
            return false;
        }
        if (backups[i]->getStoredRanges(stored[i])) {
            state->mergeLimits.push_back(backups[i]->maxMergedRead());
        } else {
            stored[i].assign(ranges[i].size(), Range(0, 0));
            state->mergeLimits.push_back(0);
        }
    }

    const BackupInfo& info = backups.front()->getInfo();
    state->size = info.sectors * info.sectorSize;

    // Numbers the chunks by first use, and notes the last piece that reads each one.
    std::unordered_map<uint64_t, uint32_t> numbers;
    state->chunkOfPiece.resize(state->plan.size());

    for (size_t i = 0; i < state->plan.size(); ++i) {
        const ChainPiece& piece = state->plan[i];
        const uint64_t key = (uint64_t(piece.backup) << 32) | piece.range;

        auto [it, inserted] = numbers.emplace(key, static_cast<uint32_t>(state->chunks.size()));
        if (inserted) {
            const uint32_t length = ranges[piece.backup][piece.range].length;
            const uint32_t number = static_cast<uint32_t>(state->chunks.size());
            const uint64_t before = number ? state->chunks.back().before + state->chunks.back().length : 0;
            state->chunks.push_back(
                {piece.backup, piece.range, length, 0, stored[piece.backup][piece.range], before, number + 1});
            state->maxChunk = std::max(state->maxChunk, length);
        }

        state->chunkOfPiece[i] = it->second;
        state->chunks[it->second].lastPiece = static_cast<uint32_t>(i);
    }

    state->depth = options.threads ? options.readAhead : 0;

    if (options.mode == ChainReadMode::ReadAhead) {
        // The chunks fetched ahead, the one being read and one that a newer backup's chunk splits.
        state->budgetChunks = state->depth + 2;
        state->budgetBytes = uint64_t(state->budgetChunks) * state->maxChunk;
    } else {
        state->budgetChunks = std::max<uint32_t>(options.cacheChunks, 1);
        state->budgetBytes = options.cacheBytes;
    }
    if (state->depth) {
        state->planBatches();
    }

    state->opened = true;
    m_state = std::move(state);
    return true;
}

void Abr::ChainDecoder::close()
{
    if (!m_state) {
        return;
    }

    m_state->stop();
    m_state.reset();
}

uint64_t Abr::ChainDecoder::size() const
{
    return m_state ? m_state->size : 0;
}

const std::vector<Abr::ChainPiece>& Abr::ChainDecoder::plan() const
{
    static const std::vector<ChainPiece> empty;
    return m_state ? m_state->plan : empty;
}

uint64_t Abr::ChainDecoder::planBytes() const
{
    return m_state ? m_state->total : 0;
}

uint32_t Abr::ChainDecoder::maxChunkLength() const
{
    return m_state ? m_state->maxChunk : 0;
}

bool Abr::ChainDecoder::read(uint64_t offset, uint32_t length, void* pBuf)
{
    if (!m_state || !m_state->opened) {
        std::cerr << "Error: read on a chain that is not open\n";
        return false;
    }

    State& s = *m_state;

    if (s.cancelled) {
        std::cerr << "Error: the read was cancelled\n";
        return false;
    }
    if (!s.started && !s.start()) {
        return false;
    }
    if (offset > s.size || length > s.size - offset) {
        std::cerr << "Error: a read of " << length << " bytes at offset " << offset << " is past the end of the "
                  << "image (" << s.size << " bytes)\n";
        return false;
    }

    auto* pOut = static_cast<uint8_t*>(pBuf);
    const uint64_t end = offset + length;

    // A read that starts within a chunk's length of where the last one ended continues a run, which allows for
    // requests that arrive slightly out of order. In ReadAhead mode only a step back breaks it: a jump forward over
    // a hole, as a copy of the plan makes, lands on the chunks already fetched ahead.
    const uint64_t slack = std::max<uint32_t>(s.maxChunk, 1);
    const bool readAhead = (s.options.mode == ChainReadMode::ReadAhead);
    bool sequential = false;
    {
        std::lock_guard<std::mutex> lock(s.mutex);
        const bool first = (s.stats.reads == 0);
        const bool forward = offset + slack >= s.nextOffset;
        const bool near = forward && offset <= s.nextOffset + slack;
        const bool broken = !first && (s.options.mode == ChainReadMode::ReadAhead ? !forward : !near);

        ++s.stats.reads;
        s.run = (!first && near) ? s.run + 1 : 0;
        s.nextOffset = end;
        if (broken) {
            s.breakRun();
        }
        if (s.run == 0) {
            s.startRun();
        }
        sequential = !readAhead && s.run >= 2;
    }

    // The first piece that reaches past the offset.
    auto it = std::upper_bound(s.plan.begin(), s.plan.end(), offset,
                               [](uint64_t value, const ChainPiece& piece) { return value < piece.origOffset; });
    if (it != s.plan.begin() && std::prev(it)->origOffset + std::prev(it)->length > offset) {
        --it;
    }

    uint64_t cursor = offset;
    while (cursor < end) {
        // No backup holds what lies before the next piece, so it reads as zeros.
        const uint64_t next = (it == s.plan.end()) ? end : std::min(it->origOffset, end);
        if (next > cursor) {
            std::memset(pOut + (cursor - offset), 0, next - cursor);
            cursor = next;
            continue;
        }

        const size_t i = static_cast<size_t>(it - s.plan.begin());
        const uint32_t k = s.chunkOfPiece[i];

        // The caller has moved on to chunk k, so the chunk it read before no longer needs to stay.
        bool again = false;
        bool passing = false;
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            again = (s.current == static_cast<int64_t>(k));
            s.current = k;
            if (!readAhead && static_cast<int64_t>(k) > s.frontier) {
                s.advanceRun(k);
            }
            passing = sequential && s.largeFile;

            uint32_t window = s.depth;
            if (!readAhead) {
                window = (sequential && s.runChunks > 1)
                    ? std::min<uint32_t>(s.depth, 1u << std::min<uint32_t>(s.runChunks - 2, 16)) : 0;
            }

            s.frontier = std::max<int64_t>(s.frontier, k);
            s.schedule(static_cast<uint32_t>(s.frontier), window, i);
        }

        auto data = s.acquire(k, passing, again);
        if (!data) {
            return false;
        }

        const uint64_t skip = cursor - it->origOffset;
        const uint64_t count = std::min<uint64_t>(it->length - skip, end - cursor);
        std::memcpy(pOut + (cursor - offset), data->data() + it->offset + skip, count);
        cursor += count;

        // In ReadAhead mode a chunk goes once its last piece has been read to the end.
        if (s.options.mode == ChainReadMode::ReadAhead && i == s.chunks[k].lastPiece &&
            skip + count == it->length) {
            std::lock_guard<std::mutex> lock(s.mutex);
            s.erase(k);
        }

        ++it;
    }
    return true;
}

void Abr::ChainDecoder::cancel()
{
    if (!m_state) {
        return;
    }

    m_state->cancelled = true;
    m_state->giveUp = true;
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->dropQueued();
    }
    m_state->loaded.notify_all();
}

Abr::ChainReadStats Abr::ChainDecoder::stats() const
{
    if (!m_state) {
        return ChainReadStats();
    }

    std::lock_guard<std::mutex> lock(m_state->mutex);
    return m_state->stats;
}
