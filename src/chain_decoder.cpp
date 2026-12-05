// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A chain of backups read as the disk it restores to, its stored chunks fetched and decoded on several threads
//
#include "abr_chain.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <iostream>
#include <iterator>
#include <list>
#include <map>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <unordered_map>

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
// What changes after open is guarded by the mutex; loads run without it.
//
struct Abr::ChainDecoder::State
{
    struct Chunk {
        uint32_t backup;
        uint32_t range;
        uint32_t length;    // decoded size
        uint32_t lastPiece; // the last piece of the plan that reads from it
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
    uint64_t total = 0;
    uint64_t size = 0;
    uint32_t maxChunk = 0;
    uint64_t budgetBytes = 0;
    uint32_t budgetChunks = 0;
    uint32_t depth = 0; // chunks to fetch ahead, none without threads

    // Where the last read ended, how many reads in a row started near it, and the furthest chunk the run has
    // reached. The window ahead counts from there, so that a chunk split by a newer one, read again, does not queue
    // the chunks after it that were read and dropped already.
    uint64_t nextOffset = 0;
    uint32_t run = 0;
    int64_t frontier = -1;

    // Chunks the run has entered. In BlockCache mode the window ahead starts at one chunk and doubles with each, as
    // a run of small reads inside one chunk is as often a small file as the start of a large one.
    uint32_t runChunks = 0;

    std::mutex mutex;
    std::condition_variable loaded; // a chunk got ready or was given up, or the reads were cancelled
    std::condition_variable work;   // a chunk was queued, or the threads have to stop

    std::unordered_map<uint32_t, Entry> entries;
    std::list<uint32_t> lru;    // chunks read at least once, the most recent first
    std::list<uint32_t> ahead;  // chunks fetched ahead and not read yet, the oldest first
    std::deque<uint32_t> queue; // chunks to fetch ahead, in order; entries no longer queued are skipped
    uint64_t heldBytes = 0;     // of every entry, whatever its state
    uint32_t heldChunks = 0;
    int64_t current = -1;       // the chunk being read, never evicted, since the next read may want more of it
    int64_t scheduledFrom = -1; // the chunk the window ahead was last counted from, and its width
    uint32_t scheduledWindow = 0;
    bool stopping = false;
    std::atomic<bool> cancelled{false};
    ChainReadStats stats;

    std::vector<std::thread> threads;
    bool started = false;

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

    bool fits(uint32_t length) const
    {
        return heldBytes + length <= budgetBytes && heldChunks + 1 <= budgetChunks;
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

    // Evicts read chunks, the least recently used first, until one of the given length fits, keeping the chunk
    // read last and the one given. With passedOnly, as in ReadAhead mode, only chunks whose last piece lies behind
    // the given piece go: a chunk split by a newer backup's chunk is read again further on.
    bool evict(uint32_t length, int64_t keep, bool passedOnly, uint64_t piece)
    {
        auto it = lru.end();
        while (!fits(length) && it != lru.begin()) {
            --it;
            const int64_t k = *it;
            if (k == current || k == keep || (passedOnly && chunks[k].lastPiece >= piece)) {
                continue;
            }
            it = std::next(it);
            erase(static_cast<uint32_t>(k));
        }
        return fits(length);
    }

    // Room for a chunk the caller needs now. What was fetched ahead and not read goes after the read chunks, the
    // oldest first, and then what is still queued, the farthest first. The caller's chunk is loaded even when
    // nothing more can go: the budget is exceeded by it rather than the read refused.
    void makeRoom(uint32_t length)
    {
        evict(length, -1, false, 0);

        while (!fits(length) && !ahead.empty()) {
            erase(ahead.front());
        }

        for (auto it = queue.rbegin(); !fits(length) && it != queue.rend(); ++it) {
            auto entry = entries.find(*it);
            if (entry != entries.end() && entry->second.status == Status::Queued) {
                erase(*it);
            }
        }
    }

    void dropQueued()
    {
        for (uint32_t k : queue) {
            auto entry = entries.find(k);
            if (entry != entries.end() && entry->second.status == Status::Queued) {
                erase(k);
            }
        }
        queue.clear();
        scheduledFrom = -1;
    }

    // A read away from the run: what was queued for it goes, and what was fetched ahead for it is the first to be
    // evicted.
    void breakRun()
    {
        frontier = -1;
        dropQueued();
        while (!ahead.empty()) {
            const uint32_t k = ahead.front();
            place(k, entries[k], List::Lru, false);
        }
    }

    // Queues the chunks that follow k in the plan for the threads, as many as the window and the budget take.
    // Chunk k and the caller's current chunk stay.
    void schedule(uint32_t k, uint32_t window, uint64_t piece)
    {
        if (!window || (scheduledFrom == static_cast<int64_t>(k) && scheduledWindow >= window)) {
            return;
        }
        scheduledFrom = k;
        scheduledWindow = window;

        const uint64_t last = std::min<uint64_t>(chunks.size() - 1, uint64_t(k) + window);
        bool queued = false;

        for (uint64_t next = uint64_t(k) + 1; next <= last; ++next) {
            const uint32_t n = static_cast<uint32_t>(next);
            if (entries.count(n)) {
                continue;
            }

            const uint32_t length = chunks[n].length;
            if (!fits(length) && !evict(length, k, options.mode == ChainReadMode::ReadAhead, piece)) {
                break;
            }

            add(n, Status::Queued);
            queue.push_back(n);
            queued = true;
        }

        if (queued) {
            work.notify_all();
        }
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

    void worker()
    {
        std::unique_lock<std::mutex> lock(mutex);

        for (;;) {
            work.wait(lock, [this] { return stopping || !queue.empty(); });
            if (stopping) {
                return;
            }

            const uint32_t k = queue.front();
            queue.pop_front();

            // The caller may have taken the chunk over, or dropped it, since it was queued.
            auto it = entries.find(k);
            if (it == entries.end() || it->second.status != Status::Queued) {
                continue;
            }
            it->second.status = Status::Loading;

            lock.unlock();
            auto data = load(k, false);
            lock.lock();

            // A loading entry is removed by its loader alone, so it is still there.
            it = entries.find(k);
            if (!data || stopping) {
                erase(k);
            } else {
                it->second.status = Status::Ready;
                it->second.data = std::move(data);
                it->second.unread = true;
                place(k, it->second, List::Ahead, false);
                ++stats.chunkLoads;
                ++stats.prefetched;
                stats.bytesDecoded += chunks[k].length;
            }
            loaded.notify_all();
        }
    }

    // The decoded chunk k, from memory, from a thread that is fetching it, or loaded here. With sequential, the read
    // is part of a run; with again, the read before it read the same chunk.
    std::shared_ptr<const std::vector<uint8_t>> acquire(uint32_t k, bool sequential, bool again)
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
                // A chunk a sequential run reads goes in cold, so that a large file read once does not push out what
                // random reads keep coming back to.
                place(k, entry, List::Lru, !sequential);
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
                loaded.wait(lock);
                continue;
            }

            ++stats.hits;
            entry.unread = false;
            if (sequential || entry.list == List::Ahead) {
                // Read by a run, or fetched ahead for one: read once, it is the first to go.
                place(k, entry, List::Lru, false);
            } else if (!again) {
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
    for (size_t i = 0; i < backups.size(); ++i) {
        if (!backups[i]->getDataRanges(ranges[i])) {
            std::cerr << "Error: failed to read the data ranges of backup '" << backupName(names, i) << "'\n";
            return false;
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
            state->chunks.push_back({piece.backup, piece.range, length, 0});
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
            s.runChunks = 0;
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
        {
            std::lock_guard<std::mutex> lock(s.mutex);
            again = (s.current == static_cast<int64_t>(k));
            s.current = k;
            if (!again) {
                ++s.runChunks;
            }

            uint32_t window = s.depth;
            if (!readAhead) {
                window = sequential ? std::min<uint32_t>(s.depth, 1u << std::min<uint32_t>(s.runChunks - 1, 16)) : 0;
            }

            s.frontier = std::max<int64_t>(s.frontier, k);
            s.schedule(static_cast<uint32_t>(s.frontier), window, i);
        }

        auto data = s.acquire(k, sequential, again);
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
