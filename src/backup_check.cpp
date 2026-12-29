// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The check of a stored backup against its checksums
//
#include "abr_check.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <new>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include "merged_read.h"

namespace
{
    // How often a caller that waits looks for a request to stop
    constexpr std::chrono::milliseconds kStopPoll{200};

    // Chunks that one request reads.
    struct Batch {
        uint32_t first;
        uint32_t count;
        Abr::MergedRead read;
    };

    std::vector<Batch> planReads(const std::vector<Abr::Range> &stored, uint32_t limit)
    {
        std::vector<Batch> batches;
        for (uint32_t i = 0; i < stored.size(); ++i) {
            if (!batches.empty() && batches.back().read.add(stored[i], limit)) {
                ++batches.back().count;
            } else {
                batches.push_back({i, 1, Abr::MergedRead(stored[i])});
            }
        }
        return batches;
    }

    class MergedCheck
    {
    public:
        MergedCheck(Abr::IRestore &backup, std::vector<Abr::Range> stored, uint32_t limit)
            : m_backup(backup)
            , m_stored(std::move(stored))
            , m_batches(planReads(m_stored, limit))
            , m_intact(m_stored.size(), 0)
            , m_done(m_batches.size(), 0)
        {}

        ~MergedCheck()
        {
            m_stop = true;
            for (std::thread &thread : m_threads) {
                thread.join();
            }
        }

        bool run(uint32_t threads, const std::function<bool()> &stopRequested, const Abr::RangeChecked &onRange)
        {
            start(threads);

            std::vector<char> buffer;
            for (size_t b = 0; b < m_batches.size(); ++b) {
                if (m_threads.empty()) {
                    check(m_batches[b], buffer);
                } else {
                    std::unique_lock<std::mutex> lock(m_mutex);
                    while (!m_changed.wait_for(lock, kStopPoll, [this, b] { return m_done[b] != 0; })) {
                        if (stopRequested()) {
                            return false;
                        }
                    }
                }

                const uint32_t end = m_batches[b].first + m_batches[b].count;
                for (uint32_t i = m_batches[b].first; i < end; ++i) {
                    if (stopRequested()) {
                        return false;
                    }
                    const bool intact = m_intact[i] || m_backup.checkDataRange(i, m_alone);
                    if (!intact && (stopRequested() || m_backup.storageIsDown())) {
                        return false;
                    }
                    onRange(i, intact);
                }
            }
            return true;
        }

    private:
        // With fewer threads than asked for the check is slower, and without any the caller's thread does it.
        void start(uint32_t threads)
        {
            const size_t count = std::min<size_t>(threads, m_batches.size());
            try {
                for (size_t t = 0; t < count; ++t) {
                    m_threads.emplace_back([this] { work(); });
                }
            } catch (const std::system_error &) {
            }
        }

        void work()
        {
            std::vector<char> buffer;
            for (size_t b = m_next++; b < m_batches.size() && !m_stop; b = m_next++) {
                check(m_batches[b], buffer);
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_done[b] = 1;
                }
                m_changed.notify_all();
            }
        }

        // Marks the chunks that are intact. The others are left to the read of their own, which also says why.
        void check(const Batch &batch, std::vector<char> &buffer)
        {
            try {
                if (buffer.size() < batch.read.length()) {
                    buffer.resize(batch.read.length());
                }
            } catch (const std::bad_alloc &) {
                return;
            }

            std::string error;
            if (!m_backup.readStored(batch.read.offset(), batch.read.length(), buffer.data(), error, m_stop)) {
                return;
            }
            for (uint32_t i = batch.first; i < batch.first + batch.count; ++i) {
                m_intact[i] = m_backup.checkStored(i, buffer.data() + (m_stored[i].offset - batch.read.offset()));
            }
        }

        Abr::IRestore &m_backup;
        const std::vector<Abr::Range> m_stored;
        const std::vector<Batch> m_batches;
        std::vector<uint8_t> m_intact; // by chunk, written before the batch is done
        std::vector<uint8_t> m_done;   // by batch, guarded by the mutex
        std::vector<char> m_alone;

        std::mutex m_mutex;
        std::condition_variable m_changed;
        std::atomic<size_t> m_next{0};
        std::atomic<bool> m_stop{false};
        std::vector<std::thread> m_threads;
    };
}

bool Abr::checkDataRanges(IRestore &backup, uint32_t threads, const std::function<bool()> &stopRequested,
                          const RangeChecked &onRange)
{
    std::vector<Range> stored;
    const uint32_t limit = backup.maxMergedRead();

    if (limit && backup.getStoredRanges(stored)) {
        return MergedCheck(backup, std::move(stored), limit).run(threads, stopRequested, onRange);
    }

    std::vector<Range> ranges;
    if (!backup.getDataRanges(ranges)) {
        return false;
    }
    std::vector<char> buffer;
    for (uint32_t i = 0; i < ranges.size(); ++i) {
        if (stopRequested()) {
            return false;
        }
        onRange(i, backup.checkDataRange(i, buffer));
    }
    return true;
}
