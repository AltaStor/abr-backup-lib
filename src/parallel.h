// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The same piece of work for many items, on a few threads
//
#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace Abr
{
    // Runs a piece of work for every number below count on a few threads, and ends early when one fails or the
    // caller asks for a stop. False for a failure, whose reason is the first that came.
    inline bool forEach(size_t count, uint32_t threads, const std::function<bool()> &stopRequested,
                        const std::function<bool(size_t, std::string &)> &work, std::string &error)
    {
        std::atomic<size_t> next{0};
        std::atomic<bool> failed{false};
        std::mutex lock;
        const auto run = [&] {
            for (size_t i = next++; i < count && !failed; i = next++) {
                if (stopRequested && stopRequested()) {
                    return;
                }
                std::string problem;
                if (!work(i, problem)) {
                    std::lock_guard<std::mutex> oneAtATime(lock);
                    if (!failed.exchange(true)) {
                        error = problem;
                    }
                }
            }
        };
        std::vector<std::thread> workers;
        for (uint32_t i = 1; i < std::min<size_t>(std::max<uint32_t>(threads, 1), count); ++i) {
            workers.emplace_back(run);
        }
        run();
        for (std::thread &worker : workers) {
            worker.join();
        }
        return !failed;
    }
}
