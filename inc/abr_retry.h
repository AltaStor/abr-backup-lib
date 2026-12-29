// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Trying a request again for as long as a busy storage may need
//
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <random>
#include <string>
#include <thread>
#include <utility>

namespace Abr
{
    struct RetryTimes {
        std::chrono::milliseconds firstPause{2000};    // each further pause is twice as long
        std::chrono::milliseconds longestPause{10000};
        std::chrono::milliseconds total{45000};        // no attempt starts later than this after the first one
        std::chrono::milliseconds rest{300000};        // how long no request waits after one that waited in vain
    };

    enum class AttemptResult {
        Done,
        Busy,  // a temporary error, worth another attempt
        Failed
    };

    //
    // Repeats requests that fail with a temporary error, with pauses that grow.
    //
    // A storage refuses requests in bursts of seconds, longer than the few attempts of its client take, and a single
    // request that is lost can cost a backup of hours. A storage that is down for good must not hold up every request
    // for the whole time, though. Neither must an object that is damaged on the storage's side, where some reads fail
    // like this for ever while others succeed. So after a wait in vain requests get one attempt for a while.
    //
    // Requests may run on several threads at once.
    //
    class RequestRetry
    {
    public:
        // stopRequested is asked during the pauses, from any thread. True ends them.
        explicit RequestRetry(const RetryTimes &times = RetryTimes(), std::function<bool()> stopRequested = nullptr)
            : m_times(times)
            , m_stopRequested(std::move(stopRequested))
        {
        }

        // Calls attempt() until it is done or fails for good, the time is up, or a stop is requested. pStop is one more
        // way to request it, for this request only. pWaited gets how long the request was tried.
        AttemptResult run(const std::function<AttemptResult()> &attempt, const std::atomic<bool> *pStop = nullptr,
                          std::chrono::milliseconds *pWaited = nullptr)
        {
            const auto begin = Clock::now();
            const bool waits = !resting();
            auto pause = m_times.firstPause;

            AttemptResult result = attempt();
            while (result == AttemptResult::Busy && waits && !stopped(pStop)) {
                const auto next = Clock::now() + spread(pause);
                if (next - begin > m_times.total) {
                    m_restUntil = (Clock::now() + m_times.rest).time_since_epoch().count();
                    break;
                }
                if (!sleepUntil(next, pStop)) {
                    break;
                }
                pause = std::min<std::chrono::milliseconds>(pause * 2, m_times.longestPause);
                result = attempt();
            }

            if (pWaited) {
                *pWaited = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - begin);
            }
            return result;
        }

        // Whether a request waited in vain a short while ago
        bool resting() const
        {
            return Clock::now().time_since_epoch().count() < m_restUntil;
        }

    private:
        using Clock = std::chrono::steady_clock;

        bool stopped(const std::atomic<bool> *pStop) const
        {
            return (pStop && *pStop) || (m_stopRequested && m_stopRequested());
        }

        // Threads that were refused together come back at different times, after half of the pause at least.
        static std::chrono::milliseconds spread(std::chrono::milliseconds pause)
        {
            thread_local std::minstd_rand random(std::random_device{}());
            return std::chrono::milliseconds(
                std::uniform_int_distribution<long long>(pause.count() / 2, pause.count())(random));
        }

        bool sleepUntil(Clock::time_point end, const std::atomic<bool> *pStop) const
        {
            for (auto now = Clock::now(); now < end; now = Clock::now()) {
                if (stopped(pStop)) {
                    return false;
                }
                std::this_thread::sleep_for(std::min<Clock::duration>(end - now, std::chrono::milliseconds(100)));
            }
            return !stopped(pStop);
        }

        const RetryTimes m_times;
        const std::function<bool()> m_stopRequested;
        std::atomic<Clock::rep> m_restUntil{0};
    };
}
