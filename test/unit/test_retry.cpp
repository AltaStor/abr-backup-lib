// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::RequestRetry
//
// The times are short here, and only their lower limits are checked closely, so that a busy test machine fails nothing.
//

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <thread>
#include <vector>

#include "abr_retry.h"

namespace
{
    using Abr::AttemptResult;
    using Clock = std::chrono::steady_clock;
    using std::chrono::milliseconds;
    using std::chrono::seconds;

    // A storage that is busy for some attempts, or for ever, and keeps when each one came
    struct Storage
    {
        int busyFor = 1000000;
        AttemptResult then = AttemptResult::Done;
        std::vector<Clock::time_point> attempts;

        AttemptResult operator()()
        {
            attempts.push_back(Clock::now());
            return static_cast<int>(attempts.size()) <= busyFor ? AttemptResult::Busy : then;
        }
    };

    Abr::RetryTimes shortTimes()
    {
        Abr::RetryTimes times;
        times.firstPause = milliseconds(20);
        times.longestPause = milliseconds(40);
        times.total = seconds(30);
        return times;
    }

    TEST(RequestRetryTest, TriesAgainUntilTheStorageAnswers)
    {
        Abr::RequestRetry retry(shortTimes());
        Storage storage;
        storage.busyFor = 4;

        milliseconds waited{0};
        EXPECT_EQ(retry.run(std::ref(storage), nullptr, &waited), AttemptResult::Done);
        ASSERT_EQ(storage.attempts.size(), 5u);
        EXPECT_FALSE(retry.resting());

        // Each pause is twice as long as the one before, up to the longest, and lasts for half of that at least
        const std::vector<int> shortest = { 10, 20, 20, 20 };
        for (size_t i = 0; i < shortest.size(); ++i) {
            EXPECT_GE(storage.attempts[i + 1] - storage.attempts[i], milliseconds(shortest[i])) << "pause " << i;
        }
        EXPECT_GE(waited, milliseconds(70));
    }

    TEST(RequestRetryTest, AnErrorThatLastsIsNotTriedAgain)
    {
        Abr::RequestRetry retry(shortTimes());

        Storage missing;
        missing.busyFor = 0;
        missing.then = AttemptResult::Failed;
        EXPECT_EQ(retry.run(std::ref(missing)), AttemptResult::Failed);
        EXPECT_EQ(missing.attempts.size(), 1u);

        // The same after the storage was busy
        Storage refused;
        refused.busyFor = 1;
        refused.then = AttemptResult::Failed;
        EXPECT_EQ(retry.run(std::ref(refused)), AttemptResult::Failed);
        EXPECT_EQ(refused.attempts.size(), 2u);
        EXPECT_FALSE(retry.resting());
    }

    TEST(RequestRetryTest, NoAttemptStartsAfterTheTimeIsUp)
    {
        Abr::RetryTimes times = shortTimes();
        times.total = milliseconds(200);
        Abr::RequestRetry retry(times);
        Storage storage;

        EXPECT_EQ(retry.run(std::ref(storage)), AttemptResult::Busy);
        EXPECT_GE(storage.attempts.size(), 2u);
        EXPECT_LE(storage.attempts.size(), 11u); // the shortest pauses are 10 ms once, and 20 ms from then on
        EXPECT_TRUE(retry.resting());
    }

    TEST(RequestRetryTest, AfterAWaitInVainRequestsGetOneAttemptForAWhile)
    {
        Abr::RetryTimes times = shortTimes();
        times.total = milliseconds(0);
        times.rest = milliseconds(300);
        Abr::RequestRetry retry(times);

        Storage first;
        EXPECT_EQ(retry.run(std::ref(first)), AttemptResult::Busy);
        ASSERT_TRUE(retry.resting());

        Storage second;
        EXPECT_EQ(retry.run(std::ref(second)), AttemptResult::Busy);
        EXPECT_EQ(second.attempts.size(), 1u);

        std::this_thread::sleep_for(milliseconds(350));
        EXPECT_FALSE(retry.resting());
    }

    TEST(RequestRetryTest, AStopEndsThePause)
    {
        Abr::RetryTimes times;
        times.firstPause = seconds(40);
        times.total = seconds(1000);

        std::atomic<bool> stop{false};
        Abr::RequestRetry stoppedByAll(times, [&] { return stop.load(); });
        Abr::RequestRetry stoppedAlone(times);

        for (const bool alone : { false, true }) {
            stop = false;
            Storage storage;
            const auto begin = Clock::now();
            std::thread stopper([&] {
                std::this_thread::sleep_for(milliseconds(50));
                stop = true;
            });
            EXPECT_EQ(alone ? stoppedAlone.run(std::ref(storage), &stop) : stoppedByAll.run(std::ref(storage)),
                      AttemptResult::Busy);
            stopper.join();

            EXPECT_EQ(storage.attempts.size(), 1u);
            EXPECT_LT(Clock::now() - begin, seconds(15));
        }

        // A request that was stopped says nothing about the storage
        EXPECT_FALSE(stoppedByAll.resting());
        EXPECT_FALSE(stoppedAlone.resting());
    }
}
