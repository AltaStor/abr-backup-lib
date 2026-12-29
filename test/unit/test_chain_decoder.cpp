// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::buildChainPlan and Abr::ChainDecoder
//
// Most tests read one small chain: a full backup of eight 16 KiB chunks with a hole where the sixth would be, and an
// incremental whose one chunk lands in the middle of the full backup's third chunk and splits it in two. Every read
// is checked against the image that applying the two backups in turn gives.
//

#include <gtest/gtest.h>

#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "abr_chain.h"

#include "core_fixture.h"
#include "memory_backend.h"
#include "test_support.h"

namespace
{
    constexpr uint32_t kChunk = 0x4000;

    // Opens once the test says so; reads that wait on it stand for a slow or stalled repository.
    class Gate
    {
    public:
        void wait()
        {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_changed.wait(lock, [this] { return m_open; });
        }

        void open()
        {
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_open = true;
            }
            m_changed.notify_all();
        }

    private:
        std::mutex m_mutex;
        std::condition_variable m_changed;
        bool m_open = false;
    };

    // Polls until the condition holds or five seconds pass.
    bool waitFor(const std::function<bool()> &condition)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!condition()) {
            if (std::chrono::steady_clock::now() > deadline) {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return true;
    }

    class ChainDecoderTest : public ut::CoreTest
    {
    protected:
        // Chunks of the full backup by their place in the image; the sixth is a hole.
        const std::vector<uint32_t> kFullChunks = {0, 1, 2, 3, 4, 6, 7};

        // The incremental's one chunk, in the middle of the full backup's third chunk.
        static constexpr uint64_t kIncOffset = 2 * kChunk + 0x1000;
        static constexpr uint32_t kIncLength = 0x1000;

        Abr::BackupInfo chainInfo(bool incremental) const
        {
            Abr::BackupInfo info = ut::defaultInfo();
            // Nine chunks long, so the last one reads as zeros too.
            info.sectors = 9 * kChunk / 512;
            info.maxDataBlock = kChunk;
            info.compression = m_compression;
            info.encryption = m_key.empty() ? 0 : 1;
            info.incremental = incremental ? 1 : 0;
            return info;
        }

        // Writes the full backup and the incremental, and the image they restore to.
        void writeChain()
        {
            std::vector<NamedRange> full;
            for (uint32_t c : kFullChunks) {
                full.push_back({uint64_t(c) * kChunk, ut::randomBuffer(kChunk, 100 + c)});
            }
            writeBackup(chainInfo(false), full, m_key, "full");

            const std::vector<NamedRange> inc = {{kIncOffset, ut::randomBuffer(kIncLength, 200)}};
            writeBackup(chainInfo(true), inc, m_key, "inc");

            m_image.assign(9 * kChunk, 0);
            for (const auto &range : full) {
                std::copy(range.second.begin(), range.second.end(), m_image.begin() + range.first);
            }
            for (const auto &range : inc) {
                std::copy(range.second.begin(), range.second.end(), m_image.begin() + range.first);
            }
        }

        std::vector<std::shared_ptr<Abr::IRestore>> openChain(const std::vector<std::string> &names = {"full", "inc"})
        {
            std::vector<std::shared_ptr<Abr::IRestore>> backups;
            for (const auto &name : names) {
                std::shared_ptr<ut::MemoryRestore> restore = newRestore();
                EXPECT_TRUE(restore->open(kPath, name, m_key)) << name;
                backups.push_back(restore);
            }
            return backups;
        }

        bool openDecoder(Abr::ChainDecoder &decoder, const Abr::ChainReadOptions &options)
        {
            return decoder.open(openChain(), {"full", "inc"}, options);
        }

        // Reads the whole image in steps of the given size.
        std::vector<char> readAll(Abr::ChainDecoder &decoder, uint32_t step)
        {
            std::vector<char> image(decoder.size());
            for (uint64_t offset = 0; offset < image.size(); offset += step) {
                const uint32_t count = static_cast<uint32_t>(std::min<uint64_t>(step, image.size() - offset));
                EXPECT_TRUE(decoder.read(offset, count, image.data() + offset)) << "at " << offset;
            }
            return image;
        }

        // The chunk of the full backup at the given place in the image, as "file@offset" in the data file, which is
        // how a read hook sees it.
        std::string chunkKey(const std::string &name, uint64_t origOffset)
        {
            for (const auto &record : readRecords(name)) {
                if (record.orig_offset == origOffset) {
                    return dataFile(name) + "@" + std::to_string(record.chunk_offset);
                }
            }
            ADD_FAILURE() << "no chunk of '" << name << "' at " << origOffset;
            return "";
        }

        std::string fullChunk(uint32_t c)
        {
            return chunkKey("full", uint64_t(c) * kChunk);
        }

        // Records every chunk load, in the order the reads reach the repository.
        void recordLoads()
        {
            repo.beforeRead = [this](const std::string &name, uint64_t offset, uint32_t) {
                std::lock_guard<std::mutex> lock(m_loadsMutex);
                m_loads.push_back(name + "@" + std::to_string(offset));
                return true;
            };
        }

        int loadsOf(const std::string &key)
        {
            std::lock_guard<std::mutex> lock(m_loadsMutex);
            return static_cast<int>(std::count(m_loads.begin(), m_loads.end(), key));
        }

        std::vector<char> m_image;
        std::string m_key;
        uint8_t m_compression = 0;

        std::mutex m_loadsMutex;
        std::vector<std::string> m_loads;
    };

    Abr::ChainReadOptions readAhead(uint32_t threads = 4, uint32_t depth = 8)
    {
        Abr::ChainReadOptions options;
        options.mode = Abr::ChainReadMode::ReadAhead;
        options.threads = threads;
        options.readAhead = depth;
        return options;
    }

    Abr::ChainReadOptions blockCache(uint32_t threads = 4, uint32_t chunks = 64, uint32_t depth = 8)
    {
        Abr::ChainReadOptions options;
        options.mode = Abr::ChainReadMode::BlockCache;
        options.threads = threads;
        options.readAhead = depth;
        options.cacheChunks = chunks;
        return options;
    }

    //
    // The plan
    //

    TEST_F(ChainDecoderTest, PlanTakesEachBlockFromTheNewestBackup)
    {
        writeChain();
        auto backups = openChain();

        std::vector<Abr::ChainPiece> plan;
        uint64_t total = 0;
        ASSERT_TRUE(Abr::buildChainPlan(backups, {"full", "inc"}, plan, total));

        // The full backup's third chunk is read in two pieces around the incremental's chunk.
        ASSERT_EQ(plan.size(), 9u);
        EXPECT_EQ(total, 7u * kChunk);

        EXPECT_EQ(plan[2].origOffset, 2u * kChunk);
        EXPECT_EQ(plan[2].backup, 0u);
        EXPECT_EQ(plan[2].length, 0x1000u);

        EXPECT_EQ(plan[3].origOffset, kIncOffset);
        EXPECT_EQ(plan[3].backup, 1u);
        EXPECT_EQ(plan[3].length, kIncLength);

        EXPECT_EQ(plan[4].origOffset, kIncOffset + kIncLength);
        EXPECT_EQ(plan[4].backup, 0u);
        EXPECT_EQ(plan[4].range, plan[2].range);
        EXPECT_EQ(plan[4].offset, 0x2000u);
        EXPECT_EQ(plan[4].length, 0x2000u);

        // The hole stays out of the plan.
        EXPECT_EQ(plan[7].origOffset, 6u * kChunk);
    }

    //
    // Reading the image
    //

    TEST_F(ChainDecoderTest, ReadAheadReadsTheMergedImage)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead()));

        EXPECT_EQ(decoder.size(), m_image.size());
        EXPECT_EQ(decoder.planBytes(), 7u * kChunk);
        EXPECT_EQ(decoder.maxChunkLength(), kChunk);
        EXPECT_EQ(readAll(decoder, 0x1000), m_image);
    }

    TEST_F(ChainDecoderTest, BlockCacheReadsTheMergedImageAtRandom)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        // A cache of three chunks keeps evicting while the threads fetch ahead.
        ASSERT_TRUE(openDecoder(decoder, blockCache(4, 3, 2)));

        uint32_t seed = 7;
        auto next = [&seed]() {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            return seed;
        };

        std::vector<char> buf;
        for (int i = 0; i < 500; ++i) {
            const uint64_t offset = next() % m_image.size();
            const uint32_t length = static_cast<uint32_t>(std::min<uint64_t>(1 + next() % 0x6000,
                                                                             m_image.size() - offset));
            buf.assign(length, 'x');
            ASSERT_TRUE(decoder.read(offset, length, buf.data())) << "at " << offset;
            ASSERT_TRUE(std::equal(buf.begin(), buf.end(), m_image.begin() + offset)) << "at " << offset;
        }
    }

    TEST_F(ChainDecoderTest, AnEncryptedCompressedChainReadsTheSame)
    {
        m_key = "chain-key";
        m_compression = 3;
        writeChain();

        Abr::ChainDecoder ahead;
        ASSERT_TRUE(openDecoder(ahead, readAhead()));
        EXPECT_EQ(readAll(ahead, 0x3000), m_image);

        Abr::ChainDecoder cache;
        ASSERT_TRUE(openDecoder(cache, blockCache()));
        EXPECT_EQ(readAll(cache, 0x3000), m_image);
    }

    TEST_F(ChainDecoderTest, WithoutThreadsEveryChunkLoadsWhenItIsRead)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(0)));

        EXPECT_EQ(readAll(decoder, 0x1000), m_image);
        EXPECT_EQ(decoder.stats().prefetched, 0u);
        EXPECT_EQ(decoder.stats().chunkLoads, 8u);
    }

    TEST_F(ChainDecoderTest, AReadPastTheEndFails)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead()));

        std::vector<char> buf(0x2000);
        EXPECT_FALSE(decoder.read(m_image.size() - 0x1000, 0x2000, buf.data()));
        EXPECT_TRUE(decoder.read(m_image.size() - 0x1000, 0x1000, buf.data()));
    }

    TEST_F(ChainDecoderTest, ASingleBackupIsAChainOfOne)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(decoder.open(openChain({"full"}), {"full"}, readAhead()));

        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(2 * kChunk, kChunk, buf.data()));
        EXPECT_EQ(buf, ut::randomBuffer(kChunk, 102));
    }

    //
    // ReadAhead mode
    //

    TEST_F(ChainDecoderTest, ReadAheadDecodesEveryChunkOnce)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 3)));

        // Reads smaller than a piece: the split chunk is kept until its second piece has been read to the end.
        EXPECT_EQ(readAll(decoder, 0x800), m_image);

        const auto stats = decoder.stats();
        EXPECT_EQ(stats.chunkLoads, 8u);
        EXPECT_EQ(stats.prefetchUnused, 0u);
    }

    TEST_F(ChainDecoderTest, ReadAheadReadsThePlanPieceByPiece)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 2)));

        // As a copy reads the plan: whole pieces, and never the hole.
        std::vector<char> buf;
        for (const auto &piece : decoder.plan()) {
            buf.assign(piece.length, 0);
            ASSERT_TRUE(decoder.read(piece.origOffset, piece.length, buf.data()));
            ASSERT_TRUE(std::equal(buf.begin(), buf.end(), m_image.begin() + piece.origOffset));
        }

        const auto stats = decoder.stats();
        EXPECT_EQ(stats.chunkLoads, 8u);
        EXPECT_EQ(stats.prefetchUnused, 0u);
    }

    TEST_F(ChainDecoderTest, ReadAheadFetchesTheChunksThatFollowAlongThePlan)
    {
        writeChain();
        recordLoads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(1, 2)));

        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));

        // The next two chunks of the plan: the full backup's second and third.
        ASSERT_TRUE(waitFor([&] { return decoder.stats().prefetched == 2; }));
        EXPECT_EQ(loadsOf(fullChunk(1)), 1);
        EXPECT_EQ(loadsOf(fullChunk(2)), 1);
        EXPECT_EQ(loadsOf(chunkKey("inc", kIncOffset)), 0);

        // They are read from memory.
        ASSERT_TRUE(decoder.read(kChunk, kChunk, buf.data()));
        EXPECT_EQ(loadsOf(fullChunk(1)), 1);
        EXPECT_GE(decoder.stats().hits, 1u);
    }

    TEST_F(ChainDecoderTest, ReadAheadDropsAChunkOnceItHasBeenRead)
    {
        writeChain();
        recordLoads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(0)));

        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));
        ASSERT_TRUE(decoder.read(kChunk, kChunk, buf.data()));
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));

        EXPECT_EQ(loadsOf(fullChunk(0)), 2);
    }

    //
    // BlockCache mode
    //

    TEST_F(ChainDecoderTest, BlockCacheKeepsWhatRandomReadsComeBackTo)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(0)));

        std::vector<char> buf(0x1000);
        for (uint32_t c : {3u, 0u, 6u, 3u, 0u}) {
            ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, 0x1000, buf.data()));
        }

        const auto stats = decoder.stats();
        EXPECT_EQ(stats.chunkLoads, 3u);
        EXPECT_EQ(stats.hits, 2u);
    }

    TEST_F(ChainDecoderTest, BlockCacheEvictsTheLeastRecentlyUsedChunk)
    {
        writeChain();
        recordLoads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(0, 2)));

        std::vector<char> buf(0x1000);
        for (uint32_t c : {0u, 1u, 0u, 3u, 0u, 1u}) {
            ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, 0x1000, buf.data()));
        }

        // Chunk 1 was the least recently used when chunk 3 came in.
        EXPECT_EQ(loadsOf(fullChunk(0)), 1);
        EXPECT_EQ(loadsOf(fullChunk(1)), 2);
        EXPECT_EQ(loadsOf(fullChunk(3)), 1);
    }

    TEST_F(ChainDecoderTest, BlockCacheFetchesAheadOnlyWhileReadsFollowEachOther)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(2, 64, 2)));

        std::vector<char> buf(0x1000);
        for (uint32_t c : {6u, 0u, 4u}) {
            ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, 0x1000, buf.data()));
        }

        // A run inside the first chunk may be a small file.
        for (uint64_t offset = 0; offset < kChunk; offset += 0x1000) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        EXPECT_EQ(decoder.stats().prefetched, 0u);

        // Entering the second chunk, the run fetches one ahead, and entering the third one two.
        ASSERT_TRUE(decoder.read(kChunk, 0x1000, buf.data()));
        EXPECT_TRUE(waitFor([&] { return decoder.stats().prefetched == 1; }));
        ASSERT_TRUE(decoder.read(2 * kChunk, 0x1000, buf.data()));
        EXPECT_TRUE(waitFor([&] { return decoder.stats().prefetched == 3; }));
        EXPECT_EQ(decoder.stats().prefetchUnused, 0u);
    }

    TEST_F(ChainDecoderTest, GoingBackAndForthBetweenChunksKeepsThemDecoded)
    {
        writeChain();
        recordLoads();

        // Small files that lie on both sides of a chunk's end, read while the cache holds what earlier reads left.
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(0, 2)));

        std::vector<char> buf(0x1000);
        for (uint64_t offset : {7ull * kChunk, 4ull * kChunk, 0x1000ull, 0x2000ull}) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }
        for (int i = 0; i < 10; ++i) {
            ASSERT_TRUE(decoder.read(kChunk - 0x1000, 0x1000, buf.data()));
            ASSERT_TRUE(decoder.read(kChunk, 0x1000, buf.data()));
        }

        EXPECT_EQ(loadsOf(fullChunk(0)), 1);
        EXPECT_EQ(loadsOf(fullChunk(1)), 1);
    }

    TEST_F(ChainDecoderTest, GoingBackAndForthBetweenChunksFetchesNoMoreAhead)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(2, 64, 8)));

        std::vector<char> buf(0x1000);
        for (uint64_t offset = 0; offset < kChunk; offset += 0x1000) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }
        for (int i = 0; i < 10; ++i) {
            ASSERT_TRUE(decoder.read(kChunk, 0x1000, buf.data()));
            ASSERT_TRUE(decoder.read(kChunk - 0x1000, 0x1000, buf.data()));
        }

        // Only the second chunk was new to the run, so the window ahead is still one chunk.
        EXPECT_TRUE(waitFor([&] { return decoder.stats().prefetched == 1; }));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        EXPECT_EQ(decoder.stats().prefetched, 1u);
    }

    TEST_F(ChainDecoderTest, AReadAwayFromARunDropsWhatWasQueuedForIt)
    {
        writeChain();
        recordLoads();

        // The one thread is held in the incremental's chunk, so the full backup's fourth after it stays queued.
        Gate gate;
        std::atomic<bool> holding{false};
        const std::string held = chunkKey("inc", kIncOffset);
        auto record = repo.beforeRead;
        repo.beforeRead = [&, record](const std::string &name, uint64_t offset, uint32_t length) {
            if (name + "@" + std::to_string(offset) == held) {
                holding = true;
                gate.wait();
            }
            return record(name, offset, length);
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(1, 64, 3)));

        // A run through two chunks into the third, which fetches the two chunks after it.
        std::vector<char> buf(0x1000);
        for (uint64_t offset = 0; offset <= 2 * kChunk; offset += 0x1000) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }
        ASSERT_TRUE(waitFor([&] { return holding.load(); }));

        // The last chunk, far from the run.
        ASSERT_TRUE(decoder.read(7 * kChunk, 0x1000, buf.data()));
        // Close waits for the load the thread is in, and nothing is queued after it.
        gate.open();
        decoder.close();

        EXPECT_EQ(loadsOf(held), 1);
        EXPECT_EQ(loadsOf(fullChunk(3)), 0);
        EXPECT_EQ(loadsOf(fullChunk(4)), 0);
    }

    TEST_F(ChainDecoderTest, WhatWasFetchedAheadOutlivesAReadAwayFromTheRun)
    {
        writeChain();
        recordLoads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(2, 4, 1)));

        // A random read, and a run into its second chunk, which fetches the third one.
        std::vector<char> buf(0x1000);
        ASSERT_TRUE(decoder.read(6 * kChunk, 0x1000, buf.data()));
        for (uint64_t offset = 0; offset <= kChunk; offset += 0x1000) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }
        ASSERT_TRUE(waitFor([&] { return decoder.stats().prefetched == 1; }));

        // Two reads far away, with the cache full, and then the run goes on.
        ASSERT_TRUE(decoder.read(7 * kChunk, 0x1000, buf.data()));
        ASSERT_TRUE(decoder.read(4 * kChunk, 0x1000, buf.data()));
        ASSERT_TRUE(decoder.read(2 * kChunk, 0x1000, buf.data()));
        EXPECT_EQ(loadsOf(fullChunk(2)), 1);
    }

    TEST_F(ChainDecoderTest, ASequentialRunDoesNotPushOutWhatRandomReadsKeep)
    {
        writeChain();
        recordLoads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(2, 4, 2)));

        // The last chunk, far from the run and outside its window ahead.
        std::vector<char> buf(0x1000);
        ASSERT_TRUE(decoder.read(7 * kChunk, 0x1000, buf.data()));

        // A run over the first four chunks and the incremental's, more than the cache holds besides the last chunk.
        for (uint64_t offset = 0; offset < 4 * kChunk; offset += 0x1000) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }

        ASSERT_TRUE(decoder.read(7 * kChunk, 0x1000, buf.data()));
        EXPECT_EQ(loadsOf(fullChunk(7)), 1);
    }

    //
    // Storage that takes several chunks with one request
    //

    class MergedReadDecoderTest : public ChainDecoderTest
    {
    protected:
        MergedReadDecoderTest()
        {
            repo.maxMergedRead = 4 * 1024 * 1024;
        }

        // Records every read as "file@offset+length".
        void recordReads()
        {
            repo.beforeRead = [this](const std::string &name, uint64_t offset, uint32_t length) {
                std::lock_guard<std::mutex> lock(m_loadsMutex);
                m_loads.push_back(name + "@" + std::to_string(offset) + "+" + std::to_string(length));
                return true;
            };
        }

        // The read that takes the given chunks of the full backup, by their number in the index.
        std::string readOf(size_t first, size_t last)
        {
            const auto records = readRecords("full");
            const uint64_t begin = records[first].chunk_offset;
            const uint64_t end = records[last].chunk_offset + records[last].chunk_length;
            return dataFile("full") + "@" + std::to_string(begin) + "+" + std::to_string(end - begin);
        }

        // Reads the first chunk and waits until everything that follows it is there.
        void readTheFirstAndWaitForTheRest(Abr::ChainDecoder &decoder, uint64_t chunks)
        {
            std::vector<char> buf(0x1000);
            ASSERT_TRUE(decoder.read(0, 0x1000, buf.data()));
            ASSERT_TRUE(waitFor([&] { return decoder.stats().prefetched == chunks; }));
        }
    };

    TEST_F(MergedReadDecoderTest, NeighboursAreFetchedWithOneRead)
    {
        writeChain();
        recordReads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 2)));
        readTheFirstAndWaitForTheRest(decoder, 7);

        // The caller loads the first chunk. The incremental's chunk parts the full backup's reads, the hole does not.
        EXPECT_EQ(decoder.stats().storageReads, 4u);
        EXPECT_EQ(loadsOf(readOf(0, 0)), 1);
        EXPECT_EQ(loadsOf(readOf(1, 2)), 1);
        EXPECT_EQ(loadsOf(readOf(3, 6)), 1);

        EXPECT_EQ(readAll(decoder, 0x800), m_image);
        const auto stats = decoder.stats();
        EXPECT_EQ(stats.chunkLoads, 8u);
        EXPECT_EQ(stats.storageReads, 4u);
        EXPECT_EQ(stats.bytesRead, 7 * kChunk + kIncLength);
        EXPECT_EQ(stats.prefetchUnused, 0u);
    }

    TEST_F(MergedReadDecoderTest, EveryKindOfChainReadsTheSame)
    {
        for (const bool encrypted : {false, true}) {
            for (const uint8_t compression : {0, 3}) {
                SCOPED_TRACE(testing::Message() << "encrypted " << encrypted << ", compression " << int(compression));
                m_key = encrypted ? "chain-key" : "";
                m_compression = compression;
                repo.files.clear();
                writeChain();
                // Opened once, as deriving the key of an encrypted backup takes long.
                const auto backups = openChain();

                for (const auto &options : {readAhead(4, 8), readAhead(1, 1), readAhead(8, 2), readAhead(0),
                                            blockCache(4, 64, 8), blockCache(4, 3, 8)}) {
                    for (const uint32_t step : {0x800u, 0x3000u, 0x10000u}) {
                        Abr::ChainDecoder decoder;
                        ASSERT_TRUE(decoder.open(backups, {"full", "inc"}, options));
                        EXPECT_EQ(readAll(decoder, step), m_image);
                    }
                }
            }
        }
    }

    TEST_F(MergedReadDecoderTest, AReadIsNotLongerThanTheStorageTakes)
    {
        writeChain();
        repo.maxMergedRead = 2 * kChunk;
        std::atomic<uint32_t> longest{0};
        repo.beforeRead = [&](const std::string &, uint64_t, uint32_t length) {
            for (uint32_t seen = longest; seen < length && !longest.compare_exchange_weak(seen, length);) {
            }
            return true;
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 8)));
        readTheFirstAndWaitForTheRest(decoder, 7);
        EXPECT_EQ(longest, 2 * kChunk);
        EXPECT_EQ(readAll(decoder, 0x1000), m_image);
    }

    TEST_F(MergedReadDecoderTest, ReadsWaitForRoomInTheMemoryOfTheLargestChunks)
    {
        writeChain();
        // Two chunks ahead with room for four: a read of two holds its stored data too, so only one fits at a time.
        repo.maxMergedRead = kChunk;
        recordReads();

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 2)));
        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, 0x1000, buf.data()));
        ASSERT_TRUE(waitFor([&] { return decoder.stats().prefetched >= 2; }));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        EXPECT_LE(decoder.stats().prefetched, 3u);
        EXPECT_EQ(readAll(decoder, 0x1000), m_image);
    }

    TEST_F(MergedReadDecoderTest, AFailedReadLeavesItsChunksToReadsOfTheirOwn)
    {
        writeChain();
        recordReads();
        const std::string merged = readOf(3, 6);
        auto record = repo.beforeRead;
        repo.beforeRead = [&, record](const std::string &name, uint64_t offset, uint32_t length) {
            record(name, offset, length);
            return name + "@" + std::to_string(offset) + "+" + std::to_string(length) != merged;
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(1, 4)));
        ut::CerrCapture capture;
        readTheFirstAndWaitForTheRest(decoder, 3);
        EXPECT_EQ(readAll(decoder, 0x1000), m_image);
        decoder.close();

        // The message names the data ranges the read was for.
        const std::string log = capture.text();
        EXPECT_NE(log.find("data ranges 3 to 6 of backup 'full'"), std::string::npos) << log;
        EXPECT_EQ(loadsOf(merged), 1);
        for (size_t i = 3; i <= 6; ++i) {
            EXPECT_EQ(loadsOf(readOf(i, i)), 1) << i;
        }
    }

    TEST_F(MergedReadDecoderTest, ADamagedChunkFailsItsReadsAndNotItsNeighbours)
    {
        writeChain();
        ASSERT_TRUE(repo.corrupt(dataFile("full"), readRecords("full")[4].chunk_offset));

        for (const auto &options : {readAhead(2, 4), blockCache(2)}) {
            Abr::ChainDecoder decoder;
            ASSERT_TRUE(openDecoder(decoder, options));

            std::vector<char> buf(kChunk);
            for (uint32_t c : {0u, 1u, 2u, 3u}) {
                ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, kChunk, buf.data())) << c;
            }
            EXPECT_FALSE(decoder.read(4 * kChunk, kChunk, buf.data()));
            for (uint32_t c : {6u, 7u}) {
                ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, kChunk, buf.data())) << c;
                EXPECT_TRUE(std::equal(buf.begin(), buf.end(), m_image.begin() + uint64_t(c) * kChunk)) << c;
            }
        }
    }

    TEST_F(MergedReadDecoderTest, ADataFileCutShortFailsOnlyTheChunksItLacks)
    {
        writeChain();
        repo.find(dataFile("full"))->resize(readRecords("full")[6].chunk_offset + 1);

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 4)));
        std::vector<char> buf(7 * kChunk);
        ASSERT_TRUE(decoder.read(0, 7 * kChunk, buf.data()));
        EXPECT_TRUE(std::equal(buf.begin(), buf.end(), m_image.begin()));
        EXPECT_FALSE(decoder.read(7 * kChunk, kChunk, buf.data()));
    }

    TEST_F(MergedReadDecoderTest, AJumpForwardLeavesRoomToFetchAhead)
    {
        // One long full backup, so that the jump goes past everything fetched ahead.
        Abr::BackupInfo info = chainInfo(false);
        info.sectors = 64 * kChunk / 512;
        std::vector<NamedRange> ranges;
        for (uint32_t c = 0; c < 64; ++c) {
            ranges.push_back({uint64_t(c) * kChunk, ut::randomBuffer(kChunk, 300 + c)});
        }
        writeBackup(info, ranges, "", "full");
        repo.maxMergedRead = 2 * kChunk;

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(decoder.open(openChain({"full"}), {"full"}, readAhead(2, 4)));
        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));
        ASSERT_TRUE(waitFor([&] { return decoder.stats().prefetched >= 4; }));

        ASSERT_TRUE(decoder.read(40 * kChunk, kChunk, buf.data()));
        const uint64_t before = decoder.stats().prefetched;
        ASSERT_TRUE(decoder.read(41 * kChunk, kChunk, buf.data()));
        EXPECT_TRUE(waitFor([&] { return decoder.stats().prefetched > before; }));
        for (uint32_t c = 42; c < 64; ++c) {
            ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, kChunk, buf.data()));
            EXPECT_EQ(buf, ranges[c].second) << c;
        }
    }

    TEST_F(MergedReadDecoderTest, TheBlockCacheFetchesNoMoreAheadThanItsWindow)
    {
        writeChain();
        recordReads();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, blockCache(2, 64, 4)));

        // Random reads fetch their own chunk each.
        std::vector<char> buf(0x1000);
        for (uint32_t c : {6u, 0u, 3u}) {
            ASSERT_TRUE(decoder.read(uint64_t(c) * kChunk, 0x1000, buf.data()));
        }
        EXPECT_EQ(decoder.stats().prefetched, 0u);
        EXPECT_EQ(decoder.stats().storageReads, 3u);

        // A run that enters its second chunk fetches one ahead.
        for (uint64_t offset = 0; offset <= kChunk; offset += 0x1000) {
            ASSERT_TRUE(decoder.read(offset, 0x1000, buf.data()));
        }
        EXPECT_TRUE(waitFor([&] { return decoder.stats().prefetched == 1; }));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        EXPECT_EQ(decoder.stats().prefetched, 1u);
        EXPECT_EQ(loadsOf(readOf(2, 2)), 1);
    }

    TEST_F(MergedReadDecoderTest, CancelAndCloseEndAReadOfSeveralChunks)
    {
        writeChain();
        Gate gate;
        std::atomic<bool> holding{false};
        const uint64_t second = readRecords("full")[1].chunk_offset;
        repo.beforeRead = [&](const std::string &name, uint64_t offset, uint32_t) {
            if (name == dataFile("full") && offset == second) {
                holding = true;
                gate.wait();
            }
            return true;
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(1, 4)));
        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));
        ASSERT_TRUE(waitFor([&] { return holding.load(); }));

        bool readResult = true;
        std::thread reader([&] { readResult = decoder.read(kChunk, kChunk, buf.data()); });
        const bool waiting = waitFor([&] { return decoder.stats().waits == 1; });
        decoder.cancel();
        reader.join();
        EXPECT_TRUE(waiting);
        EXPECT_FALSE(readResult);

        gate.open();
        decoder.close();
        EXPECT_EQ(decoder.size(), 0u);
        EXPECT_EQ(repo.stoppedReads, 1);
    }

    TEST_F(MergedReadDecoderTest, AStopRequestEndsAReadThatWaits)
    {
        writeChain();
        Gate gate;
        std::atomic<bool> holding{false};
        const uint64_t second = readRecords("full")[1].chunk_offset;
        repo.beforeRead = [&](const std::string &name, uint64_t offset, uint32_t) {
            if (name == dataFile("full") && offset == second) {
                holding = true;
                gate.wait();
            }
            return true;
        };

        std::atomic<bool> stop{false};
        Abr::ChainReadOptions options = readAhead(1, 4);
        options.stopRequested = [&] { return stop.load(); };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, options));
        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));
        ASSERT_TRUE(waitFor([&] { return holding.load(); }));
        stop = true;
        EXPECT_FALSE(decoder.read(kChunk, kChunk, buf.data()));
        gate.open();
        decoder.close();
    }

    //
    // Failures, cancel and close
    //

    TEST_F(ChainDecoderTest, ACorruptChunkFailsItsReadsAndNoOther)
    {
        writeChain();

        // The first byte of the full backup's fourth chunk.
        const auto records = readRecords("full");
        ASSERT_TRUE(repo.corrupt(dataFile("full"), records[3].chunk_offset));

        for (const auto &options : {readAhead(2, 4), blockCache(2)}) {
            Abr::ChainDecoder decoder;
            ASSERT_TRUE(openDecoder(decoder, options));

            std::vector<char> buf(kChunk);
            EXPECT_FALSE(decoder.read(3 * kChunk, kChunk, buf.data()));
            ASSERT_TRUE(decoder.read(4 * kChunk, kChunk, buf.data()));
            EXPECT_TRUE(std::equal(buf.begin(), buf.end(), m_image.begin() + 4 * kChunk));
        }
    }

    TEST_F(ChainDecoderTest, AChunkThatFailedToLoadAheadIsLoadedAgainWhenRead)
    {
        writeChain();

        const std::string second = fullChunk(1);
        std::atomic<int> failures{0};
        repo.beforeRead = [&](const std::string &name, uint64_t offset, uint32_t) {
            // The first load of the second chunk fails, as a dropped connection would.
            return !(name + "@" + std::to_string(offset) == second && failures++ == 0);
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(1, 1)));

        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));
        ASSERT_TRUE(waitFor([&] { return failures > 0; }));

        ASSERT_TRUE(decoder.read(kChunk, kChunk, buf.data()));
        EXPECT_TRUE(std::equal(buf.begin(), buf.end(), m_image.begin() + kChunk));
        EXPECT_EQ(failures, 2);
    }

    TEST_F(ChainDecoderTest, CancelFailsAReadThatWaitsForAChunkInFlight)
    {
        writeChain();

        Gate gate;
        std::atomic<bool> holding{false};
        const std::string second = fullChunk(1);
        repo.beforeRead = [&](const std::string &name, uint64_t offset, uint32_t) {
            if (name + "@" + std::to_string(offset) == second) {
                holding = true;
                gate.wait();
            }
            return true;
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(1, 1)));

        std::vector<char> buf(kChunk);
        ASSERT_TRUE(decoder.read(0, kChunk, buf.data()));

        // The thread is stuck in the second chunk's load, and the reader waits for it.
        ASSERT_TRUE(waitFor([&] { return holding.load(); }));
        bool readResult = true;
        std::thread reader([&] { readResult = decoder.read(kChunk, kChunk, buf.data()); });
        const bool waiting = waitFor([&] { return decoder.stats().waits == 1; });

        decoder.cancel();
        reader.join();
        EXPECT_TRUE(waiting);
        EXPECT_FALSE(readResult);
        EXPECT_FALSE(decoder.read(0, kChunk, buf.data()));

        // Close waits for the load that is still running.
        gate.open();
        decoder.close();
    }

#ifndef _WIN32
    TEST_F(ChainDecoderTest, AChainOpenedBeforeAForkIsReadAfterIt)
    {
        writeChain();
        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(2, 2)));

        // nbdkit opens a chain on a file repository, then forks into the background and serves it from the child.
        // The child reads the image and finds chunks fetched ahead, so its threads run.
        const pid_t child = fork();
        ASSERT_NE(child, -1);
        if (child == 0) {
            std::vector<char> image(decoder.size());
            bool ok = decoder.read(0, kChunk, image.data());
            ok = ok && waitFor([&] { return decoder.stats().prefetched > 0; });
            ok = ok && decoder.read(kChunk, static_cast<uint32_t>(image.size() - kChunk), image.data() + kChunk);
            _exit(ok && image == m_image ? 0 : 1);
        }

        int status = 0;
        ASSERT_EQ(waitpid(child, &status, 0), child);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);
    }
#endif

    TEST_F(ChainDecoderTest, CloseWaitsForTheChunksBeingFetched)
    {
        writeChain();
        repo.beforeRead = [](const std::string &, uint64_t, uint32_t) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            return true;
        };

        Abr::ChainDecoder decoder;
        ASSERT_TRUE(openDecoder(decoder, readAhead(4, 8)));

        std::vector<char> buf(0x1000);
        ASSERT_TRUE(decoder.read(0, 0x1000, buf.data()));
        decoder.close();

        // Closed, the decoder has let the backups go, and the fixture checks that their files are closed.
        EXPECT_EQ(decoder.size(), 0u);
        EXPECT_FALSE(decoder.read(0, 0x1000, buf.data()));
    }
}
