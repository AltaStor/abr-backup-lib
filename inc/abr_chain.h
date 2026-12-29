// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A chain of backups read as the disk it restores to, its stored chunks fetched and decoded on several threads
//
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "abr_backup.h"

namespace Abr
{
    // One run of bytes of the merged image, and the data range of the backup it comes from.
    struct ChainPiece {
        uint64_t origOffset; // offset in the image
        uint32_t backup;     // index in the chain, the oldest backup first
        uint32_t range;      // data range index within that backup
        uint32_t offset;     // offset within that data range
        uint32_t length;
    };

    // Works out where every block of the merged image comes from, without reading any data.
    // A block comes from the newest backup that holds it, which is what a restore that applies the backups in turn
    // leaves on the disk. The plan is sorted by image offset, has no overlaps, and total is the sum of its lengths.
    bool buildChainPlan(const std::vector<std::shared_ptr<IRestore>>& backups, const std::vector<std::string>& names,
                        std::vector<ChainPiece>& plan, uint64_t& total);

    enum class ChainReadMode {
        // For a caller that reads the image once in the plan's order, as restores and copies do.
        // Chunks are fetched ahead of the caller along the plan and dropped once their last piece has been read.
        ReadAhead,

        // For random access, as file-level restore reads a disk.
        // Decoded chunks are kept by least recent use, and fetched ahead only while reads move on from chunk to chunk.
        BlockCache,
    };

    struct ChainReadOptions {
        ChainReadMode mode = ChainReadMode::ReadAhead;

        // Threads that fetch and decode chunks ahead of the caller.
        // With none, every chunk is read on the caller's thread when it is needed.
        uint32_t threads = 4;

        // The most chunks fetched ahead of the caller at a time.
        // In ReadAhead mode, storage that takes several chunks with one request gets more of them ahead when they are
        // small, as many as take the memory of this many of the largest.
        uint32_t readAhead = 8;

        // Bounds of the block cache, the first one reached counts.
        // ReadAhead mode keeps only the chunks it fetched ahead and the ones being read.
        uint64_t cacheBytes = 256ull * 1024 * 1024;
        uint32_t cacheChunks = 64;

        // Asked now and then while a read waits for a chunk that is being fetched. True cancels the reads.
        std::function<bool()> stopRequested;
    };

    struct ChainReadStats {
        uint64_t reads = 0;          // read() calls
        uint64_t chunkLoads = 0;     // chunks fetched and decoded, ahead or on demand
        uint64_t bytesDecoded = 0;   // their decoded size
        uint64_t storageReads = 0;   // reads of the data files, each of one chunk or of several neighbours
        uint64_t bytesRead = 0;      // their size
        uint64_t hits = 0;           // chunk lookups served by a chunk already decoded
        uint64_t waits = 0;          // lookups that waited for a chunk being fetched ahead
        uint64_t prefetched = 0;     // chunks fetched ahead
        uint64_t prefetchUnused = 0; // chunks fetched ahead and dropped before anything read them
    };

    //
    // Reads a chain as the disk it restores to: a block comes from the newest backup that holds it, and a block that no
    // backup holds reads as zeros.
    //
    // Every stored chunk is read, checked and decoded whole, however little of it a read wants, and on S3 it costs
    // a request with the endpoint's latency. The decoder keeps decoded chunks for the reads that follow and fetches
    // the next ones on its threads, so requests overlap and Zstd and AES run on several cores.
    // Chunks that follow each other in the plan and lie side by side in a data file on S3 are fetched ahead with one
    // request. When it fails, each of them is loaded on its own once the caller comes to it.
    //
    // One caller reads at a time, as with IRestore; cancel() may come from another thread.
    // The threads start with the first read, so that a process may open a chain and then fork, as nbdkit does.
    // The backups stay the caller's: the decoder never closes them, and has to be closed before they are.
    //
    class ChainDecoder
    {
    public:
        ChainDecoder();
        ~ChainDecoder();

        ChainDecoder(const ChainDecoder&) = delete;
        ChainDecoder& operator=(const ChainDecoder&) = delete;

        // Takes the open backups of a chain, the oldest first, and works out the plan.
        bool open(const std::vector<std::shared_ptr<IRestore>>& backups, const std::vector<std::string>& names,
                  const ChainReadOptions& options = ChainReadOptions());

        // Stops the threads, waits for the chunks they are fetching and drops every decoded chunk.
        void close();

        // The image size in bytes.
        uint64_t size() const;

        const std::vector<ChainPiece>& plan() const;

        // Bytes the plan holds data for.
        uint64_t planBytes() const;

        // The largest decoded chunk of the chain, which is as much as one decode yields.
        uint32_t maxChunkLength() const;

        bool read(uint64_t offset, uint32_t length, void* pBuf);

        // Drops the chunks queued to be fetched ahead and makes every read from now on fail.
        void cancel();

        ChainReadStats stats() const;

    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
}
