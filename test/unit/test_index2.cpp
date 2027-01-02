// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the index of backup format version 2
//
// An index is all there is of a backup besides the blocks its store shares with others: the names of the disk's blocks,
// the store they are in and the parent the backup builds on. The tests write indexes and read them back, rebuild their
// checksums and their MAC by hand, and make sure that an index that breaks a rule of the format is refused, also when
// whoever made it put every checksum right.
//

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

#include <zstd.h>

#include "crc32c/crc32c.h"

#include "block_test_support.h"
#include "index2.h"
#include "store_description.h"

using Abr::BlockRecord;
using Abr::Index2Info;
using Abr::IndexHeader2;
using bt::Bytes;

namespace
{
    const uint32_t kBlockSize = 1024 * 1024;
    const uint64_t kImageSize = 10ull * 1024 * 1024 * 1024;
    const uint8_t kStoreId[16] = {0x7f, 0xaa, 0x1c, 0x5a, 0x90, 0x83, 0x4c, 0xad,
                                  0x8e, 0xbb, 0x2d, 0x01, 0xd8, 0x83, 0xb8, 0xc1};
    const std::string kStore = "../../.blocks/7faa1c5a-9083-4cad-8ebb-2d01d883b8c1";

    Index2Info fullInfo()
    {
        Index2Info info;
        info.imageSize = kImageSize;
        info.blockSize = kBlockSize;
        info.level = 3;
        info.newBlocks = 7;
        info.newStoredSize = 123456;
        memcpy(info.storeId, kStoreId, sizeof(kStoreId));
        info.store = kStore;
        info.writer = "abr-unit-test 27.01";
        return info;
    }

    // A full index of a disk large enough for the given number of records three blocks apart
    Index2Info largeInfo(size_t records)
    {
        Index2Info info = fullInfo();
        info.imageSize = 4ull * records * kBlockSize;
        return info;
    }

    Index2Info incrementalInfo()
    {
        Index2Info info = fullInfo();
        info.kind = Abr::INDEX_INCREMENTAL;
        info.parent = "../session-1/scsi0";
        const Bytes digest = bt::noise(32, 42);
        memcpy(info.parentDigest, digest.data(), 32);
        return info;
    }

    Index2Info encrypted(Index2Info info)
    {
        info.encrypted = true;
        info.nameAlgorithm = Abr::NAME_HMAC_SHA256;
        return info;
    }

    BlockRecord record(uint64_t block, uint32_t seed)
    {
        BlockRecord made;
        made.block = block;
        const Bytes name = bt::noise(32, seed + 1);
        memcpy(made.name, name.data(), 32);
        return made;
    }

    // A record that says that the block holds zeros now
    BlockRecord zeros(uint64_t block)
    {
        BlockRecord made;
        made.block = block | Abr::RECORD_ZEROS;
        return made;
    }

    // Every third block of the disk from the given one on
    std::vector<BlockRecord> someRecords(size_t count, uint64_t first = 0)
    {
        std::vector<BlockRecord> records;
        for (size_t i = 0; i < count; ++i) {
            records.push_back(record(first + 3 * i, static_cast<uint32_t>(i)));
        }
        return records;
    }

    bool sameRecords(const std::vector<BlockRecord> &first, const std::vector<BlockRecord> &second)
    {
        return first.size() == second.size()
            && (first.empty() || memcmp(first.data(), second.data(), first.size() * sizeof(BlockRecord)) == 0);
    }

    struct Built
    {
        Bytes file;
        std::string digest;
        std::string error;
        bool ok = false;

        IndexHeader2 header() const
        {
            IndexHeader2 found;
            memcpy(&found, file.data(), sizeof(found));
            return found;
        }

        Bytes packed() const { return Bytes(file.begin() + 4096, file.end()); }
    };

    Built build(const Index2Info &info, const std::vector<BlockRecord> &records, const Bytes &indexKey = {})
    {
        Built built;
        const uint8_t *key = indexKey.empty() ? nullptr : indexKey.data();
        built.ok = Abr::buildIndex(info, records, key, built.file, built.digest, built.error);
        return built;
    }

    struct Scanned
    {
        std::vector<BlockRecord> records;
        Index2Info info;
        std::string digest;
        std::string error;
        bool ok = false;
    };

    // Reads an index file the way a reader does: the header, then the rest in pieces of the given size
    Scanned scan(const Bytes &file, size_t piece = 65536, const Bytes &indexKey = {})
    {
        Scanned scanned;
        Abr::IndexScanner scanner;
        const uint8_t *key = indexKey.empty() ? nullptr : indexKey.data();
        if (file.size() < 4096 || !scanner.begin(file.data(), key, scanned.error)) {
            return scanned;
        }
        scanned.info = scanner.info();
        for (size_t at = 4096; at < file.size(); at += piece) {
            if (!scanner.feed(file.data() + at, std::min(piece, file.size() - at), scanned.records, scanned.error)) {
                return scanned;
            }
        }
        scanned.ok = scanner.finish(scanned.digest, scanned.error);
        return scanned;
    }

    // An index file made by hand, with every checksum right whatever it holds.
    // This is how an index looks that someone made who can write to the repository and knows the format.
    Bytes forge(IndexHeader2 header, const Bytes &packed)
    {
        header.records_size = packed.size();
        header.records_crc32c = packed.empty() ? 0 : crc32c::Crc32c(packed.data(), packed.size());
        header.header_crc32c = 0;
        header.header_crc32c = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&header), sizeof(header));
        return bt::join(bt::bytesOf(header), packed);
    }

    Bytes rawBytes(const std::vector<BlockRecord> &records)
    {
        Bytes bytes(records.size() * sizeof(BlockRecord));
        if (!records.empty()) {
            memcpy(bytes.data(), records.data(), bytes.size());
        }
        return bytes;
    }

    Bytes oneFrame(const Bytes &bytes, int windowLog = 0)
    {
        Bytes frame(ZSTD_compressBound(bytes.size()));
        ZSTD_CCtx *context = ZSTD_createCCtx();
        ZSTD_CCtx_setParameter(context, ZSTD_c_compressionLevel, 3);
        if (windowLog) {
            ZSTD_CCtx_setParameter(context, ZSTD_c_windowLog, windowLog);
        }
        frame.resize(ZSTD_compress2(context, frame.data(), frame.size(), bytes.data(), bytes.size()));
        ZSTD_freeCCtx(context);
        return frame;
    }

    // The header of a valid full index of the given records, for a forgery to start from
    IndexHeader2 headerFor(const std::vector<BlockRecord> &records, const Index2Info &info = fullInfo())
    {
        IndexHeader2 header = build(info, {}).header();
        header.record_count = records.size();
        uint64_t size = 0;
        for (const BlockRecord &each : records) {
            if (!each.zeros()) {
                size += Abr::blockLength(info.imageSize, info.blockSize, each.number());
            }
        }
        header.orig_data_size = size;
        return header;
    }
}

TEST(HeaderPaths, RelativePathsWithLeadingStepsUpAreValid)
{
    for (const char *path : {"scsi0", "../session-1/scsi0", "../../.blocks/7faa1c5a", "a/b/c", "../a b/c.d"}) {
        EXPECT_TRUE(Abr::isHeaderPath(path)) << path;
    }
}

TEST(HeaderPaths, PathsThatCouldLeadElsewhereAreNot)
{
    for (const char *path : {"", "/", "/a", "a/", "a//b", ".", "./a", "a/./b", "a/../b", "..", "../..", "../", "a\\b",
                             "..\\a", "a\nb", "a/\x01"}) {
        EXPECT_FALSE(Abr::isHeaderPath(path)) << path;
    }
}

TEST(HeaderPaths, APathResolvesFromTheFolderOfItsIndex)
{
    std::string resolved;

    EXPECT_TRUE(Abr::resolveHeaderPath("job/vm/session-2", "../session-1/scsi0", resolved));
    EXPECT_EQ(resolved, "job/vm/session-1/scsi0");

    EXPECT_TRUE(Abr::resolveHeaderPath("job/vm/session-2", "../../.blocks/store", resolved));
    EXPECT_EQ(resolved, "job/.blocks/store");

    EXPECT_TRUE(Abr::resolveHeaderPath("job/vm/session-2/", "../../../.blocks/store", resolved));
    EXPECT_EQ(resolved, ".blocks/store");

    EXPECT_TRUE(Abr::resolveHeaderPath("", "full", resolved));
    EXPECT_EQ(resolved, "full");
}

TEST(HeaderPaths, APathThatLeavesTheRepositoryDoesNotResolve)
{
    std::string resolved;

    EXPECT_FALSE(Abr::resolveHeaderPath("", "../other/scsi0", resolved));
    EXPECT_FALSE(Abr::resolveHeaderPath("job", "../../scsi0", resolved));
    EXPECT_FALSE(Abr::resolveHeaderPath("job/vm", "../../../../etc/passwd", resolved));
    EXPECT_FALSE(Abr::resolveHeaderPath("job", "/etc/passwd", resolved));
}

TEST(HeaderPaths, AMadePathLeadsBackToItsPlace)
{
    const struct { const char *folder, *place, *path; } cases[] = {
        {"job/vm/session-2", "job/vm/session-1/scsi0", "../session-1/scsi0"},
        {"job/vm/session-2", "job/.blocks/store", "../../.blocks/store"},
        {"job/vm/session-2", ".blocks/store", "../../../.blocks/store"},
        {"job/vm/session-2", "job/vm/session-2/scsi0", "scsi0"},
        {"", "full", "full"},
        {"a/b", "a", "../../a"},
    };
    for (const auto &each : cases) {
        EXPECT_EQ(Abr::makeHeaderPath(each.folder, each.place), each.path);

        std::string resolved;
        EXPECT_TRUE(Abr::resolveHeaderPath(each.folder, each.path, resolved));
        EXPECT_EQ(resolved, each.place);
    }
}

TEST(IndexBlocks, TheLastBlockOfADiskMayBeShort)
{
    const uint64_t image = 3ull * kBlockSize + 4096;

    EXPECT_EQ(Abr::blockCount(image, kBlockSize), 4u);
    EXPECT_EQ(Abr::blockCount(3ull * kBlockSize, kBlockSize), 3u);
    EXPECT_EQ(Abr::blockCount(0, kBlockSize), 0u);
    EXPECT_EQ(Abr::blockLength(image, kBlockSize, 0), kBlockSize);
    EXPECT_EQ(Abr::blockLength(image, kBlockSize, 3), 4096u);
}

TEST(Index2, AFullIndexReadsBackAsItWasWritten)
{
    const std::vector<BlockRecord> records = someRecords(1000);

    const Built built = build(fullInfo(), records);
    ASSERT_TRUE(built.ok) << built.error;
    const Scanned scanned = scan(built.file);
    ASSERT_TRUE(scanned.ok) << scanned.error;

    EXPECT_TRUE(sameRecords(scanned.records, records));
    EXPECT_EQ(scanned.digest, built.digest);
    EXPECT_EQ(scanned.info.imageSize, kImageSize);
    EXPECT_EQ(scanned.info.blockSize, kBlockSize);
    EXPECT_EQ(scanned.info.kind, Abr::INDEX_FULL);
    EXPECT_EQ(scanned.info.level, 3);
    EXPECT_EQ(scanned.info.recordCount, 1000u);
    EXPECT_EQ(scanned.info.origDataSize, 1000ull * kBlockSize);
    EXPECT_EQ(scanned.info.newBlocks, 7u);
    EXPECT_EQ(scanned.info.newStoredSize, 123456u);
    EXPECT_EQ(scanned.info.store, kStore);
    EXPECT_EQ(scanned.info.parent, "");
    EXPECT_EQ(scanned.info.writer, "abr-unit-test 27.01");
    EXPECT_FALSE(scanned.info.encrypted);
}

TEST(Index2, TheHeaderHoldsWhatTheFormatSays)
{
    const Built built = build(fullInfo(), someRecords(1000));
    ASSERT_TRUE(built.ok) << built.error;
    const IndexHeader2 header = built.header();

    EXPECT_EQ(memcmp(header.signature, "abrindex", 8), 0);
    EXPECT_EQ(header.version, 2);
    EXPECT_EQ(header.compression, 3);
    EXPECT_EQ(header.encryption, 0);
    EXPECT_EQ(header.image_size, kImageSize);
    EXPECT_EQ(header.sector_size, 512);
    EXPECT_EQ(header.phy_sector_size, 512);
    EXPECT_EQ(header.block_size, kBlockSize);
    EXPECT_EQ(header.record_count, 1000u);
    EXPECT_EQ(header.records_offset, 4096u);
    EXPECT_EQ(header.records_size, built.file.size() - 4096);
    EXPECT_EQ(header.kind, Abr::INDEX_FULL);
    EXPECT_EQ(header.name_algorithm, Abr::NAME_SHA256);
    EXPECT_EQ(header.records_compression, 1);
    EXPECT_EQ(bt::bytesOf(header.store_id), bt::bytesOf(kStoreId));
    EXPECT_EQ(bt::bytesOf(header.index_mac), Bytes(32, 0));
    EXPECT_STREQ(header.store, kStore.c_str());
    EXPECT_STREQ(header.writer, "abr-unit-test 27.01");

    // Both checksums and the digest, computed again from the file
    const Bytes packed = built.packed();
    EXPECT_EQ(header.records_crc32c, crc32c::Crc32c(packed.data(), packed.size()));
    IndexHeader2 unsummed = header;
    unsummed.header_crc32c = 0;
    EXPECT_EQ(header.header_crc32c, crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&unsummed), sizeof(unsummed)));
    EXPECT_EQ(built.digest.size(), 64u);
    EXPECT_EQ(Abr::IndexScanner().info().recordCount, 0u);
    const Bytes digest = bt::sha256(built.file);
    std::string hex;
    for (const uint8_t byte : digest) {
        char two[3];
        snprintf(two, sizeof(two), "%02x", byte);
        hex += two;
    }
    EXPECT_EQ(built.digest, hex);
}

TEST(Index2, TheRecordsAreZstdFramesOf65536RecordsEach)
{
    const std::vector<BlockRecord> records = someRecords(150000);
    const Built built = build(largeInfo(records.size()), records);
    ASSERT_TRUE(built.ok) << built.error;
    const Bytes packed = built.packed();

    // Three frames: two full ones and the rest. Each decodes on its own to whole records.
    std::vector<BlockRecord> unpacked;
    size_t at = 0;
    std::vector<size_t> perFrame;
    while (at < packed.size()) {
        const size_t frame = ZSTD_findFrameCompressedSize(packed.data() + at, packed.size() - at);
        ASSERT_FALSE(ZSTD_isError(frame));
        Bytes content(ZSTD_getFrameContentSize(packed.data() + at, frame));
        ASSERT_EQ(ZSTD_decompress(content.data(), content.size(), packed.data() + at, frame), content.size());
        ASSERT_EQ(content.size() % sizeof(BlockRecord), 0u);
        perFrame.push_back(content.size() / sizeof(BlockRecord));
        const size_t had = unpacked.size();
        unpacked.resize(had + perFrame.back());
        memcpy(unpacked.data() + had, content.data(), content.size());
        at += frame;
    }

    EXPECT_EQ(perFrame, (std::vector<size_t>{65536, 65536, 150000 - 2 * 65536}));
    EXPECT_TRUE(sameRecords(unpacked, records));
    EXPECT_LT(packed.size(), records.size() * sizeof(BlockRecord));
}

TEST(Index2, AnIndexReadsTheSameInPiecesOfAnySize)
{
    // With and without a last frame that is full, since a full frame ends where a buffer of the decoder does
    for (const size_t count : {size_t(150000), size_t(2 * 65536), size_t(65536), size_t(1)}) {
        const std::vector<BlockRecord> records = someRecords(count);
        const Built built = build(largeInfo(records.size()), records);
        ASSERT_TRUE(built.ok) << built.error;

        for (const size_t piece : {size_t(1), size_t(7), size_t(4096), size_t(1 << 20), built.file.size()}) {
            const Scanned scanned = scan(built.file, piece);
            ASSERT_TRUE(scanned.ok) << count << " records in pieces of " << piece << ": " << scanned.error;
            EXPECT_TRUE(sameRecords(scanned.records, records)) << count << " records in pieces of " << piece;
            EXPECT_EQ(scanned.digest, built.digest);
        }
    }
}

TEST(Index2, AnIndexWithoutRecordsIsAHeaderAlone)
{
    const Built built = build(incrementalInfo(), {});
    ASSERT_TRUE(built.ok) << built.error;

    EXPECT_EQ(built.file.size(), 4096u);
    EXPECT_EQ(built.header().records_size, 0u);
    EXPECT_EQ(built.header().records_crc32c, 0u);

    const Scanned scanned = scan(built.file);
    ASSERT_TRUE(scanned.ok) << scanned.error;
    EXPECT_TRUE(scanned.records.empty());
}

TEST(Index2, AnIncrementalNamesItsParentAndMayHoldZeros)
{
    const uint64_t image = 100ull * kBlockSize + 8192;
    Index2Info info = incrementalInfo();
    info.imageSize = image;
    const std::vector<BlockRecord> records = {record(2, 1), zeros(5), record(9, 2), zeros(99), record(100, 3)};

    const Built built = build(info, records);
    ASSERT_TRUE(built.ok) << built.error;
    const Scanned scanned = scan(built.file);
    ASSERT_TRUE(scanned.ok) << scanned.error;

    EXPECT_TRUE(sameRecords(scanned.records, records));
    EXPECT_EQ(scanned.info.kind, Abr::INDEX_INCREMENTAL);
    EXPECT_EQ(scanned.info.parent, "../session-1/scsi0");
    EXPECT_EQ(bt::bytesOf(scanned.info.parentDigest), bt::noise(32, 42));

    // Two whole blocks and the short last one; the blocks of zeros stand for no data
    EXPECT_EQ(scanned.info.origDataSize, 2ull * kBlockSize + 8192);
}

TEST(Index2, AMergedFullMayNameWhatItWasMergedFrom)
{
    Index2Info info = incrementalInfo();
    info.kind = Abr::INDEX_MERGED_FULL;

    const Built named = build(info, someRecords(10));
    ASSERT_TRUE(named.ok) << named.error;
    EXPECT_TRUE(scan(named.file).ok);

    info.parent.clear();
    memset(info.parentDigest, 0, sizeof(info.parentDigest));
    EXPECT_TRUE(build(info, someRecords(10)).ok);
}

TEST(Index2Mac, TheMacIsTheHmacOfHeaderAndRecordsUnderTheIndexKey)
{
    const Bytes indexKey = bt::noise(32, 500);
    const Built built = build(encrypted(fullInfo()), someRecords(1000), indexKey);
    ASSERT_TRUE(built.ok) << built.error;
    const IndexHeader2 header = built.header();

    IndexHeader2 covered = header;
    covered.header_crc32c = 0;
    memset(covered.index_mac, 0, sizeof(covered.index_mac));
    const Bytes expected = bt::hmac(indexKey, bt::join(bt::bytesOf(covered), built.packed()));

    EXPECT_EQ(bt::bytesOf(header.index_mac), expected);
    EXPECT_EQ(header.encryption, 1);
    EXPECT_EQ(header.name_algorithm, Abr::NAME_HMAC_SHA256);
}

TEST(Index2Mac, AnIndexOpensWithTheKeyOfItsStoreAndNotWithAnother)
{
    const Bytes indexKey = bt::noise(32, 500);
    const Built built = build(encrypted(fullInfo()), someRecords(1000), indexKey);
    ASSERT_TRUE(built.ok) << built.error;

    EXPECT_TRUE(scan(built.file, 65536, indexKey).ok);

    const Scanned wrong = scan(built.file, 65536, bt::noise(32, 501));
    EXPECT_FALSE(wrong.ok);
    EXPECT_NE(wrong.error.find("key of its store"), std::string::npos) << wrong.error;
}

TEST(Index2Mac, AChangedIndexWithItsChecksumsPutRightFailsTheMac)
{
    const Bytes indexKey = bt::noise(32, 500);
    const std::vector<BlockRecord> records = someRecords(1000);
    const Built built = build(encrypted(fullInfo()), records, indexKey);
    ASSERT_TRUE(built.ok) << built.error;

    // Another block under a record, and a header that says another size of the disk
    std::vector<BlockRecord> otherRecords = records;
    otherRecords[500].name[0] ^= 1;
    const Bytes otherBlock = forge(built.header(), oneFrame(rawBytes(otherRecords)));
    IndexHeader2 larger = built.header();
    larger.image_size += kBlockSize;
    const Bytes otherDisk = forge(larger, built.packed());

    for (const Bytes &changed : {otherBlock, otherDisk}) {
        // Without the key nothing tells, which is what the digest kept outside of the repository is for
        const Scanned blind = scan(changed);
        EXPECT_TRUE(blind.ok) << blind.error;
        EXPECT_NE(blind.digest, built.digest);

        EXPECT_FALSE(scan(changed, 65536, indexKey).ok);
    }
}

TEST(Index2Mac, AnIndexThatSaysItsStoreIsPlainIsRefusedWithTheKeyOfAnEncryptedStore)
{
    const Built plain = build(fullInfo(), someRecords(10));
    ASSERT_TRUE(plain.ok) << plain.error;

    EXPECT_FALSE(scan(plain.file, 65536, bt::noise(32, 500)).ok);
}

TEST(Index2Build, RecordsThatBreakARuleAreNotWritten)
{
    const uint64_t blocks = kImageSize / kBlockSize;

    EXPECT_FALSE(build(fullInfo(), {record(5, 1), record(4, 2)}).ok);
    EXPECT_FALSE(build(fullInfo(), {record(5, 1), record(5, 2)}).ok);
    EXPECT_FALSE(build(fullInfo(), {record(blocks, 1)}).ok);
    EXPECT_FALSE(build(fullInfo(), {record(1, 1), zeros(2)}).ok);

    EXPECT_TRUE(build(fullInfo(), {record(blocks - 1, 1)}).ok);
    EXPECT_TRUE(build(incrementalInfo(), {record(1, 1), zeros(2)}).ok);

    // Zeros are a flag and no name, and a record without the flag has a name
    BlockRecord nameless;
    nameless.block = 2;
    BlockRecord namedZeros = record(2, 2);
    namedZeros.block |= Abr::RECORD_ZEROS;
    EXPECT_FALSE(build(incrementalInfo(), {record(1, 1), nameless}).ok);
    EXPECT_FALSE(build(incrementalInfo(), {record(1, 1), namedZeros}).ok);

    // Records are in the order of their block numbers, whatever their flags
    EXPECT_TRUE(build(incrementalInfo(), {zeros(1), record(2, 1), zeros(3)}).ok);
    EXPECT_FALSE(build(incrementalInfo(), {record(2, 1), zeros(1)}).ok);
    EXPECT_FALSE(build(incrementalInfo(), {zeros(2), record(2, 1)}).ok);
}

TEST(Index2Build, AHeaderThatBreaksARuleIsNotWritten)
{
    auto changed = [](auto change, Index2Info info = fullInfo()) {
        change(info);
        return build(info, someRecords(3)).ok;
    };

    EXPECT_TRUE(changed([](Index2Info &) {}));
    EXPECT_FALSE(changed([](Index2Info &info) { info.blockSize = 100000; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.sectorSize = 1024; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.phySectorSize = 0; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.imageSize += 100; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.level = 30; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.store = "/abs/7faa1c5a-9083-4cad-8ebb-2d01d883b8c1"; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.store = "../../.blocks/another-store"; }));
    const std::string longStore = std::string(220, 'x') + "/7faa1c5a-9083-4cad-8ebb-2d01d883b8c1";
    EXPECT_FALSE(changed([&](Index2Info &info) { info.store = longStore; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.parent = "../session-1/scsi0"; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.parentDigest[0] = 1; }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.writer = std::string(64, 'w'); }));
    EXPECT_FALSE(changed([](Index2Info &info) { info.encrypted = true; }));

    EXPECT_FALSE(changed([](Index2Info &info) { info.parent.clear(); }, incrementalInfo()));
    EXPECT_FALSE(changed([](Index2Info &info) { info.parent = "../../../../scsi0/../x"; }, incrementalInfo()));
}

TEST(Index2Build, AnEncryptedIndexNeedsTheKeyAndAPlainOneTakesNone)
{
    EXPECT_FALSE(build(encrypted(fullInfo()), someRecords(3)).ok);
    EXPECT_FALSE(build(fullInfo(), someRecords(3), bt::noise(32, 1)).ok);
}

TEST(Index2Chain, AParentIsTheIndexWithTheRecordedDigestOfTheSameStoreAndDisk)
{
    const Built parent = build(fullInfo(), someRecords(10));
    ASSERT_TRUE(parent.ok) << parent.error;
    const Index2Info parentInfo = scan(parent.file).info;

    Index2Info child = incrementalInfo();
    uint8_t digest[32];
    const Bytes parentSha = bt::sha256(parent.file);
    memcpy(digest, parentSha.data(), 32);
    memcpy(child.parentDigest, digest, 32);

    std::string error;
    EXPECT_TRUE(Abr::checkParent(child, parentInfo, parent.digest, error)) << error;

    auto refused = [&](auto change) {
        Index2Info other = parentInfo;
        Index2Info changedChild = child;
        change(changedChild, other);
        std::string why;
        return !Abr::checkParent(changedChild, other, parent.digest, why) && !why.empty();
    };

    // Another index in the place of the parent, as a changed one and as that of another chain would be
    EXPECT_TRUE(refused([](Index2Info &c, Index2Info &) { c.parentDigest[31] ^= 1; }));
    EXPECT_TRUE(refused([](Index2Info &, Index2Info &p) { p.storeId[0] ^= 1; }));
    EXPECT_TRUE(refused([](Index2Info &, Index2Info &p) { p.blockSize *= 2; }));
    EXPECT_TRUE(refused([](Index2Info &, Index2Info &p) { p.imageSize += kBlockSize; }));
    EXPECT_TRUE(refused([](Index2Info &, Index2Info &p) { p.sectorSize = 4096; }));
    EXPECT_TRUE(refused([](Index2Info &, Index2Info &p) { p.encrypted = true; }));
    EXPECT_TRUE(refused([](Index2Info &c, Index2Info &) { c.kind = Abr::INDEX_FULL; }));
}

TEST(Index2Chain, AnIncrementalMayBuildOnAnotherIncrementalAndOnAMergedFull)
{
    for (const Abr::IndexKind kind : {Abr::INDEX_INCREMENTAL, Abr::INDEX_MERGED_FULL}) {
        Index2Info parentInfo = incrementalInfo();
        parentInfo.kind = kind;
        const Built parent = build(parentInfo, someRecords(10));
        ASSERT_TRUE(parent.ok) << parent.error;

        Index2Info child = incrementalInfo();
        const Bytes parentSha = bt::sha256(parent.file);
        memcpy(child.parentDigest, parentSha.data(), 32);

        std::string error;
        EXPECT_TRUE(Abr::checkParent(child, scan(parent.file).info, parent.digest, error)) << error;
    }
}

TEST(Index2Chain, AChainHoldsForEveryBlockTheNewestRecord)
{
    //   block:        0    1    2    3    4    5    6
    //   full:         a    b         c         d
    //   first:             e    f                   g
    //   second:       h         zeros     i
    const std::vector<BlockRecord> full = {record(0, 'a'), record(1, 'b'), record(3, 'c'), record(5, 'd')};
    const std::vector<BlockRecord> first = {record(1, 'e'), record(2, 'f'), record(6, 'g')};
    const std::vector<BlockRecord> second = {record(0, 'h'), zeros(2), record(4, 'i')};

    std::vector<BlockRecord> merged;
    Abr::mergeChain({&full, &first, &second}, merged);

    // Block 2 was written by the first incremental and turned to zeros in the second, so nothing is left of it
    const std::vector<BlockRecord> expected = {record(0, 'h'), record(1, 'e'), record(3, 'c'), record(4, 'i'),
                                               record(5, 'd'), record(6, 'g')};
    EXPECT_TRUE(sameRecords(merged, expected));
}

TEST(Index2Chain, AMergedChainIsAValidFullIndex)
{
    const std::vector<BlockRecord> full = someRecords(1000);
    std::vector<BlockRecord> changes;
    for (uint64_t block = 0; block < 3000; block += 7) {
        changes.push_back(block % 2 ? zeros(block) : record(block, static_cast<uint32_t>(block + 5000)));
    }

    std::vector<BlockRecord> merged;
    Abr::mergeChain({&full, &changes}, merged);

    Index2Info info = fullInfo();
    info.kind = Abr::INDEX_MERGED_FULL;
    const Built built = build(info, merged);
    ASSERT_TRUE(built.ok) << built.error;
    EXPECT_TRUE(scan(built.file).ok);
}

TEST(Index2Chain, AChainOfOneIndexIsItsRecordsAndAnEmptyChainHoldsNothing)
{
    const std::vector<BlockRecord> full = someRecords(100);
    std::vector<BlockRecord> merged = someRecords(3);

    Abr::mergeChain({&full}, merged);
    EXPECT_TRUE(sameRecords(merged, full));

    Abr::mergeChain({}, merged);
    EXPECT_TRUE(merged.empty());
}

// An index that someone made by hand, with its checksums right, must be refused where it breaks a rule
class Index2Forged : public ::testing::Test
{
protected:
    std::string scanError(const Bytes &file, size_t piece = 65536)
    {
        const Scanned scanned = scan(file, piece);
        return scanned.ok ? "" : (scanned.error.empty() ? "failed without a reason" : scanned.error);
    }

    std::vector<BlockRecord> m_records = someRecords(100);
};

TEST_F(Index2Forged, TheForgeryItselfReadsWhenItKeepsTheRules)
{
    // One frame for all records and records stored as they are: other splits than this library's are read too
    const Bytes framed = forge(headerFor(m_records), oneFrame(rawBytes(m_records)));
    IndexHeader2 header = headerFor(m_records);
    header.records_compression = 0;
    const Bytes unpacked = forge(header, rawBytes(m_records));

    for (const Bytes &file : {framed, unpacked}) {
        const Scanned scanned = scan(file, 33);
        ASSERT_TRUE(scanned.ok) << scanned.error;
        EXPECT_TRUE(sameRecords(scanned.records, m_records));
    }
}

TEST_F(Index2Forged, AnIndexOfVersionOneIsToldByItsVersion)
{
    IndexHeader2 header = headerFor(m_records);
    header.version = 1;

    EXPECT_NE(scanError(forge(header, oneFrame(rawBytes(m_records)))).find("version 1"), std::string::npos);
}

TEST_F(Index2Forged, ADamagedHeader)
{
    Bytes file = forge(headerFor(m_records), oneFrame(rawBytes(m_records)));
    file[100] ^= 1;

    EXPECT_NE(scanError(file).find("checksum"), std::string::npos);
}

TEST_F(Index2Forged, HeaderFieldsThisVersionDoesNotKnow)
{
    const Bytes packed = oneFrame(rawBytes(m_records));
    auto changed = [&](auto change) {
        IndexHeader2 header = headerFor(m_records);
        change(header);
        return scanError(forge(header, packed));
    };

    EXPECT_EQ(changed([](IndexHeader2 &) {}), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.signature[0] = 'x'; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.version = 3; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.reserved0[0] = 1; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.reserved1[7] = 1; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.reserved2[335] = 1; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.kind = 3; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.name_algorithm = 2; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.name_algorithm = 1; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.encryption = 2; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.records_compression = 2; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.records_offset = 8192; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.block_size = 12345; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.sector_size = 520; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.index_mac[0] = 1; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { memset(h.store, 'x', sizeof(h.store)); }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { strcpy(h.store, "../../../../../../etc"); }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { strcpy(h.parent, "../session-1/scsi0"); }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.parent_digest[0] = 1; }), "");
    EXPECT_NE(changed([](IndexHeader2 &h) { h.record_count = kImageSize / kBlockSize + 1; }), "");
}

TEST_F(Index2Forged, RecordsThatBreakARule)
{
    auto forged = [&](std::vector<BlockRecord> records) {
        return scanError(forge(headerFor(records), oneFrame(rawBytes(records))));
    };
    const uint64_t blocks = kImageSize / kBlockSize;

    EXPECT_NE(forged({record(1, 1), record(3, 2), record(2, 3)}).find("does not come after"), std::string::npos);
    EXPECT_NE(forged({record(1, 1), record(1, 2)}).find("does not come after"), std::string::npos);
    EXPECT_NE(forged({record(1, 1), record(blocks, 2)}).find("past the end"), std::string::npos);
    EXPECT_NE(forged({record(1, 1), zeros(2)}).find("one of zeros"), std::string::npos);
}

TEST_F(Index2Forged, ARecordOfZerosWithANameAndANameOfZerosWithoutTheFlag)
{
    // Zeros have one spelling: the flag, and no name
    auto forged = [&](BlockRecord odd) {
        const std::vector<BlockRecord> records = {record(1, 1), odd, record(9, 2)};
        return scanError(forge(headerFor(records, incrementalInfo()), oneFrame(rawBytes(records))));
    };

    BlockRecord named = record(5, 3);
    named.block |= Abr::RECORD_ZEROS;
    EXPECT_NE(forged(named).find("has a name"), std::string::npos);

    BlockRecord nameless;
    nameless.block = 5;
    EXPECT_NE(forged(nameless).find("has no name"), std::string::npos);

    EXPECT_EQ(forged(zeros(5)), "");
}

TEST_F(Index2Forged, RecordsSortedByTheirBlockFieldWithTheFlagInIt)
{
    // The flag is the highest bit, so records sorted as plain numbers have every record of zeros at the end
    const std::vector<BlockRecord> records = {record(1, 1), record(9, 2), zeros(5)};

    const std::string error = scanError(forge(headerFor(records, incrementalInfo()), oneFrame(rawBytes(records))));

    EXPECT_NE(error.find("does not come after"), std::string::npos) << error;
}

TEST_F(Index2Forged, AHighBitOfTheBlockFieldThatIsNoFlagOfThisVersion)
{
    BlockRecord odd = record(5, 3);
    odd.block |= 1ull << 62;
    const std::vector<BlockRecord> records = {record(1, 1), odd};

    const std::string error = scanError(forge(headerFor(records, incrementalInfo()), oneFrame(rawBytes(records))));

    EXPECT_NE(error.find("past the end"), std::string::npos) << error;
}

TEST_F(Index2Forged, MoreOrFewerRecordsThanTheHeaderNames)
{
    IndexHeader2 fewer = headerFor(m_records);
    fewer.record_count = m_records.size() + 1;
    EXPECT_NE(scanError(forge(fewer, oneFrame(rawBytes(m_records)))).find("records"), std::string::npos);

    IndexHeader2 more = headerFor(m_records);
    more.record_count = m_records.size() - 1;
    EXPECT_NE(scanError(forge(more, oneFrame(rawBytes(m_records)))).find("more records"), std::string::npos);

    // A record cut short, in a frame and as it is
    Bytes cut = rawBytes(m_records);
    cut.resize(cut.size() - 1);
    EXPECT_NE(scanError(forge(headerFor(m_records), oneFrame(cut))), "");
    IndexHeader2 unpacked = headerFor(m_records);
    unpacked.records_compression = 0;
    EXPECT_NE(scanError(forge(unpacked, cut)), "");
}

TEST_F(Index2Forged, AFileShorterOrLongerThanItsHeaderSays)
{
    const Bytes file = forge(headerFor(m_records), oneFrame(rawBytes(m_records)));

    const Bytes shorter(file.begin(), file.end() - 10);
    EXPECT_NE(scanError(shorter).find("shorter"), std::string::npos);

    Bytes longer = file;
    longer.push_back(0);
    EXPECT_NE(scanError(longer, 1).find("longer"), std::string::npos);
}

TEST_F(Index2Forged, ARecordsChecksumOrADataSizeThatDoesNotMatch)
{
    Bytes file = forge(headerFor(m_records), oneFrame(rawBytes(m_records)));
    IndexHeader2 header;
    memcpy(&header, file.data(), sizeof(header));

    IndexHeader2 wrongCrc = header;
    wrongCrc.records_crc32c ^= 1;
    wrongCrc.header_crc32c = 0;
    wrongCrc.header_crc32c = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&wrongCrc), sizeof(wrongCrc));
    memcpy(file.data(), &wrongCrc, sizeof(wrongCrc));
    EXPECT_NE(scanError(file).find("checksum of its records"), std::string::npos);

    IndexHeader2 wrongSize = headerFor(m_records);
    wrongSize.orig_data_size += 1;
    EXPECT_NE(scanError(forge(wrongSize, oneFrame(rawBytes(m_records)))).find("bytes of data"), std::string::npos);
}

TEST_F(Index2Forged, RecordsThatAreNoZstdFrame)
{
    Bytes packed = oneFrame(rawBytes(m_records));
    packed[0] ^= 0xff;

    EXPECT_NE(scanError(forge(headerFor(m_records), packed)).find("decompress"), std::string::npos);
}

TEST_F(Index2Forged, AFrameThatEndsEarly)
{
    Bytes packed = oneFrame(rawBytes(m_records));
    packed.resize(packed.size() - 5);

    EXPECT_NE(scanError(forge(headerFor(m_records), packed)), "");
}

TEST_F(Index2Forged, AFrameThatAsksForMoreMemoryThanAReaderGives)
{
    // 12 MiB of records in one frame with a window of 16 MiB, where a reader gives 8 MiB
    const std::vector<BlockRecord> many = someRecords(300000);
    const IndexHeader2 header = headerFor(many, largeInfo(many.size()));

    EXPECT_NE(scanError(forge(header, oneFrame(rawBytes(many), 24))).find("decompress"), std::string::npos);

    // The same records in a frame with the window the level gives read fine
    EXPECT_EQ(scanError(forge(header, oneFrame(rawBytes(many)))), "");
}
