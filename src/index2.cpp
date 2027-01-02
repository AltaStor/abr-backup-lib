// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The index of backup format version 2: a header and the names of a disk's blocks
//

#include "index2.h"
#include "block_crypto.h"
#include "store_description.h"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstring>

#include <openssl/crypto.h>
#include <zstd.h>

#include "crc32c/crc32c.h"

static_assert(sizeof(Abr::IndexHeader2) == Abr::INDEX_FILE_HEADER_SIZE, "ABR IndexHeader2 size mismatch");
static_assert(sizeof(Abr::BlockRecord) == Abr::INDEX_RECORD_SIZE_2, "ABR BlockRecord size mismatch");
static_assert(offsetof(Abr::IndexHeader2, version) == offsetof(Abr::IndexHeader, version)
              && offsetof(Abr::IndexHeader2, header_crc32c) == offsetof(Abr::IndexHeader, header_crc32c),
              "the headers of both index versions must start alike");
static_assert(offsetof(Abr::IndexHeader2, record_count) == 32 && offsetof(Abr::IndexHeader2, kind) == 56
              && offsetof(Abr::IndexHeader2, orig_data_size) == 64 && offsetof(Abr::IndexHeader2, store_id) == 96
              && offsetof(Abr::IndexHeader2, index_mac) == 144 && offsetof(Abr::IndexHeader2, writer) == 176
              && offsetof(Abr::IndexHeader2, store) == 576 && offsetof(Abr::IndexHeader2, parent) == 832,
              "ABR IndexHeader2 layout mismatch");
static_assert(std::endian::native == std::endian::little, "ABR index format requires a little-endian host");

namespace
{
    std::vector<std::string> splitPath(const std::string &path)
    {
        std::vector<std::string> parts;
        size_t start = 0;
        while (start <= path.size()) {
            const size_t end = std::min(path.find('/', start), path.size());
            parts.push_back(path.substr(start, end - start));
            start = end + 1;
        }
        return parts;
    }

    std::string joinPath(const std::vector<std::string> &parts, size_t first = 0)
    {
        std::string path;
        for (size_t i = first; i < parts.size(); ++i) {
            path += (path.empty() ? "" : "/") + parts[i];
        }
        return path;
    }

    // The parts of a folder given from the top of the repository, which is the empty path
    std::vector<std::string> folderParts(const std::string &folder)
    {
        std::vector<std::string> parts;
        for (const std::string &part : splitPath(folder)) {
            if (!part.empty()) {
                parts.push_back(part);
            }
        }
        return parts;
    }

    bool allZero(const uint8_t *bytes, size_t length)
    {
        return std::all_of(bytes, bytes + length, [](uint8_t byte) { return byte == 0; });
    }

    // The text of a header field, or false when the field has no terminator
    bool fieldText(const char *field, size_t size, std::string &text)
    {
        const void *end = memchr(field, 0, size);
        if (!end) {
            return false;
        }
        text.assign(field, static_cast<const char *>(end));
        return true;
    }

    uint32_t headerCrc(Abr::IndexHeader2 header)
    {
        header.header_crc32c = 0;
        return crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&header), sizeof(header));
    }

    // The header as the MAC of an index takes it: without the two fields that are worked out after it
    Abr::IndexHeader2 headerForMac(Abr::IndexHeader2 header)
    {
        header.header_crc32c = 0;
        memset(header.index_mac, 0, sizeof(header.index_mac));
        return header;
    }

    // Checks the records of an index one after the other, in the order of the file
    class RecordRules
    {
    public:
        RecordRules(uint64_t imageSize, uint32_t blockSize, Abr::IndexKind kind)
            : m_imageSize(imageSize)
            , m_blockSize(blockSize)
            , m_blocks(Abr::blockCount(imageSize, blockSize))
            , m_kind(kind)
        {}

        bool take(const Abr::BlockRecord &record, std::string &error)
        {
            // Any other high bit than the flag of zeros makes a number past the end of every disk, so a flag that
            // a later version adds is refused here
            const uint64_t block = record.number();
            if (block >= m_blocks) {
                error = "record " + std::to_string(m_count) + " names block " + std::to_string(block)
                    + ", past the end of the disk";
                return false;
            }
            if (m_count && block <= m_last) {
                error = "record " + std::to_string(m_count) + " names block " + std::to_string(block)
                    + ", which does not come after block " + std::to_string(m_last) + " of the record before it";
                return false;
            }
            const bool named = !allZero(record.name, sizeof(record.name));
            if (record.zeros()) {
                if (m_kind != Abr::INDEX_INCREMENTAL) {
                    error = "record " + std::to_string(m_count) + " is one of zeros, which only an incremental "
                            "backup may hold";
                    return false;
                }
                if (named) {
                    error = "record " + std::to_string(m_count) + " is one of zeros and has a name";
                    return false;
                }
            } else if (!named) {
                error = "record " + std::to_string(m_count) + " has no name and is not one of zeros";
                return false;
            } else {
                m_origDataSize += Abr::blockLength(m_imageSize, m_blockSize, block);
            }
            m_last = block;
            ++m_count;
            return true;
        }

        uint64_t count() const { return m_count; }

        uint64_t origDataSize() const { return m_origDataSize; }

    private:
        uint64_t m_imageSize;
        uint32_t m_blockSize;
        uint64_t m_blocks;
        Abr::IndexKind m_kind;
        uint64_t m_count = 0;
        uint64_t m_last = 0;
        uint64_t m_origDataSize = 0;
    };

    // Checks what a header says of the disk, the store and the parent, as a writer is about to store it and as a
    // reader found it
    bool checkInfo(const Abr::Index2Info &info, std::string &error)
    {
        if (info.sectorSize != 512 && info.sectorSize != 4096) {
            error = "a sector size of " + std::to_string(info.sectorSize);
            return false;
        }
        if (info.phySectorSize == 0 || info.phySectorSize % info.sectorSize != 0) {
            error = "a physical sector size of " + std::to_string(info.phySectorSize);
            return false;
        }
        if (info.imageSize % info.sectorSize != 0) {
            error = "a disk size that is not a whole number of sectors";
            return false;
        }
        if (!Abr::isBlockSize(info.blockSize)) {
            error = "a block size of " + std::to_string(info.blockSize) + " bytes";
            return false;
        }
        if (info.kind != Abr::INDEX_FULL && info.kind != Abr::INDEX_INCREMENTAL
            && info.kind != Abr::INDEX_MERGED_FULL) {
            error = "an unknown kind of backup: " + std::to_string(info.kind);
            return false;
        }
        if (info.encrypted != (info.nameAlgorithm == Abr::NAME_HMAC_SHA256)) {
            error = "a way of naming blocks that does not go with its encryption";
            return false;
        }
        if (info.level < Abr::BLOCK_LEVEL_MIN || info.level > Abr::BLOCK_LEVEL_MAX) {
            error = "a compression level of " + std::to_string(info.level);
            return false;
        }
        if (info.recordCount > Abr::blockCount(info.imageSize, info.blockSize)) {
            error = "more records than the disk has blocks";
            return false;
        }
        if (info.recordCount > Abr::INDEX_MAX_RECORDS) {
            error = std::to_string(info.recordCount) + " records, and an index holds up to "
                + std::to_string(Abr::INDEX_MAX_RECORDS) + ": the disk needs larger blocks";
            return false;
        }

        if (!Abr::isHeaderPath(info.store)) {
            error = "no valid path of its block store";
            return false;
        }
        const std::string storeFolder = info.store.substr(info.store.rfind('/') + 1);
        if (storeFolder != Abr::storeIdText(info.storeId)) {
            error = "a path of its block store that does not end in the ID of the store";
            return false;
        }
        // The store lies in the folder .blocks of the folder of the index or of one above it. So every index that
        // names a store lies below one folder, where whoever removes unused blocks finds all of them.
        const std::vector<std::string> storeParts = splitPath(info.store);
        const size_t steps = storeParts.size() - 2;
        if (storeParts.size() < 2 || storeParts[steps] != Abr::BLOCKS_FOLDER
            || std::any_of(storeParts.begin(), storeParts.begin() + steps,
                           [](const std::string &part) { return part != ".."; })) {
            error = "a block store that does not lie in the folder .blocks of its folder or of one above it";
            return false;
        }

        if (info.kind == Abr::INDEX_INCREMENTAL) {
            if (!Abr::isHeaderPath(info.parent)) {
                error = "no valid path of its parent";
                return false;
            }
        } else if (info.parent.empty()) {
            if (!allZero(info.parentDigest, sizeof(info.parentDigest))) {
                error = "the digest of a parent, and no parent";
                return false;
            }
        } else if (info.kind == Abr::INDEX_FULL || !Abr::isHeaderPath(info.parent)) {
            error = info.kind == Abr::INDEX_FULL ? "a parent, which a full backup has not"
                                                 : "no valid path of what it was merged from";
            return false;
        }
        return true;
    }
}

bool Abr::isHeaderPath(const std::string &path)
{
    if (path.empty()) {
        return false;
    }
    bool named = false;
    for (const std::string &part : splitPath(path)) {
        if (part.empty() || part == ".") {
            return false;
        }
        for (const unsigned char c : part) {
            if (c < 0x20 || c == 0x7f || c == '\\') {
                return false;
            }
        }
        if (part == "..") {
            if (named) {
                return false;
            }
        } else {
            named = true;
        }
    }
    return named;
}

bool Abr::resolveHeaderPath(const std::string &folder, const std::string &path, std::string &resolved)
{
    if (!isHeaderPath(path)) {
        return false;
    }
    std::vector<std::string> parts = folderParts(folder);
    for (const std::string &part : splitPath(path)) {
        if (part == "..") {
            // One step up from the top of the repository leaves it
            if (parts.empty()) {
                return false;
            }
            parts.pop_back();
        } else {
            parts.push_back(part);
        }
    }
    resolved = joinPath(parts);
    return true;
}

std::string Abr::makeHeaderPath(const std::string &folder, const std::string &place)
{
    const std::vector<std::string> from = folderParts(folder);
    const std::vector<std::string> to = folderParts(place);

    size_t common = 0;
    // The last part of the place is its name, which stays even where a folder on the way has the same one
    while (common < from.size() && common + 1 < to.size() && from[common] == to[common]) {
        ++common;
    }

    std::string path;
    for (size_t i = common; i < from.size(); ++i) {
        path += "../";
    }
    return path + joinPath(to, common);
}

bool Abr::packRecords(const BlockRecord *records, uint64_t count, std::vector<uint8_t> &packed, std::string &error)
{
    std::unique_ptr<ZSTD_CCtx, decltype(&ZSTD_freeCCtx)> context(ZSTD_createCCtx(), ZSTD_freeCCtx);
    if (!context) {
        error = "out of memory for the compression of an index";
        return false;
    }

    for (uint64_t first = 0; first < count; first += INDEX_FRAME_RECORDS) {
        const size_t length = static_cast<size_t>(std::min<uint64_t>(INDEX_FRAME_RECORDS, count - first))
            * sizeof(BlockRecord);
        const size_t start = packed.size();
        packed.resize(start + ZSTD_compressBound(length));
        const size_t frame = ZSTD_compressCCtx(context.get(), packed.data() + start, packed.size() - start,
                                               records + first, length, INDEX_FRAME_LEVEL);
        if (ZSTD_isError(frame)) {
            error = std::string("failed to compress an index: ") + ZSTD_getErrorName(frame);
            return false;
        }
        packed.resize(start + frame);
    }
    return true;
}

bool Abr::buildIndex(const Index2Info &given, const std::vector<BlockRecord> &records, const uint8_t *indexKey,
                     std::vector<uint8_t> &file, std::string &digest, std::string &error)
{
    Index2Info info = given;
    info.recordCount = records.size();

    std::string problem;
    if (!checkInfo(info, problem)) {
        error = "an index cannot be written with " + problem;
        return false;
    }
    if (info.encrypted != (indexKey != nullptr)) {
        error = info.encrypted ? "the index of an encrypted store needs the key of the store"
                               : "a key was given for the index of a store that is not encrypted";
        return false;
    }
    if (info.writer.size() >= sizeof(IndexHeader2::writer) || info.store.size() >= sizeof(IndexHeader2::store)
        || info.parent.size() >= sizeof(IndexHeader2::parent)) {
        error = "the path of the store or of the parent, or the name of the writer, is too long for an index";
        return false;
    }

    RecordRules rules(info.imageSize, info.blockSize, info.kind);
    for (const BlockRecord &record : records) {
        if (!rules.take(record, problem)) {
            error = "an index cannot be written with these records: " + problem;
            return false;
        }
    }

    file.assign(INDEX_FILE_HEADER_SIZE, 0);
    if (!packRecords(records.data(), records.size(), file, error)) {
        return false;
    }
    const uint8_t *packed = file.data() + INDEX_FILE_HEADER_SIZE;
    const size_t packedLength = file.size() - INDEX_FILE_HEADER_SIZE;

    IndexHeader2 header = {};
    memcpy(header.signature, INDEX_FILE_SIGNATURE, sizeof(header.signature));
    header.version = INDEX_FILE_VERSION_2;
    header.compression = static_cast<int8_t>(info.level);
    header.encryption = info.encrypted ? 1 : 0;
    header.image_size = info.imageSize;
    header.sector_size = info.sectorSize;
    header.phy_sector_size = info.phySectorSize;
    header.block_size = info.blockSize;
    header.record_count = records.size();
    header.records_size = packedLength;
    header.records_offset = INDEX_FILE_HEADER_SIZE;
    header.records_crc32c = packedLength ? crc32c::Crc32c(packed, packedLength) : 0;
    header.kind = info.kind;
    header.name_algorithm = info.nameAlgorithm;
    header.records_compression = 1;
    header.orig_data_size = rules.origDataSize();
    header.new_blocks = info.newBlocks;
    header.new_stored_size = info.newStoredSize;
    memcpy(header.store_id, info.storeId, sizeof(header.store_id));
    memcpy(header.parent_digest, info.parentDigest, sizeof(header.parent_digest));
    memcpy(header.writer, info.writer.data(), info.writer.size());
    memcpy(header.store, info.store.data(), info.store.size());
    memcpy(header.parent, info.parent.data(), info.parent.size());

    if (indexKey) {
        const IndexHeader2 covered = headerForMac(header);
        if (!Crypto::hmacSha256(indexKey, {{&covered, sizeof(covered)}, {packed, packedLength}}, header.index_mac)) {
            error = "failed to authenticate the index";
            return false;
        }
    }
    header.header_crc32c = headerCrc(header);
    memcpy(file.data(), &header, sizeof(header));

    uint8_t sha[Crypto::DIGEST_SIZE];
    if (!Crypto::sha256({{file.data(), file.size()}}, sha)) {
        error = "failed to take the digest of the index";
        return false;
    }
    digest = Crypto::hex(sha, sizeof(sha));
    return true;
}

bool Abr::checkParent(const Index2Info &child, const Index2Info &parent, const std::string &parentDigest,
                      std::string &error)
{
    if (child.kind != INDEX_INCREMENTAL) {
        error = "the backup is not an incremental one and builds on no parent";
        return false;
    }
    if (Crypto::hex(child.parentDigest, sizeof(child.parentDigest)) != parentDigest) {
        error = "the parent is not the backup this one was made from: its index has another digest";
        return false;
    }
    if (memcmp(child.storeId, parent.storeId, sizeof(child.storeId)) != 0) {
        error = "the parent keeps its blocks in another store";
        return false;
    }
    if (child.blockSize != parent.blockSize || child.nameAlgorithm != parent.nameAlgorithm
        || child.encrypted != parent.encrypted) {
        error = "the parent has blocks of another size or of other names";
        return false;
    }
    if (child.imageSize != parent.imageSize || child.sectorSize != parent.sectorSize) {
        error = "the parent is the backup of a disk of another size";
        return false;
    }
    return true;
}

void Abr::mergeChain(const std::vector<const std::vector<BlockRecord> *> &chain, std::vector<BlockRecord> &merged)
{
    merged.clear();

    // Where each index of the chain has been read to
    std::vector<size_t> next(chain.size(), 0);

    while (true) {
        // The lowest block any index still has a record for, and the newest index that has it
        const BlockRecord *chosen = nullptr;
        for (size_t i = 0; i < chain.size(); ++i) {
            if (next[i] < chain[i]->size()) {
                const BlockRecord &head = (*chain[i])[next[i]];
                if (!chosen || head.number() <= chosen->number()) {
                    chosen = &head;
                }
            }
        }
        if (!chosen) {
            return;
        }

        const uint64_t block = chosen->number();
        if (!chosen->zeros()) {
            merged.push_back(*chosen);
        }
        for (size_t i = 0; i < chain.size(); ++i) {
            if (next[i] < chain[i]->size() && (*chain[i])[next[i]].number() == block) {
                ++next[i];
            }
        }
    }
}

struct Abr::IndexScanner::State
{
    IndexHeader2 header = {};
    Index2Info info;

    Crypto::Hasher digest;
    std::unique_ptr<Crypto::Hasher> mac;
    uint32_t crc = 0;
    uint64_t fed = 0;

    std::unique_ptr<RecordRules> rules;

    ZSTD_DCtx *zstd = nullptr;
    bool insideFrame = false;
    std::vector<uint8_t> unpacked;

    // The start of a record whose end has not come yet
    uint8_t partial[sizeof(BlockRecord)];
    size_t partialLength = 0;

    bool begun = false;
    bool failed = false;

    ~State() { ZSTD_freeDCtx(zstd); }

    // Takes unpacked bytes and turns them into records
    bool takeBytes(const uint8_t *bytes, size_t length, std::vector<BlockRecord> &records, std::string &error)
    {
        while (length) {
            BlockRecord record;
            if (partialLength || length < sizeof(record)) {
                const size_t more = std::min(sizeof(record) - partialLength, length);
                memcpy(partial + partialLength, bytes, more);
                partialLength += more;
                bytes += more;
                length -= more;
                if (partialLength < sizeof(record)) {
                    return true;
                }
                memcpy(&record, partial, sizeof(record));
                partialLength = 0;
            } else {
                memcpy(&record, bytes, sizeof(record));
                bytes += sizeof(record);
                length -= sizeof(record);
            }

            if (rules->count() == info.recordCount) {
                error = "it holds more records than the " + std::to_string(info.recordCount) + " its header names";
                return false;
            }
            if (!rules->take(record, error)) {
                return false;
            }
            records.push_back(record);
        }
        return true;
    }
};

Abr::IndexScanner::IndexScanner()
    : m_state(std::make_unique<State>())
{}

Abr::IndexScanner::~IndexScanner() = default;

const Abr::Index2Info &Abr::IndexScanner::info() const
{
    return m_state->info;
}

bool Abr::IndexScanner::begin(const void *headerBytes, const uint8_t *indexKey, std::string &error)
{
    State &state = *m_state;
    IndexHeader2 &header = state.header;
    memcpy(&header, headerBytes, sizeof(header));

    if (memcmp(header.signature, INDEX_FILE_SIGNATURE, sizeof(header.signature)) != 0) {
        error = "it has another signature than an index";
        return false;
    }
    if (header.version != INDEX_FILE_VERSION_2) {
        error = "it has format version " + std::to_string(header.version) + ", and version 2 is read here";
        return false;
    }
    if (headerCrc(header) != header.header_crc32c) {
        error = "the checksum of its header does not match";
        return false;
    }
    if (!allZero(header.reserved0, sizeof(header.reserved0)) || !allZero(header.reserved1, sizeof(header.reserved1))
        || !allZero(header.reserved2, sizeof(header.reserved2))) {
        error = "it was written by a newer version of the software: its header holds what this version does not know";
        return false;
    }
    if (header.records_compression > 1 || header.records_offset != INDEX_FILE_HEADER_SIZE) {
        error = "its records are stored in a way this version does not know";
        return false;
    }
    if (header.encryption > 1 || header.name_algorithm > NAME_HMAC_SHA256) {
        error = "it names or encrypts blocks in a way this version does not know";
        return false;
    }

    Index2Info &info = state.info;
    info.imageSize = header.image_size;
    info.sectorSize = header.sector_size;
    info.phySectorSize = header.phy_sector_size;
    info.blockSize = header.block_size;
    info.kind = static_cast<IndexKind>(header.kind);
    info.nameAlgorithm = static_cast<NameAlgorithm>(header.name_algorithm);
    info.encrypted = header.encryption == 1;
    info.level = header.compression;
    info.recordCount = header.record_count;
    info.recordsSize = header.records_size;
    info.origDataSize = header.orig_data_size;
    info.newBlocks = header.new_blocks;
    info.newStoredSize = header.new_stored_size;
    memcpy(info.storeId, header.store_id, sizeof(info.storeId));
    memcpy(info.parentDigest, header.parent_digest, sizeof(info.parentDigest));

    if (!fieldText(header.writer, sizeof(header.writer), info.writer)
        || !fieldText(header.store, sizeof(header.store), info.store)
        || !fieldText(header.parent, sizeof(header.parent), info.parent)) {
        error = "a text in its header has no end";
        return false;
    }

    std::string problem;
    if (!checkInfo(info, problem)) {
        error = "its header holds " + problem;
        return false;
    }
    if ((header.record_count == 0) != (header.records_size == 0)
        || (header.records_compression == 0 && header.records_size != header.record_count * sizeof(BlockRecord))) {
        error = "the size of its records does not fit their number";
        return false;
    }
    if (!info.encrypted && !allZero(header.index_mac, sizeof(header.index_mac))) {
        error = "its header holds a MAC, and says that the store is not encrypted";
        return false;
    }
    if (indexKey && !info.encrypted) {
        error = "it says that its store is not encrypted, and the store is";
        return false;
    }

    state.digest.update(&header, sizeof(header));
    if (indexKey) {
        const IndexHeader2 covered = headerForMac(header);
        state.mac = std::make_unique<Crypto::Hasher>(indexKey);
        state.mac->update(&covered, sizeof(covered));
    }

    if (header.records_compression == 1) {
        state.zstd = ZSTD_createDCtx();
        if (!state.zstd
            || ZSTD_isError(ZSTD_DCtx_setParameter(state.zstd, ZSTD_d_windowLogMax, INDEX_FRAME_WINDOW_LOG_MAX))) {
            error = "out of memory for the decompression of an index";
            return false;
        }
        state.unpacked.resize(ZSTD_DStreamOutSize());
    }

    state.rules = std::make_unique<RecordRules>(info.imageSize, info.blockSize, info.kind);
    state.begun = true;
    return true;
}

bool Abr::IndexScanner::feed(const void *packed, size_t length, std::vector<BlockRecord> &records, std::string &error)
{
    State &state = *m_state;
    if (!state.begun || state.failed) {
        error = "the index is not being read";
        return false;
    }
    state.failed = true;

    if (length > state.info.recordsSize - state.fed) {
        error = "it is longer than its header says";
        return false;
    }
    state.fed += length;
    state.digest.update(packed, length);
    if (state.mac) {
        state.mac->update(packed, length);
    }
    state.crc = crc32c::Extend(state.crc, static_cast<const uint8_t *>(packed), length);

    if (!state.zstd) {
        if (!state.takeBytes(static_cast<const uint8_t *>(packed), length, records, error)) {
            return false;
        }
        state.failed = false;
        return true;
    }

    // A call that filled its output before its frame was done may have left more of it inside the decoder, which
    // a call without input brings out. A frame that is done holds nothing back, and a call without input would
    // then only ask for the next frame.
    ZSTD_inBuffer in = {packed, length, 0};
    bool filled = false;
    while (in.pos < in.size || filled) {
        ZSTD_outBuffer out = {state.unpacked.data(), state.unpacked.size(), 0};
        const size_t left = ZSTD_decompressStream(state.zstd, &out, &in);
        if (ZSTD_isError(left)) {
            error = std::string("its records do not decompress: ") + ZSTD_getErrorName(left);
            return false;
        }
        state.insideFrame = left != 0;
        filled = state.insideFrame && out.pos == out.size;
        if (!state.takeBytes(state.unpacked.data(), out.pos, records, error)) {
            return false;
        }
    }
    state.failed = false;
    return true;
}

bool Abr::IndexScanner::finish(std::string &digest, std::string &error)
{
    State &state = *m_state;
    if (!state.begun || state.failed) {
        error = "the index is not being read";
        return false;
    }
    state.failed = true;

    if (state.fed != state.info.recordsSize) {
        error = "it is shorter than its header says";
        return false;
    }
    if (state.insideFrame) {
        error = "its records end in the middle of a frame";
        return false;
    }
    if (state.partialLength || state.rules->count() != state.info.recordCount) {
        error = "it holds " + std::to_string(state.rules->count()) + " records, and its header names "
            + std::to_string(state.info.recordCount);
        return false;
    }
    if (state.crc != state.header.records_crc32c) {
        error = "the checksum of its records does not match";
        return false;
    }
    if (state.rules->origDataSize() != state.info.origDataSize) {
        error = "its records stand for " + std::to_string(state.rules->origDataSize()) + " bytes of data, and its "
            "header names " + std::to_string(state.info.origDataSize);
        return false;
    }

    uint8_t sum[Crypto::DIGEST_SIZE];
    if (state.mac) {
        if (!state.mac->finish(sum)) {
            error = "failed to check the MAC of the index";
            return false;
        }
        if (CRYPTO_memcmp(sum, state.header.index_mac, sizeof(sum)) != 0) {
            error = "it was not written with the key of its store, or was changed since";
            return false;
        }
    }
    if (!state.digest.finish(sum)) {
        error = "failed to take the digest of the index";
        return false;
    }
    digest = Crypto::hex(sum, sizeof(sum));
    return true;
}
