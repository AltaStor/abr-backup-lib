// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A stored backup of format version 2, read through the interface the backups of version 1 are read through
//

#include "block_restore.h"
#include "backup_core.h"

#include <algorithm>
#include <cstring>
#include <iostream>

#include <openssl/crypto.h>

namespace
{
    // The index is read in pieces of this size. The first one holds the whole index of a small disk, or of an
    // incremental, so that one request opens it.
    const size_t kFirstPiece = 1024 * 1024;
    const size_t kPiece = 4 * 1024 * 1024;
}

Abr::BlockRestore::~BlockRestore()
{
    OPENSSL_cleanse(&m_keys, sizeof(m_keys));
}

bool Abr::BlockRestore::readStart(std::vector<uint8_t> &start, std::string &error)
{
    const std::string file = join_backup_path(m_path, m_name) + INDEX_FILE_EXT;
    size_t got = 0;
    bool found = false;
    if (!m_io->readPiece(file, 0, start.size(), start.data(), got, found, error)) {
        return false;
    }
    if (!found) {
        error = "it is not there";
        return false;
    }
    if (got < INDEX_FILE_HEADER_SIZE) {
        error = "it is shorter than its header";
        return false;
    }
    start.resize(got);
    return true;
}

bool Abr::BlockRestore::takeInfo(std::string &error)
{
    m_info.formatVersion = INDEX_FILE_VERSION_2;
    m_info.blockSize = m_index.blockSize;
    m_info.sectorSize = m_index.sectorSize;
    m_info.phySectorSize = m_index.phySectorSize;
    m_info.sectors = m_index.imageSize / m_index.sectorSize;
    m_info.maxDataBlock = m_index.blockSize;
    m_info.encryption = m_index.encrypted ? 1 : 0;
    m_info.keyWrap = m_index.encrypted ? KEY_WRAP_ARGON2ID : KEY_WRAP_SHA256;
    m_info.incremental = m_index.kind == INDEX_INCREMENTAL ? 1 : 0;
    m_info.orig_data_size = m_index.origDataSize;
    m_info.stored_data_size = m_index.newStoredSize;
    // The field has no room for Zstd's fast levels, which are reported as the lowest of the others
    m_info.compression = static_cast<uint8_t>(m_index.level < 0 ? 1 : m_index.level);

    if (!resolveHeaderPath(m_path, m_index.store, m_info.store)) {
        error = "its block store lies outside of the repository: '" + m_index.store + "'";
        return false;
    }
    if (!m_index.parent.empty() && !resolveHeaderPath(m_path, m_index.parent, m_info.parent)) {
        error = "its parent lies outside of the repository: '" + m_index.parent + "'";
        return false;
    }
    return true;
}

bool Abr::BlockRestore::readInfo(const std::string &path, const std::string &name)
{
    m_path = path;
    m_name = name;

    std::vector<uint8_t> start(INDEX_FILE_HEADER_SIZE);
    std::string error;
    IndexScanner scanner;
    if (!readStart(start, error) || !scanner.begin(start.data(), nullptr, error)) {
        std::cerr << "Failed to read the index of '" << join_backup_path(path, name) << "': " << error << std::endl;
        return false;
    }
    m_index = scanner.info();
    if (!takeInfo(error)) {
        std::cerr << "Failed to read the index of '" << join_backup_path(path, name) << "': " << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::BlockRestore::openStore(const std::string &key, std::string &error)
{
    m_store = m_io->openBlockStore(m_info.store, "");

    StoreDescription description;
    StoreInfo store;
    if (!readStoreInfo(*m_store, m_info.store, description, store, error)) {
        return false;
    }
    if (memcmp(store.idBytes, m_index.storeId, sizeof(m_index.storeId)) != 0 || store.blockSize != m_index.blockSize
        || store.nameAlgorithm != m_index.nameAlgorithm || store.encrypted != m_index.encrypted) {
        error = "the block store '" + m_info.store + "' is not the one the index was written for";
        return false;
    }

    m_keyCheck = KeyCheck::NOT_CHECKED;
    if (!store.encrypted) {
        m_codec = std::make_unique<BlockCodec>(store.blockSize);
        return true;
    }

    if (!key.empty()) {
        uint8_t storeKey[32] = {};
        const bool opened = openStoreKey(description, key, storeKey, m_keyCheck, error)
            && (m_keyCheck != KeyCheck::MATCHES || m_keys.derive(storeKey, store.idBytes));
        OPENSSL_cleanse(storeKey, sizeof(storeKey));
        if (!opened) {
            error = error.empty() ? "failed to derive the keys of the block store" : error;
            return false;
        }
    }
    // Without the right key the codec has no keys either. It can still tell what a block says in its header.
    m_codec = std::make_unique<BlockCodec>(store.blockSize, m_keys);
    return true;
}

bool Abr::BlockRestore::readRecords(const std::vector<uint8_t> &start, std::string &error)
{
    const std::string file = join_backup_path(m_path, m_name) + INDEX_FILE_EXT;

    // The MAC of the index is checked where the caller has the key of the store
    IndexScanner scanner;
    if (!scanner.begin(start.data(), m_keyCheck == KeyCheck::MATCHES ? m_keys.index : nullptr, error)) {
        return false;
    }

    size_t have = std::min<uint64_t>(start.size() - INDEX_FILE_HEADER_SIZE, m_index.recordsSize);
    const uint64_t end = INDEX_FILE_HEADER_SIZE + m_index.recordsSize;

    // The header says how many records to expect, and a changed one may say anything. So the end of the file is
    // looked for first, and memory is set aside for no more records than that many bytes can hold names of.
    if (have < m_index.recordsSize) {
        uint8_t last;
        size_t got = 0;
        bool found = false;
        if (!m_io->readPiece(file, end - 1, 1, &last, got, found, error)) {
            return false;
        }
        if (!found || got != 1) {
            error = "it is shorter than its header says";
            return false;
        }
    }
    m_records.clear();
    m_records.reserve(static_cast<size_t>(std::min<uint64_t>(m_index.recordCount, m_index.recordsSize / 32 + 1)));

    if (have && !scanner.feed(start.data() + INDEX_FILE_HEADER_SIZE, have, m_records, error)) {
        return false;
    }

    std::vector<uint8_t> piece;
    for (uint64_t at = INDEX_FILE_HEADER_SIZE + have; at < end;) {
        piece.resize(static_cast<size_t>(std::min<uint64_t>(kPiece, end - at)));
        size_t got = 0;
        bool found = false;
        if (!m_io->readPiece(file, at, piece.size(), piece.data(), got, found, error)) {
            return false;
        }
        if (!found || got != piece.size()) {
            error = "it is shorter than its header says";
            return false;
        }
        if (!scanner.feed(piece.data(), piece.size(), m_records, error)) {
            return false;
        }
        at += piece.size();
    }
    return scanner.finish(m_info.indexDigest, error);
}

bool Abr::BlockRestore::open(const std::string &path, const std::string &name, const std::string &key)
{
    m_path = path;
    m_name = name;

    std::string error;
    std::vector<uint8_t> start(kFirstPiece);
    IndexScanner header;
    bool opened = readStart(start, error) && header.begin(start.data(), nullptr, error);
    if (opened) {
        m_index = header.info();
        opened = takeInfo(error) && openStore(key, error) && readRecords(start, error);
    }
    if (!opened) {
        std::cerr << "Failed to open the index of '" << join_backup_path(path, name) << "': " << error << std::endl;
        close();
        return false;
    }
    return true;
}

bool Abr::BlockRestore::getDataRanges(std::vector<Range> &ranges)
{
    if (!ranges.empty()) {
        std::cerr << "Vector is not empty!\n";
        return false;
    }
    ranges.reserve(m_records.size());
    for (const BlockRecord &record : m_records) {
        ranges.emplace_back(record.number() * m_index.blockSize,
                            blockLength(m_index.imageSize, m_index.blockSize, record.number()));
    }
    return true;
}

bool Abr::BlockRestore::loadBlock(uint32_t rangeIndex, void *content, std::string &error)
{
    const BlockRecord &record = m_records[rangeIndex];
    BlockName name;
    std::copy(std::begin(record.name), std::end(record.name), name.begin());

    std::vector<uint8_t> object;
    bool found = false;
    if (!m_store->get(name, m_codec->maxObjectSize(), object, found, error)) {
        return false;
    }
    if (!found) {
        error = "the block store does not hold it";
        return false;
    }

    if (checksNeedKey()) {
        BlockObjectInfo info;
        return m_codec->inspect(object.data(), object.size(), info, error);
    }

    uint32_t length = 0;
    if (!m_codec->decode(name, object.data(), object.size(), content, length, error)) {
        return false;
    }
    if (length != blockLength(m_index.imageSize, m_index.blockSize, record.number())) {
        error = "it holds " + std::to_string(length) + " bytes, which is not the length of this block of the disk";
        return false;
    }
    return true;
}

void Abr::BlockRestore::report(uint32_t rangeIndex, const std::string &error) const
{
    const BlockRecord &record = m_records[rangeIndex];
    BlockName name;
    std::copy(std::begin(record.name), std::end(record.name), name.begin());
    std::cerr << "Error: block " << record.number() << " of '" << join_backup_path(m_path, m_name) << "', stored as "
              << blockNameText(name) << ": " << error << std::endl;
}

bool Abr::BlockRestore::loadDataRange(uint32_t rangeIndex, void *pDataBuf, uint32_t length, uint32_t offset)
{
    if (rangeIndex >= m_records.size()) {
        std::cerr << "Error: '" << join_backup_path(m_path, m_name) << "' has no data range " << rangeIndex
                  << std::endl;
        return false;
    }
    const BlockRecord &record = m_records[rangeIndex];
    const uint32_t whole = blockLength(m_index.imageSize, m_index.blockSize, record.number());
    if (offset > whole || length > whole - offset) {
        std::cerr << "Error: " << length << " bytes at " << offset << " do not lie in a block of " << whole << " bytes"
                  << std::endl;
        return false;
    }
    if (record.zeros()) {
        memset(pDataBuf, 0, length);
        return true;
    }
    if (checksNeedKey()) {
        report(rangeIndex, m_keyCheck == KeyCheck::DOES_NOT_MATCH
                               ? "the key is not the one of the block store"
                               : "the block store is encrypted, and no key was given");
        return false;
    }

    std::string error;
    // A whole block goes straight to the caller. Decoding needs room for a whole block, which the caller's buffer
    // has only when the block is as long as the store's blocks are.
    if (offset == 0 && length == m_index.blockSize) {
        if (loadBlock(rangeIndex, pDataBuf, error)) {
            return true;
        }
    } else {
        std::vector<uint8_t> content(m_index.blockSize);
        if (loadBlock(rangeIndex, content.data(), error)) {
            memcpy(pDataBuf, content.data() + offset, length);
            return true;
        }
    }
    report(rangeIndex, error);
    return false;
}

bool Abr::BlockRestore::checkDataRange(uint32_t rangeIndex, std::vector<char> &tempBuf)
{
    if (rangeIndex >= m_records.size()) {
        return false;
    }
    if (m_records[rangeIndex].zeros()) {
        return true;
    }
    tempBuf.resize(std::max<size_t>(tempBuf.size(), m_index.blockSize));
    std::string error;
    if (!loadBlock(rangeIndex, tempBuf.data(), error)) {
        report(rangeIndex, error);
        return false;
    }
    return true;
}

Abr::DataFileCheck Abr::BlockRestore::checkDataFile(std::string &reason)
{
    reason = "a backup of format version 2 has no data file: its blocks are checked one by one, or with their store";
    return DataFileCheck::NOT_CHECKED;
}

bool Abr::BlockRestore::buildsOn(IRestore &parent, std::string &reason)
{
    BlockRestore *other = dynamic_cast<BlockRestore *>(&parent);
    if (!other) {
        reason = "the backup before it has another format version";
        return false;
    }
    return checkParent(m_index, other->m_index, other->m_info.indexDigest, reason);
}

bool Abr::BlockRestore::close()
{
    m_records.clear();
    m_records.shrink_to_fit();
    m_store.reset();
    m_codec.reset();
    OPENSSL_cleanse(&m_keys, sizeof(m_keys));
    return true;
}

bool Abr::BlockRestore::remove()
{
    // The blocks stay: others may name them, and whoever owns the store removes what nobody names
    close();
    return m_manager->deleteBackup(m_path, m_name);
}
