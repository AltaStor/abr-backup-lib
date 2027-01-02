// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Chains of backups of format version 2: opening one from its newest backup, and merging one into a full backup
//

#include "block_chain.h"
#include "backup_core.h"
#include "block_crypto.h"

#include <ctime>

#include <openssl/crypto.h>

namespace
{
    // A chain is as long as its jobs let it grow. One longer than this leads round in a circle.
    const size_t kLongestChain = 10000;
}

void Abr::splitPlace(const std::string &place, std::string &folder, std::string &name)
{
    const size_t slash = place.rfind('/');
    folder = slash == std::string::npos ? "" : place.substr(0, slash);
    name = slash == std::string::npos ? place : place.substr(slash + 1);
}

bool Abr::openBlockChain(const std::shared_ptr<IBackupManager> &manager, IRepositoryIo &io, OpenStores &stores,
                         const std::string &newest, const std::string &key,
                         std::vector<std::unique_ptr<BlockRestore>> &chain, std::string &error)
{
    chain.clear();
    std::string place = newest;
    while (true) {
        auto backup = std::make_unique<BlockRestore>(manager, io, stores);
        if (!backup->open("", place, key)) {
            error = "the chain of '" + newest + "' cannot be read";
            return false;
        }
        std::string reason;
        if (!chain.empty() && !chain.back()->buildsOn(*backup, reason)) {
            error = "the chain of '" + newest + "' is broken at '" + place + "': " + reason;
            return false;
        }
        chain.push_back(std::move(backup));
        if (chain.back()->index().kind != INDEX_INCREMENTAL) {
            return true;
        }
        place = chain.back()->getInfo().parent;
        if (chain.size() > kLongestChain) {
            error = "the chain of '" + newest + "' has no beginning";
            return false;
        }
    }
}

void Abr::mergeBlockChain(const std::vector<std::unique_ptr<BlockRestore>> &chain, std::vector<BlockRecord> &records)
{
    std::vector<const std::vector<BlockRecord> *> oldestFirst;
    for (auto each = chain.rbegin(); each != chain.rend(); ++each) {
        oldestFirst.push_back(&(*each)->records());
    }
    mergeChain(oldestFirst, records);
}

bool Abr::checkStillStored(IBlockStore &store, uint64_t counter, const std::vector<BlockName> &names,
                           std::string &error)
{
    uint64_t now = 0;
    if (!store.readCounter(now, error)) {
        return false;
    }
    if (now == counter) {
        return true;
    }
    for (const BlockName &name : names) {
        BlockState state;
        if (!store.ask(name, state, error)) {
            return false;
        }
        if (!state.stored) {
            error = "blocks were removed from the store while it was written, and it needs one of them: "
                + blockNameText(name);
            return false;
        }
    }
    return true;
}

bool Abr::writeMergedFull(const std::shared_ptr<IBackupManager> &manager, IRepositoryIo &io, OpenStores &stores,
                          const std::string &newest, const std::string &place, const std::string &key,
                          BackupInfo &info, std::string &error)
{
    std::vector<std::unique_ptr<BlockRestore>> chain;
    if (!openBlockChain(manager, io, stores, newest, key, chain, error)) {
        return false;
    }
    const BackupInfo &source = chain.front()->getInfo();
    std::string storeError;
    const auto store = stores.open(io, source.store, key, storeError);
    if (!store || !store->hasKeys()) {
        error = store ? "the key of the encrypted block store is needed to write an index" : storeError;
        return false;
    }

    // Before the indexes are relied on: a removal of blocks that comes later raises the counter
    uint64_t counter = 0;
    if (!store->blocks->readCounter(counter, error)) {
        return false;
    }

    std::vector<BlockRecord> records;
    mergeBlockChain(chain, records);

    std::string folder;
    std::string name;
    splitPlace(place, folder, name);

    Index2Info index = chain.front()->index();
    index.kind = INDEX_MERGED_FULL;
    index.newBlocks = 0;
    index.newStoredSize = 0;
    index.writer = INDEX_WRITER_NAME;
    index.store = makeHeaderPath(folder, source.store);
    index.parent = makeHeaderPath(folder, newest);
    if (!Crypto::fromHex(source.indexDigest, index.parentDigest, sizeof(index.parentDigest))) {
        error = "the digest of '" + newest + "' is not known";
        return false;
    }

    std::vector<BlockName> names;
    names.reserve(records.size());
    for (const BlockRecord &record : records) {
        names.emplace_back();
        std::copy(std::begin(record.name), std::end(record.name), names.back().begin());
    }

    std::vector<uint8_t> file;
    std::string digest;
    bool exists = false;
    if (!buildIndex(index, records, index.encrypted ? store->keys.index : nullptr, file, digest, error)
        || !checkStillStored(*store->blocks, counter, names, error)
        || !io.writeNew(place + INDEX_FILE_EXT, file.data(), file.size(), exists, error)) {
        return false;
    }

    // Read back as any reader gets it, which also tells that what was written is a valid index
    BlockRestore merged(manager, io, stores);
    if (!merged.readInfo("", place)) {
        error = "the merged backup was written and cannot be read";
        return false;
    }
    info = merged.getInfo();
    info.indexDigest = digest;
    return true;
}

bool Abr::makeBlockStore(IRepositoryIo &io, const BlockStoreParams &params, const std::string &key,
                         std::string &store, std::string &error)
{
    StoreDescription description;
    uint8_t storeKey[32] = {};
    const bool made = makeStoreDescription(params.blockSize, params.common ? STORE_COMMON : STORE_OF_JOB,
                                           params.owner, key, static_cast<int64_t>(time(nullptr)), description,
                                           storeKey, error);
    OPENSSL_cleanse(storeKey, sizeof(storeKey));
    if (!made) {
        return false;
    }
    const std::string id = storeIdText(description.store_id);
    store = (params.folder.empty() ? "" : params.folder + "/") + BLOCKS_FOLDER + "/" + id;
    return io.createBlockStore(store, description, error);
}
