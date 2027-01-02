// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store with its keys, for everything that reads or writes blocks in it
//

#include "open_store.h"

#include <cstring>

#include <openssl/crypto.h>

Abr::OpenStore::~OpenStore()
{
    OPENSSL_cleanse(&keys, sizeof(keys));
}

Abr::OpenStores::~OpenStores()
{
    OPENSSL_cleanse(m_lastKey.data(), m_lastKey.size());
}

std::shared_ptr<const Abr::OpenStore> Abr::OpenStores::open(IRepositoryIo &io, const std::string &path,
                                                           const std::string &key, std::string &error)
{
    auto store = std::make_shared<OpenStore>();
    store->path = path;
    store->blocks = io.openBlockStore(path, "");
    if (!readStoreInfo(*store->blocks, path, store->description, store->info, error)) {
        return nullptr;
    }

    if (!store->info.encrypted) {
        store->codec = std::make_unique<BlockCodec>(store->info.blockSize);
        return store;
    }

    // The derivation runs under the lock, so that threads that open backups of one store wait for one of them
    std::lock_guard<std::mutex> lock(m_lock);
    if (m_last && m_last->path == path && m_lastKey == key
        && memcmp(&m_last->description, &store->description, sizeof(store->description)) == 0) {
        return m_last;
    }

    if (!key.empty()) {
        uint8_t storeKey[32] = {};
        const bool opened = openStoreKey(store->description, key, storeKey, store->keyCheck, error)
            && (store->keyCheck != KeyCheck::MATCHES || store->keys.derive(storeKey, store->info.idBytes));
        OPENSSL_cleanse(storeKey, sizeof(storeKey));
        if (!opened) {
            error = error.empty() ? "failed to derive the keys of the block store" : error;
            return nullptr;
        }
    }
    store->codec = std::make_unique<BlockCodec>(store->info.blockSize, store->keys);
    OPENSSL_cleanse(m_lastKey.data(), m_lastKey.size());
    m_lastKey = key;
    m_last = store;
    return store;
}
