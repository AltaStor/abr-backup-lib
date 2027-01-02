// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What the block stores of backup format version 2 have in common, whatever they keep their blocks in
//

#include "block_store.h"

#include <algorithm>

bool Abr::isRepositoryPath(const std::string &path)
{
    if (path.empty()) {
        return false;
    }
    size_t start = 0;
    while (start <= path.size()) {
        const size_t end = std::min(path.find('/', start), path.size());
        const std::string part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == "..") {
            return false;
        }
        for (const unsigned char c : part) {
            if (c < 0x20 || c == 0x7f || c == '\\') {
                return false;
            }
        }
        start = end + 1;
    }
    return true;
}

bool Abr::storeScope(const std::string &store, std::string &scope)
{
    const size_t id = store.rfind('/');
    if (!isRepositoryPath(store) || id == std::string::npos) {
        return false;
    }
    const std::string above = store.substr(0, id);
    const size_t blocks = above.rfind('/');
    if (above.substr(blocks == std::string::npos ? 0 : blocks + 1) != BLOCKS_FOLDER) {
        return false;
    }
    scope = blocks == std::string::npos ? std::string() : above.substr(0, blocks);
    return true;
}

bool Abr::parseStoreCounter(const uint8_t *text, size_t length, uint64_t &counter)
{
    size_t digits = 0;
    uint64_t value = 0;
    while (digits < length && text[digits] >= '0' && text[digits] <= '9') {
        const uint64_t digit = text[digits] - '0';
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
        ++digits;
    }
    // Digits and one line feed, and nothing else
    if (digits == 0 || digits + 1 != length || text[digits] != '\n') {
        return false;
    }
    counter = value;
    return true;
}

bool Abr::readStoreInfo(IBlockStore &store, const std::string &storePath, StoreDescription &description,
                        StoreInfo &info, std::string &error)
{
    if (!store.readDescription(description, error)) {
        return false;
    }
    std::string problem;
    if (!readStoreDescription(description, info, problem)) {
        error = "the description of the block store '" + storePath + "' is not valid: " + problem;
        return false;
    }
    // An index names its store by its folder, so a description that was put into the folder of another store
    // would pass for that one
    const std::string folder = storePath.substr(storePath.rfind('/') + 1);
    if (folder != info.id) {
        error = "the block store '" + storePath + "' holds the description of the store " + info.id;
        return false;
    }
    return true;
}
