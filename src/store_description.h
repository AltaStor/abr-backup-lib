// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The description of a block store of backup format version 2, and the key of an encrypted store
//
#pragma once

#include <cstdint>
#include <string>

#include "abr_backup.h"
#include "abr_block_format.h"

namespace Abr
{
    // What a store description says, once it was checked
    struct StoreInfo
    {
        std::string id; // the text form of the store's UUID, which is the name of its folder

        uint8_t idBytes[16] = {};

        uint32_t blockSize = 0;

        NameAlgorithm nameAlgorithm = NAME_SHA256;

        bool encrypted = false;

        StoreKind kind = STORE_OF_JOB;

        int64_t created = 0; // seconds since the Unix epoch (UTC)

        std::string owner; // the ID of the server that made the store, if it gave one
    };

    // The text form of a UUID: lower case hex digits in groups of 8, 4, 4, 4 and 12
    std::string storeIdText(const uint8_t id[16]);

    // The bytes a UUID in that form spells. False for any other text.
    bool parseStoreId(const std::string &text, uint8_t id[16]);

    // Makes the description of a new store, with a random ID.
    // With a secret the store is encrypted: it gets a random key, which is returned in storeKey and stored wrapped
    // with a key derived from the secret. Without one the store is plain and storeKey stays unset.
    bool makeStoreDescription(uint32_t blockSize, StoreKind kind, const std::string &owner, const std::string &secret,
                              int64_t created, StoreDescription &description, uint8_t storeKey[32],
                              std::string &error);

    // Checks a description as it was read from a store and tells what it says.
    // Nothing is derived here, so a description that asks for more memory than a reader gives is refused at no cost.
    bool readStoreDescription(const StoreDescription &description, StoreInfo &info, std::string &error);

    // Unwraps the key of an encrypted store with the secret. check tells whether the secret is the one of the store;
    // the key is set only when it is. False means that the description is not one of an encrypted store, or that the
    // library failed.
    bool openStoreKey(const StoreDescription &description, const std::string &secret, uint8_t storeKey[32],
                      KeyCheck &check, std::string &error);
}
