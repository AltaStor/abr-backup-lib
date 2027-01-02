// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The description of a block store of backup format version 2, and the key of an encrypted store
//

#include "store_description.h"
#include "block_crypto.h"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstring>

#include <openssl/crypto.h>

#include "crc32c/crc32c.h"

static_assert(sizeof(Abr::StoreDescription) == Abr::STORE_DESCRIPTION_SIZE, "ABR StoreDescription size mismatch");
static_assert(offsetof(Abr::StoreDescription, store_id) == 32, "ABR StoreDescription layout mismatch");
static_assert(offsetof(Abr::StoreDescription, key_salt) == Abr::STORE_AUTHENTICATED_SIZE,
              "ABR StoreDescription layout mismatch");
static_assert(offsetof(Abr::StoreDescription, owner) == 112, "ABR StoreDescription layout mismatch");
static_assert(std::endian::native == std::endian::little, "ABR store format requires a little-endian host");

namespace
{
    uint32_t descriptionCrc(Abr::StoreDescription description)
    {
        description.header_crc32c = 0;
        return crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&description), sizeof(description));
    }

    bool allZero(const uint8_t *bytes, size_t length)
    {
        return std::all_of(bytes, bytes + length, [](uint8_t byte) { return byte == 0; });
    }

    // The bytes the tag of the wrapped key covers: the fixed fields of the description, with the checksum left out,
    // since that is computed last
    void authenticatedBytes(Abr::StoreDescription description, uint8_t bytes[Abr::STORE_AUTHENTICATED_SIZE])
    {
        description.header_crc32c = 0;
        memcpy(bytes, &description, Abr::STORE_AUTHENTICATED_SIZE);
    }
}

std::string Abr::storeIdText(const uint8_t id[16])
{
    const std::string digits = Crypto::hex(id, 16);
    return digits.substr(0, 8) + "-" + digits.substr(8, 4) + "-" + digits.substr(12, 4) + "-" + digits.substr(16, 4)
        + "-" + digits.substr(20, 12);
}

bool Abr::parseStoreId(const std::string &text, uint8_t id[16])
{
    if (text.size() != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-') {
        return false;
    }
    std::string digits;
    for (const char c : text) {
        if (c == '-') {
            continue;
        }
        // One spelling per ID, so that the name of a store's folder says which store it is
        if (c >= 'A' && c <= 'F') {
            return false;
        }
        digits.push_back(c);
    }
    return Crypto::fromHex(digits, id, 16);
}

bool Abr::makeStoreDescription(uint32_t blockSize, StoreKind kind, const std::string &owner, const std::string &secret,
                               int64_t created, StoreDescription &description, uint8_t storeKey[32],
                               std::string &error)
{
    if (!isBlockSize(blockSize)) {
        error = "a block size of " + std::to_string(blockSize) + " bytes is not one a store can have";
        return false;
    }
    if (owner.size() >= sizeof(description.owner)) {
        error = "the ID of the store's owner is too long";
        return false;
    }

    description = {};
    memcpy(description.signature, STORE_SIGNATURE, sizeof(description.signature));
    description.version = STORE_VERSION;
    description.block_size = blockSize;
    description.kind = kind;
    description.created = created;
    memcpy(description.owner, owner.data(), owner.size());

    if (!Crypto::randomBytes(description.store_id, sizeof(description.store_id))) {
        error = "no random bytes for the ID of the store";
        return false;
    }
    // The ID is a random UUID of version 4, so that it reads as the other IDs of a repository do
    description.store_id[6] = (description.store_id[6] & 0x0F) | 0x40;
    description.store_id[8] = (description.store_id[8] & 0x3F) | 0x80;

    if (!secret.empty()) {
        description.name_algorithm = NAME_HMAC_SHA256;
        description.encryption = 1;
        description.key_passes = KEY_DERIVATION_PASSES;
        description.key_memory = KEY_DERIVATION_MEMORY;

        if (!Crypto::randomBytes(description.key_salt, sizeof(description.key_salt))
            || !Crypto::randomBytes(storeKey, 32)) {
            error = "no random bytes for the key of the store";
            return false;
        }

        uint8_t wrappingKey[32];
        uint8_t authenticated[STORE_AUTHENTICATED_SIZE];
        authenticatedBytes(description, authenticated);
        const bool wrapped = Crypto::argon2id(secret, description.key_salt, description.key_memory,
                                              description.key_passes, wrappingKey)
            && Crypto::gcmSeal(wrappingKey, description.key_salt, authenticated, sizeof(authenticated), storeKey, 32,
                               description.wrapped_key, description.wrapped_key_tag);
        OPENSSL_cleanse(wrappingKey, sizeof(wrappingKey));
        if (!wrapped) {
            error = "failed to protect the key of the store: Argon2id with " + std::to_string(description.key_memory)
                + " MiB of memory did not run, or the key could not be encrypted";
            return false;
        }
    }

    description.header_crc32c = descriptionCrc(description);
    return true;
}

bool Abr::readStoreDescription(const StoreDescription &description, StoreInfo &info, std::string &error)
{
    if (memcmp(description.signature, STORE_SIGNATURE, sizeof(description.signature)) != 0) {
        error = "it has another signature than a store description";
        return false;
    }
    if (description.version != STORE_VERSION) {
        error = "it has version " + std::to_string(description.version) + ", which this version does not read";
        return false;
    }
    if (descriptionCrc(description) != description.header_crc32c) {
        error = "its checksum does not match";
        return false;
    }
    if (!allZero(description.reserved, sizeof(description.reserved))) {
        error = "it was written by a newer version of the software: it holds what this version does not know";
        return false;
    }
    if (!isBlockSize(description.block_size)) {
        error = "it names a block size of " + std::to_string(description.block_size) + " bytes";
        return false;
    }
    if (description.kind != STORE_OF_JOB && description.kind != STORE_COMMON) {
        error = "it names a kind of store this version does not know: " + std::to_string(description.kind);
        return false;
    }

    const bool plain = description.name_algorithm == NAME_SHA256 && description.encryption == 0;
    const bool encrypted = description.name_algorithm == NAME_HMAC_SHA256 && description.encryption == 1;
    if (!plain && !encrypted) {
        error = "it names blocks and encrypts them in a way this version does not know: name algorithm "
            + std::to_string(description.name_algorithm) + ", encryption " + std::to_string(description.encryption);
        return false;
    }
    if (encrypted) {
        if (description.key_memory == 0 || description.key_memory > KEY_DERIVATION_MAX_MEMORY
            || description.key_passes == 0 || description.key_passes > KEY_DERIVATION_MAX_PASSES) {
            error = "it asks for a key derivation with " + std::to_string(description.key_memory)
                + " MiB of memory and " + std::to_string(description.key_passes)
                + " passes, and this version takes up to " + std::to_string(KEY_DERIVATION_MAX_MEMORY) + " MiB and "
                + std::to_string(KEY_DERIVATION_MAX_PASSES) + " passes";
            return false;
        }
    } else if (description.key_memory != 0 || description.key_passes != 0
               || !allZero(description.key_salt, sizeof(description.key_salt))
               || !allZero(description.wrapped_key, sizeof(description.wrapped_key))
               || !allZero(description.wrapped_key_tag, sizeof(description.wrapped_key_tag))) {
        error = "it holds a key, and says that the store is not encrypted";
        return false;
    }
    if (description.owner[sizeof(description.owner) - 1] != 0) {
        error = "the ID of its owner has no end";
        return false;
    }

    info.id = storeIdText(description.store_id);
    memcpy(info.idBytes, description.store_id, sizeof(info.idBytes));
    info.blockSize = description.block_size;
    info.nameAlgorithm = static_cast<NameAlgorithm>(description.name_algorithm);
    info.encrypted = encrypted;
    info.kind = static_cast<StoreKind>(description.kind);
    info.created = description.created;
    info.owner = description.owner;
    return true;
}

bool Abr::openStoreKey(const StoreDescription &description, const std::string &secret, uint8_t storeKey[32],
                       KeyCheck &check, std::string &error)
{
    check = KeyCheck::NOT_CHECKED;

    StoreInfo info;
    if (!readStoreDescription(description, info, error)) {
        return false;
    }
    if (!info.encrypted) {
        error = "the store is not encrypted and has no key";
        return false;
    }

    uint8_t wrappingKey[32];
    uint8_t unwrapped[32];
    uint8_t authenticated[STORE_AUTHENTICATED_SIZE];
    authenticatedBytes(description, authenticated);
    bool matches = false;
    const bool ran = Crypto::argon2id(secret, description.key_salt, description.key_memory, description.key_passes,
                                      wrappingKey)
        && Crypto::gcmOpen(wrappingKey, description.key_salt, authenticated, sizeof(authenticated),
                           description.wrapped_key, 32, description.wrapped_key_tag, unwrapped, matches);
    OPENSSL_cleanse(wrappingKey, sizeof(wrappingKey));

    if (ran && matches) {
        memcpy(storeKey, unwrapped, 32);
    }
    OPENSSL_cleanse(unwrapped, sizeof(unwrapped));

    if (!ran) {
        error = "failed to derive the key that protects the key of the store: Argon2id with "
            + std::to_string(description.key_memory) + " MiB of memory did not run";
        return false;
    }
    check = matches ? KeyCheck::MATCHES : KeyCheck::DOES_NOT_MATCH;
    return true;
}
