// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the description of a block store and the key of an encrypted store
//
// The description is the one place that says how the blocks of a store are cut and named, and it holds the key that
// every block and every name of an encrypted store depends on. A description that was changed must not open the
// store, and a wrong secret must be told as such.
//

#include <gtest/gtest.h>

#include <cstring>
#include <string>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "crc32c/crc32c.h"

#include "block_test_support.h"
#include "store_description.h"

using Abr::StoreDescription;
using bt::Bytes;

namespace
{
    const std::string kSecret = "correct horse battery staple";
    const int64_t kCreated = 1798848000;

    StoreDescription makeStore(const std::string &secret, Bytes *key = nullptr, uint32_t blockSize = 1024 * 1024)
    {
        StoreDescription description;
        uint8_t storeKey[32] = {};
        std::string error;
        EXPECT_TRUE(Abr::makeStoreDescription(blockSize, Abr::STORE_OF_JOB, "server-1", secret, kCreated, description,
                                              storeKey, error))
            << error;
        if (key) {
            *key = bt::bytesOf(storeKey);
        }
        return description;
    }

    // Puts the checksum right again after a change, as whoever changes a description would
    void repairChecksum(StoreDescription &description)
    {
        description.header_crc32c = 0;
        description.header_crc32c = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&description),
                                                   sizeof(description));
    }

    std::string readError(const StoreDescription &description)
    {
        Abr::StoreInfo info;
        std::string error;
        return Abr::readStoreDescription(description, info, error) ? "" : error;
    }

    Abr::KeyCheck openWith(const StoreDescription &description, const std::string &secret, Bytes *key = nullptr)
    {
        uint8_t storeKey[32] = {};
        Abr::KeyCheck check = Abr::KeyCheck::NOT_CHECKED;
        std::string error;
        EXPECT_TRUE(Abr::openStoreKey(description, secret, storeKey, check, error)) << error;
        if (key) {
            *key = bt::bytesOf(storeKey);
        }
        return check;
    }

    // Argon2id of the format, with OpenSSL alone
    Bytes argon2id(const std::string &secret, const uint8_t salt[16], uint32_t memoryMib, uint32_t passes)
    {
        Bytes key(32);
        EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
        EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
        uint32_t memoryKib = memoryMib * 1024;
        uint32_t lanes = 1;
        std::string password = secret;
        Bytes saltBytes(salt, salt + 16);
        const OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, saltBytes.data(), saltBytes.size()),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memoryKib),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
            OSSL_PARAM_construct_end()
        };
        EXPECT_EQ(EVP_KDF_derive(ctx, key.data(), key.size(), params), 1);
        EVP_KDF_CTX_free(ctx);
        EVP_KDF_free(kdf);
        return key;
    }
}

TEST(StoreIds, TheTextFormIsAUuidInLowerCase)
{
    const uint8_t id[16] = {0x7f, 0xaa, 0x1c, 0x5a, 0x90, 0x83, 0x4c, 0xad,
                            0x8e, 0xbb, 0x2d, 0x01, 0xd8, 0x83, 0xb8, 0xc1};

    const std::string text = Abr::storeIdText(id);
    EXPECT_EQ(text, "7faa1c5a-9083-4cad-8ebb-2d01d883b8c1");

    uint8_t parsed[16];
    EXPECT_TRUE(Abr::parseStoreId(text, parsed));
    EXPECT_EQ(memcmp(parsed, id, 16), 0);
}

TEST(StoreIds, OtherSpellingsAreNoId)
{
    uint8_t id[16];

    EXPECT_FALSE(Abr::parseStoreId("7FAA1C5A-9083-4CAD-8EBB-2D01D883B8C1", id));
    EXPECT_FALSE(Abr::parseStoreId("7faa1c5a90834cad8ebb2d01d883b8c1", id));
    EXPECT_FALSE(Abr::parseStoreId("7faa1c5a-9083-4cad-8ebb-2d01d883b8c", id));
    EXPECT_FALSE(Abr::parseStoreId("7faa1c5a-9083-4cad-8ebb-2d01d883b8cg", id));
    EXPECT_FALSE(Abr::parseStoreId("7faa1c5a_9083_4cad_8ebb_2d01d883b8c1", id));
    EXPECT_FALSE(Abr::parseStoreId("", id));
}

TEST(StoreDescriptions, APlainStoreNamesBlocksBySha256AndHoldsNoKey)
{
    const StoreDescription description = makeStore("");

    Abr::StoreInfo info;
    std::string error;
    ASSERT_TRUE(Abr::readStoreDescription(description, info, error)) << error;

    EXPECT_EQ(info.blockSize, 1024u * 1024);
    EXPECT_EQ(info.nameAlgorithm, Abr::NAME_SHA256);
    EXPECT_FALSE(info.encrypted);
    EXPECT_EQ(info.kind, Abr::STORE_OF_JOB);
    EXPECT_EQ(info.created, kCreated);
    EXPECT_EQ(info.owner, "server-1");
    EXPECT_EQ(info.id, Abr::storeIdText(description.store_id));

    EXPECT_EQ(memcmp(description.signature, "abrstore", 8), 0);
    EXPECT_EQ(description.version, 1);
    EXPECT_EQ(bt::bytesOf(description.key_salt), Bytes(16, 0));
    EXPECT_EQ(bt::bytesOf(description.wrapped_key), Bytes(32, 0));
    EXPECT_EQ(bt::bytesOf(description.wrapped_key_tag), Bytes(16, 0));
    EXPECT_EQ(bt::bytesOf(description.reserved), Bytes(320, 0));
}

TEST(StoreDescriptions, EveryStoreGetsAnIdOfItsOwnThatReadsAsARandomUuid)
{
    const StoreDescription first = makeStore("");
    const StoreDescription second = makeStore("");

    EXPECT_NE(bt::bytesOf(first.store_id), bt::bytesOf(second.store_id));
    EXPECT_EQ(first.store_id[6] >> 4, 4);
    EXPECT_EQ(first.store_id[8] >> 6, 2);
}

TEST(StoreDescriptions, AnEncryptedStoreOpensWithItsSecretAndGivesTheSameKeyBack)
{
    Bytes made;
    const StoreDescription description = makeStore(kSecret, &made);

    Abr::StoreInfo info;
    std::string error;
    ASSERT_TRUE(Abr::readStoreDescription(description, info, error)) << error;
    EXPECT_TRUE(info.encrypted);
    EXPECT_EQ(info.nameAlgorithm, Abr::NAME_HMAC_SHA256);
    EXPECT_EQ(description.key_memory, 64);
    EXPECT_EQ(description.key_passes, 3);

    Bytes opened;
    EXPECT_EQ(openWith(description, kSecret, &opened), Abr::KeyCheck::MATCHES);
    EXPECT_EQ(opened, made);
    EXPECT_NE(bt::bytesOf(description.wrapped_key), made);
}

TEST(StoreDescriptions, TheWrappedKeyCanBeRebuiltFromTheKeyChainOfTheFormat)
{
    Bytes storeKey;
    const StoreDescription description = makeStore(kSecret, &storeKey);

    // Argon2id of the secret with the salt, then AES-256-GCM with the first 12 bytes of the salt as nonce and
    // the first 48 bytes of the description, without its checksum, as authenticated data
    const Bytes wrappingKey = argon2id(kSecret, description.key_salt, 64, 3);
    StoreDescription fixedFields = description;
    fixedFields.header_crc32c = 0;
    const Bytes sealed = bt::gcmSeal(wrappingKey, Bytes(description.key_salt, description.key_salt + 12),
                                     bt::bytesOf(fixedFields, 48), storeKey);

    EXPECT_EQ(Bytes(sealed.begin(), sealed.begin() + 32), bt::bytesOf(description.wrapped_key));
    EXPECT_EQ(Bytes(sealed.begin() + 32, sealed.end()), bt::bytesOf(description.wrapped_key_tag));
}

TEST(StoreDescriptions, AWrongSecretIsToldAndGivesNoKey)
{
    const StoreDescription description = makeStore(kSecret);

    Bytes key;
    EXPECT_EQ(openWith(description, "another secret", &key), Abr::KeyCheck::DOES_NOT_MATCH);
    EXPECT_EQ(key, Bytes(32, 0));
    EXPECT_EQ(openWith(description, "", &key), Abr::KeyCheck::DOES_NOT_MATCH);
}

TEST(StoreDescriptions, TwoStoresWithOneSecretHaveDifferentKeys)
{
    Bytes first;
    Bytes second;
    makeStore(kSecret, &first);
    makeStore(kSecret, &second);

    EXPECT_NE(first, second);
}

TEST(StoreDescriptions, ChangedFixedFieldsOfAnEncryptedStoreNoLongerOpenIt)
{
    // Whoever can write to the repository can change the description and put its checksum right.
    // The block size, the kind, the ID and the creation time are tied to the secret, so the store then does not open.
    const StoreDescription description = makeStore(kSecret);

    StoreDescription otherSize = description;
    otherSize.block_size = 64 * 1024;
    repairChecksum(otherSize);
    EXPECT_EQ(readError(otherSize), "");
    EXPECT_EQ(openWith(otherSize, kSecret), Abr::KeyCheck::DOES_NOT_MATCH);

    StoreDescription otherId = description;
    otherId.store_id[0] ^= 1;
    repairChecksum(otherId);
    EXPECT_EQ(openWith(otherId, kSecret), Abr::KeyCheck::DOES_NOT_MATCH);

    StoreDescription otherKind = description;
    otherKind.kind = Abr::STORE_COMMON;
    repairChecksum(otherKind);
    EXPECT_EQ(openWith(otherKind, kSecret), Abr::KeyCheck::DOES_NOT_MATCH);

    StoreDescription otherKey = description;
    otherKey.wrapped_key[5] ^= 1;
    repairChecksum(otherKey);
    EXPECT_EQ(openWith(otherKey, kSecret), Abr::KeyCheck::DOES_NOT_MATCH);
}

TEST(StoreDescriptions, ADamagedDescriptionIsRefused)
{
    StoreDescription description = makeStore("");

    description.block_size = 64 * 1024;

    EXPECT_NE(readError(description).find("checksum"), std::string::npos);
}

TEST(StoreDescriptions, WhatThisVersionDoesNotKnowIsRefused)
{
    const StoreDescription description = makeStore(kSecret);

    auto changed = [&](auto change) {
        StoreDescription copy = description;
        change(copy);
        repairChecksum(copy);
        return readError(copy);
    };

    EXPECT_NE(changed([](StoreDescription &d) { d.signature[0] = 'x'; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.version = 2; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.block_size = 32 * 1024; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.block_size = 3 * 1024 * 1024; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.kind = 2; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.name_algorithm = 2; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.encryption = 0; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.name_algorithm = 0; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { d.reserved[319] = 1; }), "");
    EXPECT_NE(changed([](StoreDescription &d) { memset(d.owner, 'x', sizeof(d.owner)); }), "");
}

TEST(StoreDescriptions, CostsBeyondWhatAReaderGivesAreRefusedBeforeAnythingIsDerived)
{
    const StoreDescription description = makeStore(kSecret);

    for (const auto &[memory, passes] : {std::pair{0, 3}, std::pair{1025, 3}, std::pair{64, 0}, std::pair{64, 17}}) {
        StoreDescription costly = description;
        costly.key_memory = static_cast<uint16_t>(memory);
        costly.key_passes = static_cast<uint8_t>(passes);
        repairChecksum(costly);

        uint8_t key[32];
        Abr::KeyCheck check;
        std::string error;
        EXPECT_FALSE(Abr::openStoreKey(costly, kSecret, key, check, error)) << memory << " MiB, " << passes;
        EXPECT_NE(error.find("key derivation"), std::string::npos) << error;
    }
}

TEST(StoreDescriptions, APlainStoreWithKeyMaterialIsRefused)
{
    StoreDescription description = makeStore("");
    description.wrapped_key[0] = 1;
    repairChecksum(description);

    EXPECT_NE(readError(description), "");
}

TEST(StoreDescriptions, APlainStoreHasNoKeyToOpen)
{
    const StoreDescription description = makeStore("");

    uint8_t key[32];
    Abr::KeyCheck check;
    std::string error;
    EXPECT_FALSE(Abr::openStoreKey(description, kSecret, key, check, error));
    EXPECT_EQ(check, Abr::KeyCheck::NOT_CHECKED);
}

TEST(StoreDescriptions, AStoreCannotBeMadeWithABlockSizeOutsideOfTheSeven)
{
    StoreDescription description;
    uint8_t key[32];
    std::string error;

    EXPECT_FALSE(Abr::makeStoreDescription(100000, Abr::STORE_OF_JOB, "", "", kCreated, description, key, error));
    EXPECT_FALSE(Abr::makeStoreDescription(8 * 1024 * 1024, Abr::STORE_OF_JOB, "", "", kCreated, description, key,
                                           error));
    EXPECT_FALSE(Abr::makeStoreDescription(1024 * 1024, Abr::STORE_OF_JOB, std::string(80, 'x'), "", kCreated,
                                           description, key, error));
}
