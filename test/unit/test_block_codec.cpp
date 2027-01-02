// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the blocks of backup format version 2: their names and the objects they are stored as
//
// A block has to come back as it went in, and more than that: its name must be the hash the format says, the object
// must be the same one every time the same block is stored, and an object that was damaged, changed or put under
// another name must be refused, since nothing but the name vouches for the data.
//

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <zstd.h>

#include "block_codec.h"
#include "block_test_support.h"

using Abr::BlockCodec;
using Abr::BlockName;
using bt::Bytes;

namespace
{
    const uint32_t kBlockSize = 256 * 1024;

    Bytes storeKey() { return bt::noise(32, 1001); }
    Bytes storeId() { return bt::noise(16, 1002); }

    Abr::StoreKeys keysOf(const Bytes &key, const Bytes &id)
    {
        Abr::StoreKeys keys;
        EXPECT_TRUE(keys.derive(key.data(), id.data()));
        return keys;
    }

    BlockName nameOf(const BlockCodec &codec, const Bytes &content)
    {
        BlockName name;
        EXPECT_TRUE(codec.name(content.data(), static_cast<uint32_t>(content.size()), name));
        return name;
    }

    Bytes encode(const BlockCodec &codec, const Bytes &content, int level)
    {
        Bytes object;
        std::string error;
        EXPECT_TRUE(codec.encode(nameOf(codec, content), content.data(), static_cast<uint32_t>(content.size()), level,
                                 object, error))
            << error;
        return object;
    }

    // Decodes an object under a name and returns what went wrong, or nothing
    std::string decodeError(const BlockCodec &codec, const BlockName &name, const Bytes &object,
                            Bytes *content = nullptr)
    {
        Bytes buffer(codec.blockSize());
        uint32_t length = 0;
        std::string error;
        if (!codec.decode(name, object.data(), object.size(), buffer.data(), length, error)) {
            return error.empty() ? "failed without a reason" : error;
        }
        if (content) {
            buffer.resize(length);
            *content = buffer;
        }
        return "";
    }

    Abr::BlockHeader headerOf(const Bytes &object)
    {
        Abr::BlockHeader header;
        memcpy(&header, object.data(), sizeof(header));
        return header;
    }
}

TEST(BlockNames, APlainNameIsTheSha256OfTheContent)
{
    const BlockCodec codec(kBlockSize);
    const Bytes content = bt::text(kBlockSize, 1);

    const BlockName name = nameOf(codec, content);

    EXPECT_EQ(Bytes(name.begin(), name.end()), bt::sha256(content));
}

TEST(BlockNames, AKeyedNameIsTheHmacUnderTheNamesKey)
{
    const BlockCodec codec(kBlockSize, keysOf(storeKey(), storeId()));
    const Bytes content = bt::text(kBlockSize, 1);

    const BlockName name = nameOf(codec, content);

    const Bytes namesKey = bt::hkdf(storeKey(), storeId(), "abr2 names");
    EXPECT_EQ(Bytes(name.begin(), name.end()), bt::hmac(namesKey, content));
    EXPECT_NE(Bytes(name.begin(), name.end()), bt::sha256(content));
}

TEST(BlockNames, TheDerivedKeysAreHkdfOfTheStoreKeyWithTheStoreIdAsSalt)
{
    const Abr::StoreKeys keys = keysOf(storeKey(), storeId());

    EXPECT_EQ(bt::bytesOf(keys.names), bt::hkdf(storeKey(), storeId(), "abr2 names"));
    EXPECT_EQ(bt::bytesOf(keys.blocks), bt::hkdf(storeKey(), storeId(), "abr2 blocks"));
    EXPECT_EQ(bt::bytesOf(keys.nonces), bt::hkdf(storeKey(), storeId(), "abr2 nonces"));
    EXPECT_EQ(bt::bytesOf(keys.index), bt::hkdf(storeKey(), storeId(), "abr2 index"));
}

TEST(BlockNames, TwoStoresNameTheSameContentDifferently)
{
    const Bytes content = bt::text(kBlockSize, 1);
    const BlockCodec first(kBlockSize, keysOf(storeKey(), storeId()));
    const BlockCodec otherKey(kBlockSize, keysOf(bt::noise(32, 7), storeId()));
    const BlockCodec otherId(kBlockSize, keysOf(storeKey(), bt::noise(16, 8)));

    EXPECT_NE(nameOf(first, content), nameOf(otherKey, content));
    EXPECT_NE(nameOf(first, content), nameOf(otherId, content));
}

TEST(BlockNames, ABlockLongerThanTheBlockSizeHasNoName)
{
    const BlockCodec codec(kBlockSize);
    const Bytes content(kBlockSize + 1, 'x');
    BlockName name;

    EXPECT_FALSE(codec.name(content.data(), kBlockSize + 1, name));
    EXPECT_FALSE(codec.name(content.data(), 0, name));
}

TEST(BlockNames, TheTextOfANameIsLowerCaseHexAndItsPathHasTwoFolderLevels)
{
    BlockName name = {};
    name[0] = 0x3f;
    name[1] = 0xa9;
    name[31] = 0xc2;

    const std::string text = Abr::blockNameText(name);

    EXPECT_EQ(text, "3fa9" + std::string(58, '0') + "c2");
    EXPECT_EQ(Abr::blockPath(name), "3f/a9/" + text);

    BlockName parsed;
    EXPECT_TRUE(Abr::parseBlockName(text, parsed));
    EXPECT_EQ(parsed, name);
}

TEST(BlockNames, OnlySixtyFourLowerCaseHexDigitsAreAName)
{
    BlockName name;
    const std::string good(64, 'a');

    EXPECT_TRUE(Abr::parseBlockName(good, name));
    EXPECT_FALSE(Abr::parseBlockName(std::string(64, 'A'), name));
    EXPECT_FALSE(Abr::parseBlockName(good + ".tmp", name));
    EXPECT_FALSE(Abr::parseBlockName(good.substr(1), name));
    EXPECT_FALSE(Abr::parseBlockName(std::string(64, 'g'), name));
    EXPECT_FALSE(Abr::parseBlockName(".store.abrs", name));
}

TEST(BlockNames, ZeroContentIsToldFromContentWithOneBitSet)
{
    Bytes content(kBlockSize, 0);
    EXPECT_TRUE(Abr::isZeroContent(content.data(), content.size()));

    content.back() = 1;
    EXPECT_FALSE(Abr::isZeroContent(content.data(), content.size()));

    content.back() = 0;
    content.front() = 0x80;
    EXPECT_FALSE(Abr::isZeroContent(content.data(), content.size()));

    EXPECT_TRUE(Abr::isZeroContent(content.data() + 1, 1));
}

// Every way a block is stored: plain and encrypted, raw and at several levels, whole and as the short last block
class BlockRoundTrip : public ::testing::TestWithParam<std::tuple<bool, int, uint32_t>>
{
};

TEST_P(BlockRoundTrip, ABlockComesBackAsItWentIn)
{
    const auto [encrypted, level, length] = GetParam();
    const Abr::StoreKeys keys = keysOf(storeKey(), storeId());
    const BlockCodec codec = encrypted ? BlockCodec(kBlockSize, keys) : BlockCodec(kBlockSize);

    for (const Bytes &content : {bt::text(length, 3), bt::noise(length, 4)}) {
        const Bytes object = encode(codec, content, level);
        EXPECT_LE(object.size(), codec.maxObjectSize());

        Bytes restored;
        EXPECT_EQ(decodeError(codec, nameOf(codec, content), object, &restored), "");
        EXPECT_EQ(restored, content);
    }
}

INSTANTIATE_TEST_SUITE_P(Blocks, BlockRoundTrip,
                         ::testing::Combine(::testing::Bool(), ::testing::Values(0, -5, 1, 3, 9, 19),
                                            ::testing::Values(kBlockSize, 4096u, 1u)));

TEST(BlockObjects, ThePlainObjectIsTheHeaderAndOneZstdFrame)
{
    const BlockCodec codec(kBlockSize);
    const Bytes content = bt::text(kBlockSize, 5);

    const Bytes object = encode(codec, content, 3);
    const Abr::BlockHeader header = headerOf(object);

    EXPECT_EQ(memcmp(header.signature, "abrb", 4), 0);
    EXPECT_EQ(header.version, 1);
    EXPECT_EQ(header.compression, Abr::BLOCK_ZSTD);
    EXPECT_EQ(header.encryption, 0);
    EXPECT_EQ(header.level, 3);
    EXPECT_EQ(header.orig_length, kBlockSize);
    EXPECT_EQ(header.encoding, ZSTD_versionNumber());
    EXPECT_EQ(bt::bytesOf(header.nonce), Bytes(12, 0));
    EXPECT_EQ(bt::bytesOf(header.reserved), Bytes(4, 0));

    // The payload is what ZSTD_compress makes of the content at that level
    Bytes frame(ZSTD_compressBound(content.size()));
    frame.resize(ZSTD_compress(frame.data(), frame.size(), content.data(), content.size(), 3));
    EXPECT_EQ(Bytes(object.begin() + 32, object.end()), frame);
}

TEST(BlockObjects, ContentThatDoesNotCompressIsStoredRawAndStillNamesItsLevel)
{
    const BlockCodec codec(kBlockSize);
    const Bytes content = bt::noise(kBlockSize, 6);

    const Bytes object = encode(codec, content, 3);
    const Abr::BlockHeader header = headerOf(object);

    EXPECT_EQ(header.compression, Abr::BLOCK_RAW);
    EXPECT_EQ(header.level, 3);
    EXPECT_EQ(header.encoding, ZSTD_versionNumber());
    EXPECT_EQ(Bytes(object.begin() + 32, object.end()), content);
}

TEST(BlockObjects, LevelZeroStoresTheContentAndNamesNoEncoding)
{
    const BlockCodec codec(kBlockSize);
    const Bytes content = bt::text(kBlockSize, 5);

    const Bytes object = encode(codec, content, 0);
    const Abr::BlockHeader header = headerOf(object);

    EXPECT_EQ(header.compression, Abr::BLOCK_RAW);
    EXPECT_EQ(header.level, 0);
    EXPECT_EQ(header.encoding, 0u);
    EXPECT_EQ(object.size(), 32u + kBlockSize);
}

TEST(BlockObjects, TheEncryptedObjectCanBeRebuiltFromTheKeyChainOfTheFormat)
{
    const BlockCodec codec(kBlockSize, keysOf(storeKey(), storeId()));
    const Bytes content = bt::text(kBlockSize, 5);
    const BlockName name = nameOf(codec, content);

    const Bytes object = encode(codec, content, 3);

    // The same object, made step by step with OpenSSL alone
    Bytes payload(ZSTD_compressBound(content.size()));
    payload.resize(ZSTD_compress(payload.data(), payload.size(), content.data(), content.size(), 3));

    Abr::BlockHeader header = {};
    memcpy(header.signature, "abrb", 4);
    header.version = 1;
    header.compression = 1;
    header.encryption = 1;
    header.level = 3;
    header.orig_length = kBlockSize;
    header.encoding = ZSTD_versionNumber();
    const Bytes authenticated = bt::bytesOf(header, 16);

    const Bytes noncesKey = bt::hkdf(storeKey(), storeId(), "abr2 nonces");
    const Bytes blocksKey = bt::hkdf(storeKey(), storeId(), "abr2 blocks");
    Bytes nonce = bt::hmac(noncesKey, bt::join(authenticated, payload));
    nonce.resize(12);
    const Bytes blockKey = bt::hmac(blocksKey, Bytes(name.begin(), name.end()));
    memcpy(header.nonce, nonce.data(), 12);

    const Bytes expected = bt::join(bt::bytesOf(header), bt::gcmSeal(blockKey, nonce, authenticated, payload));

    EXPECT_EQ(object, expected);
    EXPECT_EQ(object.size(), 32 + payload.size() + 16);
}

TEST(BlockObjects, TheSameBlockGivesTheSameObjectEveryTime)
{
    const Abr::StoreKeys keys = keysOf(storeKey(), storeId());
    const Bytes content = bt::text(kBlockSize, 9);

    for (const bool encrypted : {false, true}) {
        const BlockCodec first = encrypted ? BlockCodec(kBlockSize, keys) : BlockCodec(kBlockSize);
        const BlockCodec second = encrypted ? BlockCodec(kBlockSize, keys) : BlockCodec(kBlockSize);

        const Bytes object = encode(first, content, 3);
        Bytes fromAnotherThread;
        std::thread([&] { fromAnotherThread = encode(second, content, 3); }).join();

        EXPECT_EQ(encode(first, content, 3), object);
        EXPECT_EQ(fromAnotherThread, object);
    }
}

TEST(BlockObjects, AnotherLevelGivesAnotherNonceUnderTheSameName)
{
    const BlockCodec codec(kBlockSize, keysOf(storeKey(), storeId()));
    const Bytes content = bt::text(kBlockSize, 9);

    const Abr::BlockHeader fast = headerOf(encode(codec, content, 1));
    const Abr::BlockHeader raw = headerOf(encode(codec, content, 0));
    const Abr::BlockHeader best = headerOf(encode(codec, content, 19));

    // One content has one key, so every payload of it must have a nonce of its own
    EXPECT_NE(bt::bytesOf(fast.nonce), bt::bytesOf(raw.nonce));
    EXPECT_NE(bt::bytesOf(fast.nonce), bt::bytesOf(best.nonce));
    EXPECT_NE(bt::bytesOf(raw.nonce), bt::bytesOf(best.nonce));
}

TEST(BlockObjects, EncryptedObjectsShowNothingOfTheContent)
{
    const BlockCodec codec(kBlockSize, keysOf(storeKey(), storeId()));
    const Bytes content(kBlockSize, 'A');

    const Bytes object = encode(codec, content, 0);

    const std::string stored(object.begin() + 32, object.end());
    EXPECT_EQ(stored.find("AAAAAAAA"), std::string::npos);
}

TEST(BlockObjects, InspectTellsLevelAndEncodingWithoutTheKeyOfTheBlock)
{
    const BlockCodec codec(kBlockSize, keysOf(storeKey(), storeId()));
    const Bytes object = encode(codec, bt::text(4096, 2), 9);

    Abr::BlockObjectInfo info;
    std::string error;
    ASSERT_TRUE(codec.inspect(object.data(), object.size(), info, error)) << error;

    EXPECT_EQ(info.origLength, 4096u);
    EXPECT_EQ(info.level, 9);
    EXPECT_EQ(info.encoding, ZSTD_versionNumber());
    EXPECT_TRUE(info.compressed);
    EXPECT_TRUE(info.encrypted);
}

TEST(BlockObjects, EncodeRefusesWhatAStoreCannotHold)
{
    const BlockCodec codec(kBlockSize);
    const Bytes content(kBlockSize + 1, 'x');
    Bytes object;
    std::string error;

    EXPECT_FALSE(codec.encode({}, content.data(), kBlockSize + 1, 3, object, error));
    EXPECT_FALSE(codec.encode({}, content.data(), 0, 3, object, error));
    EXPECT_FALSE(codec.encode({}, content.data(), kBlockSize, 23, object, error));
    EXPECT_FALSE(codec.encode({}, content.data(), kBlockSize, -8, object, error));
}

// What must never be taken for the block of a name, in a plain and in an encrypted store
class BlockRefusals : public ::testing::TestWithParam<bool>
{
protected:
    BlockRefusals()
        : m_codec(GetParam() ? BlockCodec(kBlockSize, keysOf(storeKey(), storeId())) : BlockCodec(kBlockSize))
        , m_content(bt::text(kBlockSize, 11))
        , m_name(nameOf(m_codec, m_content))
        , m_object(encode(m_codec, m_content, 3))
    {}

    BlockCodec m_codec;
    Bytes m_content;
    BlockName m_name;
    Bytes m_object;
};

TEST_P(BlockRefusals, AChangedByteAnywhereInTheObject)
{
    for (const size_t at : {size_t(0), size_t(4), size_t(5), size_t(7), size_t(8), size_t(12), size_t(16), size_t(28),
                            size_t(32), m_object.size() / 2, m_object.size() - 1}) {
        Bytes changed = m_object;
        changed[at] ^= 0x01;

        // Level and encoding of a plain block are the fields nothing checks: they only say what made the payload
        const bool unchecked = !GetParam() && (at == 7 || at == 12);
        EXPECT_EQ(decodeError(m_codec, m_name, changed).empty(), unchecked) << "byte " << at;
    }
}

TEST_P(BlockRefusals, AnObjectCutShortOrGrown)
{
    for (const size_t length : {size_t(0), size_t(31), size_t(32), size_t(48), m_object.size() - 1}) {
        const Bytes cut(m_object.begin(), m_object.begin() + length);
        EXPECT_NE(decodeError(m_codec, m_name, cut), "") << length << " bytes";
    }
    Bytes grown = m_object;
    grown.push_back(0);
    EXPECT_NE(decodeError(m_codec, m_name, grown), "");
}

TEST_P(BlockRefusals, TheBlockOfAnotherName)
{
    const Bytes other = bt::text(kBlockSize, 12);

    const std::string error = decodeError(m_codec, nameOf(m_codec, other), m_object);

    EXPECT_NE(error, "");
}

TEST_P(BlockRefusals, AnotherBlockStoredUnderTheName)
{
    // Whoever can write to the repository can put a well-formed object of other content under a name
    const Bytes other = bt::text(kBlockSize, 12);
    const Bytes forged = encode(m_codec, other, 3);

    EXPECT_NE(decodeError(m_codec, m_name, forged), "");
}

TEST_P(BlockRefusals, ABlockOfAStoreWithSmallerBlocks)
{
    const BlockCodec small = GetParam() ? BlockCodec(kBlockSize / 2, keysOf(storeKey(), storeId()))
                                        : BlockCodec(kBlockSize / 2);

    EXPECT_NE(decodeError(small, m_name, m_object), "");
}

INSTANTIATE_TEST_SUITE_P(PlainAndEncrypted, BlockRefusals, ::testing::Bool());

TEST(BlockRefusalsAcrossStores, AnEncryptedBlockInAPlainStoreAndTheOtherWayRound)
{
    const BlockCodec plain(kBlockSize);
    const BlockCodec encrypted(kBlockSize, keysOf(storeKey(), storeId()));
    const Bytes content = bt::text(kBlockSize, 13);

    EXPECT_NE(decodeError(plain, nameOf(plain, content), encode(encrypted, content, 3)), "");
    EXPECT_NE(decodeError(encrypted, nameOf(encrypted, content), encode(plain, content, 3)), "");
}

TEST(BlockRefusalsAcrossStores, ABlockOfAStoreWithAnotherKey)
{
    const BlockCodec first(kBlockSize, keysOf(storeKey(), storeId()));
    const BlockCodec second(kBlockSize, keysOf(bt::noise(32, 77), storeId()));
    const Bytes content = bt::text(kBlockSize, 13);

    EXPECT_NE(decodeError(second, nameOf(first, content), encode(first, content, 3)), "");
}
