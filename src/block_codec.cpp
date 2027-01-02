// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Blocks of backup format version 2: their names, and the objects they are stored as
//

#include "block_codec.h"
#include "block_crypto.h"

#include <bit>
#include <cstddef>
#include <cstring>

#include <openssl/crypto.h>
#include <zstd.h>

static_assert(sizeof(Abr::BlockHeader) == Abr::BLOCK_HEADER_SIZE, "ABR BlockHeader size mismatch");
static_assert(offsetof(Abr::BlockHeader, orig_length) == 8, "ABR BlockHeader layout mismatch");
static_assert(offsetof(Abr::BlockHeader, nonce) == Abr::BLOCK_HEADER_AUTHENTICATED_SIZE,
              "ABR BlockHeader layout mismatch");
static_assert(sizeof(Abr::BlockHeader::nonce) == Abr::Crypto::NONCE_SIZE, "ABR BlockHeader nonce size mismatch");
static_assert(Abr::BLOCK_TAG_SIZE == Abr::Crypto::TAG_SIZE, "ABR block tag size mismatch");

// A block header is written and read as its in-memory image, which the format defines as little-endian
static_assert(std::endian::native == std::endian::little, "ABR block format requires a little-endian host");

namespace
{
    // The labels that tell the derived keys of a store apart
    const char *const kNamesLabel = "abr2 names";
    const char *const kBlocksLabel = "abr2 blocks";
    const char *const kNoncesLabel = "abr2 nonces";
    const char *const kIndexLabel = "abr2 index";

    // Zstd contexts are costly to make and cheap to use again, so every thread keeps its own
    struct ZstdContexts
    {
        ~ZstdContexts()
        {
            ZSTD_freeCCtx(compress);
            ZSTD_freeDCtx(decompress);
        }

        ZSTD_CCtx *compress = nullptr;
        ZSTD_DCtx *decompress = nullptr;

        // Takes the packed form of a block while it is made or read
        std::vector<uint8_t> packed;
    };

    ZstdContexts &zstdOfThread()
    {
        thread_local ZstdContexts contexts;
        return contexts;
    }
}

std::string Abr::blockNameText(const BlockName &name)
{
    return Crypto::hex(name.data(), name.size());
}

bool Abr::parseBlockName(const std::string &text, BlockName &name)
{
    // Names are written in lower case only, so that a name has one spelling where file names tell cases apart
    for (const char digit : text) {
        if (digit >= 'A' && digit <= 'F') {
            return false;
        }
    }
    return Crypto::fromHex(text, name.data(), name.size());
}

std::string Abr::blockPath(const BlockName &name)
{
    const std::string text = blockNameText(name);
    return text.substr(0, 2) + "/" + text.substr(2, 2) + "/" + text;
}

bool Abr::isZeroContent(const void *content, size_t length)
{
    // A buffer that starts with a zero and equals itself moved on by one byte holds zeros only
    const uint8_t *bytes = static_cast<const uint8_t *>(content);
    return length == 0 || (bytes[0] == 0 && memcmp(bytes, bytes + 1, length - 1) == 0);
}

bool Abr::StoreKeys::derive(const uint8_t storeKey[32], const uint8_t storeId[16])
{
    return Crypto::hkdfSha256(storeKey, 32, storeId, 16, kNamesLabel, names)
        && Crypto::hkdfSha256(storeKey, 32, storeId, 16, kBlocksLabel, blocks)
        && Crypto::hkdfSha256(storeKey, 32, storeId, 16, kNoncesLabel, nonces)
        && Crypto::hkdfSha256(storeKey, 32, storeId, 16, kIndexLabel, index);
}

Abr::BlockCodec::BlockCodec(uint32_t blockSize)
    : m_blockSize(blockSize)
    , m_encrypted(false)
{}

Abr::BlockCodec::BlockCodec(uint32_t blockSize, const StoreKeys &keys)
    : m_blockSize(blockSize)
    , m_encrypted(true)
    , m_keys(keys)
{}

Abr::BlockCodec::~BlockCodec()
{
    OPENSSL_cleanse(&m_keys, sizeof(m_keys));
}

uint32_t Abr::BlockCodec::ownEncoding()
{
    return ZSTD_versionNumber();
}

bool Abr::BlockCodec::name(const void *content, uint32_t length, BlockName &name) const
{
    if (length == 0 || length > m_blockSize) {
        return false;
    }
    return m_encrypted ? Crypto::hmacSha256(m_keys.names, {{content, length}}, name.data())
                       : Crypto::sha256({{content, length}}, name.data());
}

bool Abr::BlockCodec::encode(const BlockName &name, const void *content, uint32_t length, int level,
                             std::vector<uint8_t> &object, std::string &error) const
{
    if (length == 0 || length > m_blockSize) {
        error = "a block of " + std::to_string(length) + " bytes does not fit a store with blocks of "
            + std::to_string(m_blockSize) + " bytes";
        return false;
    }
    if (level < BLOCK_LEVEL_MIN || level > BLOCK_LEVEL_MAX) {
        error = "unsupported compression level " + std::to_string(level);
        return false;
    }

    // The payload: the Zstd frame where it is shorter than the content, the content otherwise
    const uint8_t *payload = static_cast<const uint8_t *>(content);
    size_t payloadLength = length;
    bool compressed = false;

    if (level != 0) {
        ZstdContexts &zstd = zstdOfThread();
        if (!zstd.compress) {
            zstd.compress = ZSTD_createCCtx();
        }
        if (!zstd.compress) {
            error = "out of memory for the compression of a block";
            return false;
        }
        // The frame gets all the room it may need: what it holds must not depend on the room it was given
        zstd.packed.resize(ZSTD_compressBound(length));
        const size_t packedLength = ZSTD_compressCCtx(zstd.compress, zstd.packed.data(), zstd.packed.size(), content,
                                                      length, level);
        if (ZSTD_isError(packedLength)) {
            error = std::string("failed to compress a block: ") + ZSTD_getErrorName(packedLength);
            return false;
        }
        if (packedLength < length) {
            payload = zstd.packed.data();
            payloadLength = packedLength;
            compressed = true;
        }
    }

    object.resize(BLOCK_HEADER_SIZE + payloadLength + (m_encrypted ? BLOCK_TAG_SIZE : 0));

    BlockHeader header = {};
    memcpy(header.signature, BLOCK_SIGNATURE, sizeof(header.signature));
    header.version = BLOCK_VERSION;
    header.compression = compressed ? BLOCK_ZSTD : BLOCK_RAW;
    header.encryption = m_encrypted ? 1 : 0;
    header.level = static_cast<int8_t>(level);
    header.orig_length = length;
    header.encoding = level != 0 ? ownEncoding() : 0;

    uint8_t *stored = object.data() + BLOCK_HEADER_SIZE;

    if (!m_encrypted) {
        memcpy(object.data(), &header, sizeof(header));
        memcpy(stored, payload, payloadLength);
        return true;
    }

    // The nonce comes from what is encrypted, so the same payload gives the same object and another payload of the same
    // block, as another level makes it, never meets the nonce of this one under the key they share
    uint8_t mac[Crypto::DIGEST_SIZE];
    uint8_t blockKey[Crypto::KEY_SIZE];
    bool sealed = Crypto::hmacSha256(m_keys.nonces,
                                     {{&header, BLOCK_HEADER_AUTHENTICATED_SIZE}, {payload, payloadLength}}, mac)
        && Crypto::hmacSha256(m_keys.blocks, {{name.data(), name.size()}}, blockKey);
    if (sealed) {
        memcpy(header.nonce, mac, sizeof(header.nonce));
        sealed = Crypto::gcmSeal(blockKey, header.nonce, &header, BLOCK_HEADER_AUTHENTICATED_SIZE, payload,
                                 payloadLength, stored, stored + payloadLength);
    }
    OPENSSL_cleanse(blockKey, sizeof(blockKey));
    if (!sealed) {
        error = "failed to encrypt a block";
        return false;
    }
    memcpy(object.data(), &header, sizeof(header));
    return true;
}

bool Abr::BlockCodec::inspect(const void *object, size_t objectLength, BlockObjectInfo &info, std::string &error) const
{
    const size_t tagLength = m_encrypted ? BLOCK_TAG_SIZE : 0;
    if (objectLength <= BLOCK_HEADER_SIZE + tagLength) {
        error = "the block is cut short: it has " + std::to_string(objectLength) + " bytes";
        return false;
    }

    BlockHeader header;
    memcpy(&header, object, sizeof(header));

    if (memcmp(header.signature, BLOCK_SIGNATURE, sizeof(header.signature)) != 0) {
        error = "the object is not a block: it has another signature";
        return false;
    }
    if (header.version != BLOCK_VERSION) {
        error = "the block has version " + std::to_string(header.version) + ", which this version does not read";
        return false;
    }
    if (header.compression != BLOCK_RAW && header.compression != BLOCK_ZSTD) {
        error = "the block is packed in a way this version does not know: " + std::to_string(header.compression);
        return false;
    }
    if (header.encryption != (m_encrypted ? 1 : 0)) {
        error = m_encrypted ? "the block is not encrypted, in a store that is"
                            : "the block is encrypted, in a store that is not";
        return false;
    }
    static const uint8_t zeros[sizeof(header.nonce)] = {};
    if (memcmp(header.reserved, zeros, sizeof(header.reserved)) != 0
        || (!m_encrypted && memcmp(header.nonce, zeros, sizeof(header.nonce)) != 0)) {
        error = "the block was written by a newer version of the software: its header holds what this version "
                "does not know";
        return false;
    }
    if (header.orig_length == 0 || header.orig_length > m_blockSize) {
        error = "the block says it holds " + std::to_string(header.orig_length) + " bytes, in a store with blocks of "
            + std::to_string(m_blockSize);
        return false;
    }

    // A raw payload is the content, and a frame is stored only where it is shorter
    const size_t payloadLength = objectLength - BLOCK_HEADER_SIZE - tagLength;
    if (header.compression == BLOCK_RAW ? payloadLength != header.orig_length : payloadLength >= header.orig_length) {
        error = "the block has " + std::to_string(payloadLength) + " stored bytes, which does not fit the "
            + std::to_string(header.orig_length) + " bytes it says it holds";
        return false;
    }

    info.origLength = header.orig_length;
    info.level = header.level;
    info.encoding = header.encoding;
    info.compressed = header.compression == BLOCK_ZSTD;
    info.encrypted = header.encryption != 0;
    return true;
}

bool Abr::BlockCodec::decode(const BlockName &name, const void *object, size_t objectLength, void *content,
                             uint32_t &length, std::string &error) const
{
    BlockObjectInfo info;
    if (!inspect(object, objectLength, info, error)) {
        return false;
    }

    const uint8_t *stored = static_cast<const uint8_t *>(object) + BLOCK_HEADER_SIZE;
    const size_t payloadLength = objectLength - BLOCK_HEADER_SIZE - (m_encrypted ? BLOCK_TAG_SIZE : 0);
    ZstdContexts &zstd = zstdOfThread();

    // The payload in the clear: where it lies, or where it is decrypted to
    const uint8_t *payload = stored;

    if (m_encrypted) {
        BlockHeader header;
        memcpy(&header, object, sizeof(header));

        uint8_t *plain = static_cast<uint8_t *>(content);
        if (info.compressed) {
            zstd.packed.resize(payloadLength);
            plain = zstd.packed.data();
        }

        uint8_t blockKey[Crypto::KEY_SIZE];
        bool matches = false;
        const bool opened = Crypto::hmacSha256(m_keys.blocks, {{name.data(), name.size()}}, blockKey)
            && Crypto::gcmOpen(blockKey, header.nonce, &header, BLOCK_HEADER_AUTHENTICATED_SIZE, stored, payloadLength,
                               stored + payloadLength, plain, matches);
        OPENSSL_cleanse(blockKey, sizeof(blockKey));
        if (!opened) {
            error = "failed to decrypt the block";
            return false;
        }
        if (!matches) {
            error = "the block does not decrypt: it is damaged, was changed, or is not the block of this name";
            return false;
        }
        payload = plain;
    }

    if (info.compressed) {
        if (!zstd.decompress) {
            zstd.decompress = ZSTD_createDCtx();
        }
        if (!zstd.decompress) {
            error = "out of memory for the decompression of a block";
            return false;
        }
        const size_t unpacked = ZSTD_decompressDCtx(zstd.decompress, content, info.origLength, payload, payloadLength);
        if (ZSTD_isError(unpacked)) {
            error = std::string("the block does not decompress: ") + ZSTD_getErrorName(unpacked);
            return false;
        }
        if (unpacked != info.origLength) {
            error = "the block decompresses to " + std::to_string(unpacked) + " bytes, and says it holds "
                + std::to_string(info.origLength);
            return false;
        }
    } else if (payload != content) {
        memcpy(content, payload, info.origLength);
    }

    // The name is a hash of the content, so this is the check of the data, with or without encryption
    BlockName found;
    if (!this->name(content, info.origLength, found)) {
        error = "failed to compute the name of the block";
        return false;
    }
    if (found != name) {
        error = "the block holds other data than its name stands for";
        return false;
    }

    length = info.origLength;
    return true;
}
