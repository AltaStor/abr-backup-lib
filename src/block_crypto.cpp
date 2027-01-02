// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The cryptographic operations of backup format version 2, on top of OpenSSL
//

#include "block_crypto.h"

#include <climits>
#include <cstring>
#include <memory>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

namespace
{
    struct CipherContext
    {
        CipherContext() : ctx(EVP_CIPHER_CTX_new()) {}
        ~CipherContext() { EVP_CIPHER_CTX_free(ctx); }
        EVP_CIPHER_CTX *ctx;
    };

    // OpenSSL takes lengths as int, and a block with its header is far below that
    bool fitsInt(size_t length)
    {
        return length <= static_cast<size_t>(INT_MAX);
    }

    // The algorithm is fetched once: a fetch takes a lock and a lookup, and a backup computes a MAC or two per block
    EVP_MAC *hmacAlgorithm()
    {
        static EVP_MAC *const algorithm = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        return algorithm;
    }

    EVP_MAC_CTX *newHmac(const uint8_t key[Abr::Crypto::KEY_SIZE])
    {
        EVP_MAC_CTX *ctx = hmacAlgorithm() ? EVP_MAC_CTX_new(hmacAlgorithm()) : nullptr;
        if (!ctx) {
            return nullptr;
        }
        char digestName[] = "SHA256";
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digestName, 0),
            OSSL_PARAM_construct_end()
        };
        if (EVP_MAC_init(ctx, key, Abr::Crypto::KEY_SIZE, params) != 1) {
            EVP_MAC_CTX_free(ctx);
            return nullptr;
        }
        return ctx;
    }

    bool derive(const char *algorithm, OSSL_PARAM *params, uint8_t key[Abr::Crypto::KEY_SIZE])
    {
        EVP_KDF *kdf = EVP_KDF_fetch(nullptr, algorithm, nullptr);
        if (!kdf) {
            return false;
        }
        EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
        EVP_KDF_free(kdf);
        if (!ctx) {
            return false;
        }
        const int rv = EVP_KDF_derive(ctx, key, Abr::Crypto::KEY_SIZE, params);
        EVP_KDF_CTX_free(ctx);
        return rv == 1;
    }
}

bool Abr::Crypto::sha256(std::initializer_list<Part> parts, uint8_t digest[DIGEST_SIZE])
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        return false;
    }
    for (const Part &part : parts) {
        if (part.second && EVP_DigestUpdate(ctx.get(), part.first, part.second) != 1) {
            return false;
        }
    }
    unsigned int length = 0;
    return EVP_DigestFinal_ex(ctx.get(), digest, &length) == 1 && length == DIGEST_SIZE;
}

bool Abr::Crypto::hmacSha256(const uint8_t key[KEY_SIZE], std::initializer_list<Part> parts, uint8_t mac[DIGEST_SIZE])
{
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(newHmac(key), EVP_MAC_CTX_free);
    if (!ctx) {
        return false;
    }
    for (const Part &part : parts) {
        if (part.second
            && EVP_MAC_update(ctx.get(), static_cast<const unsigned char *>(part.first), part.second) != 1) {
            return false;
        }
    }
    size_t length = 0;
    return EVP_MAC_final(ctx.get(), mac, &length, DIGEST_SIZE) == 1 && length == DIGEST_SIZE;
}

Abr::Crypto::Hasher::Hasher()
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    m_ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    m_digest = ctx;
}

Abr::Crypto::Hasher::Hasher(const uint8_t key[KEY_SIZE])
{
    m_mac = newHmac(key);
    m_ok = m_mac != nullptr;
}

Abr::Crypto::Hasher::~Hasher()
{
    EVP_MD_CTX_free(static_cast<EVP_MD_CTX *>(m_digest));
    EVP_MAC_CTX_free(static_cast<EVP_MAC_CTX *>(m_mac));
}

void Abr::Crypto::Hasher::update(const void *data, size_t length)
{
    if (!m_ok || length == 0) {
        return;
    }
    if (m_mac) {
        m_ok = EVP_MAC_update(static_cast<EVP_MAC_CTX *>(m_mac), static_cast<const unsigned char *>(data), length) == 1;
    } else {
        m_ok = EVP_DigestUpdate(static_cast<EVP_MD_CTX *>(m_digest), data, length) == 1;
    }
}

bool Abr::Crypto::Hasher::finish(uint8_t digest[DIGEST_SIZE])
{
    if (!m_ok) {
        return false;
    }
    m_ok = false;
    if (m_mac) {
        size_t length = 0;
        return EVP_MAC_final(static_cast<EVP_MAC_CTX *>(m_mac), digest, &length, DIGEST_SIZE) == 1
            && length == DIGEST_SIZE;
    }
    unsigned int length = 0;
    return EVP_DigestFinal_ex(static_cast<EVP_MD_CTX *>(m_digest), digest, &length) == 1 && length == DIGEST_SIZE;
}

bool Abr::Crypto::hkdfSha256(const uint8_t *keyMaterial, size_t keyMaterialLength, const uint8_t *salt,
                             size_t saltLength, const char *info, uint8_t key[KEY_SIZE])
{
    char digestName[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digestName, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t *>(keyMaterial), keyMaterialLength),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t *>(salt), saltLength),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char *>(info), strlen(info)),
        OSSL_PARAM_construct_end()
    };
    return derive("HKDF", params, key);
}

bool Abr::Crypto::argon2id(const std::string &secret, const uint8_t salt[16], uint32_t memoryMib, uint32_t passes,
                           uint8_t key[KEY_SIZE])
{
    uint32_t memoryKib = memoryMib * 1024;
    // One lane: the number of lanes changes the key, and OpenSSL computes them one after another unless the program
    // sets up its thread pool
    uint32_t lanes = 1;

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<char *>(secret.data()), secret.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t *>(salt), 16),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memoryKib),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_end()
    };
    return derive("ARGON2ID", params, key);
}

bool Abr::Crypto::gcmSeal(const uint8_t key[KEY_SIZE], const uint8_t nonce[NONCE_SIZE], const void *authenticated,
                          size_t authenticatedLength, const void *plain, size_t length, void *cipher,
                          uint8_t tag[TAG_SIZE])
{
    CipherContext context;
    if (!context.ctx || !fitsInt(length) || !fitsInt(authenticatedLength)) {
        return false;
    }

    int done = 0;
    int last = 0;
    return EVP_EncryptInit_ex(context.ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
        && EVP_CIPHER_CTX_ctrl(context.ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) == 1
        && EVP_EncryptInit_ex(context.ctx, nullptr, nullptr, key, nonce) == 1
        && (authenticatedLength == 0
            || EVP_EncryptUpdate(context.ctx, nullptr, &done, static_cast<const unsigned char *>(authenticated),
                                 static_cast<int>(authenticatedLength)) == 1)
        && EVP_EncryptUpdate(context.ctx, static_cast<unsigned char *>(cipher), &done,
                             static_cast<const unsigned char *>(plain), static_cast<int>(length)) == 1
        && EVP_EncryptFinal_ex(context.ctx, static_cast<unsigned char *>(cipher) + done, &last) == 1
        && static_cast<size_t>(done) + last == length
        && EVP_CIPHER_CTX_ctrl(context.ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag) == 1;
}

bool Abr::Crypto::gcmOpen(const uint8_t key[KEY_SIZE], const uint8_t nonce[NONCE_SIZE], const void *authenticated,
                          size_t authenticatedLength, const void *cipher, size_t length, const uint8_t tag[TAG_SIZE],
                          void *plain, bool &matches)
{
    matches = false;

    CipherContext context;
    if (!context.ctx || !fitsInt(length) || !fitsInt(authenticatedLength)) {
        return false;
    }

    int done = 0;
    int last = 0;
    const bool ready = EVP_DecryptInit_ex(context.ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
        && EVP_CIPHER_CTX_ctrl(context.ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) == 1
        && EVP_DecryptInit_ex(context.ctx, nullptr, nullptr, key, nonce) == 1
        && (authenticatedLength == 0
            || EVP_DecryptUpdate(context.ctx, nullptr, &done, static_cast<const unsigned char *>(authenticated),
                                 static_cast<int>(authenticatedLength)) == 1)
        && EVP_DecryptUpdate(context.ctx, static_cast<unsigned char *>(plain), &done,
                             static_cast<const unsigned char *>(cipher), static_cast<int>(length)) == 1
        && EVP_CIPHER_CTX_ctrl(context.ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, const_cast<uint8_t *>(tag)) == 1;

    if (ready) {
        matches = EVP_DecryptFinal_ex(context.ctx, static_cast<unsigned char *>(plain) + done, &last) == 1
            && static_cast<size_t>(done) + last == length;
    }
    return ready;
}

bool Abr::Crypto::randomBytes(uint8_t *buffer, size_t length)
{
    return fitsInt(length) && RAND_bytes(buffer, static_cast<int>(length)) == 1;
}

std::string Abr::Crypto::hex(const uint8_t *bytes, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    std::string text(length * 2, '0');
    for (size_t i = 0; i < length; ++i) {
        text[2 * i] = digits[bytes[i] >> 4];
        text[2 * i + 1] = digits[bytes[i] & 15];
    }
    return text;
}

bool Abr::Crypto::fromHex(const std::string &digits, uint8_t *bytes, size_t length)
{
    if (digits.size() != length * 2) {
        return false;
    }
    auto value = [](char digit) -> int {
        if (digit >= '0' && digit <= '9') return digit - '0';
        if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
        if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < length; ++i) {
        const int high = value(digits[2 * i]);
        const int low = value(digits[2 * i + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        bytes[i] = static_cast<uint8_t>(high << 4 | low);
    }
    return true;
}
