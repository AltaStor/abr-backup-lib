// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Helpers for the tests of backup format version 2
//
// The key chain of the format is made here with plain OpenSSL calls and nothing of the library.
// The tests rebuild with it what the library stored, so a change in how the library derives a key, a name or a nonce
// breaks a test before it can break the backups already written.
//

#pragma once

#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace bt
{
    using Bytes = std::vector<uint8_t>;

    // Bytes that do not compress, the same on every run
    inline Bytes noise(size_t length, uint32_t seed)
    {
        std::mt19937 generator(seed);
        Bytes bytes(length);
        for (uint8_t &byte : bytes) {
            byte = static_cast<uint8_t>(generator());
        }
        return bytes;
    }

    // Bytes that compress well and are not zeros, the same on every run
    inline Bytes text(size_t length, uint32_t seed)
    {
        Bytes bytes(length);
        for (size_t i = 0; i < length; ++i) {
            bytes[i] = static_cast<uint8_t>('a' + (i / 7 + seed) % 23);
        }
        return bytes;
    }

    inline Bytes sha256(const Bytes &data)
    {
        Bytes digest(32);
        unsigned int length = 0;
        EVP_Digest(data.data(), data.size(), digest.data(), &length, EVP_sha256(), nullptr);
        return digest;
    }

    inline Bytes hmac(const Bytes &key, const Bytes &data)
    {
        Bytes mac(32);
        unsigned int length = 0;
        HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), mac.data(), &length);
        return mac;
    }

    inline Bytes join(const Bytes &first, const Bytes &second)
    {
        Bytes all = first;
        all.insert(all.end(), second.begin(), second.end());
        return all;
    }

    // HKDF-SHA-256 of RFC 5869 for one block of output, written out in its two HMAC steps
    inline Bytes hkdf(const Bytes &keyMaterial, const Bytes &salt, const std::string &info)
    {
        const Bytes extracted = hmac(salt, keyMaterial);
        Bytes expandInput(info.begin(), info.end());
        expandInput.push_back(1);
        return hmac(extracted, expandInput);
    }

    // AES-256-GCM with a 12-byte nonce: the ciphertext followed by the 16-byte tag
    inline Bytes gcmSeal(const Bytes &key, const Bytes &nonce, const Bytes &authenticated, const Bytes &plain)
    {
        Bytes sealed(plain.size() + 16);
        int done = 0;
        int last = 0;
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data());
        if (!authenticated.empty()) {
            EVP_EncryptUpdate(ctx, nullptr, &done, authenticated.data(), static_cast<int>(authenticated.size()));
        }
        EVP_EncryptUpdate(ctx, sealed.data(), &done, plain.data(), static_cast<int>(plain.size()));
        EVP_EncryptFinal_ex(ctx, sealed.data() + done, &last);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, sealed.data() + plain.size());
        EVP_CIPHER_CTX_free(ctx);
        return sealed;
    }

    template <typename T>
    Bytes bytesOf(const T &value, size_t length = sizeof(T))
    {
        Bytes bytes(length);
        memcpy(bytes.data(), &value, length);
        return bytes;
    }
}
