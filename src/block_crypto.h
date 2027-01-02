// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The cryptographic operations of backup format version 2, on top of OpenSSL
//
#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>

namespace Abr::Crypto
{
    const size_t KEY_SIZE = 32;
    const size_t DIGEST_SIZE = 32;
    const size_t NONCE_SIZE = 12;
    const size_t TAG_SIZE = 16;

    // A run of bytes that a digest or a MAC takes as one of its parts
    using Part = std::pair<const void *, size_t>;

    bool sha256(std::initializer_list<Part> parts, uint8_t digest[DIGEST_SIZE]);

    // HMAC-SHA-256 of the parts, one after the other
    bool hmacSha256(const uint8_t key[KEY_SIZE], std::initializer_list<Part> parts, uint8_t mac[DIGEST_SIZE]);

    // SHA-256, or HMAC-SHA-256 with a key, of data that comes in pieces
    class Hasher
    {
    public:
        Hasher();

        explicit Hasher(const uint8_t key[KEY_SIZE]);

        ~Hasher();

        Hasher(const Hasher &) = delete;
        Hasher &operator=(const Hasher &) = delete;

        void update(const void *data, size_t length);

        // The digest or the MAC of everything that was given. False when the library failed at any point.
        bool finish(uint8_t digest[DIGEST_SIZE]);

    private:
        void *m_digest = nullptr; // EVP_MD_CTX
        void *m_mac = nullptr;    // EVP_MAC_CTX
        bool m_ok = false;
    };

    // HKDF-SHA-256 (RFC 5869), extract and expand, to a key of 32 bytes. The info is taken without its terminator.
    bool hkdfSha256(const uint8_t *keyMaterial, size_t keyMaterialLength, const uint8_t *salt, size_t saltLength,
                    const char *info, uint8_t key[KEY_SIZE]);

    // Argon2id version 1.3 with one lane, to a key of 32 bytes
    bool argon2id(const std::string &secret, const uint8_t salt[16], uint32_t memoryMib, uint32_t passes,
                  uint8_t key[KEY_SIZE]);

    // AES-256-GCM with a 12-byte nonce. The ciphertext is as long as the plaintext, and the two may be one buffer.
    bool gcmSeal(const uint8_t key[KEY_SIZE], const uint8_t nonce[NONCE_SIZE], const void *authenticated,
                 size_t authenticatedLength, const void *plain, size_t length, void *cipher, uint8_t tag[TAG_SIZE]);

    // Decrypts and checks the tag. matches tells whether the tag accepted key, nonce and data, so a wrong key or
    // changed data is told apart from a failure of the library, which returns false.
    // Without a match plain holds nothing of use.
    bool gcmOpen(const uint8_t key[KEY_SIZE], const uint8_t nonce[NONCE_SIZE], const void *authenticated,
                 size_t authenticatedLength, const void *cipher, size_t length, const uint8_t tag[TAG_SIZE],
                 void *plain, bool &matches);

    // Fills the buffer from the random source of OpenSSL. False when it has none to give.
    bool randomBytes(uint8_t *buffer, size_t length);

    // Lower case hex digits of the bytes
    std::string hex(const uint8_t *bytes, size_t length);

    // The bytes that hex digits of either case spell. False for anything but exactly 2 × length digits.
    bool fromHex(const std::string &digits, uint8_t *bytes, size_t length);
}
