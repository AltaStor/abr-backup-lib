// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The CRC32C of data that is known only by the checksums of its pieces
//
#pragma once

#include <array>
#include <cstdint>

namespace Abr
{
    //
    // Takes the CRC32C and the length of each piece in order, and has the CRC32C of all of them put together.
    //
    // A checksum is a polynomial over GF(2), kept with its bits reversed. Data that follows multiplies it by x^8 for
    // every byte, so the checksum of two pieces is crc1 * x^(8 * length2) + crc2, modulo the polynomial of CRC32C.
    //
    class Crc32cJoiner
    {
    public:
        void add(uint32_t crc, uint64_t length)
        {
            // Neighbouring chunks are often of one length
            if (length != m_length) {
                m_length = length;
                m_shift = shiftBy(length);
            }
            m_crc = multiply(m_shift, m_crc) ^ crc;
        }

        uint32_t crc() const { return m_crc; }

    private:
        static constexpr uint32_t kPolynomial = 0x82F63B78;
        static constexpr uint32_t kOne = 0x80000000; // x^0

        static constexpr uint32_t multiply(uint32_t a, uint32_t b)
        {
            uint32_t product = 0;
            for (uint32_t bit = kOne; bit; bit >>= 1) {
                if (a & bit) {
                    product ^= b;
                }
                b = (b >> 1) ^ (b & 1 ? kPolynomial : 0);
            }
            return product;
        }

        // x^(8 * 2^i) for every bit of a length
        static constexpr std::array<uint32_t, 64> makePowers()
        {
            std::array<uint32_t, 64> powers{};
            uint32_t power = kOne >> 8;
            for (uint32_t &item : powers) {
                item = power;
                power = multiply(power, power);
            }
            return powers;
        }

        // x^(8 * length)
        static uint32_t shiftBy(uint64_t length)
        {
            static constexpr std::array<uint32_t, 64> powers = makePowers();
            uint32_t shift = kOne;
            for (size_t i = 0; length; ++i, length >>= 1) {
                if (length & 1) {
                    shift = multiply(powers[i], shift);
                }
            }
            return shift;
        }

        uint32_t m_crc = 0;
        uint64_t m_length = 0;
        uint32_t m_shift = kOne;
    };
}
