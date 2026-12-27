// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compute sums, Fletcher, Adler and named CRCs on ordered ranges.
 */
module protolens.analysis.message.checksum.algorithms;

import std;

namespace protolens::analysis::message::checksum
{
namespace
{
// Polynomials are stored in normal notation, including reflected
// profiles. The residue convention is the CRC catalogue's raw register.
Profile Crc(std::string_view name, unsigned width, std::uint32_t polynomial, std::uint32_t initial, bool reflected,
            std::uint32_t xorOut, std::uint32_t check, std::uint32_t residue, std::string_view alias = {})
{
    Profile result{name, Method::Crc, width, check, 1, false, polynomial, initial, reflected, xorOut, residue, alias};
    const unsigned bits = width * 8;
    std::uint32_t reverse = 0;
    for (unsigned k = 0; k < bits; ++k)
        reverse = (reverse << 1) | ((polynomial >> k) & 1);
    for (unsigned n = 0; n < result.table.size(); ++n)
    {
        std::uint32_t value = reflected ? n : n << (bits - 8);
        for (unsigned k = 0; k < 8; ++k)
        {
            if (reflected)
                value = (value >> 1) ^ ((value & 1) ? reverse : 0);
            else
                value = (value << 1) ^ ((value & (1u << (bits - 1))) ? polynomial : 0);
        }
        result.table[n] = value & result.Mask();
    }
    return result;
}
} // namespace

std::span<const Profile> Profiles()
{
    static const std::array profiles{
        Profile{"SUM8", Method::Sum, 1, 0xdd},
        Profile{"SUM16", Method::Sum, 2, 0x01dd},
        Profile{"SUM32", Method::Sum, 4, 0x000001dd},
        Profile{"NEGATIVE_SUM8", Method::Negative, 1, 0x23, 1, false, 0, 0, false, 0, 0},
        Profile{"NEGATIVE_SUM16", Method::Negative, 2, 0xfe23},
        Profile{"NEGATIVE_SUM32", Method::Negative, 4, 0xfffffe23},
        Profile{"ONES_COMPLEMENT_SUM8", Method::Complement, 1, 0x22, 1, false, 0, 0, false, 0, 0},
        Profile{"ONES_COMPLEMENT_SUM16", Method::Complement, 2, 0xfe22},
        Profile{"XOR8", Method::Xor, 1, 0x31, 1, false, 0, 0, false, 0, 0},
        Profile{"XOR16", Method::Xor, 2, 0x3908, 2, false, 0, 0, false, 0, 0},
        Profile{"XOR32", Method::Xor, 4, 0x3d04040c, 4, false, 0, 0, false, 0, 0},
        Profile{"WORD_SUM16_BE", Method::Word, 2, 0x09d4, 2},
        Profile{"WORD_SUM16_LE", Method::Word, 2, 0xd509, 2, true},
        Profile{"WORD_SUM32_BE", Method::Word, 4, 0x9f686a6c, 4},
        Profile{"WORD_SUM32_LE", Method::Word, 4, 0x6c6a689f, 4, true},
        Profile{"INTERNET_CHECKSUM", Method::Internet, 2, 0xf62a, 2, false, 0, 0, false, 0, 0},
        Profile{"FLETCHER16", Method::Fletcher, 2, 0x1ede},
        Profile{"FLETCHER32", Method::Fletcher, 4, 0x09df09d5, 2},
        Profile{"ADLER32", Method::Adler, 4, 0x091e01de, 1, false, 0, 1},
        Crc("CRC-8/SMBUS", 1, 0x07, 0, false, 0, 0xf4, 0),
        Crc("CRC-8/MAXIM-DOW", 1, 0x31, 0, true, 0, 0xa1, 0),
        Crc("CRC-8/SAE-J1850", 1, 0x1d, 0xff, false, 0xff, 0x4b, 0xc4),
        Crc("CRC-16/ARC", 2, 0x8005, 0, true, 0, 0xbb3d, 0),
        Crc("CRC-16/MODBUS", 2, 0x8005, 0xffff, true, 0, 0x4b37, 0),
        Crc("CRC-16/IBM-3740", 2, 0x1021, 0xffff, false, 0, 0x29b1, 0, "CRC-16/CCITT-FALSE"),
        Crc("CRC-16/XMODEM", 2, 0x1021, 0, false, 0, 0x31c3, 0),
        Crc("CRC-16/KERMIT", 2, 0x1021, 0, true, 0, 0x2189, 0),
        Crc("CRC-16/IBM-SDLC", 2, 0x1021, 0xffff, true, 0xffff, 0x906e, 0xf0b8),
        Crc("CRC-16/USB", 2, 0x8005, 0xffff, true, 0xffff, 0xb4c8, 0xb001),
        Crc("CRC-32/ISO-HDLC", 4, 0x04c11db7, ~0u, true, ~0u, 0xcbf43926, 0xdebb20e3, "CRC-32/IEEE"),
        Crc("CRC-32/ISCSI", 4, 0x1edc6f41, ~0u, true, ~0u, 0xe3069283, 0xb798b438, "CRC32C"),
        Crc("CRC-32/MPEG-2", 4, 0x04c11db7, ~0u, false, 0, 0x0376e6e7, 0),
        Crc("CRC-32/BZIP2", 4, 0x04c11db7, ~0u, false, ~0u, 0xfc891918, 0xc704dd7b)};
    return profiles;
}

Accumulator::Accumulator(const Profile& profile) noexcept : profile_(&profile), low_(profile.initial)
{
}

void Accumulator::Word(std::uint32_t value) noexcept
{
    switch (profile_->method)
    {
    case Method::Xor:
        low_ ^= value;
        break;
    case Method::Internet:
        low_ += value;
        low_ = (low_ & 0xffff) + (low_ >> 16);
        break;
    case Method::Fletcher:
    case Method::Adler:
    {
        const unsigned modulus = profile_->method == Method::Adler ? 65521 : profile_->width == 2 ? 255 : 65535;
        low_ = (low_ + value) % modulus;
        high_ = (high_ + low_) % modulus;
        break;
    }
    default:
        low_ += value;
    }
}

void Accumulator::Update(std::span<const std::byte> bytes) noexcept
{
    const Profile& p = *profile_;
    if (p.method == Method::Crc)
    {
        if (p.reflected)
            for (std::byte byte : bytes)
                low_ = (low_ >> 8) ^ p.table[(low_ ^ std::to_integer<unsigned>(byte)) & 255];
        else
        {
            const unsigned shift = 8 * (p.width - 1);
            for (std::byte byte : bytes)
                low_ = (low_ << 8) ^ p.table[((low_ >> shift) ^ std::to_integer<unsigned>(byte)) & 255];
        }
        return;
    }
    if (p.word == 1)
    {
        for (std::byte byte : bytes)
            Word(std::to_integer<unsigned>(byte));
        return;
    }
    for (std::byte byte : bytes)
    {
        const unsigned shift = 8 * (p.little ? used_ : p.word - 1 - used_);
        pending_ |= std::to_integer<unsigned>(byte) << shift;
        if (++used_ == p.word)
        {
            Word(pending_);
            pending_ = 0;
            used_ = 0;
        }
    }
}

std::uint32_t Accumulator::Finish() const noexcept
{
    Accumulator copy = *this;
    if (used_)
        copy.Word(pending_);
    const std::uint32_t value = copy.low_;
    const std::uint32_t mask = profile_->Mask();
    switch (profile_->method)
    {
    case Method::Negative:
        return (0u - value) & mask;
    case Method::Complement:
    case Method::Internet:
        return ~value & mask;
    case Method::Fletcher:
    case Method::Adler:
        return (copy.high_ << (profile_->width * 4)) | value;
    default:
        return (value ^ profile_->xorOut) & mask;
    }
}
} // namespace protolens::analysis::message::checksum
