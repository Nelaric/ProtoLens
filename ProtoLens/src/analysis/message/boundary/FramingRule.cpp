// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Format record previews shared by both searches.
 */
module protolens.analysis.message.boundary.rule;

import std;

namespace protolens::analysis::message::boundary
{
std::string Hex(std::span<const std::byte> bytes)
{
    constexpr std::string_view Digits = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(bytes.size() * 3);
    for (const std::byte byte : bytes)
    {
        if (!hex.empty())
        {
            hex.push_back(' ');
        }
        const unsigned value = std::to_integer<unsigned>(byte);
        hex.push_back(Digits[value >> 4]);
        hex.push_back(Digits[value & 15]);
    }
    return hex;
}
} // namespace protolens::analysis::message::boundary
