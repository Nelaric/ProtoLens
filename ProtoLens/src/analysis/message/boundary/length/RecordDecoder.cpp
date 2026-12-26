// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Read unsigned wire values and apply a checked signed bias.
 */
module protolens.analysis.message.boundary.length.decoder;

import std;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::boundary
{
DecodedRecord DecodeRecord(std::span<const std::byte> data, std::uint64_t remaining, const LengthFieldRule& rule,
                           std::uint64_t limit) noexcept
{
    const std::uint32_t width = Width(rule.encoding);
    const std::uint64_t required = static_cast<std::uint64_t>(rule.offset) + width;
    if (required > remaining)
    {
        return {RecordStatus::Truncated};
    }
    if (required > data.size())
    {
        return {RecordStatus::NeedMoreData};
    }
    const std::byte* field = data.data() + rule.offset;
    const bool big = rule.encoding == IntegerEncoding::UInt16BE || rule.encoding == IntegerEncoding::UInt32BE;
    std::uint32_t value = 0;
    for (std::uint32_t i = 0; i < width; ++i)
    {
        value = (value << 8) | std::to_integer<unsigned>(field[big ? i : width - i - 1]);
    }
    // The product of two 32-bit factors always fits. Subtract the
    // unsigned magnitude so even INT64_MIN is handled without negation.
    std::uint64_t length = static_cast<std::uint64_t>(value) * rule.unit;
    if (rule.unit == 0)
    {
        return {RecordStatus::InvalidLength, 0, value};
    }
    if (rule.bias < 0)
    {
        const std::uint64_t amount = 0uLL - static_cast<std::uint64_t>(rule.bias);
        if (amount > length)
        {
            return {RecordStatus::InvalidLength, 0, value};
        }
        length -= amount;
    }
    else
    {
        const std::uint64_t extra = static_cast<std::uint64_t>(rule.bias);
        if (extra > std::numeric_limits<std::uint64_t>::max() - length)
        {
            return {RecordStatus::Overflow, 0, value};
        }
        length += extra;
    }
    if (length < required)
    {
        return {RecordStatus::InvalidLength, length, value};
    }
    if (length > limit)
    {
        return {RecordStatus::LimitExceeded, length, value};
    }
    return {length > remaining ? RecordStatus::Truncated : RecordStatus::Complete, length, value};
}
} // namespace protolens::analysis::message::boundary
