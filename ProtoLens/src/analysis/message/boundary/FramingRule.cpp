// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Match normalized keys and measure logical payload transforms.
 */
module protolens.analysis.message.boundary.rule;

import std;
import protolens.analysis.message.boundary.length.decoder;

namespace protolens::analysis::message::boundary
{
std::optional<std::uint64_t> FixedLengthRule::PredictEnd(std::uint64_t start) const noexcept
{
    if (length == 0 || length > std::numeric_limits<std::uint64_t>::max() - start)
    {
        return {};
    }
    return start + length;
}

BytePattern::BytePattern(std::span<const std::byte> bytes)
{
    if (bytes.empty() || bytes.size() > MaxPatternWidth)
    {
        throw std::invalid_argument("Invalid pattern width");
    }
    size_ = static_cast<std::uint32_t>(bytes.size());
    std::ranges::copy(bytes, bytes_.begin());
}

bool BytePattern::Matches(std::span<const std::byte> bytes) const noexcept
{
    return std::ranges::starts_with(bytes, Bytes());
}

bool BytePattern::Contains(const BytePattern& other) const noexcept
{
    return std::ranges::contains_subrange(Bytes(), other.Bytes());
}

const BytePattern* MarkerRule::Prefix() const noexcept
{
    if (const PrefixMarker* marker = std::get_if<PrefixMarker>(&layout))
    {
        return &marker->prefix;
    }
    const PairedMarker* pair = std::get_if<PairedMarker>(&layout);
    return pair ? &pair->prefix : nullptr;
}

const BytePattern* MarkerRule::Suffix() const noexcept
{
    if (const SuffixMarker* marker = std::get_if<SuffixMarker>(&layout))
    {
        return &marker->suffix;
    }
    const PairedMarker* pair = std::get_if<PairedMarker>(&layout);
    return pair ? &pair->suffix : nullptr;
}

EscapeStep EscapeRule::DecodePair(std::span<const std::byte> bytes) const noexcept
{
    if (bytes.empty() || (bytes.front() == prefix && bytes.size() == 1))
    {
        return {RecordStatus::NeedMoreData, 0, {}};
    }
    if (bytes.front() != prefix)
    {
        return {RecordStatus::Complete, 1, bytes.front()};
    }
    if ((mode == EscapeMode::Doubled && bytes[1] != prefix) ||
        (mode == EscapeMode::Substitution && !std::ranges::contains(codes, bytes[1])))
    {
        return {RecordStatus::InvalidEscape, 0, {}};
    }
    return {RecordStatus::Complete, 2, mode == EscapeMode::Doubled ? std::optional{prefix} : std::nullopt};
}

std::uint32_t EscapedLengthRule::Offset() const
{
    return std::visit([](const auto& rule) { return rule.field.offset; }, base);
}

RecordMeasure EscapedLengthRule::MeasureLogical(std::span<const std::byte> bytes, std::uint64_t remaining) const
{
    RecordMeasure result = std::visit([&](const auto& rule) { return rule.Measure(bytes, remaining); }, base);
    const std::uint64_t required =
        static_cast<std::uint64_t>(Offset()) + result.width + headerExtra + (trailer ? trailer->Size() : 0);
    if (result.status == RecordStatus::Complete && result.length < required)
    {
        result.status = RecordStatus::InvalidLength;
    }
    return result;
}

std::string WireBytes::Hex(std::span<const std::byte> bytes)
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
