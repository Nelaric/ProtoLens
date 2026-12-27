// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Apply storage, interval, residue and condition rules exactly once.
 */
module protolens.analysis.message.checksum.coverage;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.report;

namespace protolens::analysis::message::checksum
{
namespace
{
std::optional<bool> Applies(const MessageRecord& row, const ChecksumRule& rule, Reading& guard)
{
    const Condition& c = rule.condition;
    if (c.test == Test::Always)
        return true;
    if (c.test == Test::LengthRange)
        return row.length >= c.value && row.length <= c.upper;
    guard = row.Read(c.guard);
    if (c.test == Test::FieldPresent && guard.state == FieldState::Missing)
        return false;
    if (!guard || !(guard.rules & (1ull << rule.bit)))
        return {};
    switch (c.test)
    {
    case Test::Equal:
        return guard.value == c.value;
    case Test::NotEqual:
        return guard.value != c.value;
    case Test::MaskSet:
        return (guard.value & c.value) == c.value;
    case Test::MaskClear:
        return (guard.value & c.value) == 0;
    default:
        return true;
    }
}

std::optional<std::uint32_t> Decode(Storage encoding, std::span<const std::byte> bytes)
{
    std::uint32_t value = 0;
    if (encoding == Storage::AsciiHex)
    {
        for (std::byte byte : bytes)
        {
            const unsigned ch = std::to_integer<unsigned>(byte);
            const unsigned folded = ch | 32u;
            if (ch >= '0' && ch <= '9')
                value = (value << 4) | (ch - '0');
            else if (folded >= 'a' && folded <= 'f')
                value = (value << 4) | (folded - 'a' + 10);
            else
                return {};
        }
    }
    else
    {
        for (std::size_t i = 0; i < bytes.size(); ++i)
        {
            const std::size_t j = encoding == Storage::Little ? bytes.size() - 1 - i : i;
            value = (value << 8) | std::to_integer<unsigned>(bytes[j]);
        }
    }
    return value;
}
} // namespace

Result<Comparison> CoverageReader::Evaluate(const ChecksumRule& rule, std::vector<std::byte>* bytes)
{
    const Result<Comparison> stored = ReadStorage(rule);
    if (!stored)
        return std::unexpected(stored.error());
    return EvaluateStored(rule, *stored, bytes);
}

Result<Comparison> CoverageReader::ReadStorage(const ChecksumRule& rule)
{
    Comparison result;
    if (rule.bit >= 64 || !(row_.rules & (1ull << rule.bit)) || rule.profile >= Profiles().size())
        return result;
    Reading guard;
    const std::optional<bool> active = Applies(row_, rule, guard);
    if (!active || !*active)
    {
        result.state = active ? Outcome::NotApplicable : Outcome::Unknown;
        return result;
    }
    const std::optional<ByteRange> storage = Location(rule);
    if (!storage)
    {
        result.state = Outcome::Missing;
        return result;
    }
    result.storage = *storage;
    const Result<void> ready = Prepare(rule.domain);
    if (!ready)
        return std::unexpected(ready.error());
    std::array<std::byte, 8> encoded{};
    std::size_t used = 0;
    const Result<bool> known = Visit(rule.domain, *storage, result.raw,
                                     [&](std::span<const std::byte> part)
                                     {
                                         std::ranges::copy(part, encoded.begin() + used);
                                         used += part.size();
                                     });
    if (!known)
        return std::unexpected(known.error());
    if (!*known)
    {
        result.state = Outcome::Unknown;
        return result;
    }
    if (guard && guard.raw.begin < result.raw.end && result.raw.begin < guard.raw.end)
        return result;
    const std::optional<std::uint32_t> stored = Decode(rule.storage, std::span(encoded).first(used));
    if (!stored)
    {
        result.state = Outcome::Missing;
        return result;
    }
    result.stored = *stored;
    result.state = Outcome::Readable;
    return result;
}

Result<Comparison> CoverageReader::EvaluateStored(const ChecksumRule& rule, const Comparison& stored,
                                                  std::vector<std::byte>* bytes)
{
    if (bytes)
        bytes->clear();
    if (stored.state != Outcome::Readable)
        return stored;
    Comparison result = stored;
    result.state = Outcome::Invalid;
    const Profile& profile = Profiles()[rule.profile];
    const ByteRange* storage = &result.storage;
    const std::size_t used = rule.Width();
    const bool residue = rule.treatment == Treatment::IncludeResidue;
    if (residue && (!profile.residue || rule.storage == Storage::AsciiHex ||
                    (profile.width > 1 && (rule.storage == Storage::Little) != profile.reflected)))
        return result;
    Accumulator predictive(profile);
    Accumulator inclusive(profile);
    const auto append = [&](std::span<const std::byte> part)
    {
        predictive.Update(part);
        if (residue)
            inclusive.Update(part);
        if (bytes && result.bytes + part.size() <= Budget::Diversity)
            bytes->append_range(part);
        result.bytes += part.size();
    };
    const auto visit = [&](ByteRange range) -> Result<bool>
    {
        if (range.begin == range.end)
            return true;
        return Visit(rule.domain, range, result.parts[result.count++], append);
    };
    std::uint64_t previous = 0;
    bool included = false;
    for (int i = 0; i < (rule.second ? 2 : 1); ++i)
    {
        const Interval& interval = i ? *rule.second : rule.coverage;
        const std::optional<std::uint64_t> begin = Resolve(rule, interval.begin, *storage);
        const std::optional<std::uint64_t> end = Resolve(rule, interval.end, *storage);
        if (!begin || !end || *begin < previous || *begin >= *end)
            return result;
        previous = *end;
        const bool overlaps = *begin < storage->end && storage->begin < *end;
        if (overlaps && (*begin > storage->begin || *end < storage->end))
            return result;
        const Result<bool> first = visit({*begin, overlaps ? storage->begin : *end});
        if (!first)
            return std::unexpected(first.error());
        if (!*first)
        {
            result.state = Outcome::Unknown;
            return result;
        }
        if (!overlaps)
            continue;
        included = true;
        if (rule.treatment == Treatment::ZeroFill)
        {
            constexpr std::array<std::byte, 8> zeros{};
            append(std::span(zeros).first(used));
        }
        if (residue)
        {
            if (*end != storage->end || rule.second || result.bytes % profile.word)
                return result;
            std::array<std::byte, 4> encoded{};
            for (unsigned j = 0; j < profile.width; ++j)
            {
                const unsigned shift = 8 * (profile.reflected ? j : profile.width - 1 - j);
                encoded[j] = static_cast<std::byte>((result.stored >> shift) & 255);
            }
            inclusive.Update(std::span(encoded).first(used));
        }
        const Result<bool> second = visit({storage->end, *end});
        if (!second)
            return std::unexpected(second.error());
        if (!*second)
        {
            result.state = Outcome::Unknown;
            return result;
        }
    }
    if ((!included && rule.treatment != Treatment::Exclude) ||
        result.bytes <= (rule.treatment == Treatment::ZeroFill ? used : 0))
        return result;
    result.computed = predictive.Finish();
    if (residue)
        result.residue = inclusive.Finish() ^ profile.xorOut;
    const bool match = result.computed == result.stored && (!residue || result.residue == profile.residue);
    result.state = match ? Outcome::Match : Outcome::Mismatch;
    return result;
}
} // namespace protolens::analysis::message::checksum
