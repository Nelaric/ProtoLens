// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Measure disjoint regions and preserve structural provenance.
 */
module protolens.analysis.message.type.report;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::type
{
Sources Inputs(const MessageRecord& row, const Reading& reading) noexcept
{
    Sources sources;
    for (std::uint64_t i = reading.index; i < reading.index + reading.width; ++i)
    {
        if (i < MessageBudget::Prefix)
            sources.set(i);
        else if (row.length - i <= MessageBudget::Tail)
            sources.set(MessageBudget::Prefix + MessageBudget::Tail - (row.length - i));
        else if (row.payloadStart && i >= *row.payloadStart && i - *row.payloadStart < 48)
            sources.set(MessageBudget::Prefix + MessageBudget::Tail + i - *row.payloadStart);
        else
        {
            const auto extra = std::ranges::lower_bound(row.projected, i, {}, &ProjectedSymbol::index);
            sources.set(extra != row.projected.end() && extra->index == i ? 128 + extra->slot : 125);
        }
    }
    return sources;
}

namespace
{
bool Separator(unsigned value)
{
    return value <= 32 || value == 127 || std::string_view(",;:=|/{}[]()<>").contains(static_cast<char>(value));
}

unsigned CharacterClass(unsigned value)
{
    if (value == 0)
        return 0;
    if (Separator(value))
        return 1;
    if (value >= '0' && value <= '9')
        return 2;
    if (value >= 'A' && value <= 'Z')
        return 3;
    if (value >= 'a' && value <= 'z')
        return 4;
    return value < 127 ? 5 : 6;
}

std::optional<Measurement> Region(const MessageRecord& row, const Target& target)
{
    if (!target.width || target.width > 32)
        return {};
    Measurement m{0, row.rules};
    std::array<unsigned, 256> frequencies{};
    std::uint32_t printable = 0;
    Field position = target.field;
    for (std::uint32_t i = 0; i < target.width; ++i, ++position.offset)
    {
        const Reading part = row.Read(position);
        if (!part || !(m.rules &= part.rules) || part.value > 255)
            return {};
        if (!i)
            m.raw.begin = part.raw.begin;
        m.raw.end = part.raw.end;
        m.inputs |= Inputs(row, part);
        ++frequencies[part.value];
        printable += part.value >= 32 && part.value <= 126;
        if (target.dimension == Dimension::Layout)
        {
            if (target.parameter)
                m.value |= static_cast<std::uint64_t>(Separator(part.value)) << i;
            else if (i < 16)
                m.value = (m.value << 3) | CharacterClass(part.value);
        }
    }
    if (target.dimension == Dimension::Optional && target.parameter && target.parameter <= 256)
        m.value = frequencies[target.parameter - 1] != 0;
    if (target.dimension == Dimension::Payload)
    {
        // Quantize entropy independently of the octet identities so two
        // similarly structured payloads need not contain the same data.
        double entropy = 0;
        for (const unsigned count : frequencies)
        {
            if (!count)
                continue;
            const double p = Rate(count, target.width);
            entropy -= p * std::log2(p);
        }
        m.value = static_cast<std::uint64_t>(entropy * 2 + 0.5) * 5 + (4 * printable / target.width);
    }
    return m;
}
} // namespace

std::optional<std::string> Token(const MessageRecord& row, Field start)
{
    std::string result;
    for (std::size_t i = 0; i <= 32; ++i, ++start.offset)
    {
        const Reading part = row.Read(start);
        if (!part && part.state != FieldState::Missing && part.state != FieldState::Structural)
            return {};
        if (!part || Separator(part.value))
            return result.size() >= 2 && ValidUtf8(result) ? std::optional{result} : std::nullopt;
        if (part.value < 128 && CharacterClass(part.value) == 5 &&
            (result.empty() || !std::string_view("._-").contains(static_cast<char>(part.value))))
            return {};
        result.push_back(static_cast<char>(part.value));
    }
    return {};
}

std::optional<Measurement> Measure(const MessageRecord& row, const Target& target)
{
    // Whole-message length and nested composition may contain excluded bytes.
    if (row.restricted && (target.dimension == Dimension::Length || target.dimension == Dimension::Nested))
        return {};
    if (target.dimension == Dimension::Length)
        return Measurement{row.length, row.rules, {}, Sources{}.set(SizeSource)};
    if (target.dimension == Dimension::Nested)
    {
        if (!row.nested)
            return {};
        if (target.parameter && !row.nested->layout)
            return {};
        Measurement result{target.parameter ? *row.nested->layout : row.nested->count, row.nested->rules,
                           row.nested->raw, Sources{}.set(ChildSource)};
        // A nested count is not independent of any selector inside the
        // region being partitioned. Use both raw and logical provenance.
        for (std::size_t i = 0; i < row.symbols.size(); ++i)
        {
            const Symbol& symbol = row.symbols[i];
            if (symbol.width && symbol.begin < result.raw.end && result.raw.begin < symbol.begin + symbol.width)
                result.inputs.set(i);
        }
        return result;
    }
    if (target.dimension == Dimension::Layout || target.dimension == Dimension::Payload ||
        (target.dimension == Dimension::Optional && target.parameter))
        return Region(row, target);
    const Reading reading = row.Read(target.field);
    if (!reading)
    {
        if (target.dimension == Dimension::Optional && reading.state == FieldState::Missing)
            return Measurement{0, row.rules, {}, Sources{}.set(SizeSource)};
        return {};
    }
    Measurement result{reading.value, reading.rules, reading.raw, Inputs(row, reading)};
    switch (target.dimension)
    {
    case Dimension::Optional:
        result.value = 1;
        result.inputs.set(SizeSource);
        break;
    case Dimension::Variable:
        result.value = target.parameter == 0 ? CharacterClass(reading.value) : reading.value >> target.parameter;
        break;
    case Dimension::Constraint:
        result.value = reading.value <= target.parameter;
        break;
    default:
        break;
    }
    return result;
}

double Distance(std::span<const Target> features, std::span<const std::uint64_t> left,
                std::span<const std::uint64_t> right)
{
    double sum = 0;
    double weight = 0;
    for (std::size_t i = 0; i < features.size(); ++i)
    {
        const double w = features[i].dimension == Dimension::Length ? 1.5 : 1.0;
        weight += w;
        if (left[i] == right[i])
            continue;
        if (features[i].dimension == Dimension::Length)
        {
            const double ratio = Rate(std::min(left[i], right[i]), std::max(left[i], right[i]));
            sum += w * std::min(1.0, 4.0 * (1 - ratio));
        }
        else if (features[i].dimension == Dimension::Layout && features[i].parameter)
            sum += w * Rate(std::popcount(left[i] ^ right[i]), std::popcount(left[i] | right[i]));
        else
            sum += w;
    }
    return weight ? sum / weight : 0.0;
}
} // namespace protolens::analysis::message::type
