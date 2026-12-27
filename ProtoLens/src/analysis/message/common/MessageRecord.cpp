// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Read aligned logical symbols and retain their raw spans.
 */
module protolens.analysis.message.record;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;

namespace protolens::analysis::message
{
double Rate(std::uint64_t hits, std::uint64_t trials) noexcept
{
    return trials ? static_cast<double>(hits) / trials : 0.0;
}

double Prediction::Gain() const noexcept
{
    return eligible && controls ? Rate(matched, eligible) - Rate(background, controls) : 0.0;
}

bool FieldWindow::Contains(std::uint64_t index) const noexcept
{
    return ranges.empty() ||
           std::ranges::any_of(ranges, [index](ByteRange part) { return index >= part.begin && index < part.end; });
}

const Symbol* MessageRecord::At(std::uint64_t offset) const noexcept
{
    if (offset >= length)
        return nullptr;
    if (offset < MessageBudget::Prefix)
        return &symbols[offset];
    const std::uint64_t remaining = length - offset;
    if (remaining <= MessageBudget::Tail)
        return &symbols[symbols.size() - remaining];
    const std::uint64_t extra = offset - MessageBudget::Prefix;
    if (extra < interior.size())
        return &interior[extra];
    const auto part = std::ranges::lower_bound(projected, offset, {}, &ProjectedSymbol::index);
    return part == projected.end() || part->index != offset || !part->symbol.width ? nullptr : &part->symbol;
}

Reading MessageRecord::Read(Field field) const noexcept
{
    using namespace boundary;
    std::uint64_t pos = 0;
    std::uint64_t valid = rules;
    switch (field.anchor)
    {
    case Anchor::RecordStart:
        break;
    case Anchor::FieldEnd:
        if (!fieldEnd)
            return {};
        pos = fieldEnd;
        valid &= fieldRules;
        break;
    case Anchor::PayloadStart:
        if (!payloadStart)
            return {};
        pos = *payloadStart;
        valid &= payloadRules;
        break;
    case Anchor::RecordEnd:
        pos = length;
        break;
    }
    if (field.offset < 0)
    {
        const std::uint64_t distance = static_cast<std::uint64_t>(-static_cast<std::int64_t>(field.offset));
        if (distance > pos)
            return {};
        pos -= distance;
    }
    else
        pos += field.offset;
    if (restricted && !window->Contains(pos))
        return {FieldState::Excluded};
    if (pos >= length)
        return {};

    const bool variable = field.encoding == Encoding::Uleb128;
    const IntegerEncoding encoding = static_cast<IntegerEncoding>(field.encoding);
    const std::uint32_t limit = variable ? MaxFieldWidth : FixedIntegerField::Width(encoding);
    std::array<std::byte, MaxFieldWidth> bytes{};
    ByteRange range{};
    for (std::uint32_t i = 0; i < limit; ++i)
    {
        if (restricted && !window->Contains(pos + i))
            return {FieldState::Excluded};
        const Symbol* symbol = At(pos + i);
        if (!symbol)
            return {pos + i >= length ? FieldState::Missing : FieldState::Unavailable};
        if (!symbol->known)
            return {FieldState::Unknown};
        valid &= symbol->rules;
        if (!valid)
            return {FieldState::Structural};
        if (!i)
            range.begin = symbol->begin;
        range.end = symbol->begin + symbol->width;
        bytes[i] = symbol->value;
        if (variable && !(std::to_integer<unsigned>(bytes[i]) & 128))
            break;
    }
    for (const ByteRange check : checksums)
    {
        if (check.begin != check.end && range.begin < check.end && check.begin < range.end)
            return {FieldState::Structural};
    }
    const DecodedField result = variable ? VarIntField{0}.Decode(bytes, length - pos)
                                         : FixedIntegerField{0, encoding}.Decode(bytes, length - pos);
    if (result.status != RecordStatus::Complete)
        return {FieldState::Invalid};
    const std::uint32_t value = field.encoding == Encoding::UInt8 ? result.value & field.mask : result.value;
    return {FieldState::Known, value, result.width, range, valid, pos};
}

std::string MessageRecord::Preview() const
{
    if (!restricted)
        return boundary::WireBytes::Hex(std::span(wire).first(std::min<std::size_t>(wire.size(), 32)));
    // Excluded header or trailer bytes must not reappear in sample previews.
    if (window->ranges.size() != 1)
        return {};
    const auto range = window->ranges.front();
    std::vector<std::byte> bytes;
    for (std::uint64_t pos = range.begin; pos < std::min(range.end, length) && bytes.size() < 32; ++pos)
    {
        const auto* symbol = At(pos);
        if (!symbol || !symbol->known)
            break;
        bytes.push_back(symbol->value);
    }
    return boundary::WireBytes::Hex(bytes);
}

bool ValidUtf8(std::string_view text) noexcept
{
    for (std::size_t i = 0; i < text.size();)
    {
        const unsigned char lead = static_cast<unsigned char>(text[i++]);
        if (lead < 128)
            continue;
        if (lead < 0xc2 || lead > 0xf4)
            return false;
        const unsigned extra = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (text.size() - i < extra)
            return false;
        unsigned value = lead & (0x3fu >> extra);
        for (unsigned j = 0; j < extra; ++j)
        {
            const unsigned char byte = static_cast<unsigned char>(text[i++]);
            if ((byte & 0xc0) != 0x80)
                return false;
            value = (value << 6) | (byte & 0x3f);
        }
        if ((extra == 2 && value < 0x800) || (extra == 3 && value < 0x10000) || (value >= 0xd800 && value <= 0xdfff) ||
            value > 0x10ffff)
            return false;
    }
    return true;
}

std::vector<Field> FieldPositions(std::span<const MessageRecord> records)
{
    std::vector<Field> positions;
    std::uint64_t maximum = 0;
    bool field = false;
    bool payload = false;
    for (const MessageRecord& row : records)
    {
        maximum = std::max(maximum, row.length);
        field |= row.fieldEnd != 0;
        payload |= row.payloadStart.has_value();
    }
    const FieldWindow* window = records.empty() ? nullptr : records.front().window.get();
    const bool restricted = window && records.front().restricted;
    if (window)
        for (const Field& fieldPosition : window->starts)
            if (fieldPosition.anchor != Anchor::RecordStart || static_cast<unsigned>(fieldPosition.offset) < maximum)
                positions.push_back(fieldPosition);
    if (!restricted)
        for (int i = 0; i < 32 && static_cast<unsigned>(i) < maximum; ++i)
            if (!window || !std::ranges::contains(positions, Field{Anchor::RecordStart, i}))
                positions.push_back({Anchor::RecordStart, i});
    for (int i = 0; i < 16 && static_cast<unsigned>(i) < maximum; ++i)
    {
        if (field)
            positions.push_back({Anchor::FieldEnd, i});
        if (payload)
            positions.push_back({Anchor::PayloadStart, i});
    }
    for (int i = 1; i <= 8 && static_cast<unsigned>(i) <= maximum; ++i)
        positions.push_back({Anchor::RecordEnd, -i});
    return positions;
}
} // namespace protolens::analysis::message
