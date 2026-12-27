// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Normalize scalar selectors, masks, anchors and bounded logical
 * windows.
 */
module protolens.analysis.message.type.selector;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;

namespace protolens::analysis::message::type
{
namespace
{
constexpr std::array<std::string_view, 6> encodings{"u8", "u16le", "u16be", "u32le", "u32be", "uleb128"};
constexpr std::array widths{1, 2, 2, 4, 4, 1};
constexpr std::uint64_t endOfRecord = std::numeric_limits<std::uint64_t>::max();
// Leave room for lookahead in all expressions generated from this position.
constexpr int maximumOffset = std::numeric_limits<int>::max() - 128;

bool Number(std::string_view token, int& output, int base = 10)
{
    if (token.empty() || token.front() == '-')
        return false;
    const auto [last, error] = std::from_chars(token.data(), token.data() + token.size(), output, base);
    return error == std::errc{} && last == token.data() + token.size() && output <= maximumOffset;
}

std::optional<Field> Scalar(std::string_view token)
{
    const std::size_t colon = token.find(':');
    if (colon == std::string_view::npos)
        return {};
    std::string_view address = token.substr(0, colon);
    token.remove_prefix(colon + 1);
    Field field;
    if (address.starts_with("end-"))
    {
        address.remove_prefix(4);
        field.anchor = Anchor::RecordEnd;
    }
    else if (address.starts_with("payload+"))
    {
        address.remove_prefix(8);
        field.anchor = Anchor::PayloadStart;
    }
    else if (address.starts_with("field_end+"))
    {
        address.remove_prefix(10);
        field.anchor = Anchor::FieldEnd;
    }
    else if (address.starts_with("start+"))
        address.remove_prefix(6);
    else if (address.starts_with('+'))
        address.remove_prefix(1);
    if (!Number(address, field.offset))
        return {};
    const std::size_t amp = token.find('&');
    const auto match = std::ranges::find(encodings, token.substr(0, amp));
    if (match == encodings.end())
        return {};
    field.encoding = static_cast<Encoding>(match - encodings.begin());
    if (field.anchor == Anchor::RecordEnd)
    {
        if (field.offset < widths[std::to_underlying(field.encoding)])
            return {};
        field.offset = -field.offset;
    }
    if (amp != std::string_view::npos)
    {
        std::string_view mask = token.substr(amp + 1);
        int value = 0;
        if (field.encoding != Encoding::UInt8 || !(mask.starts_with("0x") || mask.starts_with("0X")) ||
            !Number(mask.substr(2), value, 16) || !value || value > 255)
            return {};
        field.mask = static_cast<std::uint8_t>(value);
    }
    return field;
}

std::optional<ByteRange> Interval(std::string_view text)
{
    const std::size_t colon = text.find(':');
    int begin = 0;
    int end = 0;
    if (colon == std::string_view::npos || !Number(text.substr(0, colon), begin))
        return {};
    const auto target = text.substr(colon + 1);
    if (target != "end" && (!Number(target, end) || end <= begin))
        return {};
    return ByteRange{static_cast<std::uint64_t>(begin), end ? static_cast<std::uint64_t>(end) : endOfRecord};
}
} // namespace

std::optional<TypeRule> ParseSelector(std::string_view text)
{
    const auto comma = text.find(',');
    const auto first = Scalar(text.substr(0, comma));
    if (!first)
        return {};
    if (comma == std::string_view::npos)
        return *first;
    const auto second = Scalar(text.substr(comma + 1));
    if (!second)
        return {};
    if (first->anchor == second->anchor &&
        first->offset < second->offset + widths[std::to_underlying(second->encoding)] &&
        second->offset < first->offset + widths[std::to_underlying(first->encoding)])
        return {};
    return CompositeRule{*first, *second};
}

std::string Expression(Field field)
{
    constexpr std::array prefixes{"", "field_end", "payload", "end"};
    const auto prefix = prefixes[std::to_underlying(field.anchor)];
    return std::format("{}{}:{}{}", prefix,
                       field.anchor == Anchor::RecordStart ? std::to_string(field.offset)
                                                           : std::format("{:+}", field.offset),
                       encodings[std::to_underlying(field.encoding)],
                       field.mask == 255 ? std::string{} : std::format("&0x{:02X}", field.mask));
}

std::vector<Field> Operands(const TypeRule& rule)
{
    std::vector<Field> fields;
    const auto add = [&](Field field)
    {
        if (!std::ranges::contains(fields, field))
            fields.push_back(field);
    };
    std::visit(
        [&](const auto& value)
        {
            using T = std::remove_cvref_t<decltype(value)>;
            if constexpr (std::same_as<T, Field>)
                add(value);
            else if constexpr (std::same_as<T, CompositeRule> || std::same_as<T, Hierarchy>)
            {
                add(value.major);
                add(value.minor);
                if constexpr (std::same_as<T, Hierarchy>)
                {
                    for (const auto& branch : value.branches)
                        add(branch.second);
                    if (value.leaf)
                        add(*value.leaf);
                }
            }
            else if constexpr (std::same_as<T, ByteSequence> || std::same_as<T, StringToken>)
                add(value.start);
            else if constexpr (std::same_as<T, StructuralRule>)
                for (const auto& term : value.terms)
                    add(term.field);
            else if constexpr (std::same_as<T, EnumRange>)
                add(value.field);
            else if constexpr (std::same_as<T, ConditionalField>)
            {
                add(value.guard);
                add(value.present);
                if (value.alternate)
                    add(*value.alternate);
            }
            else if constexpr (std::same_as<T, VariableOffset>)
                add(value.prefix);
            else if constexpr (std::same_as<T, Clusters>)
            {
                for (const Target& feature : value.features)
                    if (feature.dimension != Dimension::Length && feature.dimension != Dimension::Nested)
                        add(feature.field);
            }
        },
        rule);
    return fields;
}

std::optional<std::vector<ByteRange>> Regions(std::string_view region, std::span<const std::string> exclusions)
{
    if (region.empty() && exclusions.empty())
        return std::vector<ByteRange>{};
    const auto root = Interval(region.empty() ? "0:end" : region);
    if (!root)
        return {};
    std::vector<ByteRange> omit;
    for (const auto& text : exclusions)
    {
        const auto part = Interval(text);
        if (!part)
            return {};
        omit.push_back(*part);
    }
    std::ranges::sort(omit, {}, &ByteRange::begin);
    std::vector<ByteRange> result;
    auto start = root->begin;
    for (const ByteRange part : omit)
    {
        if (part.begin >= root->end)
            break;
        if (start < part.begin)
            result.push_back({start, part.begin});
        start = std::max(start, part.end);
    }
    if (start < root->end)
        result.push_back({start, root->end});
    if (result.empty())
        return {};
    return result;
}

std::optional<FieldWindow> ProjectFields(std::span<const ByteRange> ranges, const TypeRule* focus)
{
    std::uint64_t previous = 0;
    for (const ByteRange part : ranges)
    {
        if (part.begin < previous || part.begin >= part.end || part.begin > maximumOffset ||
            (part.end > maximumOffset && part.end != endOfRecord))
            return {};
        previous = part.end;
    }
    FieldWindow window;
    window.ranges.assign(ranges.begin(), ranges.end());
    const auto include = [&](Field field)
    {
        field.encoding = Encoding::UInt8;
        field.mask = 255;
        if (std::ranges::contains(window.starts, field))
            return;
        window.starts.push_back(field);
        for (int i = 0; i < 5; ++i, ++field.offset)
        {
            if ((field.anchor == Anchor::RecordStart && field.offset < 64) ||
                (field.anchor == Anchor::RecordEnd && field.offset >= -8))
                continue;
            if (!std::ranges::contains(window.extra, field))
                window.extra.push_back(field);
        }
    };
    if (focus)
        for (Field field : Operands(*focus))
        {
            if (!field.mask || field.encoding > Encoding::Uleb128 || field.anchor > Anchor::RecordEnd ||
                field.offset > maximumOffset || field.offset < -maximumOffset || window.extra.size() > 88)
                return {};
            const int width = widths[std::to_underlying(field.encoding)];
            if (field.anchor == Anchor::RecordStart)
                for (int j = 0; j < width; ++j)
                    if (!window.Contains(field.offset + j))
                        return {};
            if ((field.anchor == Anchor::RecordStart && field.offset + width <= 32) ||
                (field.anchor == Anchor::RecordEnd && field.offset >= -8) ||
                ((field.anchor == Anchor::PayloadStart || field.anchor == Anchor::FieldEnd) &&
                 field.offset + width <= 16))
                continue;
            // Also sample enclosing words so a projected byte can be traced to a counter.
            for (int j = -3; j < 5; ++j)
            {
                const int pos = field.offset + j;
                if (field.anchor == Anchor::RecordEnd ? pos >= 0 : pos < 0)
                    continue;
                if (field.anchor == Anchor::RecordStart && pos < 32)
                    continue;
                if ((field.anchor == Anchor::PayloadStart || field.anchor == Anchor::FieldEnd) && pos < 16)
                    continue;
                if (field.anchor == Anchor::RecordEnd && pos >= -8)
                    continue;
                include({field.anchor, pos});
            }
        }
    for (const ByteRange part : ranges)
    {
        for (std::uint64_t pos = part.begin;
             pos < part.end && pos <= maximumOffset && window.starts.size() < 48 && window.extra.size() <= 123; ++pos)
            include({Anchor::RecordStart, static_cast<int>(pos)});
    }
    return window;
}
} // namespace protolens::analysis::message::type
