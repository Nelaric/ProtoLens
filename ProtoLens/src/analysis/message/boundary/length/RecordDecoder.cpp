// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Read fixed and variable wire fields before applying signed bias.
 */
module protolens.analysis.message.boundary.length.decoder;

import std;
namespace protolens::analysis::message::boundary
{
DecodedField FixedIntegerField::Decode(std::span<const std::byte> bytes, std::uint64_t remaining) const noexcept
{
    const std::uint32_t width = FixedIntegerField::Width(encoding);
    const std::uint64_t required = static_cast<std::uint64_t>(offset) + width;
    if (required > remaining)
    {
        return {RecordStatus::Truncated};
    }
    if (required > bytes.size())
    {
        return {RecordStatus::NeedMoreData};
    }
    const std::byte* data = bytes.data() + offset;
    const bool big = encoding == IntegerEncoding::UInt16BE || encoding == IntegerEncoding::UInt32BE;
    std::uint32_t value = 0;
    for (std::uint32_t i = 0; i < width; ++i)
    {
        value = (value << 8) | std::to_integer<unsigned>(data[big ? i : width - i - 1]);
    }
    return {RecordStatus::Complete, value, width};
}

DecodedField VarIntField::Decode(std::span<const std::byte> bytes, std::uint64_t remaining) const noexcept
{
    std::uint32_t value = 0;
    for (std::uint32_t i = 0; i < MaxFieldWidth; ++i)
    {
        const std::uint64_t position = static_cast<std::uint64_t>(offset) + i;
        if (position >= remaining)
        {
            return {RecordStatus::Truncated};
        }
        if (position >= bytes.size())
        {
            return {RecordStatus::NeedMoreData};
        }
        const std::uint32_t byte = std::to_integer<unsigned>(bytes[position]);
        if (i == MaxFieldWidth - 1)
        {
            if (byte & 128)
            {
                return {RecordStatus::InvalidEncoding};
            }
            if (byte > 15)
            {
                return {RecordStatus::Overflow};
            }
        }
        value |= (byte & 127) << (7 * i);
        if (!(byte & 128))
        {
            if (i && !byte)
            {
                return {RecordStatus::InvalidEncoding};
            }
            return {RecordStatus::Complete, value, i + 1};
        }
    }
    return {RecordStatus::InvalidEncoding};
}

RecordMeasure LengthFormula::Evaluate(DecodedField field, std::uint32_t offset) const noexcept
{
    if (field.status != RecordStatus::Complete)
    {
        return {field.status};
    }
    const std::uint64_t required = static_cast<std::uint64_t>(offset) + field.width;
    if (!field.width || !unit)
    {
        return {RecordStatus::InvalidLength, 0, field.value, field.width};
    }
    // The product fits in 64 bits. Apply a negative adjustment before
    // adding the origin so an intermediate sum cannot wrap.
    std::uint64_t length = static_cast<std::uint64_t>(field.value) * unit;
    if (bias < 0)
    {
        const std::uint64_t amount = 0uLL - static_cast<std::uint64_t>(bias);
        if (amount > length)
        {
            return {RecordStatus::InvalidLength, 0, field.value, field.width};
        }
        length -= amount;
    }
    const std::uint64_t extra =
        (origin == LengthOrigin::FieldEnd ? required : 0) + static_cast<std::uint64_t>(std::max<std::int64_t>(0, bias));
    if (extra > std::numeric_limits<std::uint64_t>::max() - length)
    {
        return {RecordStatus::Overflow, 0, field.value, field.width};
    }
    length += extra;
    return {length < required ? RecordStatus::InvalidLength : RecordStatus::Complete, length, field.value, field.width};
}
} // namespace protolens::analysis::message::boundary
