// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Decode wire integers and evaluate checked length formulas.
 */
export module protolens.analysis.message.boundary.length.decoder;

import std;
export namespace protolens::analysis::message::boundary
{
/// Outcome of inspecting one predicted record start.
enum class RecordStatus
{
    Complete,        ///< Fits the file.
    NeedMoreData,    ///< Field crosses a block.
    Truncated,       ///< Incomplete at EOF.
    InvalidEncoding, ///< Malformed integer.
    InvalidEscape,   ///< Unknown escape code.
    MarkerMismatch,  ///< Broken marker pair.
    InvalidLength,   ///< No forward progress.
    Overflow,        ///< Arithmetic overflow.
    LimitExceeded    ///< Beyond search budget.
};

/// Byte width and order of an unsigned field.
enum class IntegerEncoding
{
    UInt8,    ///< Single octet.
    UInt16LE, ///< Little-endian pair.
    UInt16BE, ///< Big-endian pair.
    UInt32LE, ///< Little-endian word.
    UInt32BE  ///< Big-endian word.
};

/// The legal units and encodings considered during nomination.
inline constexpr std::array LengthUnits{1u, 2u, 4u};

/// Each byte order is tested once, including one canonical octet.
inline constexpr std::array Encodings{IntegerEncoding::UInt8, IntegerEncoding::UInt16LE, IntegerEncoding::UInt16BE,
                                      IntegerEncoding::UInt32LE, IntegerEncoding::UInt32BE};

/// Maximum tested byte position relative to a record start.
inline constexpr std::uint32_t MaxOffset = 31;

/// A 32-bit ULEB128 value has at most five wire groups.
inline constexpr std::uint32_t MaxFieldWidth = 5;
/// Right context for a field beginning in the final byte of a block.
inline constexpr std::uint32_t FieldLookahead = MaxOffset + MaxFieldWidth - 1;

/// Width and value are meaningful after a successful integer read.
struct DecodedField
{
    RecordStatus status;     ///< Read outcome.
    std::uint32_t value = 0; ///< Unsigned integer.
    std::uint32_t width = 0; ///< Consumed octets.
};

/// Logical size may be known even if the payload is truncated.
struct RecordMeasure
{
    RecordStatus status;      ///< Formula outcome.
    std::uint64_t length = 0; ///< Logical record bytes.
    std::uint32_t value = 0;  ///< Decoded field value.
    std::uint32_t width = 0;  ///< Actual encoded width.
};

/// Unsigned, fixed-width header field.
struct FixedIntegerField
{
    std::uint32_t offset;     ///< Relative field start.
    IntegerEncoding encoding; ///< Width and byte order.

    /**
     * @brief Return the number of bytes that make up one unsigned field.
     * @param encoding Valid wire representation.
     * @return One, two or four.
     */
    [[nodiscard]] static constexpr std::uint32_t Width(IntegerEncoding encoding) noexcept
    {
        return encoding == IntegerEncoding::UInt8
                   ? 1u
                   : (encoding == IntegerEncoding::UInt16LE || encoding == IntegerEncoding::UInt16BE ? 2u : 4u);
    }

    /**
     * @brief Decode the field starting at the configured offset.
     * @param bytes Available prefix of one record.
     * @param remaining Bytes from the record start to the scope end.
     * @validation Distinguish a block boundary from actual truncation.
     * @return Integer value and width or a short-read reason.
     */
    [[nodiscard]] DecodedField Decode(std::span<const std::byte> bytes, std::uint64_t remaining) const noexcept;

    /// Sort by location and representation.
    auto operator<=>(const FixedIntegerField&) const = default;
};

/// Canonical unsigned, least-significant group first, Base-128 field.
struct VarIntField
{
    std::uint32_t offset; ///< Relative field start.

    /**
     * @brief Decode up to five groups without reading into another scope.
     * @param bytes Available prefix of one record.
     * @param remaining Bytes from the record start to the scope end.
     * @validation Check the last group, overflow and redundant groups.
     * @return Actual width and value or a refill or failure reason.
     */
    [[nodiscard]] DecodedField Decode(std::span<const std::byte> bytes, std::uint64_t remaining) const noexcept;

    /// Sort by field position.
    auto operator<=>(const VarIntField&) const = default;
};

/// Select the zero of the scaled value and signed adjustment.
enum class LengthOrigin
{
    RecordStart, ///< Count the whole record.
    FieldEnd     ///< Skip the actual field.
};

/// The same arithmetic applies to both integer representations.
struct LengthFormula
{
    std::uint32_t unit;                              ///< Bytes per unit.
    std::int64_t bias;                               ///< Signed adjustment.
    LengthOrigin origin = LengthOrigin::RecordStart; ///< Reference.

    /**
     * @brief Calculate the logical byte count from an integer read.
     * @param field May carry a short read or failed decode.
     * @param offset Relative field start.
     * @validation Check scaling, signed adjustment and forward progress.
     * @return The formula result including wire value and width.
     */
    [[nodiscard]] RecordMeasure Evaluate(DecodedField field, std::uint32_t offset) const noexcept;

    /// Order the complete formula for deterministic selection.
    auto operator<=>(const LengthFormula&) const = default;
};

/**
 * @brief Compose a wire integer with a logical record size prediction.
 * @tparam TField FixedIntegerField or VarIntField.
 */
template <typename TField> struct EncodedLengthRule
{
    TField field;          ///< Wire reader.
    LengthFormula formula; ///< Logical byte count.

    /**
     * @brief Compute a size without reading or allocating the payload.
     * @param bytes Record prefix, borrowed only during this call.
     * @param remaining Bytes left in the enclosing scope.
     * @param limit Maximum allowed record size for this trial.
     * @validation Delegate decoding and arithmetic, then check extent.
     * @return Measured size or the first stop reason.
     */
    [[nodiscard]] RecordMeasure Measure(std::span<const std::byte> bytes, std::uint64_t remaining,
                                        std::uint64_t limit = std::numeric_limits<std::uint64_t>::max()) const noexcept
    {
        RecordMeasure record = formula.Evaluate(field.Decode(bytes, remaining), field.offset);
        if (record.status == RecordStatus::Complete)
        {
            if (record.length > limit)
            {
                record.status = RecordStatus::LimitExceeded;
            }
            else if (record.length > remaining)
            {
                record.status = RecordStatus::Truncated;
            }
        }
        return record;
    }

    /// Order by location, representation and formula.
    auto operator<=>(const EncodedLengthRule&) const = default;
};

/// A linear formula using a fixed-width integer.
using LengthFieldRule = EncodedLengthRule<FixedIntegerField>;
/// A length with the actual ULEB128 width available to the formula.
using VarIntRule = EncodedLengthRule<VarIntField>;
/// Only raw integer fields may serve as a stuffed record's base.
using LengthRule = std::variant<LengthFieldRule, VarIntRule>;
} // namespace protolens::analysis::message::boundary
