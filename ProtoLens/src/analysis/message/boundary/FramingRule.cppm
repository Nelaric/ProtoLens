// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Describe frame sizes independently of supporting observations.
 */
export module protolens.analysis.message.boundary.rule;

import std;

export namespace protolens::analysis::message::boundary
{
/// Zero-based file offsets. The end is exclusive.
struct ByteRange
{
    std::uint64_t begin; ///< First byte.
    std::uint64_t end;   ///< One past the last.

    /**
     * @brief Measure this ordered range.
     * @return Number of bytes.
     */
    [[nodiscard]] std::uint64_t Size() const noexcept
    {
        return end - begin;
    }
};

/// Outcome of a completed search, including streams with no evidence.
enum class BoundaryStatus
{
    InsufficientData, ///< Sample too short.
    NoSignal,         ///< Single byte value.
    NoCandidate,      ///< No interval passed.
    LocalOnly,        ///< Only local evidence.
    Candidates        ///< Has a global candidate.
};

/// A constant distance between starts.
struct FixedLengthRule
{
    std::uint32_t length; ///< Bytes per record.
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

/// The record size is the decoded value times the unit plus the bias.
struct LengthFieldRule
{
    std::uint32_t offset;     ///< Relative to the start.
    IntegerEncoding encoding; ///< Unsigned representation.
    std::uint32_t unit;       ///< Bytes per unit.
    std::int64_t bias;        ///< Signed byte adjustment.

    /**
     * @brief Order all parameters for deterministic candidate ties.
     * @return Lexicographic ordering, including the signed adjustment.
     */
    auto operator<=>(const LengthFieldRule&) const = default;
};

/// One way to predict the next boundary.
using FramingRule = std::variant<FixedLengthRule, LengthFieldRule>;

/**
 * @brief Format bytes in file order with spaces between octets.
 * @param bytes Slice used only during this call.
 * @return An owned hexadecimal string.
 */
[[nodiscard]] std::string Hex(std::span<const std::byte> bytes);
} // namespace protolens::analysis::message::boundary
