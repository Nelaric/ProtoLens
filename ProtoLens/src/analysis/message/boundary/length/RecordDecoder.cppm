// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Decode record sizes independently of the file reader.
 */
export module protolens.analysis.message.boundary.length.decoder;

import std;
export import protolens.analysis.message.boundary.hypothesis;

export namespace protolens::analysis::message::boundary
{
/// The legal units and encodings considered during nomination.
inline constexpr std::array LengthUnits{1u, 2u, 4u};

/// Each byte order is tested once, including one canonical octet.
inline constexpr std::array Encodings{IntegerEncoding::UInt8, IntegerEncoding::UInt16LE, IntegerEncoding::UInt16BE,
                                      IntegerEncoding::UInt32LE, IntegerEncoding::UInt32BE};

/// Maximum tested byte position relative to a record start.
inline constexpr std::uint32_t MaxOffset = 31;

/**
 * @brief Return the number of bytes that make up one unsigned field.
 * @param encoding Valid wire representation.
 * @return One, two or four.
 */
[[nodiscard]] constexpr std::uint32_t Width(IntegerEncoding encoding) noexcept
{
    return encoding == IntegerEncoding::UInt8
               ? 1u
               : (encoding == IntegerEncoding::UInt16LE || encoding == IntegerEncoding::UInt16BE ? 2u : 4u);
}

/// A field value may be known even when its declared record is short.
struct DecodedRecord
{
    RecordStatus status;      ///< Outcome at this start.
    std::uint64_t length = 0; ///< Complete size in bytes.
    std::uint32_t value = 0;  ///< Decoded field value.
};

/**
 * @brief Predict a size without copying or requiring the payload.
 * @param data Contiguous bytes beginning at the proposed start.
 * @param remaining Bytes to the real end of file, including data.
 * @param rule Relative field location and affine size rule.
 * @param limit Largest permitted length for this trial.
 * @validation Guard field reads, unsigned arithmetic and progress.
 * @return Complete if the record fits the file and size budget.
 */
[[nodiscard]] DecodedRecord DecodeRecord(std::span<const std::byte> data, std::uint64_t remaining,
                                         const LengthFieldRule& rule,
                                         std::uint64_t limit = std::numeric_limits<std::uint64_t>::max()) noexcept;
} // namespace protolens::analysis::message::boundary
