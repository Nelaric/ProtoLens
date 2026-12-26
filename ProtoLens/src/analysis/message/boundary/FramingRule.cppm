// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Own comparable framing rules independently of parser state.
 */
export module protolens.analysis.message.boundary.rule;

import std;
export import protolens.analysis.message.boundary.length.decoder;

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

/// A constant stride for an aligned sequence.
struct FixedLengthRule
{
    std::uint32_t length; ///< Raw record size.

    /**
     * @brief Check the stride before computing the next end.
     * @param start Absolute record start.
     * @return No end if the stride is zero or addition overflows.
     */
    [[nodiscard]] std::optional<std::uint64_t> PredictEnd(std::uint64_t start) const noexcept;

    /// Compare constant sizes.
    auto operator<=>(const FixedLengthRule&) const = default;
};

/// Maximum supported sequence in the discovery index.
inline constexpr std::uint32_t MaxPatternWidth = 8;

/// A nonempty exact wire key with normalized unused storage.
class BytePattern final
{
public:
    /**
     * @brief Copy a short wire sequence.
     * @param bytes Raw octets in file order.
     * @throws std::invalid_argument For lengths outside one to eight.
     */
    explicit BytePattern(std::span<const std::byte> bytes);

    /**
     * @brief View the exact sequence.
     * @return Borrowed bytes valid for the lifetime of this key.
     */
    [[nodiscard]] std::span<const std::byte> Bytes() const noexcept
    {
        return std::span(bytes_).first(size_);
    }

    /**
     * @brief Measure the significant prefix.
     * @return Wire width in bytes.
     */
    [[nodiscard]] std::uint32_t Size() const noexcept
    {
        return size_;
    }

    /**
     * @brief Check a prospective match, including short inputs.
     * @param bytes Borrowed span beginning at the proposed occurrence.
     * @return True for an exact prefix.
     */
    [[nodiscard]] bool Matches(std::span<const std::byte> bytes) const noexcept;

    /**
     * @brief Test containment for a competing interpretation.
     * @param other Candidate subsequence.
     * @return Whether the sequence occurs anywhere in this key.
     */
    [[nodiscard]] bool Contains(const BytePattern& other) const noexcept;

    /// Order by normalized storage and significant width.
    auto operator<=>(const BytePattern&) const = default;

private:
    std::array<std::byte, MaxPatternWidth> bytes_{}; ///< Zero padded.
    std::uint32_t size_;                             ///< Significant bytes.
};

/// Consume the first non-overlapping terminator including its bytes.
struct DelimiterRule
{
    BytePattern delimiter; ///< Terminator.

    /// Order by exact sequence.
    auto operator<=>(const DelimiterRule&) const = default;
};

/// The next head closes the preceding record.
struct PrefixMarker
{
    BytePattern prefix; ///< Opening bytes.

    /// Compare opening keys.
    auto operator<=>(const PrefixMarker&) const = default;
};

/// Close a record at the end of the tail.
struct SuffixMarker
{
    BytePattern suffix; ///< Closing bytes.

    /// Compare closing keys.
    auto operator<=>(const SuffixMarker&) const = default;
};

/// Require adjacent head-to-tail records.
struct PairedMarker
{
    BytePattern prefix; ///< Opening bytes.
    BytePattern suffix; ///< Closing bytes.

    /// Compare both keys.
    auto operator<=>(const PairedMarker&) const = default;
};

/// A marker always has at least one defining sequence.
using MarkerLayout = std::variant<PrefixMarker, SuffixMarker, PairedMarker>;

/// Recognize a head, tail or pair.
struct MarkerRule
{
    MarkerLayout layout; ///< Marker semantics.

    /**
     * @brief Access an opening key, if present.
     * @return Pointer borrowed until this rule changes or dies.
     */
    [[nodiscard]] const BytePattern* Prefix() const noexcept;

    /**
     * @brief Access a closing key, if present.
     * @return Pointer borrowed until this rule changes or dies.
     */
    [[nodiscard]] const BytePattern* Suffix() const noexcept;

    /// Compare complete layouts.
    auto operator<=>(const MarkerRule&) const = default;
};

/// How a payload prefix consumes its next byte.
enum class EscapeMode
{
    Prefix,      ///< Any second byte.
    Doubled,     ///< Repeat the prefix.
    Substitution ///< Listed followers.
};

/// The decoded value can remain unknown even with a known width.
struct EscapeStep
{
    RecordStatus status;              ///< Pair read outcome.
    std::uint32_t rawWidth;           ///< Bytes for one symbol.
    std::optional<std::byte> decoded; ///< Known value, if any.
};

/// A frozen mapping of raw bytes to logical payload widths.
struct EscapeRule
{
    EscapeMode mode;  ///< Follower policy.
    std::byte prefix; ///< First wire byte.
    /// Sorted unique followers for Substitution, otherwise empty.
    std::vector<std::byte> codes;

    /**
     * @brief Decode one ordinary byte or one stuffed pair.
     * @param bytes Borrowed wire prefix, possibly incomplete.
     * @return A single logical symbol, a refill request or invalid pair.
     */
    [[nodiscard]] EscapeStep DecodePair(std::span<const std::byte> bytes) const noexcept;

    /// Order by policy and complete code set.
    auto operator<=>(const EscapeRule&) const = default;
};

/// Header, encoded payload and optional unescaped terminator.
struct EscapedLengthRule
{
    LengthRule base;                    ///< Logical size formula.
    EscapeRule escape;                  ///< Stuffing policy.
    std::uint32_t headerExtra;          ///< Bytes after the field.
    std::optional<BytePattern> trailer; ///< Unescaped tail.

    /**
     * @brief Measure the logical size including header and tail.
     * @param bytes Available unescaped header bytes.
     * @param remaining Remaining raw bytes in the current scope.
     * @return Base size or the first decoding or layout failure.
     */
    [[nodiscard]] RecordMeasure MeasureLogical(std::span<const std::byte> bytes, std::uint64_t remaining) const;

    /**
     * @brief Locate the base field for the current record.
     * @return Byte offset relative to the record start.
     */
    [[nodiscard]] std::uint32_t Offset() const;

    /// Order the formula together with its physical layout.
    auto operator<=>(const EscapedLengthRule&) const = default;
};

/// A single complete boundary explanation.
using FramingRule =
    std::variant<FixedLengthRule, LengthFieldRule, DelimiterRule, MarkerRule, VarIntRule, EscapedLengthRule>;

/// Wire representations used in bounded report previews.
class WireBytes final
{
public:
    /**
     * @brief Format bytes in file order with spaces between octets.
     * @param bytes Slice used only during this call.
     * @return An owned hexadecimal string.
     */
    [[nodiscard]] static std::string Hex(std::span<const std::byte> bytes);
};
} // namespace protolens::analysis::message::boundary
