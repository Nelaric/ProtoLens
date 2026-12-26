// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Advance one frozen interpretation without retaining read buffers.
 */
export module protolens.analysis.message.boundary.cursor;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
export import protolens.analysis.message.boundary.matcher;

export namespace protolens::analysis::message::boundary
{
/// A read window can include lookahead beyond the owned core.
struct BlockView
{
    std::span<const std::byte> bytes;        ///< Borrowed during Advance.
    std::uint64_t begin;                     ///< First byte in view.
    std::uint64_t end;                       ///< Core end.
    std::uint64_t limit;                     ///< Actual scope end.
    const PatternMatcher* matches = nullptr; ///< Optional shared hits.

    /**
     * @brief Borrow the available bytes at an absolute offset.
     * @param position First requested byte.
     * @return Empty outside this view, otherwise the remaining span.
     */
    [[nodiscard]] std::span<const std::byte> At(std::uint64_t position) const noexcept;

    /**
     * @brief Search a discovery or verification window.
     * @param key Pattern interned if a matcher is present.
     * @param position Absolute lower bound.
     * @return First complete occurrence in the window.
     */
    [[nodiscard]] std::optional<std::uint64_t> Next(const BytePattern& key, std::uint64_t position) const;
};

/// Predictions may precede the block that owns the raw end.
struct CompletedRecord
{
    ByteRange range;            ///< Raw span in this scope.
    std::uint32_t width = 0;    ///< Integer field width.
    std::uint64_t overhead = 0; ///< Extra escape bytes.
};

/// Wait for the next core. A sampled cutoff is never a terminal failure.
struct NeedMoreData
{
};
/// No bytes left at the start of a record.
struct EndOfScope
{
};
/// A partial last record in a clipped input.
struct TruncatedRecord
{
};
/// A failed interpretation leaves other trials runnable.
struct InvalidRecord
{
    RecordStatus reason; ///< First broken constraint.
};
/// Exhausted a trial budget before confirming this record.
struct LimitReached
{
};
/// A cursor step owns no input data.
using RecordStep =
    std::variant<CompletedRecord, NeedMoreData, EndOfScope, TruncatedRecord, InvalidRecord, LimitReached>;

/// Consume complete logical symbols without reading a trailer.
class EscapeCursor final
{
public:
    /**
     * @brief Continue the current payload across a raw chunk boundary.
     * @param rule Frozen stuffing policy used throughout this payload.
     * @param bytes Exclusive raw chunk beginning at RawConsumed().
     * @param target Total desired logical bytes, including prior chunks.
     * @return Complete at target, need more bytes, or an invalid pair.
     */
    [[nodiscard]] RecordStatus Consume(const EscapeRule& rule, std::span<const std::byte> bytes, std::uint64_t target);

    /**
     * @brief Count the exact number of wire bytes consumed so far.
     * @return Includes a dangling prefix waiting for its follower.
     */
    [[nodiscard]] std::uint64_t RawConsumed() const noexcept
    {
        return raw_;
    }

private:
    std::uint64_t raw_ = 0;     ///< Consumed wire bytes.
    std::uint64_t logical_ = 0; ///< Complete symbols.
    bool pending_ = false;      ///< Prefix at last seam.
};

/// Replay an independently validated stride.
struct FixedLengthCursor
{
    FixedLengthRule rule; ///< Period.
    /**
     * @brief Predict the next constant end.
     * @param block Current window.
     * @param start Unfinished record start.
     * @return Prediction or failure within scope.
     */
    [[nodiscard]] RecordStep Advance(const BlockView& block, std::uint64_t start) const;
};

/// Both integer representations share the same advancement policy.
struct LengthCursor
{
    LengthRule rule; ///< Checked length formula.
    /**
     * @brief Read a header with enough lookahead for its field.
     * @param block Current window.
     * @param start Unfinished record start.
     * @return Prediction or failure within scope.
     */
    [[nodiscard]] RecordStep Advance(const BlockView& block, std::uint64_t start) const;
};

/// The first complete terminator closes the current record.
struct DelimiterCursor
{
    DelimiterRule rule;     ///< Consumed sequence.
    std::uint64_t scan = 0; ///< Next untested start.
    /**
     * @brief Consume the leftmost non-overlapping delimiter.
     * @param block Current window.
     * @param start Unfinished record start.
     * @return A complete interval, refill or truncated suffix.
     */
    [[nodiscard]] RecordStep Advance(const BlockView& block, std::uint64_t start);
};

/// A paired record consumes internal heads as collisions, not new starts.
struct MarkerCursor
{
    MarkerRule rule;             ///< Required marker layout.
    std::uint64_t scan = 0;      ///< Next untested start.
    std::uint64_t conflicts = 0; ///< Internal heads.
    /**
     * @brief Advance a head, tail or paired interpretation.
     * @param block Current window.
     * @param start Unfinished record start.
     * @return A closed record, refill or first failure.
     */
    [[nodiscard]] RecordStep Advance(const BlockView& block, std::uint64_t start);
};

/// Only payload bytes pass through the stuffing policy.
struct EscapedLengthCursor
{
    EscapedLengthRule rule;               ///< Header and stuffing.
    EscapeCursor payload;                 ///< Cross-block state.
    std::optional<RecordMeasure> measure; ///< Pending header.
    /**
     * @brief Predict logical size then consume exactly the payload.
     * @param block Current window with field and trailer lookahead.
     * @param start Unfinished record start.
     * @return A physical interval, refill or first failure.
     */
    [[nodiscard]] RecordStep Advance(const BlockView& block, std::uint64_t start);
};

/// One parser instance per frozen rule and independent scope.
class RecordCursor final
{
public:
    /**
     * @brief Bind a fresh parser, including its own rule parameters.
     * @param rule Frozen rule to copy.
     */
    explicit RecordCursor(const FramingRule& rule);

    /**
     * @brief Advance one record without borrowing the block afterward.
     * @param block Current core with right context for a whole field.
     * @param start First byte of the unfinished record.
     * @pre Keep start unchanged after a refill request.
     * @return Positive length in scope, continuation, end or failure.
     */
    [[nodiscard]] RecordStep Advance(const BlockView& block, std::uint64_t start);

    /**
     * @brief Inspect the parser-specific state for an observation.
     * @tparam TCursor One of the five supported cursor types.
     * @return Borrowed until the cursor changes, or null for other types.
     */
    template <typename TCursor> [[nodiscard]] const TCursor* As() const noexcept
    {
        return std::get_if<TCursor>(&parser_);
    }

    /**
     * @brief Classify the outcome of a parser step.
     * @param step Result returned by Advance.
     * @return Complete also denotes a clean end of scope.
     */
    [[nodiscard]] static RecordStatus Status(const RecordStep& step);

private:
    /// Physical parsers share advancement but keep distinct state.
    using Parser = std::variant<FixedLengthCursor, LengthCursor, DelimiterCursor, MarkerCursor, EscapedLengthCursor>;
    Parser parser_; ///< Exclusive progress.
};
} // namespace protolens::analysis::message::boundary
