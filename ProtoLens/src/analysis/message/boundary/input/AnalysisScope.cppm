// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep independent payload views mapped to original file offsets.
 */
export module protolens.analysis.message.boundary.scope;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.cursor;
export import protolens.analysis.message.boundary.candidate;

export namespace protolens::analysis::message::boundary
{
/// Piecewise unit-slope translation from symbol edges to raw offsets.
class OffsetMap final
{
public:
    /**
     * @brief Start a mapping at a raw byte edge.
     * @param base Absolute wire origin.
     */
    explicit OffsetMap(std::uint64_t base) : base_(base)
    {
    }

    /**
     * @brief Register a raw width change after one complete symbol.
     * @param logicalEnd Increasing local exclusive edge.
     * @param rawEnd Corresponding absolute exclusive edge.
     * @pre Edges increase and no raw symbol occupies zero bytes.
     */
    void Append(std::uint32_t logicalEnd, std::uint64_t rawEnd);

    /**
     * @brief Translate one logical byte edge.
     * @param position Offset within the payload including its end.
     * @return Absolute offset in the input file.
     */
    [[nodiscard]] std::uint64_t ToRawOffset(std::uint64_t position) const;

    /**
     * @brief Test whether the translation is a constant shift.
     * @return True for an unstuffed span.
     */
    [[nodiscard]] bool Linear() const noexcept
    {
        return changes_.empty();
    }

private:
    /// Store only symbols wider than one raw byte.
    struct Change
    {
        std::uint32_t edge;  ///< First adjusted offset.
        std::uint32_t extra; ///< Cumulative overhead.
    };
    std::uint64_t base_;          ///< Original file origin.
    std::vector<Change> changes_; ///< Increasing edges.
};

/// A sampled logical payload with optional unknown symbol values.
class PayloadView final
{
public:
    /**
     * @brief Wrap a bounded raw sample with an identity translation.
     * @param bytes Owned sample, at most the nested byte allowance.
     * @param start Absolute file offset of byte zero.
     */
    PayloadView(std::vector<std::byte> bytes, std::uint64_t start) : bytes_(std::move(bytes)), mapping_(start)
    {
    }

    /**
     * @brief Access logical bytes, including placeholders.
     * @return Borrowed until this payload changes or dies.
     */
    [[nodiscard]] std::span<const std::byte> Bytes() const noexcept
    {
        return bytes_;
    }

    /**
     * @brief Check whether structural bytes have known values.
     * @param range Half-open local logical interval.
     * @return False for unknown symbols or out-of-range intervals.
     */
    [[nodiscard]] bool Known(ByteRange range) const;

    /**
     * @brief Recover both original file edges, preserving whole pairs.
     * @param range Ordered interval within Bytes().
     * @pre The interval is contained in this payload.
     * @return Absolute file offsets.
     */
    [[nodiscard]] ByteRange ToRawRange(ByteRange range) const;

    /**
     * @brief Extract an interior while composing all outer mappings.
     * @param range Logical interior within this payload.
     * @param escape Optional stuffing policy for just this interior.
     * @return A self-contained child view or no value on invalid data.
     */
    [[nodiscard]] std::optional<PayloadView> Slice(ByteRange range, const EscapeRule* escape) const;
    /**
     * @brief Locate a frozen interior using the actual encoded width.
     * @param source Containing logical bytes.
     * @param record Complete range in source.
     * @param rule Parent wire format.
     * @param layout Inferred skips at either end.
     * @pre The record is contained in source.
     * @return A mapped payload suitable for partitioning, or no value.
     */
    [[nodiscard]] static std::optional<PayloadView> Interior(const PayloadView& source, ByteRange record,
                                                             const FramingRule& rule, PayloadLayout layout);

    /**
     * @brief Restart one frozen rule entirely inside this parent.
     * @param rule Independent child parser.
     * @param[out] records Complete consecutive children before a stop.
     * @param start Optional one-byte shift for validation controls.
     * @return Complete only for an exact partition with multiple children.
     */
    [[nodiscard]] RecordStatus Partition(const FramingRule& rule, std::vector<CompletedRecord>& records,
                                         std::uint64_t start = 0) const;

private:
    /**
     * @brief Require known values for each byte used to choose a cut.
     * @param rule Parser that produced the record.
     * @param record Complete local interval.
     * @return Whether structural fields can be trusted.
     */
    [[nodiscard]] bool CanInterpret(const FramingRule& rule, const CompletedRecord& record) const;
    std::vector<std::byte> bytes_;       ///< Logical data.
    OffsetMap mapping_;                  ///< Original coordinates.
    std::vector<std::uint32_t> unknown_; ///< Unknown values.
};

/// A child parser is always restarted at this individual parent.
struct PayloadSample
{
    ByteRange parent; ///< Entire parent on wire.
    PayloadView view; ///< Bounded logical bytes.
    bool validation;  ///< Inherited hold-out.
};

/// Non-contiguous parents form a statistical sample, never a byte stream.
struct AnalysisScope
{
    std::uint32_t depth;                ///< Depth of children.
    std::vector<PayloadSample> samples; ///< Independent inputs.
    std::uint64_t bytes = 0;            ///< Raw payload total.

    /**
     * @brief Choose bounded whole parents on either side of discovery.
     * @param region Previously verified cuts or fixed stride.
     * @param validationStart First byte excluded from discovery.
     * @return Ordered file ranges, independent of display previews.
     */
    [[nodiscard]] static std::vector<ByteRange> ParentSpans(const FramingRegion& region, std::uint64_t validationStart);

    /**
     * @brief Admit one complete interior without crossing a parent.
     * @param parent Absolute containing range.
     * @param view Logical payload and composed mapping to take.
     * @param validation True for a parent excluded from discovery.
     * @return True if the payload was appended.
     */
    [[nodiscard]] bool Add(ByteRange parent, PayloadView view, bool validation);
};
} // namespace protolens::analysis::message::boundary
