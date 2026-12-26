// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Maintain parser progress and statistics for a single nomination.
 */
export module protolens.analysis.message.boundary.trial;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.report;
export import protolens.analysis.message.boundary.comparison;

export namespace protolens::analysis::message::boundary
{
/// Preserve the few bytes needed after a very long record is confirmed.
struct RecordHeader
{
    std::array<std::byte, FieldLookahead + 1> bytes{}; ///< Right context.
    std::optional<std::byte> left;                     ///< Prior byte if present.
    std::uint32_t count = 0;                           ///< Available bytes.

    /**
     * @brief Snapshot a prefix without retaining the block.
     * @param block Window containing a record start.
     * @param start Absolute first byte.
     */
    void Capture(const BlockView& block, std::uint64_t start);
};

/// Independent evidence excludes the bytes defining a boundary.
class EvidenceAccumulator final
{
public:
    /**
     * @brief Freeze the discovery feature and hold-out boundary.
     * @param candidate Parameters copied from discovery.
     * @param trainingEnd Prefix end including any sparse reads.
     */
    EvidenceAccumulator(const FrozenCandidate& candidate, std::uint64_t trainingEnd);

    /**
     * @brief Collect a complete record after physical confirmation.
     * @param rule Rule under test.
     * @param record Confirmed wire interval.
     * @param header Snapshot of the record start.
     * @param ordinal Zero-based record index.
     * @param plainHit Previous uncorrected prediction met its feature.
     */
    void Observe(const FramingRule& rule, const CompletedRecord& record, const RecordHeader& header,
                 std::uint64_t ordinal, bool plainHit);

    /**
     * @brief Complete typed evidence after all blocks have joined.
     * @param cursor Terminal parser with rule-specific counters.
     * @param background Unaligned collision probability.
     * @return Unrated observation for the common evaluator.
     */
    [[nodiscard]] RuleObservation Finish(const RecordCursor& cursor, double background);

    ValidationEvidence validation; ///< Common checks.
    WidthCounts widths{};          ///< Wire widths.
    EscapeStatistics escapes;      ///< Stuffing effects.
private:
    /// Column samples are capped independently of input size.
    std::array<std::vector<std::byte>, 8> values_;
    std::uint64_t previousSize_ = 0; ///< Previous raw size.
    std::uint64_t previousCost_ = 0; ///< Previous overhead.
    std::uint64_t empty_ = 0;        ///< Empty payloads.
};

/// Per-candidate state, mutated by one task per block in file order.
class CandidateTrial final
{
public:
    /**
     * @brief Bind an immutable proposal to a single analysis range.
     * @param candidate Borrowed until verification finishes.
     * @param size Physical file size.
     * @param trainingEnd Shared discovery prefix end.
     */
    CandidateTrial(const FrozenCandidate& candidate, std::uint64_t size, std::uint64_t trainingEnd);

    /**
     * @brief Commit complete records owned by this core.
     * @param block Shared input with matching context.
     * @param[out] cuts Receives the exact bitmap for this core.
     * @param stop Cancellation checked between bounded runs.
     * @return False on cancellation.
     */
    [[nodiscard]] bool Consume(const BlockView& block, CutBatch& cuts, std::stop_token stop);

    /**
     * @brief Filter stopped or unsupported chains and publish statistics.
     * @param background Unaligned byte collision probability.
     * @param[in,out] report Receives counters and counterexamples.
     * @return Rated later, absent on rejection.
     */
    [[nodiscard]] std::optional<RuleObservation> Finish(double background, BoundaryReport& report);

    /**
     * @brief Determine whether more file data can help.
     * @return True for an unfinished chain.
     */
    [[nodiscard]] bool Active() const noexcept;

    FramingRegion region; ///< Owned cut summary.
private:
    /**
     * @brief Observe a confirmed record and release its header.
     * @param record Positive length, within this scope.
     * @param[in,out] cuts Bitmap of the record ending block.
     */
    void Commit(const CompletedRecord& record, CutBatch& cuts);

    /**
     * @brief Compare the first stride change with aligned full periods.
     * @param[in,out] report Shared periodic alignments and disagreements.
     */
    void CompareFixed(BoundaryReport& report) const;

    std::optional<ByteRange> firstChange_;    ///< First changed stride.
    const FrozenCandidate& candidate_;        ///< Stable nomination.
    RecordCursor cursor_;                     ///< Unfinished parser.
    EvidenceAccumulator evidence_;            ///< Independent checks.
    std::uint64_t next_;                      ///< First unparsed byte.
    std::uint64_t consumed_ = 0;              ///< Prior core end.
    RecordHeader header_;                     ///< Retained prefix.
    std::optional<CompletedRecord> pending_;  ///< Early prediction.
    std::unordered_set<std::uint64_t> sizes_; ///< Capped statistics.
    std::size_t trainedSamples_ = 0;          ///< Sample split.
    bool rawMatch_ = false;                   ///< Prior plain hit.
    bool nextRawMatch_ = false;               ///< Current plain hit.
};
} // namespace protolens::analysis::message::boundary
