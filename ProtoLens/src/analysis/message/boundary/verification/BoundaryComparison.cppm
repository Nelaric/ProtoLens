// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Group exact end sets at a common physical confirmation frontier.
 */
export module protolens.analysis.message.boundary.comparison;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.report;
export import protolens.analysis.message.boundary.candidate;

export namespace protolens::analysis::message::boundary
{
/// A core [b,e) owns exactly the wire ends (b,e].
class CutBatch final
{
public:
    /**
     * @brief Start a fresh block without retaining the previous bitmap.
     * @param core Nonempty owned range.
     * @param previous Last committed end or the original start.
     */
    void Reset(ByteRange core, std::uint64_t previous);

    /**
     * @brief Commit one physical end in increasing order.
     * @param end Exclusive end owned by this block.
     * @pre The end is in (core.begin, core.end].
     */
    void Add(std::uint64_t end);

    /**
     * @brief Compare complete end sets for this block.
     * @param other Aligned block at the same frontier.
     * @return True if every end is identical.
     */
    [[nodiscard]] bool Same(const CutBatch& other) const noexcept;

    /**
     * @brief Find the first differing end between two aligned bitmaps.
     * @param other Another batch over this core.
     * @pre Same returned false.
     * @return Earliest end present in just one rule.
     */
    [[nodiscard]] std::uint64_t Difference(const CutBatch& other) const;

    /**
     * @brief Find the first committed end at or after a position.
     * @param position Lower bound, possibly before the block.
     * @return End in this block or zero if absent.
     */
    [[nodiscard]] std::uint64_t Next(std::uint64_t position) const noexcept;

    /**
     * @brief Look back across a seam for the shared record start.
     * @param end End in the current owned interval.
     * @return Last committed position strictly before end.
     */
    [[nodiscard]] std::uint64_t Previous(std::uint64_t end) const noexcept;

private:
    std::uint64_t first_ = 0;         ///< First possible end.
    std::uint64_t previous_ = 0;      ///< Prior confirmed end.
    std::vector<std::uint64_t> bits_; ///< One bit per byte.
};

/// Groups only split. A delayed other end consumes one pending pair.
class BoundaryComparison final
{
public:
    /**
     * @brief Start with all equal origins eligible to be equivalent.
     * @param candidates Borrowed until Finish returns.
     */
    explicit BoundaryComparison(std::span<const FrozenCandidate> candidates);

    /**
     * @brief Refine groups before the shared core is discarded.
     * @param batches One batch per candidate, aligned on the same core.
     * @pre All parsers have confirmed through that core's last byte.
     */
    void Compare(std::span<const CutBatch> batches);

    /**
     * @brief Obtain a deterministic equivalence representative.
     * @param index Valid zero-based nomination number.
     * @return Representative after processing the latest block.
     */
    [[nodiscard]] std::size_t Group(std::size_t index) const
    {
        return groups_[index];
    }

    /**
     * @brief Publish first differences with two known raw endpoints.
     * @param[in,out] report Receives sorted disagreements and limit status.
     */
    void Finish(BoundaryReport& report) const;

private:
    /// A missing end stays zero if that parser stops without completing.
    struct Difference
    {
        std::size_t a;       ///< First rule.
        std::size_t b;       ///< Second rule.
        std::uint64_t start; ///< Common origin.
        std::uint64_t left;  ///< First prediction.
        std::uint64_t right; ///< Second prediction.
    };

    std::span<const FrozenCandidate> candidates_; ///< Borrowed rules.
    std::vector<std::size_t> groups_;             ///< Equivalence labels.
    std::vector<Difference> differences_;         ///< At most one per pair.
};
} // namespace protolens::analysis::message::boundary
