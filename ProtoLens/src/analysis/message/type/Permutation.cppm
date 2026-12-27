// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare simultaneous frozen hypotheses to shuffled labels.
 */
export module protolens.analysis.message.type.permutation;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.evidence;

export namespace protolens::analysis::message::type
{
/// Gain in hits over controls under every possible frozen label.
struct RandomizationRow
{
    std::uint8_t label = 0;   ///< Observed assignment.
    std::uint8_t targets = 0; ///< Comparable tests.
    /// Label zero is neutral, so an unassigned row cannot create a hit.
    std::array<std::int8_t, MessageBudget::Classes + 1> gains{};

    /**
     * @brief Accumulate one target for all labels on identical rows.
     * @param modes Expected values in label order.
     * @param actual Observed measurement.
     * @param control Baseline prediction for this row.
     * @pre At most MessageBudget::Classes known class modes.
     */
    void Compare(std::span<const std::uint64_t> modes, std::uint64_t actual, std::uint64_t control);
};

/// One trial stores only a bounded common sample of validation rows.
using RandomizationSample = std::vector<RandomizationRow>;

/// Share the same blocked randomizations across all selectors in a scope.
class Randomizations final
{
public:
    /**
     * @brief Sample whole contiguous blocks with a fixed random seed.
     * @param row Next original validation record.
     * @return Common sample slot, absent if the block was not selected.
     */
    [[nodiscard]] std::optional<std::size_t> Capture(const MessageRecord& row);

    /**
     * @brief Estimate inclusive one-sided and maximum-statistic p values.
     * @param samples One sample vector per frozen rule.
     * @param stop Cooperative cancellation during trials.
     * @pre All samples use the same slots as Capture.
     * @return One calibration per rule, with nulls for invalid tests.
     */
    [[nodiscard]] std::vector<PermutationTest> Run(std::span<const RandomizationSample> samples,
                                                   std::stop_token stop) const;

private:
    /// A stratum cannot cross sessions, gaps, files or source changes.
    struct Stratum
    {
        std::uint64_t segment; ///< Sequence ID.
        std::uint64_t block;   ///< Original local block.
        std::uint32_t source;  ///< Source identifier.
        /// Explicit ordinal stratum for conditional verification.
        std::uint64_t phase;

        /// Compare all stratification dimensions.
        auto operator<=>(const Stratum&) const = default;
    };

    std::vector<Stratum> strata_;           ///< Bounded block sample.
    std::mt19937_64 generator_{0x16121986}; ///< Sampling only.
    std::uint64_t rows_ = 0;                ///< Original population.
    std::uint64_t ordinal_ = 0;             ///< Last observed ordinal.
    SequenceKey sequence_{};                ///< Prior sequence.
    std::uint64_t segment_ = 0;             ///< Uninterrupted run.
    std::uint64_t bucket_ = 0;              ///< Current sample block.
};
} // namespace protolens::analysis::message::type
