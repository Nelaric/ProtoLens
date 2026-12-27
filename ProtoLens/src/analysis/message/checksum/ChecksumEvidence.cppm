// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Retain exact input identities and competing physical locations.
 */
export module protolens.analysis.message.checksum.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
export import protolens.analysis.message.checksum.report;
export import protolens.analysis.message.checksum.coverage;

export namespace protolens::analysis::message::checksum
{
/// Bound exact deduplication across all alternative rules of a scope.
class InputIndex final
{
public:
    /**
     * @brief Intern known bytes only, with full equality on collisions.
     * @param bytes Ordered checksum input excluding its own output.
     * @param size Actual covered count before retention limits.
     * @return Stable nonzero key, or zero when the dictionary is full.
     */
    [[nodiscard]] std::uint32_t Identify(const std::vector<std::byte>& bytes, std::uint64_t size);

private:
    std::map<std::vector<std::byte>, std::uint32_t> inputs_; ///< Exact inputs.
    std::size_t bytes_ = 0;                                  ///< Retained bytes.
};

/// Exact counts of independent opportunities in one data split.
struct Population
{
    std::map<std::uint32_t, std::uint32_t> outputs; ///< First observed output.
    std::set<std::uint32_t> predictions;            ///< Distinct computed values.

    /**
     * @brief Count active, known, repeated and contradictory inputs.
     * @param[in,out] counts Report statistics.
     * @param result Current prediction.
     * @param key Exact coverage identity or zero when limited.
     * @param training Inputs observed before this split.
     * @return True for a first observation absent from training.
     */
    bool Add(Counts& counts, const Comparison& result, std::uint32_t key, const Population* training);
};

/// Differences measured across identical records for two fixed rules.
struct Contrast
{
    std::size_t common = 0;         ///< Shared observations.
    bool coversRight = true;        ///< Left includes right.
    bool coversLeft = true;         ///< Right includes left.
    bool location = false;          ///< Storage positions differ.
    bool ranges = false;            ///< Covered regions differ.
    bool separate = false;          ///< Disjoint output spans.
    bool equivalent = true;         ///< Same prediction and data.
    std::uint64_t differences = 0;  ///< Contrasting predictions.
    std::optional<ByteRange> first; ///< Example of divergence.

    /**
     * @brief Track exact coordinate and prediction agreement.
     * @param left First rule observation.
     * @param right Competing observation.
     * @param record Current absolute span.
     */
    void Compare(const Comparison& left, const Comparison& right, ByteRange record);
};

/// Bounded measurements made before a checksum can suppress any field.
struct CheckTrial
{
    ChecksumHypothesis finding;                      ///< Fit and subsequent tests.
    Population training;                             ///< Discovery identities.
    Population primary;                              ///< Hold-out identities.
    std::vector<std::vector<std::byte>> probes;      ///< Diversity sample.
    std::bitset<65> copies{std::bitset<65>{}.set()}; ///< Nearby output copies.
    std::size_t compared = 0;                        ///< Comparable copy tests.

    /**
     * @brief Fit single-site rivals and verify without learning new terms.
     * @param row Complete capture row.
     * @param value Readable comparison.
     * @param input Actual bytes excluding the output.
     * @param fit True only on the primary proposal prefix.
     * @param validation True only on the primary hold-out.
     */
    void Controls(const MessageRecord& row, const Comparison& value, std::span<const std::byte> input, bool fit,
                  bool validation);

    /**
     * @brief Track duplicate stored bytes at fixed raw displacements.
     * @param row Complete record under the candidate framing.
     * @param value Storage coordinates of a readable result.
     */
    void ObserveCopies(const MessageRecord& row, const Comparison& value);

    /**
     * @brief Measure variation and reject single-input explanations.
     * @return Number of independent observed input sites.
     */
    [[nodiscard]] std::size_t Diversity() const;

    /**
     * @brief Check whether this constraint is invariant to output swaps.
     * @return True for inherently exchangeable stored bytes.
     */
    [[nodiscard]] bool Symmetric() const;
};

/**
 * @brief Rank alternatives while keeping constraint and output distinct.
 * @param trials All rules tested over a common row stream.
 * @param contrasts Pairwise position and range comparisons.
 * @param upstream Maximum attainable evidence from this scope.
 * @param frozen True to decide downstream exclusions before validation.
 * @param[in,out] scope Receives search limits and conclusion.
 * @return At most four independent groups.
 */
[[nodiscard]] std::vector<ChecksumHypothesis> Reduce(std::span<const CheckTrial> trials,
                                                     std::span<const Contrast> contrasts, Support upstream, bool frozen,
                                                     SignalScope& scope);
} // namespace protolens::analysis::message::checksum
