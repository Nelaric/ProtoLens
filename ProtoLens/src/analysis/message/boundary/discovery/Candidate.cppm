// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Freeze field and pattern nominations with explicit scan budgets.
 */
export module protolens.analysis.message.boundary.candidate;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
export import protolens.analysis.message.boundary.cursor;
export import protolens.analysis.message.boundary.pattern;

export namespace protolens::analysis::message::boundary
{
/// One borrowed training prefix, valid until discovery tasks have joined.
struct DiscoverySample
{
    std::span<const std::byte> bytes; ///< Resident prefix.
    std::uint64_t size;               ///< Actual scope size.

    /**
     * @brief Choose a training prefix and hold back a validation suffix.
     * @param sizeBytes Total stream size.
     * @return Up to one MiB, all bytes for inputs below 512.
     */
    [[nodiscard]] static std::uint64_t PrefixSize(std::uint64_t sizeBytes) noexcept;
};

/// Limits are deterministic and independent of task completion order.
class AnalysisBudget final
{
public:
    static constexpr std::size_t Fields = 32;                       ///< Fixed-width trials.
    static constexpr std::size_t Delimiters = 16;                   ///< Terminator trials.
    static constexpr std::size_t Markers = 16;                      ///< Marker trials.
    static constexpr std::size_t VarInts = 16;                      ///< Variable fields.
    static constexpr std::size_t Escapes = 8;                       ///< Stuffed trials.
    static constexpr std::size_t Parents = 3;                       ///< Parents per level.
    static constexpr std::uint32_t Depth = 2;                       ///< Child levels.
    static constexpr std::size_t Samples = 1024;                    ///< Parents per rule.
    static constexpr std::uint64_t PayloadBytes = 64 * 1024 * 1024; ///< Nesting cap.

    /**
     * @brief Charge the analysis for sampling an entire payload.
     * @param bytes Raw bytes to consume.
     * @return False without charging when over budget.
     */
    [[nodiscard]] bool TryConsumeNestedBytes(std::uint64_t bytes) noexcept;

    /**
     * @brief Report the work charged across all child levels.
     * @return Raw bytes sampled.
     */
    [[nodiscard]] std::uint64_t Used() const noexcept
    {
        return used_;
    }

private:
    std::uint64_t used_ = 0; ///< Per invocation.
};

/// A predicted byte at a non-structural offset.
using Feature = std::pair<std::uint32_t, std::byte>;

/// All nomination parameters are copied before verification.
struct FrozenCandidate
{
    std::uint64_t start;              ///< First record start.
    FramingRule rule;                 ///< Complete parser.
    std::uint32_t votes = 0;          ///< Supporting gaps.
    std::optional<Feature> feature;   ///< Independent column.
    std::uint64_t trainedThrough = 0; ///< Extra header probes.
};

/// Retain diverse short chains before the final exact comparison.
class CandidateSet final
{
public:
    /**
     * @brief Rank one family under its own verification allowance.
     * @param capacity Number of final slots, positive.
     * @param summary Borrowed counters updated through Freeze.
     * @throws std::invalid_argument For zero or overflowing capacity.
     */
    CandidateSet(std::size_t capacity, SearchSummary& summary);

    /**
     * @brief Retain a high-scoring nomination.
     * @param candidate Owned rule and evidence.
     * @param score Higher scores win.
     * @param ends Sample cut sequence copied up to the first eight.
     */
    void Offer(FrozenCandidate candidate, std::int64_t score, std::span<const std::uint64_t> ends = {});

    /**
     * @brief Take the final candidates once, favoring distinct partitions.
     * @return Bounded deterministic list of owned rules.
     */
    [[nodiscard]] std::vector<FrozenCandidate> Freeze() &&;

private:
    /// Local ranking uses only the training sample.
    struct Entry
    {
        FrozenCandidate candidate;           ///< Frozen parameters.
        std::int64_t score;                  ///< Training merit.
        std::array<std::uint64_t, 8> cuts{}; ///< Short-chain signature.
    };

    /**
     * @brief Order equal scores by start and wire parameters.
     * @param a First nomination.
     * @param b Other nomination.
     * @return Whether a is preferred.
     */
    static bool Better(const Entry& a, const Entry& b);

    std::size_t capacity_;       ///< Final budget.
    SearchSummary& summary_;     ///< Family counters.
    std::vector<Entry> entries_; ///< Bounded shortlist.
};

/// A short trial in memory. Never counted as independent evidence.
struct SampleChain
{
    std::array<std::uint64_t, 16> ends{};       ///< Complete raw ends.
    std::uint32_t count = 0;                    ///< Number of ends.
    std::uint32_t varied = 0;                   ///< Length changes.
    std::uint32_t widths = 0;                   ///< Width mask.
    std::uint32_t corrections = 0;              ///< Stuffed records.
    std::uint32_t costChanges = 0;              ///< Overhead changes.
    std::optional<Feature> feature;             ///< Stable column.
    RecordStatus stop = RecordStatus::Complete; ///< Final step.

    /**
     * @brief Borrow only initialized endpoints.
     * @return View valid for this chain's lifetime.
     */
    [[nodiscard]] std::span<const std::uint64_t> Cuts() const
    {
        return std::span(ends).first(count);
    }

    /**
     * @brief Exclude every defining byte of the rule from its own test.
     * @param rule Frozen wire parser.
     * @param record Complete interval and observed field width.
     * @param column Relative byte position.
     * @return True for a usable independent column.
     */
    [[nodiscard]] static bool Independent(const FramingRule& rule, const CompletedRecord& record, std::uint32_t column);

    /**
     * @brief Exercise a rule against the resident training bytes only.
     * @param sample Training view and true input size.
     * @param start Proposed absolute start within the prefix.
     * @param rule Complete prediction formula.
     * @param scanLimit Maximum bytes to examine in this probe.
     * @return Up to sixteen observed cuts and an independent feature.
     */
    [[nodiscard]] static SampleChain Probe(DiscoverySample sample, std::uint64_t start, const FramingRule& rule,
                                           std::size_t scanLimit = 65536);
};
} // namespace protolens::analysis::message::boundary
