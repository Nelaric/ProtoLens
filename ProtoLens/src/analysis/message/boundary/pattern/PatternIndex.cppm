// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover exact short wire sequences within a training prefix.
 */
export module protolens.analysis.message.boundary.pattern;

import std;
import protolens.analysis.message.boundary.rule;
export import protolens.analysis.message.boundary.report;

export namespace protolens::analysis::message::boundary
{
/// Occurrence samples keep the earliest wire positions in ascending order.
struct PatternStatistics
{
    BytePattern pattern;                  ///< Exact wire key.
    std::uint32_t count;                  ///< Includes overlaps.
    std::vector<std::uint32_t> positions; ///< At most 32 starts.
    std::uint32_t overlaps = 0;           ///< Sample collisions.
    std::uint32_t distinctGaps = 0;       ///< Sample gap count.
    std::uint32_t minimum = 0;            ///< Minimum sample gap.
    std::uint32_t maximum = 0;            ///< Maximum sample gap.
    bool atEnd = false;                   ///< Ends the actual file.
    int score = 0;                        ///< Nomination priority.
};

/// A shared dictionary for header, terminator and escape searches.
class PatternIndex final
{
public:
    /**
     * @brief Build a bounded index without inspecting the validation set.
     * @param sample Prefix borrowed only for this call, at most one MiB.
     * @param complete True when the sample ends at the scope boundary.
     * @param stop Cancellation checked during scans.
     * @return Success, or cancellation before publishing results.
     */
    [[nodiscard]] Result<void> Build(std::span<const std::byte> sample, bool complete, std::stop_token stop = {});

    /**
     * @brief Visit selected patterns in nomination order.
     * @return View valid until this index changes or dies.
     */
    [[nodiscard]] std::span<const PatternStatistics> Patterns() const noexcept
    {
        return patterns_;
    }

    /**
     * @brief Find a retained pattern by its complete wire contents.
     * @param key Normalized needle.
     * @return Borrowed statistics until rebuild, or null if absent.
     */
    [[nodiscard]] const PatternStatistics* Find(const BytePattern& key) const noexcept;

    /**
     * @brief Export bounded previews without retaining the input.
     * @param[in,out] report Receives statistics and the budget flag.
     */
    void Describe(BoundaryReport& report) const;

private:
    std::vector<PatternStatistics> patterns_; ///< Retained keys.
    std::uint64_t repeated_ = 0;              ///< Repeated keys seen.
    bool limited_ = false;                    ///< Positions or keys cut.
};
} // namespace protolens::analysis::message::boundary
