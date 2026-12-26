// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover payload stuffing by residuals and direct predictions.
 */
export module protolens.analysis.message.boundary.escaped;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.pattern;
export import protolens.analysis.message.boundary.candidate;

export namespace protolens::analysis::message::boundary
{
/// Test logical lengths even when no uncorrected chain could survive.
class EscapedLengthDetector final
{
public:
    /**
     * @brief Fit stuffing policies and freeze the best dynamic corrections.
     * @param sample Training prefix only, with true scope size.
     * @param patterns Learned raw patterns for potential escape sequences.
     * @param hints Frozen marker, delimiter or field nominations.
     * @param[in,out] summary Exclusive search counters.
     * @param stop Cancellation checked between bounded probes.
     * @return Frozen candidates or cancellation.
     */
    [[nodiscard]] Result<std::vector<FrozenCandidate>> Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                                std::span<const FrozenCandidate> hints,
                                                                SearchSummary& summary, std::stop_token stop) const;
};
} // namespace protolens::analysis::message::boundary
