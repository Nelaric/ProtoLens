// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Nominate terminators, heads, tails and adjacent pairs.
 */
export module protolens.analysis.message.boundary.pattern.detectors;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.pattern;
export import protolens.analysis.message.boundary.candidate;

export namespace protolens::analysis::message::boundary
{
/// Each terminator may start at zero or after a clipped first record.
class DelimiterDetector final
{
public:
    /**
     * @brief Compare leftmost consuming cuts for trained keys.
     * @param sample Prefix with true scope size.
     * @param patterns Exact patterns found only in this prefix.
     * @param[in,out] summary Exclusive family counters.
     * @param stop Stop request between nominations.
     * @return Frozen interpretations or cancellation.
     */
    [[nodiscard]] Result<std::vector<FrozenCandidate>> Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                                SearchSummary& summary, std::stop_token stop) const;
};

/// Infer individual marker roles and pairs with recurring transitions.
class MarkerDetector final
{
public:
    /**
     * @brief Nominate reproducible head and tail pairings.
     * @param sample Training prefix with true scope size.
     * @param patterns Exact patterns found only in the prefix.
     * @param[in,out] summary Exclusive family counters.
     * @param stop Stop request between nominations.
     * @return Frozen interpretations or cancellation.
     */
    [[nodiscard]] Result<std::vector<FrozenCandidate>> Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                                SearchSummary& summary, std::stop_token stop) const;
};
} // namespace protolens::analysis::message::boundary
