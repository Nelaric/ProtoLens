// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover variable-width formulas including field-relative sizes.
 */
export module protolens.analysis.message.boundary.length.variable;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.pattern;
export import protolens.analysis.message.boundary.length.discovery;

export namespace protolens::analysis::message::boundary
{
/// Search both raw and field-end origins without guessing fixed widths.
class VarIntDetector final
{
public:
    /**
     * @brief Train canonical Base-128 predictors on a bounded prefix.
     * @param sample Resident training view and total scope extent.
     * @param patterns Repeated sequences learned from this prefix.
     * @param fields Selected integer trials for one-byte ambiguities.
     * @param[in,out] summary Exclusive counters for variable fields.
     * @param stop Cancellation between search shards.
     * @return Frozen formulas, including provisional one-byte alternatives.
     */
    [[nodiscard]] Result<std::vector<FrozenCandidate>> Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                                std::span<const LengthCandidate> fields,
                                                                SearchSummary& summary, std::stop_token stop) const;
};
} // namespace protolens::analysis::message::boundary
