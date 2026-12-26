// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Assess independent evidence separately from boundary coverage.
 */
export module protolens.analysis.message.boundary.evaluation;

import std;
import protolens.analysis.message.boundary.hypothesis;
export import protolens.analysis.message.boundary.report;

export namespace protolens::analysis::message::boundary
{
/// Compare frozen explanations without reading the input again.
class AmbiguityAnalyzer final
{
public:
    /**
     * @brief Link each discriminating probe to its sorted rules.
     * @param[in,out] group Ranked rules, optionally with nested layouts.
     */
    void Analyze(FramingHypothesis& group) const;
};

/// Rate evidence, merge constant partitions and rank deterministically.
class HypothesisEvaluator final
{
public:
    /**
     * @brief Assess a frozen predictor using only independent features.
     * @param region Complete records and unresolved bytes.
     * @param observation Rule-specific counters and shifted controls.
     * @return Evidence level without a probability interpretation.
     */
    [[nodiscard]] Support Assess(const FramingRegion& region, const RuleObservation& observation) const;

    /**
     * @brief Merge aligned periods, rate observations and order groups.
     * @param[in,out] report All searches for one input.
     * @pre Variable candidates have been compared exactly.
     */
    void Evaluate(BoundaryReport& report) const;
};
} // namespace protolens::analysis::message::boundary
