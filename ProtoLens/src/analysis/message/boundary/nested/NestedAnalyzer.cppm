// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Traverse strictly smaller payloads under a shared sample budget.
 */
export module protolens.analysis.message.boundary.nested;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.framing;

export namespace protolens::analysis::message::boundary
{
/// Analyze child partitions without submitting from a worker thread.
class NestedAnalyzer final
{
public:
    /**
     * @brief Bind one parent replay to its single-level analysis.
     * @param input Stable file for bounded payload reads.
     * @param analysis Single-level engine reused for each child scope.
     * @param maxPeriod Inherited fixed-period limit.
     */
    NestedAnalyzer(const InputFile& input, const FramingAnalysis& analysis, std::uint32_t maxPeriod);

    /**
     * @brief Collect repeated child partitions and raw example offsets.
     * @param[in,out] report Ranked groups receive nested observations.
     * @return Input errors propagate, failed hypotheses remain local.
     */
    [[nodiscard]] Result<void> Analyze(BoundaryReport& report);

private:
    const InputFile& input_;          ///< Parent snapshot.
    const FramingAnalysis& analysis_; ///< Borrowed parser.
    std::uint32_t maxPeriod_;         ///< Fixed search bound.
    AnalysisBudget budget_;           ///< Across both levels.
};
} // namespace protolens::analysis::message::boundary
