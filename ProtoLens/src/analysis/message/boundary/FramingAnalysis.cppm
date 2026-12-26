// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Evaluate top-level streams or bounded sets of child payloads.
 */
export module protolens.analysis.message.boundary.framing;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
export import protolens.analysis.message.boundary.scope;

export namespace protolens::analysis::message::boundary
{
/// Analyze one level only. Nested traversal belongs to NestedAnalyzer.
class FramingAnalysis final
{
public:
    /**
     * @brief Borrow input and workers for one independent analysis.
     * @param engine Pool joined by the caller outside the workers.
     * @param input Snapshot valid through all analysis calls.
     */
    FramingAnalysis(const AnalysisEngine& engine, const InputFile& input) : engine_(engine), input_(input)
    {
    }

    /**
     * @brief Analyze the original stream with all six framing methods.
     * @param[in,out] report Receives owned discovery and validation data.
     * @param maxPeriod Checked fixed-period limit.
     * @return Success or the first originating error.
     */
    [[nodiscard]] Result<void> Analyze(BoundaryReport& report, std::uint32_t maxPeriod) const;

    /**
     * @brief Learn one child rule across independent logical interiors.
     * @param scope Disjoint bounded views kept alive through the call.
     * @param maxPeriod Fixed search limit inherited from the request.
     * @param[in,out] summary Nested search counters and exhausted limits.
     * @return Best repeated exact partition, if any.
     */
    [[nodiscard]] std::optional<NestedStructure> Analyze(const AnalysisScope& scope, std::uint32_t maxPeriod,
                                                         SearchSummary& summary) const;

private:
    const AnalysisEngine& engine_; ///< Borrowed pool.
    const InputFile& input_;       ///< Stable file metadata.
};
} // namespace protolens::analysis::message::boundary
