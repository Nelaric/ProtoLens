// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream up to the requested message layer.
 */
export module protolens.analysis.message;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.engine;
export import protolens.analysis.message.boundary;
export import protolens.analysis.message.run;
export import protolens.analysis.message.type.report;
export import protolens.analysis.message.periodic.report;
export import protolens.analysis.message.checksum.report;
export import protolens.analysis.message.relation.report;

export namespace protolens::analysis::message
{
/// Only the first file contributes to framing or selector discovery.
struct MessageRequest
{
    std::filesystem::path input;                 ///< Discovery stream.
    std::uint32_t maxPeriod = 4096;              ///< Fixed period limit.
    std::vector<std::filesystem::path> validate; ///< Independent captures.
    std::filesystem::path context;               ///< Optional JSON Lines.
};

/// One operation owns its file metadata, samples, tasks and output.
class MessageAnalysis final
{
public:
    /**
     * @brief Reuse the application executor for every requested layer.
     * @param engine Must outlive the analysis and its calls.
     */
    explicit MessageAnalysis(const AnalysisEngine& engine) : engine_(engine)
    {
    }

    /**
     * @brief Infer candidate framing rules and child structures.
     * @param request Stream path and fixed search limit.
     * @pre Call outside the worker pool.
     * @validation BoundaryDetector validates the limit and file.
     * @return Complete report or originating error.
     */
    [[nodiscard]] Result<boundary::BoundaryReport> AnalyzeBoundary(const boundary::BoundaryRequest& request) const;

    /**
     * @brief Detect physical markers, cyclic IDs and timed events.
     * @param request Primary stream, metadata and independent samples.
     * @pre Invoke outside the worker pool.
     * @return Scoped schedules and controls or originating input error.
     */
    [[nodiscard]] Result<periodic::PeriodicReport> AnalyzePeriodic(const MessageRequest& request) const;

    /**
     * @brief Locate stored check fields and ambiguous integrity constraints.
     * @param request Primary stream, metadata and independent samples.
     * @pre Invoke outside the worker pool.
     * @return Verified checks or a successful inconclusive report.
     */
    [[nodiscard]] Result<checksum::ChecksumReport> AnalyzeChecksum(const MessageRequest& request) const;

    /**
     * @brief Test message partitions on independently replayed rows.
     * @param request Stream path and fixed search limit.
     * @pre Call outside the worker pool.
     * @validation Delegate framing, then check replay and file metadata.
     * @return Owned type evidence, including insufficient-data outcomes.
     * @failure Join all tasks before releasing any borrowed data.
     */
    [[nodiscard]] Result<type::TypeReport> AnalyzeType(const MessageRequest& request) const;

    /**
     * @brief Infer or replay types with per-rule provenance and a reusable
     * analysis state.
     * @param request Primary stream, independent captures and optional context.
     * @param operation Explicit selector or immutable parent references.
     * @pre Call outside the worker pool.
     * @validation Resolve references and verify primary content before
     * scheduling tasks.
     * @return An indexed, owned analysis or the originating failure.
     */
    [[nodiscard]] Result<AnalysisRun> AnalyzeRun(const MessageRequest& request, RunRequest operation) const;

    /**
     * @brief Analyze or remeasure associations and own all frozen models.
     * @param request Primary input with optional independent captures.
     * @param operation Type binding, registered operation or explicit rule.
     * @validation Resolve identifiers and check input continuity before use.
     * @return Self-contained measurements or an input or inference error.
     */
    [[nodiscard]] Result<AnalysisRun> AnalyzeRelationRun(const MessageRequest& request,
                                                         RunRequest operation = {}) const;

    /**
     * @brief Replay one frozen association without updating any statistical test.
     * @param input Explicit path to the selected capture.
     * @param run Complete, immutable association snapshot.
     * @param link One-based association ID.
     * @param page Original file, event predicate and page bounds.
     * @validation Check references, content identity and complete framing.
     * @return Bounded original observations or an input or replay error.
     */
    [[nodiscard]] Result<relation::TracePage> TraceRelation(const std::filesystem::path& input, const AnalysisRun& run,
                                                            std::size_t link, relation::TraceRequest page) const;

    /**
     * @brief Test scoped file-order and key associations.
     * @param request Stream path and fixed search limit.
     * @pre Call outside the worker pool.
     * @validation Delegate framing, then check replay and file metadata.
     * @param operation Optional saved type partition for frozen replay.
     * @return Owned relationships with their referenced type partitions.
     * @failure Join all tasks before releasing any borrowed data.
     */
    [[nodiscard]] Result<relation::RelationReport> AnalyzeRelation(const MessageRequest& request,
                                                                   RunRequest operation = {}) const;

private:
    const AnalysisEngine& engine_; ///< Joined by the caller.
};
} // namespace protolens::analysis::message
