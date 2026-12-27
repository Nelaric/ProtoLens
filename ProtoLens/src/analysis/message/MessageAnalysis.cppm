// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream up to the requested message layer.
 */
export module protolens.analysis.message;

import std;
import protolens.analysis.engine;
export import protolens.analysis.message.boundary;
export import protolens.analysis.message.type.report;
export import protolens.analysis.message.relation.report;

export namespace protolens::analysis::message
{
/// All operations share a raw input path and fixed-period bound.
using MessageRequest = boundary::BoundaryRequest;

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
    [[nodiscard]] Result<boundary::BoundaryReport> AnalyzeBoundary(const MessageRequest& request) const;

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
     * @brief Test scoped file-order and key associations.
     * @param request Stream path and fixed search limit.
     * @pre Call outside the worker pool.
     * @validation Delegate framing, then check replay and file metadata.
     * @return Owned relationships with their referenced type partitions.
     * @failure Join all tasks before releasing any borrowed data.
     */
    [[nodiscard]] Result<relation::RelationReport> AnalyzeRelation(const MessageRequest& request) const;

private:
    const AnalysisEngine& engine_; ///< Joined by the caller.
};
} // namespace protolens::analysis::message
