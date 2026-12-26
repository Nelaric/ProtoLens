// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Coordinate one file snapshot across all analysis scopes.
 */
module protolens.analysis.message.boundary;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.framing;
import protolens.analysis.message.boundary.nested;
import protolens.analysis.message.boundary.evaluation;

namespace protolens::analysis::message::boundary
{
namespace
{
class BoundaryAnalysis final
{
public:
    BoundaryAnalysis(const AnalysisEngine& engine, InputFile input, const BoundaryRequest& request)
        : engine_(engine), input_(std::move(input)), request_(request)
    {
    }

    Result<BoundaryReport> Execute()
    {
        BoundaryReport report{};
        report.name = request_.input.filename();
        report.sizeBytes = input_.Size();
        const FramingAnalysis analysis(engine_, input_);
        const Result<void> analyzed = analysis.Analyze(report, request_.maxPeriod);
        if (!analyzed)
        {
            return std::unexpected(analyzed.error());
        }
        const Result<void> nested = NestedAnalyzer(input_, analysis, request_.maxPeriod).Analyze(report);
        if (!nested)
        {
            return std::unexpected(nested.error());
        }
        for (FramingHypothesis& group : report.hypotheses)
        {
            AmbiguityAnalyzer{}.Analyze(group);
        }
        if (!input_.Unchanged())
        {
            return std::unexpected(Error::From(BoundaryFailure::Changed));
        }
        return report;
    }

private:
    const AnalysisEngine& engine_;
    InputFile input_;
    const BoundaryRequest& request_;
};
} // namespace

Result<BoundaryReport> BoundaryDetector::Run(const BoundaryRequest& request) const
{
    if (request.maxPeriod < 2 || request.maxPeriod > 65536)
    {
        return std::unexpected(Error::From(BoundaryFailure::InvalidPeriod));
    }
    Result<InputFile> input = InputFile::Open(request.input);
    if (!input)
    {
        return std::unexpected(input.error());
    }
    return BoundaryAnalysis(engine_, std::move(*input), request).Execute();
}
} // namespace protolens::analysis::message::boundary
