// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Coordinate independent discovery methods over one file snapshot.
 */
module protolens.analysis.message.boundary;

import std;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed;
import protolens.analysis.message.boundary.length.discovery;
import protolens.analysis.message.boundary.length.verification;
import protolens.analysis.message.boundary.evaluation;

namespace protolens::analysis::message::boundary
{
Result<BoundaryReport> BoundaryDetector::Run(const BoundaryRequest& request) const
{
    if (request.maxPeriod < 2 || request.maxPeriod > 65536)
    {
        return std::unexpected(Error::From(BoundaryFailure::InvalidPeriod));
    }
    const Result<InputFile> input = InputFile::Open(request.input);
    if (!input)
    {
        return std::unexpected(input.error());
    }
    BoundaryReport report{};
    report.name = request.input.filename();
    report.sizeBytes = input->Size();
    Result<FixedDiscovery> fixed = DetectFixed(engine_, *input, request.maxPeriod);
    if (!fixed)
    {
        return std::unexpected(fixed.error());
    }
    report.fixed = std::move(*fixed);
    if (report.fixed.status == BoundaryStatus::NoSignal)
    {
        report.length.status = BoundaryStatus::NoSignal;
    }
    else
    {
        const Result<std::vector<LengthCandidate>> candidates = DiscoverLengths(engine_, *input, report.length);
        if (!candidates)
        {
            return std::unexpected(candidates.error());
        }
        const Result<void> verified = VerifyLengths(engine_, *input, *candidates, report);
        if (!verified)
        {
            return std::unexpected(verified.error());
        }
    }
    RankHypotheses(report);
    if (!input->Unchanged())
    {
        return std::unexpected(Error::From(BoundaryFailure::Changed));
    }
    return report;
}
} // namespace protolens::analysis::message::boundary
