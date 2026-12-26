// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Join training dependencies before consuming their frozen results.
 */
module protolens.analysis.message.boundary.discovery;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.pattern;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.length.variable;
import protolens.analysis.message.boundary.pattern.detectors;
import protolens.analysis.message.boundary.escaped;

namespace protolens::analysis::message::boundary
{
namespace
{
using Batch = std::vector<FrozenCandidate>;
class SearchTask final : public Task
{
public:
    explicit SearchTask(std::function<Result<void>(std::stop_token)> operation) : operation_(std::move(operation))
    {
    }
    static Result<void> Collect(Result<Batch> batch, Batch& output)
    {
        if (!batch)
        {
            return std::unexpected(batch.error());
        }
        output = std::move(*batch);
        return {};
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        return operation_(stop);
    }
    std::function<Result<void>(std::stop_token)> operation_;
};

} // namespace

Result<std::vector<FrozenCandidate>> CandidateDiscovery::Discover(const AnalysisEngine& engine, const InputFile& input,
                                                                  BoundaryReport& report) const
{
    Batch output;
    if (input.Size() < 4)
    {
        return output;
    }
    report.sampleBytes = DiscoverySample::PrefixSize(input.Size());
    std::vector<std::byte> bytes(report.sampleBytes);
    const Result<void> read = input.ReadAt(0, bytes);
    if (!read)
    {
        return std::unexpected(read.error());
    }
    const DiscoverySample sample{bytes, input.Size()};
    const bool complete = input.Size() == bytes.size();
    if (complete && std::ranges::all_of(bytes, [&](std::byte b) { return b == bytes.front(); }))
    {
        for (SearchSummary* family :
             {&report.length, &report.varint, &report.delimiter, &report.marker, &report.escaped})
        {
            family->status = BoundaryStatus::NoSignal;
        }
        return output;
    }
    PatternIndex patterns;
    TaskPlan index;
    index.EmplaceTask<SearchTask>({}, [&](std::stop_token stop) { return patterns.Build(bytes, complete, stop); });
    const Result<void> built = engine.Submit(std::move(index)).Get();
    if (!built)
    {
        return std::unexpected(built.error());
    }
    patterns.Describe(report);
    const Result<std::vector<LengthCandidate>> fields =
        LengthFieldDetector{}.Discover(engine, input, sample, patterns, report.length);
    if (!fields)
    {
        return std::unexpected(fields.error());
    }
    for (const LengthCandidate& field : *fields)
    {
        output.push_back({field.start, field.rule, field.votes, field.feature, field.trainedThrough});
    }

    // Every search has one output slot. The dependent task sees all
    // slots in this order regardless of worker count or completion time.
    std::array<Batch, 3> families;
    Batch stuffed;
    TaskPlan plan;
    const TaskHandle variable = plan.EmplaceTask<SearchTask>(
        {},
        [&](std::stop_token stop)
        {
            return SearchTask::Collect(VarIntDetector{}.Discover(sample, patterns, *fields, report.varint, stop),
                                       families[0]);
        });
    const TaskHandle delimiters = plan.EmplaceTask<SearchTask>(
        {},
        [&](std::stop_token stop) {
            return SearchTask::Collect(DelimiterDetector{}.Discover(sample, patterns, report.delimiter, stop),
                                       families[1]);
        });
    const TaskHandle markers = plan.EmplaceTask<SearchTask>(
        {}, [&](std::stop_token stop)
        { return SearchTask::Collect(MarkerDetector{}.Discover(sample, patterns, report.marker, stop), families[2]); });
    plan.EmplaceTask<SearchTask>(
        std::array{variable, delimiters, markers},
        [&](std::stop_token stop)
        {
            for (Batch& batch : families)
            {
                output.insert(output.end(), std::make_move_iterator(batch.begin()),
                              std::make_move_iterator(batch.end()));
            }
            return SearchTask::Collect(EscapedLengthDetector{}.Discover(sample, patterns, output, report.escaped, stop),
                                       stuffed);
        });
    const Result<void> discovered = engine.Submit(std::move(plan)).Get();
    if (!discovered)
    {
        return std::unexpected(discovered.error());
    }
    output.insert(output.end(), std::make_move_iterator(stuffed.begin()), std::make_move_iterator(stuffed.end()));
    return output;
}
} // namespace protolens::analysis::message::boundary
