// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reconstruct only the requested edges from an explicitly supplied
 * capture.
 */
module protolens.analysis.message;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.capture;
import protolens.analysis.message.replay;
import protolens.analysis.message.type;
import protolens.analysis.message.run;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.validation;
import protolens.analysis.message.checksum;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.repeats;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message
{
Result<relation::TracePage> MessageAnalysis::TraceRelation(const std::filesystem::path& input, const AnalysisRun& run,
                                                           std::size_t id, relation::TraceRequest page) const
{
    using namespace relation;
    if (!run.relations)
        return std::unexpected(Error::From(RunFailure::Kind));
    if (!id || id > run.relations->relationships.size())
        return std::unexpected(Error::From(RunFailure::Link));
    if (!page.limit || page.limit > 4096)
        return std::unexpected(Error::From(RunFailure::Specification));
    const auto& link = run.relations->relationships[id - 1];
    if (page.file >= run.state.fingerprints.size() ||
        (page.file && !std::ranges::any_of(link.external, [&](const auto& x)
                                           { return x.file == page.file + 1 && x.framing == "PASSED"; })))
        return std::unexpected(Error::From(RunFailure::File));
    auto source = boundary::InputFile::Open(input);
    if (!source)
        return std::unexpected(source.error());
    const auto fingerprint = Fingerprint(*source);
    if (!fingerprint)
        return std::unexpected(fingerprint.error());
    if (*fingerprint != run.state.fingerprints.at(page.file))
        return std::unexpected(Error::From(RunFailure::Input));
    CaptureContext capture;
    capture.intervals = run.state.intervals;
    capture.labels = run.state.labels;
    auto plans = RestorePlans(run.state, run.report, capture);
    auto& plan = plans.at(link.scopeId - 1);
    auto& cache = run.state.scopes.at(link.scopeId - 1);
    if (!run.state.window.starts.empty() || !run.state.window.ranges.empty())
        plan.window = std::make_shared<const FieldWindow>(run.state.window);
    if (run.state.phase)
        plan.phaseControl = run.state.phase;
    auto origin = plan;
    if (page.file)
    {
        plan.file = page.file;
        plan.info.validationStart = 0;
        plan.ruleBit = link.rule.cut;
        plan.rules = {origin.rules.at(plan.ruleBit)};
        plan.info.ruleIds = {origin.info.ruleIds.at(plan.ruleBit)};
    }
    std::vector<type::TypeModel> models;
    if (link.rule.trial)
    {
        auto& model = models.emplace_back(cache.models.at(link.rule.trial - 1));
        model.fields = std::make_shared<type::FieldAnalysis>(cache.graph);
    }
    const type::TypeModel* parent = nullptr;
    if (link.parentTypeId)
    {
        const auto& outer = run.report.hypotheses.at(link.parentTypeId - 1);
        parent = &run.state.scopes.at(outer.scopeId - 1).models.at(outer.rules.front().trial - 1);
    }
    Request request;
    request.verify = id;
    request.previous = &link;
    request.selector = link.rule;
    request.typed = link.typeId != 0;
    request.trace = page;
    if (link.keyRelationId)
        request.underlying = &run.relations->relationships.at(link.keyRelationId - 1);
    boundary::SearchSummary summary;
    RelationDetector detector(plan.info, models, parent, {}, summary, {}, {}, &request, capture.labels);
    if (!plan.path.empty())
        plan.parentGap = [&](const MessageRecord& parent, std::string_view reason)
        { detector.ObserveParent(parent, reason); };
    SignalScope stats;
    checksum::ChecksumDetector checks(origin, &*source, stats, {});
    checks.Restore(cache.protection);
    RepeatIndex repeated(*source, {});
    Result<void> status;
    const auto count = RecordReplay(*source, plan)
                           .Visit(
                               [&](const MessageRecord& observed, const MessageRecord* outer)
                               {
                                   auto row = observed;
                                   status = checks.Protect(row, page.file ? &*source : nullptr);
                                   if (!status)
                                       return false;
                                   row.restricted = plan.window && !plan.window->ranges.empty();
                                   if (link.rule.kind == Kind::Repeat && row.raw.Size() > MessageBudget::RepeatBytes)
                                   {
                                       status = repeated.Identify(row);
                                       if (!status)
                                           return false;
                                   }
                                   detector.Observe(row, outer);
                                   return true;
                               },
                               {});
    if (!count)
        return std::unexpected(count.error());
    if (!status)
        return std::unexpected(status.error());
    if (!source->Unchanged())
        return std::unexpected(Error::From(RunFailure::Input));
    auto results = std::move(detector).Finish(summary);
    for (auto& result : results)
        if (result.purpose == "REQUESTED")
            return TracePage{*count, result.traceTotal, std::move(result.traces)};
    return std::unexpected(Error::From(RunFailure::Unfrozen));
}
} // namespace protolens::analysis::message
