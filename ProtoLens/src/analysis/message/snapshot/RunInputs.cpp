// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind a parent run to caller-supplied files and preserve original
 * record labels.
 */
module protolens.analysis.message.run;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.capture;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message
{
namespace
{
// Numeric label IDs depend on encounter order in JSON Lines. Reuse the
// parent's dictionary so adding a sidecar entry cannot silently move a lane.
bool SameContext(const RunState& prior, CaptureContext& capture, bool supplied)
{
    if (!supplied)
    {
        capture.labels = prior.labels;
        capture.intervals.front() = prior.intervals.front();
        return true;
    }
    auto labels = prior.labels;
    if (labels.empty())
        labels.emplace_back();
    std::map<std::string, std::uint32_t> dictionary;
    for (std::size_t i = 1; i < labels.size(); ++i)
        dictionary.emplace(labels[i], static_cast<std::uint32_t>(i));
    std::vector<std::uint32_t> indexes{0};
    for (std::size_t i = 1; i < capture.labels.size(); ++i)
    {
        const auto [entry, inserted] =
            dictionary.try_emplace(capture.labels[i], static_cast<std::uint32_t>(labels.size()));
        if (inserted)
            labels.push_back(capture.labels[i]);
        indexes.push_back(entry->second);
    }
    for (auto& intervals : capture.intervals)
        for (auto& interval : intervals)
        {
            auto& c = interval.labels;
            for (std::uint32_t* key : {&c.session, &c.source, &c.protocol, &c.direction, &c.region})
                *key = indexes.at(*key);
        }
    capture.labels = std::move(labels);
    if (capture.intervals.front().empty())
        capture.intervals.front() = prior.intervals.front();
    return std::ranges::equal(capture.intervals.front(), prior.intervals.front(),
                              [](const CaptureInterval& a, const CaptureInterval& b)
                              {
                                  const auto& x = a.labels;
                                  const auto& y = b.labels;
                                  return a.range.begin == b.range.begin && a.range.end == b.range.end &&
                                         x.timestamp == y.timestamp && x.session == y.session &&
                                         x.direction == y.direction && x.source == y.source && x.region == y.region &&
                                         x.protocol == y.protocol;
                              });
}
} // namespace

Result<void> PrepareRun(const RunRequest& request, const boundary::InputFile& primary, bool contextSupplied,
                        CaptureContext& capture, type::TypeReport& report, RunState& state)
{
    const auto digest = Fingerprint(primary);
    if (!digest)
        return std::unexpected(digest.error());
    const AnalysisRun* parent = request.parent;
    const bool conditional = request.actionKind == "CONDITIONAL_TYPE_ANALYSIS";
    const bool frozen = !request.verify.empty() && !conditional;
    if (parent)
    {
        const auto& prior = parent->state;
        if (prior.fingerprints.empty() || prior.fingerprints.front() != *digest)
            return std::unexpected(Error::From(RunFailure::Input));
        state.boundaryReused = SameContext(prior, capture, contextSupplied);
        if (!state.boundaryReused && (frozen || request.action || request.scope))
            return std::unexpected(Error::From(RunFailure::Context));
        if (request.overridePeriod && state.maxPeriod != prior.maxPeriod)
        {
            if (frozen || request.action || request.scope)
                return std::unexpected(Error::From(RunFailure::Period));
            state.boundaryReused = false;
        }
        if (!request.overridePeriod)
            state.maxPeriod = prior.maxPeriod;
        state.parent = prior.id;
        state.history = prior.history;
        state.adaptive = prior.adaptive || !frozen;
        if (!request.actionKey.empty())
            state.history.push_back(request.actionKey);
    }
    state.scope = request.scope;
    state.phase = request.phase;
    state.action = request.actionKind;
    state.operation = request.action     ? "APPLY_ACTION"
                      : frozen           ? (capture.validation.empty() ? "REPRODUCE" : "EXTERNAL_VALIDATE")
                      : request.selector ? "VERIFY_SELECTOR"
                      : parent           ? "REFINE"
                                         : "DISCOVER";
    state.source = request.verify;
    if (request.selector)
    {
        for (const auto& operand : type::Operands(*request.selector))
        {
            if (!state.source.empty())
                state.source += ",";
            state.source += type::Expression(operand);
        }
    }
    if (frozen)
    {
        state.fingerprints = parent->state.fingerprints;
        state.intervals = parent->state.intervals;
        report.files = parent->report.files;
        report.files.front() = capture.names.front();
        state.window = parent->state.window;
    }
    else
    {
        report.files = {capture.names.front()};
        state.fingerprints = {*digest};
        state.intervals = {capture.intervals.front()};
        auto window = type::ProjectFields(request.regions, request.selector ? &*request.selector : nullptr);
        if (!window)
            return std::unexpected(Error::From(RunFailure::Region));
        state.window = conditional ? parent->state.window : std::move(*window);
    }
    state.labels = capture.labels;
    state.seenInputs = parent ? parent->state.seenInputs : state.fingerprints;
    state.appended = capture.validation.size();
    for (std::size_t i = 0; i < capture.validation.size(); ++i)
    {
        const auto fingerprint = Fingerprint(capture.validation[i]);
        if (!fingerprint)
            return std::unexpected(fingerprint.error());
        if (std::ranges::contains(state.seenInputs, *fingerprint))
            return std::unexpected(Error::From(RunFailure::Duplicate));
        state.fingerprints.push_back(*fingerprint);
        state.seenInputs.push_back(*fingerprint);
        state.intervals.push_back(capture.intervals[i + 1]);
        for (auto& entry : state.intervals.back())
            entry.labels.file = static_cast<std::uint32_t>(state.intervals.size() - 1);
        report.files.push_back(capture.names[i + 1]);
    }
    for (const auto& entries : state.intervals)
        report.contextRanges.push_back(entries.size());
    return {};
}
} // namespace protolens::analysis::message
