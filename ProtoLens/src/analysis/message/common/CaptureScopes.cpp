// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze local captures while retaining original wire offsets.
 */
module protolens.analysis.message.replay;

import std;
import protolens.core.result;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.capture;
import protolens.analysis.message.record;

namespace protolens::analysis::message
{
namespace
{
using namespace boundary;

void Shift(ByteRange& range, std::uint64_t base)
{
    range.begin += base;
    range.end += base;
}

void Shift(NestedStructure& structure, std::uint64_t base)
{
    for (ByteRange& failure : structure.failures)
        Shift(failure, base);
    for (NestedExample& example : structure.examples)
    {
        Shift(example.parent, base);
        Shift(example.payload, base);
        for (ByteRange& range : example.records)
            Shift(range, base);
    }
    for (NestedStructure& child : structure.children)
        Shift(child, base);
}

void Shift(FramingHypothesis& group, std::uint64_t base)
{
    Shift(group.region.range, base);
    Shift(group.region.prefix, base);
    Shift(group.region.suffix, base);
    for (ByteRange& parent : group.region.samples)
        Shift(parent, base);
    for (RecordObservation& row : group.region.records)
        Shift(row.range, base);
    for (NestedStructure& child : group.nested)
        Shift(child, base);
    for (RuleObservation& observation : group.rules)
    {
        std::visit(
            [&](auto& detail)
            {
                if constexpr (requires { detail.validation; })
                {
                    detail.validation.validationStart += base;
                    detail.validation.stopOffset += base;
                }
            },
            observation.detail);
    }
}

struct Subset
{
    std::string dimension;
    std::uint32_t id;
    std::vector<ByteRange> ranges;

    /// Locate a local hold-out by byte weight without concatenating rows.
    std::uint64_t Split() const
    {
        std::uint64_t size = 0;
        for (const ByteRange& range : ranges)
            size += range.Size();
        std::uint64_t remaining = size - size / 4;
        for (const ByteRange& range : ranges)
        {
            if (remaining < range.Size())
                return range.begin + remaining;
            remaining -= range.Size();
        }
        return ranges.back().end;
    }
};

std::vector<Subset> Subsets(std::span<const CaptureInterval> entries, std::uint64_t size)
{
    std::vector<Subset> result;
    for (const auto& [dimension, member] :
         std::array{std::pair{"REGION", &RecordContext::region}, std::pair{"PROTOCOL", &RecordContext::protocol},
                    std::pair{"DIRECTION", &RecordContext::direction}, std::pair{"SOURCE", &RecordContext::source},
                    std::pair{"SESSION", &RecordContext::session}})
    {
        std::map<std::uint32_t, std::vector<ByteRange>> groups;
        for (const CaptureInterval& entry : entries)
        {
            const std::uint32_t id = entry.labels.*member;
            if (!id)
                continue;
            std::vector<ByteRange>& ranges = groups[id];
            if (!ranges.empty() && ranges.back().end == entry.range.begin)
                ranges.back().end = entry.range.end;
            else
                ranges.push_back(entry.range);
        }
        for (auto& [id, ranges] : groups)
        {
            if (ranges.size() == 1 && ranges.front().Size() == size)
                continue;
            result.push_back({dimension, id, std::move(ranges)});
        }
    }
    return result;
}
} // namespace

Result<std::vector<ReplayPlan>> ReplayPlan::WithContext(BoundaryReport& report, SearchSummary& summary,
                                                        const CaptureContext& capture, const BoundaryDetector& detector,
                                                        const InputFile& input)
{
    // All plans borrow group addresses. Reserve before taking the first
    // such address so adding local plans cannot invalidate a parent.
    report.hypotheses.reserve(report.hypotheses.size() + MessageBudget::ContextScopes);
    std::vector<ReplayPlan> plans = Select(report, summary);
    const std::size_t initial = plans.size();
    for (ReplayPlan& plan : plans)
        plan.capture = &capture;
    for (const Subset& subset : Subsets(capture.intervals.front(), report.sizeBytes))
    {
        if (plans.size() - initial >= MessageBudget::ContextScopes)
        {
            summary.Limit("CONTEXT_SCOPES");
            break;
        }
        const ByteRange range{subset.ranges.front().begin, subset.ranges.back().end};
        const std::string& name = capture.labels.at(subset.id);
        // A separate contiguous protocol or region can use a completely
        // different framing rule. Do not concatenate disjoint intervals.
        if (subset.ranges.size() == 1 && (subset.dimension == "REGION" || subset.dimension == "PROTOCOL"))
        {
            const Result<InputFile> window = input.Window(range.begin, range.Size());
            if (!window)
                return std::unexpected(window.error());
            Result<BoundaryReport> local = detector.InspectWindow({report.name, report.fixed.maxPeriod}, *window);
            if (!local)
                return std::unexpected(local.error());
            if (!local->hypotheses.empty())
            {
                if (local->hypotheses.size() > 1)
                    summary.Limit("CONTEXT_BOUNDARIES");
                local->hypotheses.resize(1);
                std::vector<ReplayPlan> views = Select(*local, summary);
                FramingHypothesis& group = report.hypotheses.emplace_back(std::move(local->hypotheses.front()));
                Shift(group, range.begin);
                const std::size_t base = plans.size();
                for (ReplayPlan& view : views)
                {
                    if (plans.size() - initial >= MessageBudget::ContextScopes)
                    {
                        summary.Limit("CONTEXT_SCOPES");
                        break;
                    }
                    view.capture = &capture;
                    view.group = &group;
                    view.info.id += base;
                    if (view.info.parentId)
                        view.info.parentId += base;
                    view.info.boundaryId = report.hypotheses.size();
                    view.info.dimension = subset.dimension;
                    view.info.category = name;
                    view.info.local = true;
                    view.info.validationStart += range.begin;
                    Shift(view.info.range, range.begin);
                    for (ByteRange& parent : view.parents)
                        Shift(parent, range.begin);
                    plans.push_back(std::move(view));
                }
                continue;
            }
        }
        if (!initial)
            continue;
        ReplayPlan plan = plans.front();
        plan.info.id = plans.size() + 1;
        plan.info.dimension = subset.dimension;
        plan.info.category = name;
        plan.info.local = true;
        plan.info.validationStart = subset.Split();
        plan.info.range = range;
        plans.push_back(std::move(plan));
    }
    return plans;
}
} // namespace protolens::analysis::message
