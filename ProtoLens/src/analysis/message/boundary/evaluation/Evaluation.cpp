// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep period support distinct from alignment and field evidence.
 */
module protolens.analysis.message.boundary.evaluation;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.length.decoder;

namespace protolens::analysis::message::boundary
{
namespace
{
bool SameConstantCuts(const FramingRegion& a, const FramingRegion& b)
{
    return a.range.begin == b.range.begin && a.range.end == b.range.end && a.prefix.end == b.prefix.end &&
           a.suffix.begin == b.suffix.begin && a.lengths.minimum == a.lengths.maximum &&
           a.lengths.minimum == b.lengths.minimum && a.lengths.count == b.lengths.count;
}

void AddFixed(BoundaryReport& report)
{
    for (const PeriodResult& period : report.fixed.periods)
    {
        for (const RegionLayouts& region : period.regions)
        {
            for (const RecordLayout& layout : region.layouts)
            {
                const std::uint32_t size = period.period;
                FramingRegion fixed{region.range,
                                    layout.prefix,
                                    layout.suffix,
                                    {size, size, layout.recordCount * size, layout.recordCount, 1, false},
                                    {}};
                const Support strength =
                    period.evidence == PeriodEvidence::Distributed ? Support::Supported : Support::Weak;
                const RuleObservation observation{FixedLengthRule{size}, strength, layout.basis};
                const auto found = std::ranges::find_if(report.hypotheses, [&](const FramingHypothesis& item)
                                                        { return SameConstantCuts(item.region, fixed); });
                if (found != report.hypotheses.end())
                {
                    found->rules.push_back(observation);
                    continue;
                }
                std::uint64_t position = layout.start;
                for (const std::string& preview : layout.preview)
                {
                    fixed.records.push_back({{position, position + size}, preview});
                    position += size;
                }
                report.hypotheses.push_back({std::move(fixed), {observation}, {}, {}});
            }
        }
    }
}

void FindProbe(FramingHypothesis& group)
{
    for (const RuleObservation& a : group.rules)
    {
        const LengthFieldRule* first = std::get_if<LengthFieldRule>(&a.rule);
        if (!first)
        {
            continue;
        }
        for (const RuleObservation& b : group.rules)
        {
            const LengthFieldRule* second = std::get_if<LengthFieldRule>(&b.rule);
            if (second && first->offset == second->offset && first->unit == second->unit &&
                first->bias == second->bias && Width(first->encoding) < Width(second->encoding))
            {
                group.ambiguousOffset = first->offset;
                group.probeValue = std::uint64_t{1} << (8 * Width(first->encoding));
                return;
            }
        }
    }
}

auto RankKey(const FramingHypothesis& group, std::uint64_t size)
{
    const RuleObservation& first = group.rules.front();
    const LengthEvidence* evidence = std::get_if<LengthEvidence>(&first.detail);
    const FramingRegion& region = group.region;
    const double gain = evidence && evidence->trials && evidence->controlTrials
                            ? static_cast<double>(evidence->matches) / evidence->trials -
                                  static_cast<double>(evidence->controls) / evidence->controlTrials
                            : 0.0;
    const bool shifted = evidence && evidence->markerOffset.value_or(0) != 0;
    const bool independent = evidence && evidence->trials >= 4 && gain >= 0.25;
    const bool localOnly = region.range.begin != 0 || region.range.end != size;
    const LengthFieldRule* field = std::get_if<LengthFieldRule>(&first.rule);
    const std::uint32_t complexity = field ? field->unit + field->offset : 0;
    return std::tuple{first.support,
                      !independent,
                      localOnly,
                      region.range.Size() - region.lengths.total != 0,
                      shifted,
                      -gain,
                      std::numeric_limits<std::uint64_t>::max() - region.lengths.total,
                      first.rule.index(),
                      complexity,
                      std::numeric_limits<std::uint64_t>::max() - region.lengths.count,
                      region.prefix.end};
}
} // namespace

Support AssessLength(const FramingRegion& region, const LengthEvidence& evidence)
{
    if (region.lengths.minimum == region.lengths.maximum || evidence.validationChanges == 0 || evidence.trials < 4 ||
        !evidence.controlTrials)
    {
        return Support::Weak;
    }
    const double matches = static_cast<double>(evidence.matches) / evidence.trials;
    const double control = static_cast<double>(evidence.controls) / evidence.controlTrials;
    if (matches < 0.8 || matches - control < 0.25)
    {
        return Support::Weak;
    }
    if (evidence.trials >= 12 && matches >= 0.95 && matches - control >= 0.5 && evidence.validationChanges >= 3 &&
        region.lengths.total >= region.range.Size() - region.range.Size() / 4)
    {
        return Support::Strong;
    }
    return Support::Supported;
}

void RankHypotheses(BoundaryReport& report)
{
    AddFixed(report);
    for (FramingHypothesis& group : report.hypotheses)
    {
        std::ranges::stable_sort(group.rules,
                                 [](const RuleObservation& a, const RuleObservation& b)
                                 {
                                     if (a.support != b.support)
                                     {
                                         return a.support < b.support;
                                     }
                                     if (a.rule.index() != b.rule.index())
                                     {
                                         return a.rule.index() < b.rule.index();
                                     }
                                     const auto key = [](const LengthFieldRule& rule)
                                     { return std::tuple{std::abs(rule.bias), rule.unit, rule.offset, rule.encoding}; };
                                     const LengthFieldRule* field = std::get_if<LengthFieldRule>(&a.rule);
                                     return field && key(*field) < key(std::get<LengthFieldRule>(b.rule));
                                 });
        FindProbe(group);
    }
    std::ranges::stable_sort(report.hypotheses, {},
                             [&](const FramingHypothesis& group) { return RankKey(group, report.sizeBytes); });
    report.status = std::max(report.fixed.status, report.length.status);
    if (report.fixed.status == BoundaryStatus::NoSignal || report.length.status == BoundaryStatus::NoSignal)
    {
        report.status = BoundaryStatus::NoSignal;
    }
}
} // namespace protolens::analysis::message::boundary
