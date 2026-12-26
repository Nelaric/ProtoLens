// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Rank full and local interpretations without variant-index ties.
 */
module protolens.analysis.message.boundary.evaluation;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message::boundary
{
namespace
{
class HypothesisRanking final
{
public:
    static bool SameConstantCuts(const FramingRegion& a, const FramingRegion& b)
    {
        return a.range.begin == b.range.begin && a.range.end == b.range.end && a.prefix.end == b.prefix.end &&
               a.suffix.begin == b.suffix.begin && a.lengths.minimum == a.lengths.maximum &&
               a.lengths.minimum == b.lengths.minimum && a.lengths.count == b.lengths.count;
    }

    static void AddFixed(BoundaryReport& report)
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
                                        {},
                                        {}};
                    const Support strength =
                        period.evidence == PeriodEvidence::Distributed ? Support::Supported : Support::Weak;
                    const RuleObservation observation{strength, FixedObservation{{size}, layout.basis}};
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

    // An explicit business priority applies only after measured evidence.
    // Do not let the order of declarations inside std::variant decide it.
    static auto RuleKey(const RuleObservation& item)
    {
        const FramingRule rule = item.Rule();
        unsigned priority = 0;
        std::uint64_t adjustment = 0;
        std::uint32_t unit = 0;
        std::uint32_t offset = 0;
        if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule))
        {
            priority = 1;
            adjustment = static_cast<std::uint64_t>(std::abs(field->formula.bias));
            unit = field->formula.unit;
            offset = field->field.offset;
        }
        else if (std::holds_alternative<VarIntRule>(rule))
        {
            priority = 2;
        }
        else if (std::holds_alternative<EscapedLengthRule>(rule))
        {
            priority = 3;
        }
        else if (const MarkerRule* marker = std::get_if<MarkerRule>(&rule))
        {
            priority = marker->Prefix() ? 4 : 6;
            adjustment = MaxPatternWidth * 2 - (marker->Prefix() ? marker->Prefix()->Size() : 0) -
                         (marker->Suffix() ? marker->Suffix()->Size() : 0);
        }
        else if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
        {
            priority = 5;
            adjustment = MaxPatternWidth - delimiter->delimiter.Size();
        }
        return std::tuple{item.support, priority, adjustment, unit, offset, rule};
    }

    static double Gain(const ValidationEvidence& e)
    {
        return e.trials && e.controlTrials
                   ? static_cast<double>(e.matches) / e.trials - static_cast<double>(e.controls) / e.controlTrials
                   : 0;
    }

    static auto RankKey(const FramingHypothesis& group, std::uint64_t size)
    {
        const RuleObservation& first = group.BestRule();
        const ValidationEvidence* evidence = first.Validation();
        const FramingRegion& region = group.region;
        const double gain = evidence ? Gain(*evidence) : 0;
        const bool shifted = evidence && evidence->trials && evidence->markerOffset.value_or(0) != 0;
        const bool independent = evidence && evidence->trials >= 4 && gain >= 0.25;
        const bool localOnly =
            region.range.begin != 0 || region.range.end != size || region.lengths.total < size - size / 2;
        const MarkerObservation* marker = std::get_if<MarkerObservation>(&first.detail);
        const bool alignedHead = marker && marker->rule.Prefix() && marker->rule.Prefix()->Size() >= 2 &&
                                 region.prefix.Size() == 0 && !marker->conflicts && region.lengths.count >= 8 &&
                                 region.lengths.count > size / 16384 && region.suffix.Size() <= region.lengths.maximum;
        const auto key = RuleKey(first);
        const std::uint64_t complexity = std::get<3>(key) + std::get<4>(key);
        return std::tuple{first.support,
                          !independent,
                          localOnly,
                          region.range.Size() != region.lengths.total && !alignedHead,
                          !alignedHead,
                          shifted,
                          -gain,
                          marker ? marker->conflicts : 0ull,
                          std::numeric_limits<std::uint64_t>::max() - region.lengths.total,
                          std::get<1>(key),
                          complexity,
                          std::get<2>(key),
                          std::numeric_limits<std::uint64_t>::max() - region.lengths.count,
                          region.prefix.end};
    }
};
} // namespace

Support HypothesisEvaluator::Assess(const FramingRegion& region, const RuleObservation& observation) const
{
    const ValidationEvidence* evidence = observation.Validation();
    if (!evidence)
    {
        return observation.support;
    }
    const ValidationEvidence& e = *evidence;
    if (region.lengths.minimum == region.lengths.maximum || !e.validationChanges || e.trials < 4 || !e.controlTrials)
    {
        return Support::Weak;
    }
    const double rate = static_cast<double>(e.matches) / e.trials;
    const double gain = HypothesisRanking::Gain(e);
    if (rate < 0.8 || gain < 0.25)
    {
        return Support::Weak;
    }
    if (const VarIntObservation* varint = std::get_if<VarIntObservation>(&observation.detail))
    {
        if (!e.wideValidation || std::ranges::count(varint->widths, 0ull) > 3)
        {
            return Support::Weak;
        }
    }
    if (const EscapedLengthObservation* escaped = std::get_if<EscapedLengthObservation>(&observation.detail))
    {
        if (!escaped->escapes.variations || !escaped->escapes.improvements ||
            escaped->escapes.corrected <= escaped->escapes.rawMatches)
        {
            return Support::Weak;
        }
    }
    if (const MarkerObservation* marker = std::get_if<MarkerObservation>(&observation.detail))
    {
        if (marker->conflicts > region.lengths.count / 8)
        {
            return Support::Weak;
        }
    }
    if (e.trials >= 12 && rate >= 0.95 && gain >= 0.5 && e.validationChanges >= 3 &&
        region.lengths.total >= region.range.Size() - region.range.Size() / 4)
    {
        return Support::Strong;
    }
    return Support::Supported;
}

void HypothesisEvaluator::Evaluate(BoundaryReport& report) const
{
    HypothesisRanking::AddFixed(report);
    for (FramingHypothesis& group : report.hypotheses)
    {
        for (RuleObservation& observation : group.rules)
        {
            observation.support =
                report.repeatedUnit && observation.Validation() ? Support::Weak : Assess(group.region, observation);
        }
        std::ranges::stable_sort(group.rules, {}, HypothesisRanking::RuleKey);
    }
    std::ranges::stable_sort(report.hypotheses, {}, [&](const FramingHypothesis& group)
                             { return HypothesisRanking::RankKey(group, report.sizeBytes); });
    if (report.fixed.status == BoundaryStatus::NoSignal || report.length.status == BoundaryStatus::NoSignal)
    {
        report.status = BoundaryStatus::NoSignal;
        return;
    }
    report.status = std::max({report.fixed.status, report.length.status, report.delimiter.status, report.marker.status,
                              report.varint.status, report.escaped.status});
}
} // namespace protolens::analysis::message::boundary
