// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep conditional field layouts and select bounded parent spans.
 */
module protolens.analysis.message.replay;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.scope;
import protolens.analysis.message.boundary.candidate;

namespace protolens::analysis::message
{
using namespace boundary;

Support ReplayPlan::Strength(std::uint64_t mask) const noexcept
{
    Support result = Support::Weak;
    for (std::size_t i = 0; i < strengths.size(); ++i)
        if (mask & (1ull << i))
            result = std::min(result, strengths[i]);
    return std::max(result, info.support);
}

namespace
{
// Rules sharing physical endpoints may not agree on which bytes were
// stuffed. Share a logical view only when their symbol mappings agree.
bool SameView(const FramingRule& a, const FramingRule& b)
{
    const EscapedLengthRule* left = std::get_if<EscapedLengthRule>(&a);
    const EscapedLengthRule* right = std::get_if<EscapedLengthRule>(&b);
    if (!left || !right)
        return !left && !right;
    return *left == *right;
}

// Keep the leading interpretation. Reserve the remaining slots for
// fully aligned variable and fixed partitions when the leading cuts
// merely differ by a small shift. IDs still index the original report.
std::vector<std::size_t> SelectRoots(const BoundaryReport& report)
{
    std::vector<std::size_t> roots;
    const auto offer = [&](std::size_t index)
    {
        if (roots.size() < MessageBudget::Groups && !std::ranges::contains(roots, index))
            roots.push_back(index);
    };
    if (report.hypotheses.empty())
        return roots;
    offer(0);
    for (const bool fixed : {false, true})
    {
        std::optional<std::size_t> candidate;
        for (std::size_t i = 0; i < report.hypotheses.size(); ++i)
        {
            const FramingHypothesis& group = report.hypotheses[i];
            if (group.region.lengths.total != report.sizeBytes || group.region.lengths.count < 3)
                continue;
            const bool stride = std::ranges::any_of(group.rules, [](const RuleObservation& r)
                                                    { return std::holds_alternative<FixedObservation>(r.detail); });
            if (stride == fixed && (group.BestRule().support != Support::Weak ||
                                    report.hypotheses.front().BestRule().support == Support::Weak))
            {
                if (!candidate)
                    candidate = i;
                if (fixed)
                    break;
                // A schedule can make two or more consecutive records
                // look like a single recurring envelope. Preserve the
                // finer, equally supported full-stream interpretation.
                const FramingHypothesis& current = report.hypotheses[*candidate];
                const std::uint64_t count = current.region.lengths.count;
                if (current.BestRule().support == group.BestRule().support && group.region.lengths.count > count &&
                    group.region.lengths.count % count == 0 &&
                    group.region.lengths.count / count <= MessageBudget::Sequence)
                    candidate = i;
            }
        }
        if (candidate)
            offer(*candidate);
    }
    for (std::size_t i = 0; i < report.hypotheses.size() && roots.size() < MessageBudget::Groups; ++i)
        offer(i);
    return roots;
}

// A small fixed stride can split each real message into a repeated
// sequence of header, content and padding. Use only discovery spans
// from an independently supported coarser parser to nominate a control.
std::uint32_t PhasePeriod(const BoundaryReport& report, ReplayPlan& view)
{
    const FixedLengthRule* fixed = std::get_if<FixedLengthRule>(&view.rules.front());
    if (!fixed)
    {
        // A length parser can alternate between a long block spanning
        // many fixed messages and a short fragment of the last one.
        // Test the competing wire phase before crediting length gain.
        const LengthStatistics& sizes = view.group->region.lengths;
        for (const PeriodResult& period : report.fixed.periods)
        {
            if (period.evidence != PeriodEvidence::Distributed || period.period > 256 || period.global.gain < 0.1 ||
                sizes.minimum >= period.period || sizes.maximum < 4ull * period.period)
                continue;
            view.info.wirePhase = true;
            return period.period;
        }
        return 0;
    }
    if (!fixed->length)
        return 0;
    for (const FramingHypothesis& other : report.hypotheses)
    {
        if (&other == view.group || other.rules.empty() || other.BestRule().support == Support::Weak ||
            other.BestRule().support > view.info.support || other.Coverage(report.sizeBytes) < 0.9 ||
            std::holds_alternative<FixedObservation>(other.BestRule().detail))
            continue;
        std::map<std::uint64_t, std::size_t> lengths;
        std::size_t total = 0;
        const auto observe = [&](ByteRange range)
        {
            if (range.end <= view.info.validationStart)
            {
                ++lengths[range.Size()];
                ++total;
            }
        };
        for (ByteRange range : other.region.samples)
            observe(range);
        if (!total)
            for (const RecordObservation& sample : other.region.records)
                observe(sample.range);
        for (const auto& [length, count] : lengths)
            if (count >= 4 && count * 4 >= total * 3 && length > fixed->length && length % fixed->length == 0 &&
                length / fixed->length <= 32)
                return static_cast<std::uint32_t>(length / fixed->length);
    }
    // An independently observed distributed period can also expose an
    // aliased fixed subdivision when there is no delimiter hypothesis.
    const auto observed = std::ranges::find(report.fixed.periods, fixed->length, &PeriodResult::period);
    if (observed == report.fixed.periods.end())
        return 0;
    for (const PeriodResult& period : report.fixed.periods)
    {
        if (period.evidence != PeriodEvidence::Distributed || period.period % fixed->length ||
            period.period <= fixed->length || period.period / fixed->length > 32)
            continue;
        if (period.global.gain > observed->global.gain + 0.05)
            return period.period / fixed->length;
    }
    return 0;
}

class PlanBuilder final
{
public:
    PlanBuilder(const BoundaryReport& report, SearchSummary& summary) : report_(report), summary_(summary)
    {
    }

    std::vector<ReplayPlan> Collect()
    {
        if (report_.hypotheses.size() > MessageBudget::Groups)
            summary_.Limit("BOUNDARY_GROUPS");
        for (std::size_t index : SelectRoots(report_))
        {
            const FramingHypothesis& group = report_.hypotheses[index];
            const std::size_t id = index + 1;
            std::vector<ReplayPlan> views;
            for (std::size_t i = 0; i < group.rules.size(); ++i)
            {
                const RuleObservation& observation = group.rules[i];
                const FramingRule rule = observation.Rule();
                std::vector<ReplayPlan>::iterator view = std::ranges::find_if(
                    views, [&](const ReplayPlan& plan) { return SameView(plan.rules.front(), rule); });
                if (view == views.end())
                {
                    if (views.size() == MessageBudget::Groups)
                    {
                        summary_.Limit("LOGICAL_VIEWS");
                        continue;
                    }
                    ReplayPlan& plan = views.emplace_back();
                    plan.group = &group;
                    plan.info.boundaryId = id;
                    plan.info.range = group.region.range;
                    plan.info.support = observation.support;
                    plan.info.validationStart = report_.sampleBytes;
                    plan.info.periodic = report_.repeatedUnit.has_value();
                    plan.info.local = group.region.range.begin != 0 || group.region.range.end != report_.sizeBytes ||
                                      group.region.lengths.total < report_.sizeBytes - report_.sizeBytes / 2;
                    view = views.end() - 1;
                }
                if (view->rules.size() >= 64)
                {
                    summary_.Limit("FRAMING_RULES");
                    continue;
                }
                if (const ValidationEvidence* evidence = observation.Validation())
                    view->info.validationStart = std::max(view->info.validationStart, evidence->validationStart);
                view->info.ruleIds.push_back(i + 1);
                view->rules.push_back(rule);
                view->strengths.push_back(observation.support);
            }
            for (ReplayPlan& view : views)
            {
                view.info.id = plans_.size() + 1;
                view.info.phasePeriod = PhasePeriod(report_, view);
                plans_.push_back(view);
                Descend(view, group.nested);
            }
        }
        return std::move(plans_);
    }

private:
    void Descend(const ReplayPlan& parent, const std::vector<NestedStructure>& children)
    {
        std::size_t index = 0;
        for (const NestedStructure& child : children)
        {
            ++index;
            if (!std::ranges::contains(parent.info.ruleIds, child.parentRule))
                continue;
            if (nested_ >= 12)
            {
                summary_.Limit("NESTED_SCOPES");
                return;
            }
            ReplayPlan plan{};
            plan.group = parent.group;
            plan.path = parent.path;
            plan.path.push_back(&child);
            plan.info = parent.info;
            plan.info.phasePeriod = 0;
            plan.info.wirePhase = false;
            plan.info.id = plans_.size() + 1;
            plan.info.parentId = parent.info.id;
            plan.info.parentRule = child.parentRule;
            plan.info.path.push_back(index);
            plan.info.support = std::max(parent.info.support, child.support);
            plan.info.ruleIds = {1};
            plan.rules = {child.rule};
            plan.strengths = {plan.info.support};
            for (std::size_t i = 0; i < child.alternatives.size(); ++i)
            {
                if (!SameView(child.rule, child.alternatives[i]))
                {
                    summary_.Limit("CHILD_VIEWS");
                    continue;
                }
                plan.rules.push_back(child.alternatives[i]);
                plan.info.ruleIds.push_back(i + 2);
                plan.strengths.push_back(plan.info.support);
            }
            const FramingRegion& region = plan.group->region;
            const std::vector<ByteRange> spans =
                parent.path.empty() ? AnalysisScope::ParentSpans(region, plan.info.validationStart) : parent.parents;
            for (const ByteRange span : spans)
            {
                if (span.Size() > 1024 * 1024 || !budget_.TryConsumeNestedBytes(span.Size()))
                {
                    summary_.Limit("NESTED_BYTES");
                    plan.info.limited = true;
                    continue;
                }
                plan.parents.push_back(span);
            }
            if (plan.parents.size() < region.lengths.count)
            {
                summary_.Limit("PARENT_SAMPLE");
                plan.info.limited = true;
            }
            if (plan.parents.empty())
                continue;
            ++nested_;
            plans_.push_back(plan);
            Descend(plan, child.children);
        }
    }
    const BoundaryReport& report_;
    SearchSummary& summary_;
    std::vector<ReplayPlan> plans_;
    AnalysisBudget budget_;
    std::size_t nested_ = 0;
};
} // namespace

std::vector<ReplayPlan> ReplayPlan::Select(const BoundaryReport& report, SearchSummary& summary)
{
    return PlanBuilder(report, summary).Collect();
}
} // namespace protolens::analysis::message
