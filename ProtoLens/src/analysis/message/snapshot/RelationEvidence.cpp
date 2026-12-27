// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Explain support caps, broken equivalences and new evidence.
 */
module protolens.analysis.message.run;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message
{
namespace
{
using namespace relation;

struct ExplainLink
{
    const AnalysisRun& run;
    Relationship& link;
    std::vector<EvidenceItem>& facts;

    void Add(std::string code, std::string_view direction, std::string_view source, std::string_view effect,
             std::string ref = {}, std::optional<double> observed = {}, std::optional<double> threshold = {})
    {
        facts.push_back({std::move(code), std::string(direction), std::string(source), std::string(effect),
                         std::move(ref), observed, threshold});
    }
    void Gap(std::string code, std::string_view source = "VALIDATION")
    {
        Add(std::move(code), "MISSING", source, "REQUIRE_VALIDATION");
    }
    void Adverse(std::string code, std::string_view source = "VALIDATION")
    {
        Add(std::move(code), "CONTRADICTING", source, "REQUIRE_VALIDATION");
    }
    void Yes(std::string code, std::string_view source = "VALIDATION")
    {
        Add(std::move(code), "SUPPORTING", source, "SUPPORT_RULE");
    }

    void Measure(std::string code, std::string other, double value, double limit)
    {
        const bool good = value >= limit;
        Add(good ? std::move(code) : std::move(other), good ? "SUPPORTING" : "CONTRADICTING", "VALIDATION",
            good ? "SUPPORT_RULE" : "LIMIT_EVIDENCE", "", value, limit);
    }

    void Stratify()
    {
        for (const auto& test : link.checks)
        {
            if (test.kind == "ORDERED_HOLDOUT" || test.kind == "CROSS_FILE")
                continue;
            if (test.status == "UNSTABLE")
            {
                Adverse(test.kind + "_UNSTABLE", test.basis);
                link.support = std::max(link.support, Support::Supported);
            }
            else if (test.status == "PASSED")
            {
                if (test.independent)
                    Yes(test.kind + "_STABLE", test.basis);
                else
                    Add(test.kind + "_CONSISTENT", "CONTEXT", test.basis, "NO_INDEPENDENT_VOTE");
            }
            else
            {
                Gap(test.kind + "_UNAVAILABLE", test.basis);
                if (test.kind == "CROSS_BLOCK")
                    link.support = std::max(link.support, Support::Supported);
            }
        }
    }

    void ExplainPair(const RelationEvidence& data)
    {
        const auto& p = data.prediction;
        if (data.unique)
            Measure("BIDIRECTIONAL_UNIQUENESS", "LOW_UNIQUE_RATE", Rate(data.unique, p.eligible), 0.8);
        if (!data.unique && p.eligible)
            Adverse("NO_UNIQUE_PAIR");
        if (data.ambiguous)
            Adverse("KEY_COLLISION");
        if (data.orphanTargets)
            Adverse("ORPHAN_TARGET");
        if (!data.distinctLimited && data.distinct < data.unique + data.ambiguous)
            Adverse("KEY_REUSE");
        if (data.timing.same + data.timing.opposite)
            Add("DIRECTION_OBSERVED", "CONTEXT", "CAPTURE", "INFORMATION_ONLY", "",
                Rate(data.timing.opposite, data.timing.same + data.timing.opposite));
        else
            Gap("NO_DIRECTION_METADATA", "CAPTURE");
        if (data.timing.same + data.timing.opposite >= 16 && link.rule.sourceCondition.direction.empty() &&
            link.rule.targetCondition.direction.empty())
        {
            const auto& ref = link.discovery.timing;
            const auto n = ref.same + ref.opposite;
            const auto m = data.timing.same + data.timing.opposite;
            if (n >= 16 && Rate(std::max(ref.same, ref.opposite), n) >= 0.95)
            {
                const auto observed = Rate(ref.same > ref.opposite ? data.timing.same : data.timing.opposite, m);
                if (observed >= 0.95)
                    Yes("DIRECTION_CONSISTENT", "CAPTURE");
                else if (observed < 0.8)
                    Adverse("DIRECTION_CONFLICT", "CAPTURE");
            }
        }
        if (data.timing.sample.size() >= 16 && link.discovery.timing.sample.size() >= 16)
        {
            const auto median = [](std::vector<std::uint64_t> values)
            {
                std::ranges::sort(values);
                return static_cast<double>(values[(values.size() - 1) / 2]);
            };
            const auto initial = median(link.discovery.timing.sample);
            const auto heldout = median(data.timing.sample);
            if (initial > 0 && !data.timing.negative)
                Add(std::abs(heldout - initial) <= initial * 0.25 ? "TEMPORAL_CONSISTENCY" : "TIMING_SHIFT", "CONTEXT",
                    "CAPTURE", "INFORMATION_ONLY", "", heldout, initial);
        }
        if (!data.timing.comparable)
            Gap("NO_TIMESTAMP_METADATA", "CAPTURE");
        if (data.timing.negative)
            Adverse("CLOCK_REVERSAL", "CAPTURE");
        bool orderEquivalent = false, distinguishable = false;
        for (const auto& c : link.contrasts)
        {
            const bool order =
                c.kind == "FIFO" || c.kind == "LIFO" || c.kind == "NEXT_AVAILABLE" || c.kind == "FIXED_DISTANCE";
            if (order && c.common && c.same && c.same == data.unique && !c.left && !c.right && !c.different)
                orderEquivalent = true;
            if (order && c.different)
                distinguishable = true;
            if (c.kind == "COUNTER_ONLY" && c.same && c.same == data.unique && !c.left && !c.right && !c.different)
                Adverse("COUNTER_SYNCHRONIZATION", "ORDER_CONTROL");
        }
        if (orderEquivalent)
            Adverse("ORDER_ONLY_EXPLANATION", "ORDER_CONTROL");
        if (!distinguishable || orderEquivalent)
            Gap("NO_ORDER_CONTRAST", "ORDER_CONTROL");
        if (distinguishable)
            Add("INTERLEAVED_MATCHING", "CONTEXT", "ORDER_CONTROL", "INFORMATION_ONLY");
        if (link.rule.kind == Kind::Pair)
            Add("SHARED_OBSERVATIONS", "CONTEXT", "FIELD_MATCH", "NO_INDEPENDENT_VOTE",
                ObjectId('L', link.keyRelationId));
    }

    void Ablation()
    {
        if (!link.rule.secondary)
            return;
        std::size_t valid = 0;
        double gain = 1;
        bool regression = false;
        for (const auto& c : link.contrasts)
        {
            if (c.kind != "CONTROL_A" && c.kind != "CONTROL_B")
                continue;
            if (c.common < 16 || c.limited)
                continue;
            ++valid;
            const auto delta = link.rule.kind == Kind::Pair ? static_cast<double>(c.left) - static_cast<double>(c.right)
                                                            : static_cast<double>(c.hitChange);
            gain = std::min(gain, delta / static_cast<double>(c.common));
            regression |= c.hitChange < 0 || c.newlyOrphaned;
        }
        if (valid < 2)
            Gap("ABLATION_INCONCLUSIVE", "ABLATION");
        else if (gain <= 0.02)
        {
            Adverse("REDUNDANT_KEY_COMPONENT", "ABLATION");
            Adverse("NO_INCREMENTAL_PAIR_GAIN", "ABLATION");
            Adverse("UNNECESSARY_COMPOSITE_KEY", "ABLATION");
            link.support = Support::Weak;
        }
        else
            Measure("COMPOSITE_KEY_GAIN", "NO_INCREMENTAL_PAIR_GAIN", gain, 0.02);
        if (regression)
            Adverse("COVERAGE_REGRESSION", "ABLATION");
    }

    void Collect()
    {
        const auto& v = link.validation;
        const auto& p = v.prediction;
        if (!link.rejection.empty())
            Add(link.rejection, "CONTRADICTING", "SELECTOR", "REJECT_RULE");
        if (link.typeId)
        {
            Add("TYPE_CONDITION", "CONTEXT", "TYPE_ANALYSIS", "LIMIT_EVIDENCE", ObjectId('T', link.typeId));
            const auto& type = run.report.hypotheses.at(link.typeId - 1);
            if (type.support == Support::Weak)
                Gap("UPSTREAM_TYPE_UNCERTAIN", "TYPE_ANALYSIS");
            if (link.rule.kind != Kind::Contains && link.rule.source &&
                type.types[link.rule.source - 1].support == Support::Weak)
                Gap("SOURCE_TYPE_UNCERTAIN", "TYPE_ANALYSIS");
            if (link.rule.target && type.types[link.rule.target - 1].support == Support::Weak)
                Gap("TARGET_TYPE_UNCERTAIN", "TYPE_ANALYSIS");
        }
        else if (link.rule.key)
            Add("UNTYPED", "CONTEXT", "TYPE_ANALYSIS", "INFORMATION_ONLY");
        if (link.parentTypeId)
            Add("PARENT_TYPE", "CONTEXT", "TYPE_ANALYSIS", "LIMIT_EVIDENCE", ObjectId('T', link.parentTypeId));
        if (p.eligible < 16)
            Gap("INSUFFICIENT_VALIDATION");
        if (p.eligible)
            Measure("HIGH_MATCH_RATE", "LOW_MATCH_RATE", Rate(p.matched, p.eligible), 0.8);
        if (p.controls && p.eligible)
        {
            Measure(link.rule.key ? "INDEPENDENT_KEY_GAIN" : "INDEPENDENT_GAIN", "LOW_INDEPENDENT_GAIN",
                    v.IndependentGain(), 0.2);
            if (Rate(p.background, p.controls) >= 0.8)
                Adverse("COMMON_TARGET");
            if (Rate(p.background, p.controls) < 0.2)
                Yes("LOW_BACKGROUND_RATE");
        }
        else
            Gap("NO_INDEPENDENT_CONTROL");
        if (v.incomplete)
            Gap("INCOMPLETE_WINDOW");
        if (v.unknown || v.reasons.contains("UNKNOWN_COMPETITOR"))
            Gap("UNKNOWN_COMPETITOR");
        if (v.notApplicable)
            Add("CONDITIONAL_SAMPLE", "CONTEXT", "ENDPOINT_GUARD", "INFORMATION_ONLY", "",
                Rate(v.conditionHits, v.notApplicable));
        if (v.counter.eligible >= 8)
        {
            if (v.counter.Gain() < 0.2)
                Add("COUNTER_SYNCHRONIZATION", "CONTRADICTING", "ORDINAL_CONTROL", "LIMIT_EVIDENCE", "",
                    v.counter.Gain(), 0.2);
            else
                Yes("COUNTER_INDEPENDENT", "ORDINAL_CONTROL");
        }
        if (v.scheduled.eligible >= 8)
        {
            if (v.IndependentGain() < 0.2)
                Adverse("SCHEDULE_EQUIVALENT", "PERIODIC_CONTROL");
            else
                Yes("PERIOD_INDEPENDENT", "PERIODIC_CONTROL");
        }
        if (link.rule.key)
        {
            Measure("KEY_DIVERSITY", "INSUFFICIENT_KEY_DIVERSITY", static_cast<double>(v.distinct), 8);
            ExplainPair(v);
            Ablation();
        }
        const auto& test = link.significance;
        if (!test.adjusted)
        {
            Gap(test.reason.empty() ? "SIGNIFICANCE_NOT_ESTABLISHED" : test.reason, "PERMUTATION");
            link.support = Support::Weak;
        }
        else
        {
            const bool passed = *test.adjusted <= 0.05 && test.gain.value_or(0) > 0;
            Add(passed ? "SIGNIFICANT_GAIN" : "RANDOM_BASELINE_COMPETITIVE", passed ? "SUPPORTING" : "CONTRADICTING",
                "PERMUTATION", passed ? "SUPPORT_RULE" : "LIMIT_EVIDENCE", "", test.adjusted, 0.05);
            if (!passed)
                link.support = Support::Weak;
            else if (*test.adjusted > 0.01)
                link.support = std::max(link.support, Support::Supported);
        }
        Stratify();
        if (link.rule.kind == Kind::Sequence && p.controls >= 16 && p.eligible >= 16 && p.Gain() <= 0.02)
        {
            Adverse("REDUNDANT_HISTORY", "SUFFIX_CONTROL");
            Adverse("NO_INCREMENTAL_SEQUENCE_GAIN", "SUFFIX_CONTROL");
        }
        bool confirmed = false, unstable = false;
        for (const auto& x : link.external)
        {
            const bool bad = x.status == "UNSTABLE" || x.types == "UNSTABLE";
            const bool good = x.status == "PASSED" && (!link.typeId || x.types == "PASSED");
            Add(bad                    ? "EXTERNAL_VALIDATION_FAILED"
                : good                 ? "CROSS_FILE_STABLE"
                : x.status == "PASSED" ? "EXTERNAL_TYPE_UNCONFIRMED"
                                       : x.status,
                bad    ? "CONTRADICTING"
                : good ? "SUPPORTING"
                       : "MISSING",
                "CROSS_FILE",
                bad    ? "LIMIT_EVIDENCE"
                : good ? "SUPPORT_RULE"
                       : "REQUIRE_VALIDATION",
                ObjectId('F', x.file));
            confirmed |= good;
            unstable |= bad;
        }
        if (!confirmed)
            Gap("NO_EXTERNAL_VALIDATION", "CROSS_FILE");
        if (run.state.adaptive && !confirmed)
            Gap("POST_SELECTION_REQUIRES_CONFIRMATION");
        if (unstable || (run.state.adaptive && !confirmed) || !link.rejection.empty())
            link.support = Support::Weak;
        if (!confirmed || Rate(p.eligible, p.eligible + v.unknown) < 0.95)
            link.support = std::max(link.support, Support::Supported);
        if (link.limited)
            Gap("TRACE_SAMPLE_BUDGET", "MATCH_INDEX");
        LinkSignals(run, link, facts);
        if (link.rejection.empty() && link.significance.adjusted && link.support != Support::Weak)
            link.disposition = "ACCEPTED";
        else if (!link.rejection.empty() || (p.eligible >= 16 && !p.matched))
            link.disposition = "REJECTED";
        else if (unstable || (p.eligible >= 16 && p.controls >= 16 && v.IndependentGain() < 0.2))
            link.disposition = "DEPRIORITIZED";
        else
            link.disposition = "INCONCLUSIVE";
    }
};

void Controls(Findings& f, Relationship& link)
{
    if (link.purpose != "REQUESTED" && link.purpose != "UNDERLYING_FIELD_MATCH" && !link.rule.secondary)
        return;
    auto& comparisons = link.contrasts;
    const auto& r = link.rule;
    for (const auto& candidate : f.relationships)
    {
        const bool zeroPair = r.kind == Kind::Pair && candidate.rule.kind == Kind::FieldMatch &&
                              !candidate.validation.unique && !candidate.discovery.unique &&
                              candidate.purpose == "DISCOVERED";
        if (link.id == candidate.id || link.scopeId != candidate.scopeId || link.typeId != candidate.typeId ||
            (r.kind != candidate.rule.kind && !zeroPair) || r.source != candidate.rule.source ||
            r.target != candidate.rule.target)
            continue;
        std::string kind = candidate.purpose;
        if (kind == "DISCOVERED" && r.secondary && !candidate.rule.secondary && candidate.rule.key &&
            r.window == candidate.rule.window)
        {
            const auto same = [&](const CorrelationKey& key)
            {
                return key.source == candidate.rule.key->source && key.target == candidate.rule.key->target &&
                       key.delta == candidate.rule.key->delta;
            };
            if (same(*r.key))
                kind = "CONTROL_A";
            else if (same(*r.secondary))
                kind = "CONTROL_B";
        }
        if (kind != "CONTROL_A" && kind != "CONTROL_B" && kind != "WINDOW")
            continue;
        if (std::ranges::any_of(comparisons, [&](const auto& c)
                                { return c.kind == kind && (kind != "WINDOW" || c.window == candidate.rule.window); }))
            continue;
        auto c = Compare(link, candidate, true);
        c.kind = kind;
        c.window = candidate.rule.window;
        const auto& e = candidate.validation;
        const auto& v = e.prediction;
        c.totals = {
            v.eligible,  zeroPair ? 0 : v.matched, e.unique, zeroPair ? 0 : v.controls, zeroPair ? 0 : v.background,
            v.background};
        comparisons.push_back(std::move(c));
    }
}

bool Groups(Findings& f)
{
    using Key = std::tuple<std::size_t, std::size_t, std::size_t, std::uint32_t, std::uint32_t, Kind>;
    std::map<Key, std::size_t> ids;
    for (auto& link : f.relationships)
    {
        const auto& r = link.rule;
        const auto kind = r.kind == Kind::Pair ? Kind::FieldMatch : r.kind == Kind::Next ? Kind::Follow : r.kind;
        const Key key{link.scopeId, link.typeId, link.parentTypeId, r.source, r.target, kind};
        auto [where, inserted] = ids.emplace(key, f.groups.size() + 1);
        if (inserted)
            f.groups.emplace_back();
        link.group = where->second;
        auto& group = f.groups[link.group - 1];
        group.members.push_back(link.id);
        const auto rank = [](const Relationship& a)
        {
            return std::tuple{a.purpose != "REQUESTED",
                              a.support,
                              a.disposition == "REJECTED",
                              a.rule.kind != Kind::Pair,
                              -a.validation.IndependentGain(),
                              a.rule.secondary.has_value(),
                              a.id};
        };
        if (!group.representative || rank(link) < rank(f.relationships[group.representative - 1]))
            group.representative = link.id;
    }
    bool ambiguous = false;
    for (auto& group : f.groups)
    {
        auto& ref = f.relationships[group.representative - 1];
        group.decision = "SINGLE_EXPLANATION";
        for (auto id : group.members)
        {
            auto& other = f.relationships[id - 1];
            if (id == ref.id || ref.rule.kind != other.rule.kind)
                continue;
            const auto c = Compare(ref, other);
            const bool conflict = c.different != 0;
            const bool same = c.kind == "EQUIVALENT_DECISIONS" || c.kind == "EQUIVALENT_PAIRS";
            if (group.decision != "CONFLICTING_PAIRS" && (group.decision == "SINGLE_EXPLANATION" || conflict || same))
                group.decision = c.kind;
            if (conflict && ref.support != Support::Weak && other.support != Support::Weak)
                ambiguous = true;
            if (c.broken)
            {
                f.facts[ref.id - 1].push_back(
                    {"EQUIVALENCE_BROKEN", "CONTRADICTING", "CROSS_FILE", "REQUIRE_VALIDATION", ObjectId('L', id)});
                f.facts[id - 1].push_back(
                    {"EQUIVALENCE_BROKEN", "CONTRADICTING", "CROSS_FILE", "REQUIRE_VALIDATION", ObjectId('L', ref.id)});
            }
            if (conflict || same)
            {
                const auto mark = [&](std::size_t index, std::size_t rival)
                {
                    f.facts[index - 1].push_back({same ? "MULTIPLE_EQUIVALENT_KEYS" : "CONFLICTING_PAIRS",
                                                  conflict ? "CONTRADICTING" : "CONTEXT", "INSTANCE_COMPARISON",
                                                  conflict ? "REQUIRE_VALIDATION" : "NO_INDEPENDENT_VOTE",
                                                  ObjectId('L', rival)});
                };
                mark(id, ref.id);
                mark(ref.id, id);
                if (c.kind == "EQUIVALENT_DECISIONS" && other.purpose == "DISCOVERED" &&
                    other.disposition != "REJECTED")
                    other.disposition = "EQUIVALENT";
            }
        }
    }
    return ambiguous;
}

void AssignIds(Relationship& link, std::size_t& positive, std::size_t& negative)
{
    for (auto& e : link.examples)
        e.id = ++positive;
    for (auto& e : link.failures)
    {
        e.id = ++negative;
        e.failure = true;
    }
    for (auto& e : link.orphans)
    {
        e.id = ++negative;
        e.failure = true;
    }
    for (auto& file : link.external)
    {
        for (auto& e : file.examples)
            e.id = ++positive;
        for (auto& e : file.orphans)
        {
            e.id = ++negative;
            e.failure = true;
        }
        for (auto& e : file.failures)
        {
            e.id = ++negative;
            e.failure = true;
        }
    }
}
} // namespace

void IndexRelations(AnalysisRun& run)
{
    auto& f = *run.relations;
    f.groups.clear();
    f.transactions.clear();
    f.actions.clear();
    f.facts.clear();
    f.transactionLimit = false;
    std::size_t positive = 0, negative = 0;
    std::size_t next = 1;
    for (const auto& audit : run.report.audits)
        negative += audit.failures.examples.size();
    for (const auto& explanation : run.explanations)
        next += explanation.facts.size();
    bool accepted = false, candidate = false;
    for (auto& link : f.relationships)
    {
        link.key = RelationIdentity(run, link);
        AssignIds(link, positive, negative);
        CheckStability(link);
        if (run.state.adaptive)
            for (auto& check : link.checks)
                if (check.kind != "CROSS_FILE")
                    check.independent = false;
        Controls(f, link);
        auto& facts = f.facts.emplace_back();
        ExplainLink assessment{run, link, facts};
        assessment.Collect();
        for (const auto& c : link.contrasts)
            if (c.kind == "WINDOW" && c.common >= 16 && !c.limited &&
                std::abs(static_cast<double>(c.left) - static_cast<double>(c.right)) / c.common >= 0.2)
            {
                assessment.Adverse("WINDOW_SENSITIVE", "WINDOW_CONTROL");
                break;
            }
        accepted |= link.disposition == "ACCEPTED";
        candidate |= link.disposition == "INCONCLUSIVE";
    }
    const bool ambiguous = Groups(f);
    // A nested sequence can be long while every individual prediction
    // has too few eligible origins. Never pool opportunities across rules.
    const bool enough = f.relationships.empty()
                            ? std::ranges::any_of(run.report.scopes, [](const auto& s) { return s.validation >= 16; })
                            : std::ranges::any_of(f.relationships,
                                                  [](const auto& l)
                                                  {
                                                      const auto& p = l.validation.prediction;
                                                      return p.eligible >= 16 && p.controls >= 16;
                                                  });
    f.conclusion = f.targeted  ? ""
                   : ambiguous ? "AMBIGUOUS"
                   : accepted  ? "IDENTIFIED"
                   : !enough   ? "INSUFFICIENT_DATA"
                   : candidate ? "CANDIDATES"
                               : "NO_RELATION_EVIDENCE";
    for (auto& link : f.relationships)
    {
        link.firstFact = next;
        next += f.facts[link.id - 1].size();
    }
    BuildTransactions(f);
    PlanRelations(run);
}
} // namespace protolens::analysis::message
