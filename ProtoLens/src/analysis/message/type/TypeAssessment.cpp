// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Calibrate type evidence without forcing a winning interpretation.
 */
module protolens.analysis.message.type;

import std;
import protolens.analysis.message.replay;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.type.evidence;

namespace protolens::analysis::message::type
{
namespace
{
void Questions(TypeHypothesis& hypothesis, const ReplayPlan& plan)
{
    std::vector<Question>& questions = hypothesis.questions;
    const RuleEvidence& first = hypothesis.rules.front();
    std::vector<Field> fields;
    bool width = false;
    bool mask = false;
    bool encoding = false;
    bool location = false;
    for (const RuleEvidence& rule : hypothesis.rules)
    {
        if (const Field* field = std::get_if<Field>(&rule.rule))
        {
            if (!fields.empty())
            {
                const Field& base = fields.front();
                mask |= base.mask != field->mask;
                location |= base.anchor != field->anchor || base.offset != field->offset;
                encoding |= base.encoding != field->encoding;
                if (field->encoding != Encoding::Uleb128 && base.encoding != Encoding::Uleb128)
                    width |=
                        boundary::FixedIntegerField::Width(static_cast<boundary::IntegerEncoding>(field->encoding)) !=
                        boundary::FixedIntegerField::Width(static_cast<boundary::IntegerEncoding>(base.encoding));
            }
            fields.push_back(*field);
        }
    }
    hypothesis.selectorAmbiguous = location || mask || width || encoding ||
                                   std::ranges::any_of(hypothesis.rules, [&](const RuleEvidence& r)
                                                       { return r.rule.index() != first.rule.index(); });
    const bool disagreement =
        std::ranges::any_of(hypothesis.rules,
                            [&](const RuleEvidence& rule)
                            {
                                if (rule.external.size() != first.external.size())
                                    return true;
                                for (std::size_t i = 0; i < rule.external.size(); ++i)
                                {
                                    const ValidationCheck& a = rule.external[i];
                                    const ValidationCheck& b = first.external[i];
                                    if (a.status != b.status || a.records != b.records || a.classified != b.classified)
                                        return true;
                                }
                                return false;
                            });
    if (disagreement)
        questions.push_back(
            {"CROSS_FILE_DISAGREEMENT", "Compare each equivalent rule on the independent inputs.", fields});
    if (location)
        questions.push_back(
            {"EQUIVALENT_TYPE_FIELDS", "Find records where the candidate fields change independently.", fields});
    if (mask)
        questions.push_back(
            {"TYPE_MASK", "Change bits outside the proposed mask while keeping the selected bits fixed.", fields});
    if (width)
        questions.push_back({"TYPE_FIELD_WIDTH", "Find a message where the upper byte of the code changes.", fields});
    if (encoding)
        questions.push_back(
            {"TYPE_ENCODING", "Check a known code above 127 or with distinct high and low bytes.", fields});
    if (first.ruleIds.size() < plan.info.ruleIds.size())
        questions.push_back(
            {"BOUNDARY_DEPENDENT", "Distinguish the competing framing fields before using this selector.", fields});
    if (std::ranges::any_of(hypothesis.rules,
                            [](const RuleEvidence& r) { return std::holds_alternative<LengthGroup>(r.rule); }))
        questions.push_back(
            {"TYPE_OR_LENGTH", "Compare different values carried in messages of the same length.", fields});
    if (first.monotonicRate > 0.8)
        questions.push_back({"TYPE_OR_COUNTER", "Capture a longer run including a reset or counter wrap.", fields});
    if (std::holds_alternative<CompositeRule>(first.rule))
        questions.push_back({"TYPE_HIERARCHY", "Vary the minor code independently under each major code.", fields});
    if (std::ranges::any_of(hypothesis.types, [](const MessageType& t) { return t.count < 4; }))
        questions.push_back({"RARE_TYPE", "Capture more records with the rare selector value.", fields});
    if (hypothesis.assignments[std::to_underlying(Assignment::UnseenValue)])
        questions.push_back({"UNSEEN_VALUE", "Repeat the previously unseen code to test the new category.", fields});
    if (!hypothesis.validation.predictions.eligible)
        questions.push_back(
            {"NO_INDEPENDENT_VALIDATION", "Collect a longer stream with repeated codes and varying payloads.", fields});
    if (hypothesis.types.size() == 2 && !fields.empty())
        questions.push_back({"TYPE_OR_FLAG", "Change the flag while preserving the payload structure.", fields});
    if (plan.info.periodic)
        questions.push_back({"PERIODIC_SEQUENCE", "Capture records outside the repeated byte cycle.", {}});
}

void Tree(TypeHypothesis& result, const RuleEvidence& evidence, const Hierarchy& rule)
{
    std::map<std::uint32_t, std::set<std::uint32_t>> branches;
    std::set<std::uint32_t> minors;
    for (std::size_t i = 0; i < evidence.values.size(); ++i)
    {
        const std::uint64_t value = evidence.values[i];
        const std::uint32_t a = static_cast<std::uint32_t>(value >> (rule.leaf ? 48 : 32));
        const std::uint32_t b =
            rule.leaf ? static_cast<std::uint32_t>((value >> 32) & 65535) : static_cast<std::uint32_t>(value);
        const Field minor = rule.branches.contains(a) ? rule.branches.at(a) : rule.minor;
        branches[a].insert(b);
        minors.insert(b);
        std::vector<Branch>* level = &result.hierarchy;
        const auto visit = [&](Field field, std::uint32_t code) -> Branch&
        {
            const auto item = std::ranges::find(*level, code, &Branch::value);
            Branch& current = item == level->end() ? level->emplace_back() : *item;
            current.field = field;
            current.value = code;
            current.count += result.types[i].count;
            level = &current.children;
            return current;
        };
        visit(rule.major, a);
        Branch& parent = visit(minor, b);
        Branch& leaf = rule.leaf ? visit(*rule.leaf, static_cast<std::uint32_t>(value)) : parent;
        leaf.type = result.types[i].id;
    }
    result.levelAmbiguous = rule.branches.empty() &&
                            std::ranges::all_of(branches, [&](const auto& entry) { return entry.second == minors; });
    if (result.levelAmbiguous)
        result.questions.push_back(
            {"HIERARCHY_DIRECTION", "Find a major code that only admits some subtypes.", {rule.major, rule.minor}});
}

bool StableChecks(const TypeValidation& validation)
{
    bool blocked = false;
    for (const ValidationCheck& check : validation.checks)
    {
        if (check.kind == "BLOCKED")
            blocked = check.status == "PASSED";
        if (check.kind == "CROSS_SESSION" || check.kind == "CROSS_SOURCE" || check.kind == "CROSS_FILE")
            if (check.status != "UNAVAILABLE" && check.status != "PASSED")
                return false;
    }
    return blocked;
}

bool Redundant(RuleEvidence& rule, const TypeValidation& validation)
{
    if (!rule.ablation)
        return false;
    Ablation& result = *rule.ablation;
    result.eligible = validation.independentRows;
    result.fullGain = validation.independentGain;
    result.incrementalGain = std::numeric_limits<double>::max();
    result.conclusive = result.eligible >= 16 && validation.aggregate.controls && validation.independentTargets;
    for (std::size_t i = 0; i < result.components.size(); ++i)
    {
        const Prediction& counts = validation.aggregate;
        result.reducedGain[i] =
            counts.eligible ? result.reducedGain[i] / counts.eligible - Rate(counts.background, counts.controls) : 0;
        result.contribution[i] = result.fullGain - result.reducedGain[i];
        result.incrementalGain = std::min(result.incrementalGain, result.contribution[i]);
    }
    if (!result.conclusive)
    {
        rule.reasons.push_back("ABLATION_INCONCLUSIVE");
        return false;
    }
    if (result.incrementalGain > 0.02)
        return false;
    rule.reasons.append_range(std::array{"REDUNDANT_COMPONENT", "NO_INCREMENTAL_GAIN", "UNNECESSARY_COMPOSITE"});
    return true;
}
} // namespace

void Assess(TypeHypothesis& h, const ReplayPlan& plan, std::uint64_t rules)
{
    RuleEvidence& e = h.rules.front();
    TypeValidation& validation = h.validation;
    const Prediction& p = validation.aggregate;
    const PermutationTest& test = validation.permutation;
    const Recurrence& order = h.order;
    const bool ordered =
        h.assignments[0] >= 12 && order.positionCorrelation.value_or(0) >= 0.75 && order.recurrence.value_or(0) < 0.35;
    if (ordered)
    {
        e.roles.push_back(Role::OrderCorrelated);
        e.penalty += 8;
        e.reasons.push_back("ORDER_CORRELATED");
    }
    if (Redundant(e, validation))
        return;
    const double coverage = Rate(validation.classified, validation.applicable);
    std::uint32_t repeated = 0;
    std::uint32_t abundant = 0;
    std::uint64_t repeatedRows = 0;
    for (const MessageType& type : h.types)
    {
        repeated += type.validation >= 4;
        abundant += type.validation >= 12;
        if (type.validation >= 4)
            repeatedRows += type.validation;
    }
    if (!validation.independentTargets)
        e.reasons.push_back("NO_INDEPENDENT_EVIDENCE");
    if (validation.independentRows < 16 || p.controls < 16)
        e.reasons.push_back("INSUFFICIENT_VALIDATION");
    if (repeated < 2 || repeated * 2 < h.types.size() || Rate(repeatedRows, validation.classified) < 0.8)
        e.reasons.push_back("LOW_TYPE_SUPPORT");
    if (coverage < 0.8 || Rate(validation.independentRows, validation.applicable) < 0.6)
        e.reasons.push_back("LOW_COVERAGE");
    if ((p.eligible && p.background == p.controls) ||
        (validation.predictions.eligible && validation.permutationRate >= 1 - 1e-12))
        e.reasons.push_back("DEGENERATE_BASELINE");
    if (!test.adjustedP || *test.adjustedP > 0.05)
        e.reasons.push_back(test.adjustedP ? "NOT_SIGNIFICANT" : "SIGNIFICANCE_NOT_ESTABLISHED");
    if (p.Gain() < 0.2 || test.adjustedGain.value_or(0) < 0.15)
        e.reasons.push_back("LOW_INDEPENDENT_GAIN");
    if (plan.info.periodic)
        e.reasons.push_back("PERIODIC_INPUT");
    if (std::ranges::any_of(e.reasons, [](const std::string& reason) { return reason != "ORDER_CORRELATED"; }))
        return;
    h.partitionSupport = Support::Supported;
    if (abundant >= 2 && validation.independentRows >= 64 && p.controls >= 64 && coverage >= 0.95 &&
        validation.independentTargets >= 2 && p.Gain() >= 0.35 && validation.stableRegions >= 2 &&
        test.adjustedP.value_or(1) <= 0.01 && StableChecks(validation))
        h.partitionSupport = Support::Strong;
    e.support = std::max(h.partitionSupport, plan.Strength(rules));
    if (const Field* field = std::get_if<Field>(&e.rule);
        field && field->encoding == Encoding::Uleb128 && !e.wideValidation)
    {
        e.support = Support::Weak;
        e.reasons.push_back("NO_WIDE_VALIDATION");
    }
    if (e.support > h.partitionSupport)
        e.reasons.push_back("UPSTREAM_LIMIT");
    for (const ValidationCheck& check : validation.checks)
    {
        if (check.status != "UNSTABLE" || check.records < 16 ||
            (check.kind != "CROSS_FILE" && check.kind != "CROSS_SESSION" && check.kind != "CROSS_SOURCE"))
            continue;
        const std::string explanation = check.kind + "_UNSTABLE";
        if (!std::ranges::contains(e.reasons, explanation))
            e.reasons.push_back(explanation);
    }
    h.support = e.support;
}

void Explain(TypeHypothesis& hypothesis, const ReplayPlan& plan)
{
    Questions(hypothesis, plan);
    hypothesis.implicit = true;
    for (const RuleEvidence& rule : hypothesis.rules)
    {
        if (!std::holds_alternative<StructuralRule>(rule.rule) && !std::holds_alternative<LengthGroup>(rule.rule) &&
            !std::holds_alternative<Clusters>(rule.rule))
            hypothesis.implicit = false;
        if (const Hierarchy* hierarchy = std::get_if<Hierarchy>(&rule.rule); hierarchy && hypothesis.hierarchy.empty())
            Tree(hypothesis, rule, *hierarchy);
    }
    for (MessageType& category : hypothesis.types)
        category.support = std::max(category.support, hypothesis.support);
}

Conclusion Conclude(std::span<const TypeHypothesis> hypotheses, const ScopeInfo& info)
{
    if (info.records < 16 || info.validation < 16)
        return Conclusion::InsufficientData;
    if (hypotheses.empty())
        return Conclusion::NoTypeEvidence;
    const TypeHypothesis& first = hypotheses.front();
    if (first.support != Support::Weak)
    {
        if (std::ranges::any_of(first.rules.front().reasons,
                                [](const std::string& reason) { return reason.ends_with("_UNSTABLE"); }))
            return Conclusion::Candidates;
        for (const TypeHypothesis& other : hypotheses.subspan(1))
        {
            if (other.support == first.support &&
                std::abs(first.validation.independentGain - other.validation.independentGain) <= 0.05)
                return Conclusion::Ambiguous;
        }
        return Conclusion::Identified;
    }
    for (const TypeHypothesis& candidate : hypotheses)
    {
        const TypeValidation& v = candidate.validation;
        if (v.independentTargets && v.independentGain >= 0.1 && v.permutation.adjustedGain.value_or(0) > 0.05 &&
            (v.permutation.adjustedP.value_or(1) <= 0.2 || StableChecks(v)))
            return Conclusion::Candidates;
        for (const RuleEvidence& e : candidate.rules)
        {
            const Clusters* grouping = std::get_if<Clusters>(&e.rule);
            if (!info.phasePeriod && !info.parentId && grouping && grouping->features.size() >= 2 &&
                grouping->stability >= 0.9 && grouping->separation >= 0.75 && grouping->coherence >= 0.5 &&
                Rate(v.classified, v.records) >= 0.9)
                return Conclusion::Candidates;
        }
    }
    return Conclusion::NoTypeEvidence;
}
} // namespace protolens::analysis::message::type
