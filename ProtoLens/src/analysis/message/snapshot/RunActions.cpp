// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Plan discriminating checks without executing suggestions or
 * interpreting shell input.
 */
module protolens.analysis.message.run;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message
{
std::string ActionKey(const AnalysisRun& run, const NextAction& action)
{
    std::string key = std::format("{}:S{}:{}", action.kind, action.scope, action.period);
    if (action.kind == "COLLECT_MORE_SAMPLES")
        return key + action.reason;
    if (action.kind == "DISAMBIGUATE_RULES" && action.target)
    {
        const auto& audit = run.report.audits.at(action.target - 1);
        const auto& group = run.report.hypotheses.at(audit.hypothesis - 1);
        const auto representative = std::ranges::find_if(
            run.report.audits, [&](const type::RuleAudit& rule)
            { return rule.hypothesis == audit.hypothesis && rule.rule.trial == group.rules.front().trial; });
        return key + run.explanations.at(representative->id - 1).key;
    }
    if (action.region)
        key += std::format(":{}-{}", action.region->begin, action.region->end);
    else if (action.selector)
    {
        const auto& scope = run.report.scopes.at(action.scope - 1);
        key += RuleIdentity(*action.selector, scope, run.report.boundary.hypotheses.at(scope.boundaryId - 1));
    }
    else if (action.target && action.kind != "VERIFY_PERIODIC_IDENTIFIER" && action.kind != "VERIFY_CHECKSUM_REGION")
        key += run.explanations.at(action.target - 1).key;
    if (action.kind == "VERIFY_PERIODIC_IDENTIFIER" || action.kind == "VERIFY_CHECKSUM_REGION")
    {
        const auto& scope = run.state.scopes.at(action.scope - 1);
        for (const auto& h : scope.checksums)
            if (ObjectId('K', h.id) == action.reference)
                key += ObjectId('K', h.scopeTrial);
        for (const auto& h : scope.periods)
            if (ObjectId('P', h.id) == action.reference)
                key += ObjectId('P', h.scopeTrial);
    }
    return key;
}

void PlanActions(AnalysisRun& run)
{
    using namespace type;
    run.actions.clear();
    std::set<std::string> seen(run.state.history.begin(), run.state.history.end());
    const auto offer = [&](NextAction action)
    {
        if (!seen.insert(ActionKey(run, action)).second)
            return;
        action.id = run.actions.size() + 1;
        run.actions.push_back(std::move(action));
    };
    std::vector<const RuleAudit*> order;
    for (const auto& rule : run.report.audits)
        order.push_back(&rule);
    std::ranges::stable_sort(
        order, {}, [](const RuleAudit* audit)
        { return std::tuple{audit->purpose != "REQUESTED", !audit->hypothesis, audit->hypothesis}; });
    for (const RuleAudit* current : order)
    {
        const RuleAudit& audit = *current;
        const auto& evidence = run.explanations[audit.id - 1];
        const auto& saved = run.state.scopes.at(audit.scopeId - 1);
        const auto& expression = audit.rule.rule;
        const auto has = [&](std::string_view code)
        { return std::ranges::find(evidence.facts, code, &Fact::code) != evidence.facts.end(); };
        const auto suggest = [&](std::string_view kind, std::string_view reason)
        {
            NextAction action;
            action.kind = kind;
            action.reason = reason;
            action.scope = audit.scopeId;
            action.target = audit.id;
            action.state = "READY";
            action.priority = "HIGH";
            action.cost = "LOW";
            const auto fact = std::ranges::find(evidence.facts, reason, &Fact::code);
            if (fact != evidence.facts.end())
                action.reference = ObjectId('E', fact->id);
            return action;
        };
        if (!audit.failures.examples.empty())
            offer(suggest("INSPECT_COUNTEREXAMPLES", audit.failures.examples.front().reason));
        if (const auto* pair = std::get_if<CompositeRule>(&expression))
        {
            if (!audit.rule.ablation || !audit.rule.ablation->conclusive)
                for (Field component : {pair->major, pair->minor})
                {
                    const bool evaluated =
                        std::ranges::any_of(run.report.audits,
                                            [&](const RuleAudit& other)
                                            {
                                                const auto* field = std::get_if<Field>(&other.rule.rule);
                                                return other.scopeId == audit.scopeId && field && *field == component;
                                            });
                    if (!evaluated)
                    {
                        auto action = suggest("VERIFY_SINGLE_COMPONENT", "ABLATION_INCONCLUSIVE");
                        action.selector = component;
                        offer(std::move(action));
                    }
                }
            if ((audit.disposition != "REJECTED" && audit.validation.independentTargets) || has("CONDITIONAL_SUBTYPE"))
            {
                auto action = suggest("VERIFY_HIERARCHY", "TYPE_HIERARCHY");
                action.selector = Hierarchy{pair->major, pair->minor};
                offer(std::move(action));
            }
        }
        if (const auto* tree = std::get_if<Hierarchy>(&expression);
            tree && !tree->leaf && tree->branches.empty() && audit.hypothesis &&
            run.report.hypotheses[audit.hypothesis - 1].levelAmbiguous)
        {
            auto action = suggest("REVERSE_HIERARCHY", "HIERARCHY_DIRECTION");
            action.selector = Hierarchy{tree->minor, tree->major};
            offer(std::move(action));
        }
        for (const auto& h : saved.checksums)
        {
            const auto ref = ObjectId('K', h.id);
            if (!std::ranges::contains(evidence.checksums, ref) || (h.confirmed && audit.disposition != "REJECTED") ||
                h.conclusion == "INCONSISTENT")
                continue;
            auto action =
                suggest("VERIFY_CHECKSUM_REGION", h.confirmed ? "CHECKSUM_CONFIRMED" : "POSSIBLE_DERIVED_SELECTOR");
            action.reference = ref;
            if (!audit.rule.trial)
                action.selector = expression;
            offer(std::move(action));
            break;
        }
        // A timed occurrence model can compete with a record-ordinal cycle.
        // Keep both questions even when the highest-ranked schedule is confirmed.
        const periodic::PeriodicHypothesis* conditional = nullptr;
        const periodic::PeriodicHypothesis* competitor = nullptr;
        for (const auto& h : saved.periods)
        {
            const auto ref = ObjectId('P', h.id);
            if (!audit.rule.trial || !std::ranges::contains(evidence.periodic, ref) || h.conclusion == "INCONSISTENT")
                continue;
            if (h.confirmed && h.rule.axis == periodic::Axis::RecordOrdinal && h.rule.period >= 2 &&
                h.rule.period <= 4096 && run.state.phase != h.rule.period && !conditional)
                conditional = &h;
            if ((!h.confirmed || h.rule.axis == periodic::Axis::Timestamp) && !competitor)
                competitor = &h;
        }
        if (conditional)
        {
            auto action = suggest("CONDITIONAL_TYPE_ANALYSIS", "PERIODIC_COMPONENT");
            action.reference = ObjectId('P', conditional->id);
            action.period = static_cast<std::uint32_t>(conditional->rule.period);
            action.cost = "MEDIUM";
            offer(std::move(action));
        }
        if (competitor && (conditional || !competitor->confirmed))
        {
            auto action = suggest("VERIFY_PERIODIC_IDENTIFIER",
                                  conditional ? "COMPETING_SCHEDULES" : "POSSIBLE_PERIODIC_COMPONENT");
            action.reference = ObjectId('P', competitor->id);
            offer(std::move(action));
        }
        if (audit.rule.trial && (has("CROSS_SESSION_UNSTABLE") || has("CROSS_SOURCE_UNSTABLE")))
            for (const auto& info : run.report.scopes)
            {
                if (info.id == audit.scopeId || info.boundaryId != run.report.scopes[audit.scopeId - 1].boundaryId)
                    continue;
                if ((info.dimension == "SESSION" && has("CROSS_SESSION_UNSTABLE")) ||
                    (info.dimension == "SOURCE" && has("CROSS_SOURCE_UNSTABLE")))
                {
                    auto action = suggest("SPLIT_BY_" + info.dimension, "CROSS_" + info.dimension + "_UNSTABLE");
                    action.scope = info.id;
                    action.selector = expression;
                    offer(std::move(action));
                }
            }
        if (audit.hypothesis && run.state.window.ranges.empty())
        {
            for (const auto& test : audit.validation.structural)
            {
                if (!test.informative || test.target.field.anchor != Anchor::RecordStart ||
                    test.target.field.offset < 8 || test.counts.Gain() <= 0)
                    continue;
                auto action = suggest("ANALYZE_SUBREGION", "POSSIBLE_INNER_MESSAGE");
                action.region = ByteRange{static_cast<std::uint64_t>(test.target.field.offset),
                                          std::numeric_limits<std::uint64_t>::max()};
                action.cost = "HIGH";
                action.priority = "MEDIUM";
                offer(std::move(action));
                break;
            }
        }
        if (audit.hypothesis && has("NO_EXTERNAL_VALIDATION") && audit.validation.independentTargets)
        {
            const bool equivalent = run.report.hypotheses[audit.hypothesis - 1].rules.size() > 1;
            auto action = suggest(equivalent ? "DISAMBIGUATE_RULES" : "VALIDATE_EXTERNAL",
                                  equivalent ? "EQUIVALENT_TYPE_FIELDS" : "NO_EXTERNAL_VALIDATION");
            action.state = "NEEDS_INPUT";
            action.cost = "MEDIUM";
            offer(std::move(action));
        }
        if (has("INSUFFICIENT_VALIDATION") || has("LOW_TYPE_SUPPORT"))
        {
            auto action = suggest("COLLECT_MORE_SAMPLES",
                                  has("LOW_TYPE_SUPPORT") ? "LOW_TYPE_SUPPORT" : "INSUFFICIENT_VALIDATION");
            action.state = "NEEDS_INPUT";
            action.priority = "MEDIUM";
            offer(std::move(action));
        }
    }
    // Omitted rules have no frozen model to replay. Offer a bounded fresh
    // fit for one untested scalar and one untested pair in each scope.
    if (run.state.source.empty())
        for (const auto& scope : run.report.scopes)
        {
            if (!run.state.scopes[scope.id - 1].active || scope.validation < 16)
                continue;
            const auto& decisions = run.report.diagnostics.at(scope.id - 1).decisions;
            std::set<std::vector<Field>> examined;
            for (const auto& audit : run.report.audits)
                if (audit.scopeId == scope.id && (std::holds_alternative<Field>(audit.rule.rule) ||
                                                  std::holds_alternative<CompositeRule>(audit.rule.rule)))
                    examined.insert(Operands(audit.rule.rule));
            std::set<std::size_t> offered;
            for (const std::string_view reason :
                 {"TYPE_VERIFICATION", "TYPE_PARTITIONS", "TYPE_SHORTLIST", "EQUIVALENT_RULES"})
                for (const auto& decision : decisions)
                {
                    if (decision.disposition != "NOT_EVALUATED" || decision.reason != reason)
                        continue;
                    for (const auto& expression : decision.examples)
                    {
                        if (!std::holds_alternative<Field>(expression) &&
                            !std::holds_alternative<CompositeRule>(expression))
                            continue;
                        const auto parts = Operands(expression);
                        if (offered.contains(parts.size()) || examined.contains(parts) ||
                            !ProjectFields(run.state.window.ranges, &expression))
                            continue;
                        NextAction action{0,
                                          parts.size() == 1 ? "VERIFY_SELECTOR" : "ABLATE_COMPONENTS",
                                          0,
                                          scope.id,
                                          decision.reason,
                                          ObjectId('S', scope.id),
                                          "READY",
                                          "MEDIUM",
                                          "LOW"};
                        action.selector = expression;
                        offer(std::move(action));
                        offered.insert(parts.size());
                    }
                }
        }
    // A confirmed framing length justifies a specific prefix exclusion.
    // Never infer a hard cut from an uncertain field role.
    if (run.state.window.ranges.empty() && run.state.source.empty())
        for (const auto& scope : run.report.scopes)
        {
            if (!run.state.scopes[scope.id - 1].active || scope.records < 16)
                continue;
            const auto& report = run.report.diagnostics.at(scope.id - 1);
            for (const auto& role : report.roles)
            {
                if (!role.confirmed || role.basis != "FRAMING_LENGTH" || role.field.anchor != Anchor::RecordStart ||
                    role.field.offset < 0 || role.width < 1)
                    continue;
                const auto start = static_cast<std::uint64_t>(role.field.offset) + role.width;
                if (start >= scope.range.Size() / scope.records)
                    continue;
                NextAction action{0,     "EXCLUDE_KNOWN_REGION", 0, scope.id, "FRAMING_LENGTH", {}, "READY", "MEDIUM",
                                  "HIGH"};
                action.region = ByteRange{start, std::numeric_limits<std::uint64_t>::max()};
                offer(std::move(action));
                break;
            }
        }
    if (order.empty() && run.report.conclusion == Conclusion::InsufficientData)
        offer(
            {0, "COLLECT_MORE_SAMPLES", 0, run.state.scope, "INSUFFICIENT_DATA", {}, "NEEDS_INPUT", "HIGH", "MEDIUM"});
    std::ranges::stable_sort(run.actions, {},
                             [](const NextAction& action) {
                                 return std::tuple{action.state != "READY", action.priority != "HIGH",
                                                   action.kind == "INSPECT_COUNTEREXAMPLES"};
                             });
    for (std::size_t i = 0; i < run.actions.size(); ++i)
        run.actions[i].id = i + 1;
}
} // namespace protolens::analysis::message
