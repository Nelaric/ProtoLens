// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Resolve registered actions and typed association operands before
 * replay.
 */
module protolens.analysis.message.run;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation.report;

namespace protolens::analysis::message
{
namespace
{
using namespace relation;
bool ValidRule(const RelationRule& rule, bool typed, bool parent)
{
    const bool keyed = rule.kind == Kind::Pair || rule.kind == Kind::FieldMatch;
    if (keyed != rule.key.has_value() || (rule.secondary && !keyed) ||
        (rule.kind == Kind::Contains ? rule.window != 0 : (!rule.window || rule.window > MessageBudget::Distance)))
        return false;
    if (rule.kind == Kind::Next && rule.window != 1)
        return false;
    if (rule.kind == Kind::Repeat)
        return !typed && !rule.source && !rule.target &&
               (rule.repeat != Repeat::Structural || rule.counter.has_value());
    if (rule.kind == Kind::Contains)
        return (rule.source != 0) == parent && (rule.target != 0) == typed;
    if (parent || (!keyed && !typed) || (rule.source != 0) != typed || (rule.target != 0) != typed)
        return false;
    if (rule.kind == Kind::Sequence)
        return rule.sequence.size() >= 3 && rule.sequence.size() <= MessageBudget::Sequence &&
               rule.sequence.size() == rule.window + 1 && rule.sequence.front() == rule.source &&
               rule.sequence.back() == rule.target;
    if (!rule.sequence.empty())
        return false;
    for (const auto* term : {&rule.key, &rule.secondary})
        if (*term)
        {
            const auto& key = **term;
            if (key.delta > 4294967295ll || key.delta < -4294967295ll ||
                (key.comparison == Comparison::SequenceIncrement && key.delta != 1) ||
                (key.delta && key.comparison != Comparison::SequenceIncrement &&
                 key.comparison != Comparison::ConstantDelta))
                return false;
        }
    return true;
}

bool Confirmed(const EndpointGuard& g, const ScopeCache& cache)
{
    if (!g.period)
        return true;
    return g.phase < g.period &&
           std::ranges::any_of(
               cache.periods, [&](const auto& h)
               { return h.confirmed && h.rule.axis == periodic::Axis::RecordOrdinal && h.rule.period == g.period; });
}
} // namespace

Result<void> ResolveRelations(RunRequest& request, bool append)
{
    const auto fail = [](RunFailure f) { return std::unexpected(Error::From(f)); };
    const auto* parent = request.parent;
    auto& spec = request.links;
    const auto* findings = parent && parent->relations ? &*parent->relations : nullptr;
    if (request.selector || request.action || (!request.regions.empty()) ||
        (unsigned(spec.verify != 0) + unsigned(spec.action != 0) + unsigned(spec.selector.has_value()) > 1))
        return fail(RunFailure::Specification);
    spec.previous = spec.underlying = nullptr;
    spec.parentScope = 0;
    spec.incremental = spec.exploratory = spec.typed = false;
    spec.operation.clear();
    spec.windows = false;
    const FollowUp* action = nullptr;
    if (spec.action || spec.verify)
    {
        if (!findings)
            return fail(RunFailure::Kind);
        if (!request.verify.empty() || request.scope || !spec.parentType.empty())
            return fail(RunFailure::Specification);
        if (spec.action)
        {
            if (spec.action > findings->actions.size())
                return fail(RunFailure::Action);
            action = &findings->actions[spec.action - 1];
            spec.operation = action->kind;
            if ((action->kind == "VALIDATE_EXTERNAL") != append || (action->state != "READY" && !append))
                return fail(RunFailure::Action);
            spec.verify = action->target;
        }
        if (!spec.verify || spec.verify > findings->relationships.size())
            return fail(RunFailure::Link);
        const auto& link = findings->relationships[spec.verify - 1];
        spec.previous = &link;
        if (link.keyRelationId)
            spec.underlying = &findings->relationships.at(link.keyRelationId - 1);
        spec.selector = link.rule;
        request.scope = link.scopeId;
        if (link.typeId)
        {
            if (!link.upstreamRule)
                return fail(RunFailure::Unfrozen);
            request.verify = ObjectId('R', link.upstreamRule);
        }
        if (link.parentTypeId)
            spec.parentType = ObjectId('T', link.parentTypeId);
        if (action &&
            (action->proposal || action->kind == "COMPARE_WINDOWS" || action->kind == "ABLATE_KEY_COMPONENTS"))
        {
            if (action->proposal)
                spec.selector = action->proposal;
            spec.windows = action->kind == "COMPARE_WINDOWS";
            spec.verify = 0;
        }
        spec.incremental = append && spec.verify != 0;
    }
    if (!request.verify.empty() && !parent)
        return fail(RunFailure::Kind);
    if (parent && request.verify.empty() && !spec.selector)
        return fail(RunFailure::Unfrozen);
    const auto resolved = Resolve(request);
    if (!resolved)
        return resolved;
    if (!request.rules.empty())
    {
        // A T selects exactly the published representative. An R may
        // deliberately choose an equivalent encoding with different spans.
        request.rules.resize(1);
        const auto& audit = parent->report.audits.at(request.rules.front() - 1);
        if (!audit.hypothesis)
            return fail(RunFailure::Unfrozen);
        spec.typed = true;
        if (spec.selector)
        {
            const auto& rule = *spec.selector;
            const auto count = audit.rule.values.size();
            if ((rule.kind != Kind::Contains && rule.source > count) || rule.target > count ||
                std::ranges::any_of(rule.sequence, [&](auto id) { return !id || id > count; }) ||
                std::ranges::any_of(rule.sourceCondition.categories, [&](auto c) { return !c || c > count; }) ||
                std::ranges::any_of(rule.targetCondition.categories, [&](auto c) { return !c || c > count; }))
                return fail(RunFailure::Category);
        }
    }
    else if (parent && spec.selector)
        request.verify = "RAW";
    if (!spec.parentType.empty())
    {
        if (!parent || !spec.selector || spec.selector->kind != Kind::Contains || !request.scope)
            return fail(RunFailure::Scope);
        RunRequest outer;
        outer.parent = parent;
        outer.verify = spec.parentType;
        const auto checked = Resolve(outer);
        if (!checked)
            return checked;
        if (outer.rules.empty() || outer.scope != parent->report.scopes.at(request.scope - 1).parentId)
            return fail(RunFailure::Scope);
        const auto& rule = parent->report.audits.at(outer.rules.front() - 1);
        if (!rule.hypothesis || spec.selector->source > rule.rule.values.size())
            return fail(RunFailure::Category);
        request.rules.push_back(rule.id);
        spec.parentScope = outer.scope;
    }
    if (parent && request.scope && !parent->state.scopes.at(request.scope - 1).active)
        return fail(RunFailure::Scope);
    if (spec.selector)
    {
        if (!ValidRule(*spec.selector, spec.typed, spec.parentScope != 0))
            return fail(RunFailure::Specification);
        if (spec.selector->kind == Kind::Contains &&
            (!parent || !request.scope || !parent->report.scopes[request.scope - 1].parentId))
            return fail(RunFailure::Scope);
        for (const auto* g : {&spec.selector->sourceCondition, &spec.selector->targetCondition})
            if (g->period && (!parent || !request.scope || !Confirmed(*g, parent->state.scopes[request.scope - 1])))
                return fail(RunFailure::Specification);
        spec.exploratory = parent && !spec.verify;
    }
    if (action)
    {
        request.actionKey = spec.operation + "/" + spec.previous->key;
        if (action->kind == "VERIFY_PERIODIC_KEY" || action->kind == "VERIFY_CHECKSUM_KEY")
        {
            request.reference = action->reference;
            request.actionKind =
                action->kind == "VERIFY_PERIODIC_KEY" ? "VERIFY_PERIODIC_IDENTIFIER" : "VERIFY_CHECKSUM_REGION";
        }
    }
    return {};
}
} // namespace protolens::analysis::message
