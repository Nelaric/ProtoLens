// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Resolve typed references and rebind saved scope descriptors to a
 * live replay.
 */
module protolens.analysis.message.run;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.capture;
import protolens.analysis.message.replay;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message
{
std::string ObjectId(char kind, std::size_t number)
{
    return std::format("{}{:03}", kind, number);
}

std::size_t ObjectNumber(std::string_view text, std::string_view kinds)
{
    if (text.size() < 2 || !kinds.contains(text.front()))
        return 0;
    std::size_t index = 0;
    const auto [last, error] = std::from_chars(text.data() + 1, text.data() + text.size(), index);
    return error == std::errc{} && last == text.data() + text.size() ? index : 0;
}

std::string_view RunError(RunFailure failure) noexcept
{
    constexpr std::array names{"RUN_OPEN_FAILED",          "RUN_CORRUPTED",           "RUN_VERSION_UNSUPPORTED",
                               "RUN_INPUT_MISMATCH",       "RUN_CONTEXT_MISMATCH",    "DUPLICATE_VALIDATION_INPUT",
                               "SCOPE_NOT_FOUND",          "HYPOTHESIS_NOT_FOUND",    "RULE_NOT_FOUND",
                               "FROZEN_MODEL_UNAVAILABLE", "OBJECT_NOT_FOUND",        "ACTION_NOT_AVAILABLE",
                               "SELECTOR_OUTSIDE_REGION",  "RUN_PERIOD_MISMATCH",     "RUN_LIMIT_EXCEEDED",
                               "RUN_KIND_MISMATCH",        "RELATION_NOT_FOUND",      "CLASS_NOT_FOUND",
                               "INVALID_RELATION",         "ORIGINAL_INPUT_REQUIRED", "CAPTURE_NOT_FOUND"};
    return names[std::to_underlying(failure)];
}

Result<void> Resolve(RunRequest& request)
{
    const auto fail = [](RunFailure reason) { return std::unexpected(Error::From(reason)); };
    // Never trust derived fields supplied with a programmatic request.
    request.rules.clear();
    request.actionKind.clear();
    request.actionKey.clear();
    request.reference.clear();
    request.phase = 0;
    if ((request.selector && (!request.verify.empty() || request.action)) ||
        (request.action && (!request.verify.empty() || request.scope)) ||
        ((!request.verify.empty() || request.action) && !request.regions.empty()))
        return fail(RunFailure::Action);
    if (!request.parent)
    {
        if (!request.verify.empty() || request.action)
            return fail(RunFailure::Unfrozen);
        return {};
    }
    const AnalysisRun& parent = *request.parent;
    const auto& report = parent.report;
    if (request.action)
    {
        if (request.action > parent.actions.size())
            return fail(RunFailure::Action);
        const NextAction& action = parent.actions[request.action - 1];
        if (action.state != "READY" && !(action.state == "NEEDS_INPUT" &&
                                         (action.kind == "VALIDATE_EXTERNAL" || action.kind == "DISAMBIGUATE_RULES")))
            return fail(RunFailure::Action);
        request.scope = action.scope;
        request.actionKind = action.kind;
        request.actionKey = ActionKey(parent, action);
        request.reference = action.reference;
        request.phase = action.period;
        request.selector = action.selector;
        if (action.region)
            request.regions = {*action.region};
        if (!request.selector && !action.region && action.target)
            request.verify = action.kind == "DISAMBIGUATE_RULES"
                                 ? ObjectId('T', report.audits.at(action.target - 1).hypothesis)
                                 : ObjectId('R', action.target);
    }
    if (request.regions.empty())
        request.regions = parent.state.window.ranges;
    if (!request.verify.empty())
    {
        const auto id = ObjectNumber(request.verify, "TR");
        const bool rule = request.verify.front() == 'R';
        if (!id || id > (rule ? report.audits.size() : report.hypotheses.size()))
            return fail(rule ? RunFailure::Rule : RunFailure::Hypothesis);
        for (const auto& audit : report.audits)
        {
            if ((rule ? audit.id : audit.hypothesis) != id)
                continue;
            if (!audit.rule.trial)
                return fail(RunFailure::Unfrozen);
            if (request.scope && request.scope != audit.scopeId)
                return fail(RunFailure::Scope);
            request.scope = audit.scopeId;
            request.rules.push_back(audit.id);
        }
        if (request.rules.empty())
            return fail(RunFailure::Unfrozen);
        if (!rule)
        {
            const auto primary = report.hypotheses.at(id - 1).rules.front().trial;
            const auto selected = std::ranges::find_if(request.rules, [&](std::size_t index)
                                                       { return report.audits.at(index - 1).rule.trial == primary; });
            if (selected == request.rules.end())
                return fail(RunFailure::Unfrozen);
            std::rotate(request.rules.begin(), selected, selected + 1);
        }
        if (!request.phase)
            request.phase = parent.state.phase;
    }
    if (!request.scope)
        request.scope = parent.state.scope;
    if (request.scope > report.scopes.size())
        return fail(RunFailure::Scope);
    if (!type::ProjectFields(request.regions, request.selector ? &*request.selector : nullptr))
        return fail(RunFailure::Region);
    return {};
}

std::vector<ReplayPlan> RestorePlans(const RunState& state, const type::TypeReport& report,
                                     const CaptureContext& capture)
{
    std::vector<ReplayPlan> plans;
    for (const ScopeInfo& scope : report.scopes)
    {
        const ScopeCache& saved = state.scopes.at(scope.id - 1);
        ReplayPlan& plan = plans.emplace_back();
        plan.info = scope;
        plan.info.sampled = plan.info.records = plan.info.validation = 0;
        plan.info.phasePeriod = saved.originalPeriod;
        plan.capture = &capture;
        plan.group = &report.boundary.hypotheses.at(scope.boundaryId - 1);
        plan.parents = saved.parents;
        plan.strengths = saved.strengths;
        const auto* nested = &plan.group->nested;
        for (std::size_t component : scope.path)
        {
            const auto& child = nested->at(component - 1);
            if (!child.parentRule || (plan.path.empty() && child.parentRule > plan.group->rules.size()))
                throw RunFailure::Corrupt;
            plan.path.push_back(&child);
            nested = &child.children;
        }
        for (std::size_t id : scope.ruleIds)
        {
            if (plan.path.empty())
                plan.rules.push_back(plan.group->rules.at(id - 1).Rule());
            else
            {
                const auto& child = *plan.path.back();
                plan.rules.push_back(id == 1 ? child.rule : child.alternatives.at(id - 2));
            }
        }
    }
    return plans;
}
} // namespace protolens::analysis::message
