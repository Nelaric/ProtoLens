// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Suggest typed, non-repeating operations grounded in observations.
 */
module protolens.analysis.message.run;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.record;

namespace protolens::analysis::message
{
void PlanRelations(AnalysisRun& run)
{
    using namespace relation;
    auto& f = *run.relations;
    std::set<std::string> done(run.state.history.begin(), run.state.history.end());
    std::set<std::string> advisory;
    for (const auto& group : f.groups)
    {
        const auto& link = f.relationships.at(group.representative - 1);
        const auto& r = link.rule;
        if (link.purpose.starts_with("CONTROL") || link.purpose == "WINDOW")
            continue;
        const auto& facts = f.facts[link.id - 1];
        const auto has = [&](std::string_view code)
        { return std::ranges::any_of(facts, [&](const auto& x) { return x.code == code; }); };
        const auto offer = [&](std::string name, std::string reason, std::string observation,
                               std::string priority = "MEDIUM", std::string cost = "LOW", std::size_t rival = 0,
                               std::optional<RelationRule> spec = {}, std::string reference = {})
        {
            const bool input = name.starts_with("COLLECT_") || name == "VALIDATE_EXTERNAL";
            if (!done.insert(name + "/" + link.key).second || (input && !advisory.insert(name).second))
                return;
            f.actions.push_back({std::move(name), link.id, rival, std::move(reason), std::move(priority),
                                 std::move(cost), input ? "NEEDS_INPUT" : "READY", std::move(observation),
                                 std::move(reference), std::move(spec)});
        };
        if (link.validation.ambiguous || link.discovery.ambiguous)
            offer("INSPECT_CONFLICT", "KEY_COLLISION", "COMPETING_RECORDS", "HIGH");
        if (link.validation.unmatched || link.discovery.unmatched)
            offer("INSPECT_UNMATCHED", "UNMATCHED_SOURCE", "MISSING_TARGETS");
        if (!link.orphans.empty())
            offer("INSPECT_ORPHAN_TARGET", "ORPHAN_TARGET", "MISSING_ORIGINS");
        for (const auto& item : facts)
        {
            if (item.reference.starts_with('L') &&
                (item.code == "MULTIPLE_EQUIVALENT_KEYS" || item.code == "CONFLICTING_PAIRS"))
                offer("COMPARE_COMPETING_KEYS", item.code, "DIFFERENT_PAIR_ASSIGNMENTS", "HIGH", "LOW",
                      ObjectNumber(item.reference, "L"));
            if (item.reference.starts_with('P') && item.direction == "CONTRADICTING")
                offer("VERIFY_PERIODIC_KEY", item.code, "RESIDUAL_GAIN", "HIGH", "MEDIUM", 0, {}, item.reference);
            if (item.reference.starts_with('K'))
                offer("VERIFY_CHECKSUM_KEY", item.code, "STORAGE_VERIFICATION", "HIGH", "MEDIUM", 0, {},
                      item.reference);
        }
        if (!link.rejection.empty())
            continue;
        for (const auto& other : f.relationships)
        {
            if (link.typeId && link.typeId != other.typeId && link.scopeId == other.scopeId &&
                link.rule.kind == other.rule.kind && other.rule.key && r.key &&
                r.key->source == other.rule.key->source && r.key->target == other.rule.key->target)
            {
                offer("COMPARE_TYPE_HYPOTHESES", "TYPE_CONDITION", "CLASSIFICATION_SENSITIVITY", "MEDIUM", "LOW",
                      other.id);
                break;
            }
        }
        if (r.key)
        {
            if (r.kind == Kind::FieldMatch && r.key->comparison != Comparison::SequenceIncrement)
            {
                auto pair = r;
                pair.kind = Kind::Pair;
                offer("VERIFY_PAIR_UNIQUENESS", "HIGH_MATCH_RATE", "BIDIRECTIONAL_UNIQUENESS", "HIGH", "MEDIUM", 0,
                      pair);
            }
            if (!r.secondary && (link.validation.ambiguous || link.discovery.ambiguous))
            {
                for (const auto id : group.members)
                {
                    const auto& alt = f.relationships[id - 1].rule;
                    if (!alt.key || alt.secondary || alt.key->comparison == Comparison::SequenceIncrement ||
                        alt.key->source == r.key->source || alt.key->target == r.key->target)
                        continue;
                    auto composite = r;
                    composite.secondary = alt.key;
                    offer("VERIFY_COMPOSITE_KEY", "KEY_COLLISION", "FEWER_AMBIGUOUS_ORIGINS", "HIGH", "MEDIUM", id,
                          composite);
                    break;
                }
            }
            if (r.secondary && has("ABLATION_INCONCLUSIVE"))
                offer("ABLATE_KEY_COMPONENTS", "ABLATION_INCONCLUSIVE", "INCREMENTAL_KEY_GAIN", "MEDIUM", "MEDIUM");
            if (!link.contrasts.empty())
                offer("COMPARE_ORDER_BASELINE", "ORDER_OR_KEY", "ORDER_CONTRAST");
            if (has("NO_ORDER_CONTRAST"))
                offer("COLLECT_INTERLEAVED_SAMPLES", "NO_ORDER_CONTRAST", "VARIABLE_COMPLETION_ORDER", "HIGH");
            if (has("NO_DIRECTION_METADATA"))
                offer("COLLECT_DIRECTION_METADATA", "NO_DIRECTION_METADATA", "EXPLICIT_DIRECTIONS");
        }
        if ((r.key || r.kind == Kind::Follow || r.kind == Kind::CoOccurrence || r.kind == Kind::Repeat) &&
            !std::ranges::contains(link.contrasts, std::string("WINDOW"), &Contrast::kind))
            offer("COMPARE_WINDOWS", link.validation.ambiguous ? "KEY_COLLISION" : "WINDOW_SENSITIVITY",
                  "STABLE_HORIZON", "MEDIUM", "HIGH");
        if (f.action != "REVERSE_RELATION" && (r.kind == Kind::Next || r.kind == Kind::Follow || r.key) &&
            r.source != r.target && (!r.key || r.key->comparison != Comparison::SequenceIncrement))
        {
            auto reverse = r;
            std::swap(reverse.source, reverse.target);
            std::swap(reverse.sourceCondition, reverse.targetCondition);
            for (auto* key : {&reverse.key, &reverse.secondary})
                if (*key)
                {
                    std::swap((*key)->source, (*key)->target);
                    (*key)->delta = -(*key)->delta;
                }
            reverse.fixedDistance = 0;
            offer("REVERSE_RELATION", "DIRECTION_UNKNOWN", "REVERSE_ASSOCIATION", "MEDIUM", "MEDIUM", 0, reverse);
        }
        if (!has("CROSS_SESSION_UNAVAILABLE"))
            offer("VALIDATE_BY_SESSION", "SESSION_STABILITY", "SESSION_BREAKDOWN");
        if (has("NO_EXTERNAL_VALIDATION") || has("EXTERNAL_VALIDATION_FAILED"))
            offer("VALIDATE_EXTERNAL", "NO_EXTERNAL_VALIDATION", "INDEPENDENT_REPLICATION", "HIGH", "MEDIUM");
        if (link.origin == 0)
            offer("VERIFY_RELATION", "FROZEN_PREDICTION", "REPRODUCE_PRIMARY", "LOW", "MEDIUM");
    }
    if (!f.relationships.empty() && f.conclusion == "INSUFFICIENT_DATA")
        f.actions.push_back({"COLLECT_MORE_SAMPLES", 0, 0, "INSUFFICIENT_VALIDATION", "HIGH", "LOW", "NEEDS_INPUT",
                             "MORE_COMPARABLE_ORIGINS"});
    if (f.actions.empty() && f.relationships.empty())
        f.actions.push_back({"COLLECT_MORE_SAMPLES", 0, 0, "NO_ELIGIBLE_ASSOCIATION", "HIGH", "LOW", "NEEDS_INPUT",
                             "MORE_COMPARABLE_ORIGINS"});
    std::ranges::stable_sort(f.actions, {},
                             [](const auto& a) {
                                 return std::tuple{a.state != "READY", a.priority != "HIGH", a.priority == "LOW",
                                                   a.cost == "HIGH", a.target};
                             });
}
} // namespace protolens::analysis::message
