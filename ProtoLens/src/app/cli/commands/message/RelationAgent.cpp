// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Present the association ledger, evidence, traces and graph
 * projections.
 */
module protolens.cli.commands.message.reports;
import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.run;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.report;
import protolens.cli.commands.message.evidence;

namespace protolens::cli
{
namespace
{
using namespace analysis::message;
using namespace analysis::message::relation;
using evidence::Json;

std::string_view MethodName(Kind kind)
{
    constexpr std::array names{"NEXT", "FOLLOW", "CO_OCCURRENCE", "FIELD_MATCH",
                               "PAIR", "REPEAT", "SEQUENCE",      "CONTAINS"};
    return names[std::to_underlying(kind)];
}
std::string_view Grade(Support s)
{
    constexpr std::array names{"STRONG", "SUPPORTED", "WEAK"};
    return names[std::to_underlying(s)];
}
std::string Selector(const RelationRule& rule, bool left)
{
    if (!rule.key)
        return {};
    auto value = type::Expression(left ? rule.key->source : rule.key->target);
    if (rule.secondary)
        value += "," + type::Expression(left ? rule.secondary->source : rule.secondary->target);
    return value;
}

void Fraction(Json& out, std::string_view name, std::uint64_t hits, std::uint64_t n)
{
    if (n)
        out.Put(name, Rate(hits, n));
    else
        out.Null(name);
}

void Fact(Json& out, const Relationship& link, const EvidenceItem& fact, std::size_t offset)
{
    out.Put("evidence_id", ObjectId('E', link.firstFact + offset));
    out.Put("relation_id", ObjectId('L', link.id));
    out.Put("code", fact.code);
    out.Put("direction", fact.direction);
    out.Put("source", fact.source);
    out.Put("effect", fact.effect);
    if (!fact.reference.empty())
        out.Put("reference", fact.reference);
    if (fact.observed)
        out.Number("observed", fact.observed);
    if (fact.threshold)
        out.Number("threshold", fact.threshold);
}

void Reasons(Json& out, const Findings& f, const Relationship& link, bool compact)
{
    const auto& facts = f.facts[link.id - 1];
    std::vector<std::string> pro, con, gaps, other, roles, periods, checks, links;
    auto add = [](auto& entries, const auto& value)
    {
        if (!std::ranges::contains(entries, value))
            entries.emplace_back(value);
    };
    for (const auto& item : facts)
    {
        if (item.direction == "SUPPORTING")
            add(pro, item.code);
        else if (item.direction == "CONTRADICTING")
            add(con, item.code);
        else if (item.direction == "MISSING")
            add(gaps, item.code);
        if (item.reference.starts_with('D'))
            add(roles, item.reference);
        if (item.reference.starts_with('P'))
            add(periods, item.reference);
        if (item.reference.starts_with('K'))
            add(checks, item.reference);
        if (item.reference.starts_with('L'))
            add(links, item.reference);
        if (item.code == "ORDER_ONLY_EXPLANATION")
            for (const auto& c : link.contrasts)
                if (c.same && !c.different && !c.left && !c.right)
                    add(other, c.kind);
        if (item.direction == "CONTRADICTING" && (item.source == "FIELD_ROLE" || item.source == "FIELD_DEPENDENCY"))
            add(other, item.code);
        if (item.code == "SCHEDULE_EQUIVALENT" || item.code == "PERIODIC_KEY_COMPONENT")
            add(other, "PERIODIC_SCHEDULE");
        if (item.source == "CHECKSUM_ANALYSIS")
            add(other, "CHECKSUM");
    }
    if (compact)
    {
        for (const auto& gap : gaps)
            if (gap == "NO_EXTERNAL_VALIDATION" || gap == "INSUFFICIENT_VALIDATION" || gap == "NO_ORDER_CONTRAST" ||
                gap == "UPSTREAM_TYPE_UNCERTAIN" || gap == "POST_SELECTION_REQUIRES_CONFIRMATION")
                add(con, gap);
        constexpr std::array<std::string_view, 10> priority{"CHECKSUM_CONFIRMED",         "TYPE_SELECTOR_OVERLAP",
                                                            "TYPE_SELECTOR_DEPENDENCY",   "INSUFFICIENT_VALIDATION",
                                                            "EXTERNAL_VALIDATION_FAILED", "UPSTREAM_TYPE_UNCERTAIN",
                                                            "COUNTER_SYNCHRONIZATION",    "DERIVED_KEY",
                                                            "PERIODIC_KEY_COMPONENT",     "ORDER_ONLY_EXPLANATION"};
        std::ranges::stable_sort(con, {}, [&](const auto& code)
                                 { return std::ranges::find(priority, code) - priority.begin(); });
        if (con.size() > 5)
        {
            out.Put("risks_omitted", con.size() - 5);
            con.resize(5);
        }
        out.Put("risks", con);
        return;
    }
    out.Put("supporting_evidence", pro);
    out.Put("contradicting_evidence", con);
    out.Put("evidence_gaps", gaps);
    out.Put("alternative_explanations", other);
    out.Put("related_dependencies", roles);
    out.Put("related_periodic", periods);
    out.Put("related_checksums", checks);
    out.Put("related_relations", links);
    out.List("evidence_chain", facts,
             [&](Json& entry, const auto& item) { Fact(entry, link, item, &item - facts.data()); });
}

void Statistics(Json& out, const Significance& test)
{
    out.Put("permutation_trials", test.trials);
    out.Put("sampled_rows", test.rows);
    out.Put("simultaneous_tests", test.family);
    out.Put("family", test.familyKey);
    out.Number("observed_gain", test.observed);
    out.Number("permutation_mean", test.mean);
    out.Number("permutation_percentile", test.percentile);
    out.Number("adjusted_gain", test.gain);
    out.Number("p_value", test.p);
    out.Number("adjusted_p_value", test.adjusted);
    out.Put("significance", !test.adjusted           ? "NOT_ESTABLISHED"
                            : *test.adjusted <= 0.05 ? "ESTABLISHED"
                                                     : "NOT_SIGNIFICANT");
    if (!test.reason.empty())
        out.Put("reason", test.reason);
}

void Rates(Json& out, const RelationEvidence& e)
{
    const auto& p = e.prediction;
    const auto hit = e.unique + e.ambiguous;
    Fraction(out, "match_rate", hit, p.eligible);
    Fraction(out, "unique_pair_rate", e.unique, p.eligible);
    Fraction(out, "ambiguity_rate", e.ambiguous, p.eligible);
    Fraction(out, "source_miss_rate", e.unmatched, p.eligible);
    Fraction(out, "target_miss_rate", e.orphanTargets, e.eligibleTargets);
    Fraction(out, "uniqueness_given_match", e.unique, hit);
    Fraction(out, "key_diversity", e.distinct, hit);
    Fraction(out, "coverage", p.eligible, p.eligible + e.unknown + e.incomplete);
    Fraction(out, "outside_condition_rate", e.conditionHits, e.notApplicable);
}

void Strata(Json& out, const AnalysisRun& run, const RelationEvidence& e)
{
    out.List("strata", e.strata,
             [&](Json& entry, const auto& kv)
             {
                 const auto& [key, s] = kv;
                 const auto sep = key.find('/');
                 entry.Put("kind", key.substr(0, sep));
                 entry.Put("id", key);
                 if (sep != key.npos && !key.starts_with("BLOCK/"))
                 {
                     std::size_t id = 0;
                     const auto [end, error] = std::from_chars(key.data() + sep + 1, key.data() + key.size(), id);
                     if (error == std::errc{} && end == key.data() + key.size() && id < run.state.labels.size())
                         entry.Put("label", run.state.labels[id]);
                 }
                 entry.Put("eligible", s.eligible);
                 entry.Put("matched", s.matched);
                 entry.Put("unique", s.unique);
                 entry.Put("controls", s.controls);
                 entry.Put("background", s.background);
                 if (s.controls && s.eligible)
                     entry.Put("gain", Rate(s.matched, s.eligible) - Rate(s.background, s.controls));
                 else
                     entry.Null("gain");
             });
}

void Timing(Json& out, const Timings& t)
{
    out.Object("direction_analysis",
               [&](Json& item)
               {
                   item.Put("available", t.same + t.opposite > 0);
                   item.Put("comparable_pairs", t.same + t.opposite);
                   item.Put("opposite_direction_pairs", t.opposite);
                   item.Put("same_direction_pairs", t.same);
                   item.Put("unknown_direction_pairs", t.unknown);
                   Fraction(item, "opposite_direction_rate", t.opposite, t.opposite + t.same);
               });
    out.Object("timing",
               [&](Json& item)
               {
                   item.Put("basis", "CAPTURE_TIMESTAMP");
                   item.Put("unit", "ns");
                   item.Put("comparable", t.comparable);
                   item.Put("missing", t.missing);
                   item.Put("negative_deltas", t.negative);
                   item.Put("sample_size", t.sample.size());
                   item.Put("sampled", t.sample.size() < t.comparable);
                   if (!t.sample.empty())
                   {
                       auto sample = t.sample;
                       std::ranges::sort(sample);
                       item.Put("minimum", t.minimum);
                       for (const auto p : {50u, 90u, 95u, 99u})
                           item.Put(std::format("p{}", p), sample[(sample.size() * p - 1) / 100]);
                       item.Put("maximum", t.maximum);
                   }
               });
}

void Difference(Json& out, const Contrast& c)
{
    out.Put("decision", c.kind);
    if (c.window)
        out.Put("window", c.window);
    out.Put("comparable_sources", c.common);
    out.Put("same_unique_pairs", c.same);
    out.Put("different_unique_pairs", c.different);
    out.Put("left_only", c.left);
    out.Put("right_only", c.right);
    out.Put("truncated", c.limited);
    if (c.leftEligible || c.rightEligible)
    {
        out.Put("left_eligible", c.leftEligible);
        out.Put("right_eligible", c.rightEligible);
        out.Put("left_exclusive_origins", c.leftEligible - c.common);
        out.Put("right_exclusive_origins", c.rightEligible - c.common);
        Fraction(out, "pair_set_jaccard", c.same, c.leftEdges + c.rightEdges - c.same);
        out.Put("equivalence_broken", c.broken);
    }
    else
        Fraction(out, "pair_set_jaccard", c.same, c.same + c.different * 2 + c.left + c.right);
    if (c.common)
    {
        out.Put("unique_pair_gain", (static_cast<double>(c.left) - static_cast<double>(c.right)) / c.common);
        out.Put("match_rate_change", static_cast<double>(c.hitChange) / c.common);
    }
    out.Put("ambiguities_resolved", c.ambiguityChange);
    out.Put("new_unmatched_sources", c.newlyMissed);
    out.Put("new_orphan_targets", c.newlyOrphaned);
    if (c.totals.eligible)
    {
        out.Put("eligible", c.totals.eligible);
        out.Put("matched", c.totals.matched);
        out.Put("unique", c.totals.unique);
        Fraction(out, "background_rate", c.totals.background, c.totals.controls);
    }
    out.List("discriminating_examples", std::views::iota(std::size_t{}, c.disagreements.size() / 2),
             [&](Json& sample, std::size_t i)
             {
                 const auto& a = c.disagreements[i * 2];
                 const auto& b = c.disagreements[i * 2 + 1];
                 sample.Put("file_id", ObjectId('F', a.file + 1));
                 sample.Put("ordinal", a.ordinal);
                 sample.Put("validation", a.validation);
                 sample.Put("left_target", a.target);
                 sample.Put("right_target", b.target);
                 sample.Put("left_unique", a.unique);
                 sample.Put("right_unique", b.unique);
             });
}
void ConditionView(Json& out, const EndpointGuard& guard)
{
    if (!guard.direction.empty())
        out.Put("direction", guard.direction);
    if (!guard.categories.empty())
    {
        std::vector<std::string> members;
        for (auto c : guard.categories)
            members.push_back(ObjectId('C', c));
        out.Put("class_ids", members);
    }
    if (guard.period)
    {
        out.Put("period", guard.period);
        out.Put("phase", guard.phase);
    }
    if (guard.field)
    {
        out.Put("field", type::Expression(*guard.field));
        out.Put("operator", guard.absent ? "ABSENT" : guard.value ? "EQUAL" : "PRESENT");
        if (guard.value)
            out.Put("value", *guard.value);
    }
}

void Profile(Json& out, const AnalysisRun& run, const Relationship& l)
{
    const auto& r = l.rule;
    out.Put("relation_id", ObjectId('L', l.id));
    out.Put("relation_key", l.key);
    out.Put("scope", ObjectId('S', l.scopeId));
    out.Put("purpose", l.purpose);
    out.Put("disposition", l.disposition);
    out.Put("type_condition", l.typeId ? "TYPED" : "UNTYPED");
    if (l.typeId)
    {
        out.Put("type", ObjectId('T', l.typeId));
        out.Put("type_rule_id", ObjectId('R', l.upstreamRule));
    }
    if (l.origin)
        out.Object("origin",
                   [&](Json& item)
                   {
                       item.Put("run_id", run.state.parent);
                       item.Put("relation_id", ObjectId('L', l.origin));
                   });
    out.Put("competition_group", ObjectId('G', l.group));
    if (r.source)
        out.Put("source_class", ObjectId('C', r.source));
    if (r.target)
        out.Put("target_class", ObjectId('C', r.target));
    out.Object("source_condition", [&](Json& entry) { ConditionView(entry, r.sourceCondition); });
    out.Object("target_condition", [&](Json& entry) { ConditionView(entry, r.targetCondition); });
    if (r.key)
    {
        out.Put("source_key", Selector(r, true));
        out.Put("target_key", Selector(r, false));
        out.Object("rates", [&](Json& entry) { Rates(entry, l.validation); });
        Timing(out, l.validation.timing);
        out.List("orphan_examples", l.orphans, agent::LinkExample);
    }
    out.Put("trace_limited", l.limited);
    if (l.keyRelationId)
        out.Put("underlying_field_match", ObjectId('L', l.keyRelationId));
    out.Put("indexed_origins", l.decisions.size());
    out.Object("statistical_validation", [&](Json& item) { Statistics(item, l.significance); });
    Strata(out, run, l.validation);
    out.List("checks", l.checks,
             [](Json& item, const Validation& c)
             {
                 item.Put("kind", c.kind);
                 item.Put("status", c.status);
                 item.Put("basis", c.basis);
                 item.Put("independent", c.independent);
                 item.Put("eligible", c.eligible);
                 item.Put("matched", c.matched);
                 item.Put("folds", c.folds);
                 item.Put("passed", c.passed);
                 item.Put("unseen_groups", c.unseen);
             });
    out.List("controls", l.contrasts, Difference);
    if (r.secondary)
        out.List("ablation",
                 l.contrasts | std::views::filter([](const auto& c) { return c.kind.starts_with("CONTROL_"); }),
                 Difference);
    Reasons(out, *run.relations, l, false);
    out.List("external_validation", l.external,
             [&](Json& entry, const auto& file)
             {
                 entry.Put("file_id", ObjectId('F', file.file));
                 entry.Put("framing", file.framing);
                 entry.Put("type", file.types);
                 entry.Put("relation", file.status);
                 agent::LinkStats(entry, file.stats);
                 if (r.key)
                 {
                     entry.Object("rates", [&](Json& item) { Rates(item, file.stats); });
                     Timing(entry, file.stats.timing);
                 }
                 Strata(entry, run, file.stats);
                 entry.List("examples", file.examples, agent::LinkExample);
                 entry.List("counterexamples", file.failures, agent::LinkExample);
                 entry.List("orphan_examples", file.orphans, agent::LinkExample);
                 entry.Put("trace_limited", file.limited);
             });
}

void Card(Json& out, const Findings& f, const Relationship& l)
{
    const auto& r = l.rule;
    const auto& v = l.validation;
    const auto& p = v.prediction;
    out.Put("id", ObjectId('L', l.id));
    out.Put("kind", MethodName(r.kind));
    out.Put("group", ObjectId('G', l.group));
    out.Put("scope", ObjectId('S', l.scopeId));
    if (l.typeId)
    {
        out.Put("type", ObjectId('T', l.typeId));
        out.Put("type_rule", ObjectId('R', l.upstreamRule));
    }
    if (l.parentTypeId)
        out.Put("parent_type", ObjectId('T', l.parentTypeId));
    if (!r.sourceCondition.categories.empty() || !r.sourceCondition.direction.empty() || r.sourceCondition.field ||
        r.sourceCondition.period)
        out.Object("source_condition", [&](Json& item) { ConditionView(item, r.sourceCondition); });
    if (!r.targetCondition.categories.empty() || !r.targetCondition.direction.empty() || r.targetCondition.field ||
        r.targetCondition.period)
        out.Object("target_condition", [&](Json& item) { ConditionView(item, r.targetCondition); });
    if (r.source)
        out.Put("source", ObjectId('C', r.source));
    if (r.target)
        out.Put("target", ObjectId('C', r.target));
    if (r.window)
        out.Put("window", r.window);
    if (r.key)
    {
        out.Put("source_key", Selector(r, true));
        out.Put("target_key", Selector(r, false));
        if (l.rule.kind == Kind::Pair)
        {
            const auto& facts = f.facts.at(l.id - 1);
            const bool unresolved =
                std::ranges::any_of(facts, [](const auto& ev)
                                    { return ev.code == "NO_ORDER_CONTRAST" || ev.code == "ORDER_ONLY_EXPLANATION"; });
            out.Put("transaction_key", unresolved                   ? "ORDER_OR_KEY"
                                       : l.support == Support::Weak ? "UNCONFIRMED"
                                                                    : "SUPPORTED_ASSOCIATION");
        }
        if (r.key->delta)
            out.Put("delta", r.key->delta);
    }
    out.Put("eligible", p.eligible);
    out.Put("controls", p.controls);
    out.Put("matched", r.key ? v.unique + v.ambiguous : p.matched);
    if (r.key)
    {
        out.Put("unique", v.unique);
        out.Put("ambiguous", v.ambiguous);
        out.Put("orphan_targets", v.orphanTargets);
    }
    out.Put("unmatched", v.unmatched);
    out.Put("unknown", v.unknown);
    out.Put("incomplete", v.incomplete);
    Fraction(out, "background_rate", p.background, p.controls);
    if (p.controls && p.eligible)
        out.Put("independent_gain", v.IndependentGain());
    else
        out.Null("independent_gain");
    out.Number("adjusted_p_value", l.significance.adjusted);
    out.Put("evidence", Grade(l.support));
    out.Put("local_evidence", Grade(l.localSupport));
    out.Put("disposition", l.disposition);
    if (!l.external.empty())
        out.Put("last_external", l.external.back().status);
    Reasons(out, f, l, true);
}

void Group(Json& out, const Findings& f, const ComparisonGroup& group)
{
    out.Put("group_id", ObjectId('G', &group - f.groups.data() + 1));
    out.Put("representative", ObjectId('L', group.representative));
    out.Put("decision", group.decision);
    std::vector<std::string> members;
    for (auto id : group.members)
        members.push_back(ObjectId('L', id));
    out.Put("relation_ids", members);
}

void Path(Json& out, const Findings& f, const Transaction& t)
{
    out.Put("transaction_id", ObjectId('U', &t - f.transactions.data() + 1));
    out.Put("file_id", ObjectId('F', t.file + 1));
    out.Put("scope_id", ObjectId('S', t.scope));
    if (t.type)
        out.Put("type_hypothesis_id", ObjectId('T', t.type));
    out.Put("pattern", t.pattern);
    out.Put("status", t.status);
    out.Put("ambiguous", t.status == "AMBIGUOUS");
    out.Put("classification", t.status == "AMBIGUOUS" ? "AMBIGUOUS_TRANSACTION" : t.pattern);
    out.Put("business_roles", "UNCONFIRMED");
    out.Put("validation", t.validation);
    out.Put("evidence", Grade(t.support));
    std::vector<std::string> ids;
    for (auto id : t.links)
        ids.push_back(ObjectId('L', id));
    out.Put("relations", ids);
    out.List("records", std::views::iota(std::size_t{}, t.records.size()),
             [&](Json& item, std::size_t i)
             {
                 item.Put("ordinal", t.records[i]);
                 if (t.classes[i])
                     item.Put("class", ObjectId('C', t.classes[i]));
                 item.Put("stage", i + 1);
             });
}

bool Offline(std::string_view name)
{
    return name.starts_with("INSPECT_") || name == "COMPARE_COMPETING_KEYS" || name == "COMPARE_TYPE_HYPOTHESES" ||
           name == "COMPARE_ORDER_BASELINE" || name == "VALIDATE_BY_SESSION";
}

void Action(Json& out, const AnalysisRun& run, const AssociationQuery& q, const FollowUp& action)
{
    const auto& f = *run.relations;
    const auto id = ObjectId('A', &action - f.actions.data() + 1);
    out.Put("action_id", id);
    out.Put("action", action.kind);
    if (action.target)
        out.Put("target", ObjectId('L', action.target));
    if (action.rival)
        out.Put("rival", ObjectId('L', action.rival));
    if (!action.reference.empty())
        out.Put("reference", action.reference);
    out.Put("reason", action.reason);
    const bool replay = !Offline(action.kind);
    out.Put("requires_replay", replay && action.kind != "VALIDATE_EXTERNAL" && !action.kind.starts_with("COLLECT_"));
    std::string state = action.state;
    if (action.target && q.snapshot.empty())
        state = "NEEDS_RUN";
    else if (replay && q.input.empty())
        state = "NEEDS_INPUT";
    out.Put("state", state);
    out.Put("priority", action.priority);
    out.Put("cost", action.cost);
    out.Put("expected_observation", action.observation);
    if (!q.compact || q.view == "DETAIL")
    {
        std::vector<std::string> ids;
        if (action.target)
        {
            const auto& l = f.relationships[action.target - 1];
            for (const auto& e : f.facts[l.id - 1])
                if (e.code == action.reason || (!action.reference.empty() && e.reference == action.reference))
                    ids.push_back(ObjectId('E', l.firstFact + (&e - f.facts[l.id - 1].data())));
        }
        out.Put("evidence_ids", ids);
        out.Put("independent_confirmation", action.kind == "VALIDATE_EXTERNAL");
        const auto criterion = [&]() -> std::string_view
        {
            if (action.kind == "VALIDATE_EXTERNAL")
                return "STABLE_FROZEN_RULE_ON_NEW_CAPTURE";
            if (action.kind == "VERIFY_PAIR_UNIQUENESS")
                return "UNIQUE_GAIN_OVER_DISPLACED_PAIRS";
            if (action.kind == "VERIFY_COMPOSITE_KEY" || action.kind == "ABLATE_KEY_COMPONENTS")
                return "GAIN_OVER_BOTH_COMPONENTS_WITHOUT_COVERAGE_LOSS";
            if (action.kind == "COMPARE_COMPETING_KEYS" || action.kind == "COMPARE_TYPE_HYPOTHESES")
                return "DIFFERENT_ASSIGNMENTS_AT_SHARED_ORIGINS";
            if (action.kind == "VERIFY_PERIODIC_KEY")
                return "GAIN_AFTER_SCHEDULE_CONTROL";
            if (action.kind == "VERIFY_CHECKSUM_KEY")
                return "CONFIRMED_STORAGE_LOCATION";
            if (action.kind == "COMPARE_ORDER_BASELINE")
                return "DISAGREEMENT_WITH_ORDER_ONLY_MODEL";
            if (action.kind == "COMPARE_WINDOWS")
                return "STABLE_ON_SHARED_ORIGINS";
            return action.observation;
        };
        out.Put("success_criteria", criterion());
        out.Put("stop_condition", action.kind.starts_with("COLLECT_")  ? "AWAIT_NEW_CAPTURE"
                                  : action.kind == "VALIDATE_EXTERNAL" ? "NO_UNSEEN_FILES"
                                                                       : "ALREADY_CHECKED_ON_SAME_INPUT");
        if (action.proposal && action.proposal->key)
        {
            out.Put("source_key", Selector(*action.proposal, true));
            out.Put("target_key", Selector(*action.proposal, false));
        }
        if (action.rival)
            out.Put("distinguishes",
                    std::vector<std::string>{ObjectId('L', action.target), ObjectId('L', action.rival)});
    }
    if (state == "READY")
    {
        std::vector<std::string> argv{"message", "relation"};
        if (q.snapshot.starts_with('-'))
            argv.push_back("--from-run=" + q.snapshot);
        else
        {
            argv.emplace_back("--from-run");
            argv.push_back(q.snapshot);
        }
        argv.insert(argv.end(), {"--apply-action", id, "--format=agent"});
        if (replay)
        {
            argv.emplace_back("--");
            argv.push_back(q.input);
        }
        out.Put("argv", argv);
    }
    else
    {
        std::vector<std::string> required;
        if (state == "NEEDS_RUN")
            required.emplace_back("SAVED_RUN");
        if (replay && q.input.empty() && !action.kind.starts_with("COLLECT_"))
            required.emplace_back("PRIMARY_INPUT");
        if (action.kind == "VALIDATE_EXTERNAL" || action.kind.starts_with("COLLECT_"))
            required.emplace_back("INDEPENDENT_CAPTURE");
        if (action.kind == "COLLECT_DIRECTION_METADATA")
            required.emplace_back("DIRECTION_METADATA");
        if (action.kind == "COLLECT_INTERLEAVED_SAMPLES")
            required.emplace_back("VARIABLE_COMPLETION_ORDER");
        out.Put("required_inputs", required);
    }
}
std::vector<const Relationship*> Preview(const AnalysisRun& run);

void Actions(Json& out, const AnalysisRun& run, const AssociationQuery& q)
{
    const auto& f = *run.relations;
    const auto target = ObjectNumber(q.target, "L");
    std::vector<const FollowUp*> choices;
    std::size_t total = 0, ready = 0;
    std::set<std::string> kinds;
    for (const auto& step : f.actions)
    {
        if (target && step.target != target)
            continue;
        ++total;
        ready += step.state == "READY" && !q.snapshot.empty() && (Offline(step.kind) || !q.input.empty());
        choices.push_back(&step);
    }
    if (q.compact && !target)
    {
        const auto visible = Preview(run);
        std::ranges::stable_sort(choices, {},
                                 [&](const auto* a)
                                 {
                                     const bool relevant = std::ranges::any_of(visible, [&](const auto* link)
                                                                               { return link->id == a->target; });
                                     return std::tuple{a->kind != "COLLECT_MORE_SAMPLES",
                                                       q.input.empty() && !Offline(a->kind), !relevant,
                                                       a->state != "READY", a->priority != "HIGH"};
                                 });
    }
    const auto n = choices.size();
    if (q.compact)
    {
        std::erase_if(choices, [&](auto* a) { return !kinds.insert(a->kind).second; });
        if (choices.size() > 3)
            choices.resize(3);
    }
    out.Put("actions_omitted", n - choices.size());
    if (q.view == "FULL")
        out.Put("operation_history", run.state.history);
    out.Put("remaining_ready_actions", ready);
    out.Put("analysis_state", ready ? "READY" : q.snapshot.empty() ? "NEEDS_RUN" : total ? "NEEDS_INPUT" : "COMPLETE");
    if (!ready && !q.snapshot.empty())
        out.Put("stop_reason", total ? "ADDITIONAL_INPUT_REQUIRED" : "NO_DISCRIMINATING_OBSERVATION");
    out.List("next_actions", choices, [&](Json& item, auto* action) { Action(item, run, q, *action); });
}

void Meta(Json& out, const AnalysisRun& run, const AssociationQuery& q)
{
    const auto& f = *run.relations;
    const auto& state = run.state;
    out.Put("schema", q.compact ? "protolens.message.relation.agent.v1" : "protolens.message.relation.v1");
    out.Put("run_kind", "RELATION");
    out.Put("run_id", state.id);
    out.Put("type_run_id", f.typeRun);
    if (q.view == "FULL" || (q.view == "DETAIL" && q.target.starts_with("F")))
        out.List("context_labels", std::views::iota(std::size_t{}, state.labels.size()),
                 [&](Json& item, std::size_t i)
                 {
                     item.Put("id", i);
                     item.Put("label", state.labels[i]);
                 });
    if (!state.parent.empty())
        out.Put("parent_run_id", state.parent);
    if (q.view != "FULL")
    {
        out.Put("type_conclusion", evidence::ConclusionCode(run.report.conclusion));
        if (!f.sourceType.empty())
            out.Object("type_reference",
                       [&](Json& entry)
                       {
                           entry.Put("run_id", f.sourceRun);
                           entry.Put("object_id", f.sourceType);
                       });
    }
    out.Put("view", q.view);
    out.Put("mode", f.mode);
    if (f.targeted)
        out.Null("relation_conclusion");
    else
        out.Put("relation_conclusion", f.conclusion);
    out.Put("search_status", f.targeted ? "NOT_REQUESTED" : f.search.limits.empty() ? "COMPLETE" : "SEARCH_INCOMPLETE");
    out.Put("type_search_status", !f.sourceType.empty()              ? "NOT_REQUESTED"
                                  : run.report.search.limits.empty() ? "COMPLETE"
                                                                     : "SEARCH_INCOMPLETE");
    out.Put("search_limits", f.search.limits);
    out.Put("source_verification", q.offline ? "NOT_REQUESTED" : "VERIFIED");
    out.Put("adaptive_selection", state.adaptive);
    if (!q.action.empty() || !f.action.empty())
        out.Put("applied_action", q.action.empty() ? f.action : q.action);
    std::size_t bad = 0, passed = 0, checked = 0;
    for (const auto& link : f.relationships)
        for (const auto& file : link.external)
        {
            bad += file.status == "UNSTABLE";
            passed += file.status == "PASSED";
            ++checked;
        }
    out.Put("external_validation_status", !checked ? run.report.files.size() > 1 ? "NOT_EVALUATED" : "NOT_REQUESTED"
                                          : bad    ? "UNSTABLE"
                                          : passed == checked ? "PASSED"
                                          : passed            ? "PARTIAL"
                                                              : "UNAVAILABLE");
    out.Object(
        "execution",
        [&](Json& item)
        {
            item.Put("operation", q.offline ? "QUERY" : q.materialized ? "MATERIALIZE" : f.mode);
            item.Put("boundary_reused", !q.offline && (state.boundaryReused || q.materialized));
            item.Put("type_models_reused", q.offline        ? 0
                                           : q.materialized ? 1
                                                            : std::ranges::count_if(run.report.audits, [](const auto& a)
                                                                                    { return a.origin != 0; }));
            item.Put("field_graphs_reused",
                     q.offline ? 0 : std::ranges::count_if(state.scopes, &ScopeCache::graphReused));
            item.Put("signals_reused", q.offline ? 0 : std::ranges::count_if(state.scopes, &ScopeCache::signalsReused));
            item.Put("relation_models_reused",
                     !q.offline && (f.reused || f.mode == "REPRODUCE" || q.materialized) ? 1 : 0);
            item.Put("primary_measurements_reused", !q.offline && !q.materialized && f.reused);
            item.Put("primary_records_replayed", q.offline        ? 0
                                                 : q.materialized ? (q.file > 1 ? 0 : q.replayed)
                                                                  : f.primaryReplayed);
            if (q.materialized)
                item.Put("capture_records_replayed", q.replayed);
            item.Put("global_candidates_generated", q.offline || q.materialized ? 0 : f.generated);
            item.Put("requested_relations", !q.offline && (q.materialized || f.targeted) ? 1 : 0);
            item.Put(
                "control_relations",
                q.offline || q.materialized
                    ? 0
                    : std::ranges::count_if(f.relationships, [](const auto& x)
                                            { return x.purpose.starts_with("CONTROL") || x.purpose == "WINDOW"; }));
            item.Put("verified_relations", q.offline ? 0 : q.materialized ? 1 : f.relationships.size());
            item.Put("new_validation_files", q.offline || q.materialized ? 0 : state.appended);
        });
    for (const auto& scope : state.scopes)
        if (scope.review)
        {
            const auto& s = *scope.review;
            out.Object("signal_verification",
                       [&](Json& item)
                       {
                           item.Put("reference", s.reference);
                           item.Put("method", s.method);
                           item.Put("status", s.status);
                           item.Put("period", s.period);
                           item.Put("comparable", s.comparable);
                           item.Put("matched", s.matched);
                           item.Put("independent_confirmation", false);
                           if (s.storage.Size())
                               item.Range("storage", s.storage);
                           item.List("coverage", s.coverage, [](Json& part, ByteRange r) { part.Range("range", r); });
                       });
            break;
        }
}

// A displayed alias must have the same cut, endpoint observations and
// assignments. Similar rates or two matching previews are insufficient.
bool SharedObservations(const AnalysisRun& run, const Relationship& a, const Relationship& b)
{
    if (a.id == b.id || a.rule.kind != b.rule.kind || a.rule.window != b.rule.window || a.limited || b.limited ||
        a.decisions.empty() || a.decisions.size() != b.decisions.size())
        return false;
    const auto& left = run.report.scopes.at(a.scopeId - 1);
    const auto& right = run.report.scopes.at(b.scopeId - 1);
    if (left.boundaryId != right.boundaryId || left.path != right.path || left.dimension != right.dimension ||
        left.category != right.category || left.validationStart != right.validationStart ||
        left.range.begin != right.range.begin || left.range.end != right.range.end)
        return false;
    return Compare(a, b).kind == "EQUIVALENT_DECISIONS";
}

std::vector<const Relationship*> Preview(const AnalysisRun& run)
{
    const auto& f = *run.relations;
    std::vector<const Relationship*> items, chosen;
    for (const auto& group : f.groups)
        items.push_back(&f.relationships.at(group.representative - 1));
    std::ranges::stable_sort(items, {},
                             [](const Relationship* a)
                             {
                                 const auto& p = a->validation.prediction;
                                 const auto n = std::min(p.eligible, p.controls);
                                 // Rank tiny samples by the number of excess hits they actually
                                 // explain. Two out of two must not crowd out a larger validation.
                                 const double gain = a->validation.IndependentGain();
                                 const auto score =
                                     std::max(0.0, gain) * static_cast<double>(std::min<std::uint64_t>(64, n));
                                 return std::tuple{a->purpose != "REQUESTED",
                                                   a->support,
                                                   a->disposition == "REJECTED",
                                                   !p.matched,
                                                   n < 16,
                                                   !n,
                                                   -score,
                                                   -gain,
                                                   a->rule.kind != Kind::Pair,
                                                   a->id};
                             });
    const auto family = [](const Relationship& a) {
        return a.rule.key ? Kind::FieldMatch : a.rule.kind == Kind::Next ? Kind::Follow : a.rule.kind;
    };
    const auto take = [&](const Relationship* item, bool diverse)
    {
        if (chosen.size() >= 3)
            return;
        for (const auto* prior : chosen)
        {
            if (prior == item || (diverse && family(*prior) == family(*item)) || SharedObservations(run, *prior, *item))
                return;
        }
        chosen.push_back(item);
    };
    if (!items.empty())
        take(items.front(), false);
    // Preserve both an outer-scope interpretation and a keyed test when
    // nested order observations occupy the highest raw ranks.
    if (!f.targeted)
    {
        const auto keyed = std::ranges::find_if(items,
                                                [&](auto* l)
                                                {
                                                    const auto& scope = run.report.scopes[l->scopeId - 1];
                                                    return l->rule.key && !scope.parentId && !scope.local &&
                                                           l->validation.prediction.matched &&
                                                           l->validation.prediction.controls &&
                                                           l->disposition != "REJECTED";
                                                });
        if (keyed != items.end())
            take(*keyed, true);
    }
    for (bool diverse : {true, false})
        for (const auto* item : items)
        {
            if (chosen.size() >= 3)
                break;
            if (diverse && (!item->validation.prediction.matched || item->disposition == "REJECTED"))
                continue;
            take(item, diverse);
        }
    return chosen;
}

void Overview(Json& out, const AnalysisRun& run, const AssociationQuery& q)
{
    const auto& f = *run.relations;
    const auto candidates = Preview(run);
    const auto& reports = run.report.scopes;
    const auto scope = run.state.scope ? run.state.scope : reports.empty() ? 0u : 1u;
    out.Object(
        "summary",
        [&](Json& item)
        {
            if (scope)
                item.Put("record_scope", ObjectId('S', scope));
            item.Put("records", scope ? reports[scope - 1].records : 0);
            item.Put("scopes", std::ranges::count_if(run.state.scopes, &ScopeCache::active));
            item.Put("relations", f.relationships.size());
            std::uint64_t comparable = 0;
            for (const auto& link : f.relationships)
            {
                const auto& p = link.validation.prediction;
                comparable = std::max(comparable, std::min(p.eligible, p.controls));
            }
            item.Put("max_comparable_opportunities", comparable);
            item.Put("minimum_validation", 16);
            item.Put("relation_groups", f.groups.size());
            item.Put("supported", std::ranges::count(f.relationships, "ACCEPTED", &Relationship::disposition));
            item.Put("supported_groups",
                     std::ranges::count_if(f.groups,
                                           [&](const auto& group)
                                           {
                                               return std::ranges::any_of(
                                                   group.members, [&](auto id)
                                                   { return f.relationships[id - 1].disposition == "ACCEPTED"; });
                                           }));
            item.Put("ambiguous",
                     std::ranges::count_if(f.relationships, [](const auto& l) { return l.validation.ambiguous != 0; }));
            item.Put("rejected", std::ranges::count(f.relationships, "REJECTED", &Relationship::disposition));
            std::uint64_t observed = 0;
            for (const auto& [reason, count] : f.rejections)
                observed += count;
            item.Put("early_decisions", observed);
            item.Put("rejected_after_nomination", f.search.rejected);
            item.Put("transactions", f.transactions.size());
            item.Put("transaction_limit", f.transactionLimit);
        });
    if (q.view == "SUMMARY")
    {
        out.List("relations", candidates,
                 [&](Json& entry, const auto* l)
                 {
                     Card(entry, f, *l);
                     std::vector<std::string> shared;
                     std::size_t count = 0;
                     for (const auto& g : f.groups)
                         if (SharedObservations(run, *l, f.relationships[g.representative - 1]))
                         {
                             ++count;
                             if (shared.size() < 4)
                                 shared.push_back(ObjectId('L', g.representative));
                         }
                     if (count)
                     {
                         entry.Put("shared_observation_ids", shared);
                         entry.Put("shared_observations_omitted", count - shared.size());
                     }
                 });
        out.Put("relations_omitted", f.relationships.size() - candidates.size());
    }
    else
    {
        out.List("relation_groups", f.groups, [&](Json& entry, const auto& g) { Group(entry, f, g); });
        out.List("transactions", f.transactions, [&](Json& entry, const auto& t) { Path(entry, f, t); });
        out.List("rejected_candidates", f.rejections,
                 [](Json& entry, const auto& kv)
                 {
                     entry.Put("reason", kv.first);
                     entry.Put("count", kv.second);
                 });
        out.List("signal_scopes", run.state.scopes | std::views::filter([](const auto& cache) { return cache.active; }),
                 [&](Json& item, const auto& cache)
                 {
                     item.Put("scope_id", ObjectId('S', &cache - run.state.scopes.data() + 1));
                     item.List("periodic", cache.periods, signals::Schedule);
                     item.List("checksums", cache.checksums, signals::Constraint);
                 });
    }
    Actions(out, run, q);
}
struct Lookup
{
    const AnalysisRun& run;
    const Findings& f;
    const AssociationQuery& q;
    char kind = 0;
    std::size_t id = 0;
    const Relationship* link = nullptr;
    const RelationExample* sample = nullptr;
    const EvidenceItem* fact = nullptr;
    const FollowUp* action = nullptr;
    const ComparisonGroup* group = nullptr;
    const Transaction* path = nullptr;
    const Relationship* rival = nullptr;
    RunQuery upstream;
    bool object = false;

    Lookup(const AnalysisRun& data, const AssociationQuery& view) : run(data), f(*run.relations), q(view)
    {
        if (q.target.empty())
            return;
        id = ObjectNumber(q.target, "LGUMXEAFTRSDPK");
        if (!id)
            return;
        kind = q.target.front();
        if (kind == 'L' && id <= f.relationships.size())
        {
            link = &f.relationships[id - 1];
            const auto other = ObjectNumber(q.rival, "L");
            if (other && other <= f.relationships.size())
                rival = &f.relationships[other - 1];
        }
        if (kind == 'G' && id <= f.groups.size())
            group = &f.groups[id - 1];
        if (kind == 'U' && id <= f.transactions.size())
            path = &f.transactions[id - 1];
        if (kind == 'A' && id <= f.actions.size())
            action = &f.actions[id - 1];
        if (kind == 'F' && id <= run.report.files.size())
            object = true;
        if (kind == 'M' || kind == 'X' || kind == 'E')
            for (const auto& l : f.relationships)
            {
                const auto& facts = f.facts[l.id - 1];
                if (kind == 'E')
                {
                    if (id >= l.firstFact && id - l.firstFact < facts.size())
                        fact = &facts[id - l.firstFact];
                }
                else
                {
                    auto matches = [&](const auto& entries)
                    {
                        const auto it = std::ranges::find(entries, id, &RelationExample::id);
                        if (it != entries.end())
                            sample = &*it;
                    };
                    matches(kind == 'M' ? l.examples : l.failures);
                    if (kind == 'X')
                        matches(l.orphans);
                    for (const auto& file : l.external)
                    {
                        matches(kind == 'M' ? file.examples : file.failures);
                        if (kind == 'X')
                            matches(file.orphans);
                    }
                }
                if (sample || fact)
                {
                    link = &l;
                    return;
                }
            }
        if (std::string_view("TRSDPKEX").contains(kind))
        {
            upstream.target = q.target;
            upstream.view = RunView::Detail;
            upstream.offline = true;
            upstream.compact = q.compact;
            upstream.json = q.json;
        }
    }

    Result<void> Check() const
    {
        if (q.target.empty())
            return {};
        if (!upstream.target.empty())
            return RunReportWriter::Check(run, upstream);
        if (q.view == "COMPARE")
        {
            if (!link || !rival)
                return std::unexpected(Error::From(RunFailure::Link));
            if (link->scopeId != rival->scopeId)
                return std::unexpected(Error::From(RunFailure::Scope));
        }
        if (q.file > run.report.files.size())
            return std::unexpected(Error::From(RunFailure::File));
        if (link && q.view == "TRACE")
        {
            if (link->scopeId != q.scope)
                return std::unexpected(Error::From(RunFailure::Scope));
        }
        if (link || path || group || action || object)
            return {};
        return std::unexpected(Error::From(kind == 'L' ? RunFailure::Link : RunFailure::Object));
    }
};

struct Page
{
    std::vector<const RelationExample*> events;
    std::uint64_t total = 0;
    bool needsInput = false;
    Page(const Relationship& l, const AssociationQuery& q)
    {
        if (q.materialized)
        {
            for (const auto& event : l.traces)
                events.push_back(&event);
            total = l.traceTotal;
            return;
        }
        const auto inspect = [&](const auto& list)
        {
            for (const auto& e : list)
            {
                const bool conflict = e.reason == "MULTIPLE_TARGETS" || e.reason == "MULTIPLE_SOURCES" ||
                                      e.reason == "ROLE_CONFLICT" || e.reason == "UNKNOWN_COMPETITOR" ||
                                      e.reason == "AMBIGUOUS_MATCH";
                if (q.view == "CONFLICTS" && !conflict)
                    continue;
                if (q.view == "UNMATCHED" && e.reason != "UNMATCHED_SOURCE" && e.reason != "PREDICTION_MISSED" &&
                    e.reason != "CHILD_ABSENT")
                    continue;
                if (q.view == "TRACE" &&
                    (e.from.context.file + 1 != q.file ||
                     (e.from.ordinal != q.record && e.to.ordinal != q.record &&
                      std::ranges::none_of(e.competitors, [&](const auto& c) { return c.ordinal == q.record; }))))
                    continue;
                if (q.view == "TRACE" && std::ranges::any_of(events,
                                                             [&](const auto* prior) {
                                                                 return prior->from.ordinal == e.from.ordinal &&
                                                                        prior->to.ordinal == e.to.ordinal &&
                                                                        prior->reason == e.reason;
                                                             }))
                    continue;
                if (total++ >= q.offset && (!q.limit || events.size() < q.limit))
                    events.push_back(&e);
            }
        };
        const auto collect = [&](const auto& data)
        {
            if (q.view == "MATCHES" || q.view == "TRACE")
                inspect(data.examples);
            if (q.view != "MATCHES" && q.view != "ORPHANS")
                inspect(data.failures);
        };
        if (q.file <= 1)
        {
            collect(l);
            if (q.view == "ORPHANS" || q.view == "TRACE" || q.view == "COUNTEREXAMPLES")
                inspect(l.orphans);
        }
        for (const auto& file : l.external)
            if (!q.file || q.file == file.file)
            {
                collect(file);
                if (q.view == "ORPHANS" || q.view == "TRACE" || q.view == "COUNTEREXAMPLES")
                    inspect(file.orphans);
            }
        const auto count = [&](const RelationEvidence& stats) -> std::uint64_t
        {
            if (q.view == "MATCHES")
                return stats.prediction.matched;
            if (q.view == "ORPHANS")
                return stats.orphanTargets;
            if (q.view == "CONFLICTS")
                return stats.ambiguous;
            if (q.view == "UNMATCHED")
                return stats.unmatched;
            return stats.unmatched + stats.orphanTargets + stats.ambiguous + stats.unknown + stats.incomplete;
        };
        auto observed = q.file <= 1 ? count(l.discovery) + count(l.validation) : 0;
        for (const auto& file : l.external)
            if (!q.file || q.file == file.file)
                observed += count(file.stats);
        needsInput = q.view == "TRACE" ? events.empty() : observed > total;
        if (q.view != "TRACE")
            total = std::max(total, observed);
    }
};

void Events(Json& out, const Relationship& link, const AssociationQuery& q)
{
    const Page page(link, q);
    out.Put("relation_id", ObjectId('L', link.id));
    out.Put("scope_id", ObjectId('S', link.scopeId));
    if (q.view == "TRACE")
    {
        out.Put("record_ordinal", q.record);
        out.Put("file_id", ObjectId('F', q.file));
        out.Put("trace_status", !page.events.empty() ? "OBSERVED"
                                : page.needsInput    ? "ORIGINAL_INPUT_REQUIRED"
                                                     : "NO_OBSERVATION");
    }
    out.Put("offset", q.offset);
    out.Put("total", page.total);
    out.Put("returned", page.events.size());
    out.Put("omitted", page.total - page.events.size());
    out.Put("original_input_required", page.needsInput);
    out.Put("truncated", page.events.size() < page.total);
    if (q.materialized && q.offset + page.events.size() < page.total)
        out.Put("next_offset", q.offset + page.events.size());
    const auto name = q.view == "MATCHES"     ? "matches"
                      : q.view == "TRACE"     ? "trace"
                      : q.view == "CONFLICTS" ? "conflicts"
                                              : "counterexamples";
    out.List(name, page.events, [](Json& item, auto* e) { agent::LinkExample(item, *e); });
}

void CompareLinks(Json& out, const Relationship& a, const Relationship& b)
{
    out.Put("left", ObjectId('L', a.id));
    out.Put("right", ObjectId('L', b.id));
    out.Put("left_primary_validation", a.validation.prediction.eligible);
    out.Put("right_primary_validation", b.validation.prediction.eligible);
    const auto result = Compare(a, b);
    Difference(out, result);
    if (a.typeId != b.typeId)
    {
        const bool untested = result.limited || !result.common || (!result.leftEdges && !result.rightEdges);
        const bool differ = result.same != result.leftEdges || result.same != result.rightEdges;
        out.Put("type_sensitivity", untested                   ? "INSUFFICIENT_COMPARISON"
                                    : differ                   ? "TYPE_HYPOTHESIS_SENSITIVE"
                                    : (!a.typeId || !b.typeId) ? "TYPE_INDEPENDENT_RELATION"
                                                               : "EQUIVALENT_TYPE_PARTITIONS");
    }
    if (a.rule.key && b.rule.key)
    {
        const auto& x = *a.rule.key;
        const auto& y = *b.rule.key;
        const auto relates = [](Field left, Field right)
        {
            const auto length = [](Field f)
            {
                return f.encoding == Encoding::UInt16BE || f.encoding == Encoding::UInt16LE   ? 2
                       : f.encoding == Encoding::UInt32BE || f.encoding == Encoding::UInt32LE ? 4
                                                                                              : 1;
            };
            return left.anchor == right.anchor && left.offset < right.offset + length(right) &&
                   right.offset < left.offset + length(left);
        };
        if (relates(x.source, y.source) || relates(x.target, y.target))
            out.Put("dependency", "PARTIAL_PROJECTION");
    }
}

void TransactionGraph(Json& out, const Findings& findings, std::size_t budget)
{
    const auto visible = std::min(budget, findings.transactions.size());
    struct Step
    {
        std::size_t transaction;
        std::size_t from;
        std::size_t to;
        std::size_t link;
    };
    std::vector<Step> edges;
    std::map<std::string, std::uint64_t> nodes;
    const auto vertex = [&](const Transaction& t, std::size_t index)
    { return std::format("{}:{}:{}", ObjectId('F', t.file + 1), ObjectId('S', t.scope), t.records.at(index)); };
    for (std::size_t i = 0; i < visible; ++i)
    {
        const auto& t = findings.transactions[i];
        for (std::size_t j = 0; j < t.records.size(); ++j)
            nodes[vertex(t, j)] = t.records[j];
        const bool incoming = t.pattern == "FAN_IN" || t.pattern == "MANY_TO_ONE";
        const bool outgoing = t.pattern == "FAN_OUT" || t.pattern == "ONE_TO_MANY";
        for (std::size_t j = 0; j < t.links.size() && j + 1 < t.records.size(); ++j)
            edges.push_back({i, outgoing ? 0 : j, incoming ? t.records.size() - 1 : j + 1, t.links[j]});
    }
    out.List("nodes", nodes,
             [](Json& item, const auto& entry)
             {
                 item.Put("id", entry.first);
                 item.Put("record_ordinal", entry.second);
             });
    out.List("edges", edges,
             [&](Json& item, const Step& edge)
             {
                 const auto& t = findings.transactions[edge.transaction];
                 item.Put("transaction_id", ObjectId('U', edge.transaction + 1));
                 item.Put("relation_id", ObjectId('L', edge.link));
                 item.Put("source", vertex(t, edge.from));
                 item.Put("target", vertex(t, edge.to));
                 item.Put("status", t.status);
             });
    out.List("transactions", findings.transactions | std::views::take(visible),
             [&](Json& item, const auto& t) { Path(item, findings, t); });
    out.Put("truncated", findings.transactionLimit || findings.transactions.size() > visible);
}

void Graph(Json& out, const AnalysisRun& run, const AssociationQuery& q)
{
    const auto& f = *run.relations;
    out.Put("graph_kind", q.view);
    const std::size_t budget = q.compact ? 32 : 16384;
    if (q.view == "TRANSACTION_GRAPH")
        return TransactionGraph(out, f, budget);
    struct Edge
    {
        std::size_t id;
        std::string a, b;
        bool unique;
        bool validation;
    };
    std::vector<Edge> edges;
    std::map<std::string, std::uint64_t> nodes;
    bool limited = false;
    for (const auto& l : f.relationships)
    {
        if (l.disposition == "REJECTED")
            continue;
        const auto& r = l.rule;
        if (edges.size() >= budget)
        {
            limited = true;
            break;
        }
        if (q.view == "TYPE_GRAPH")
        {
            if (!l.typeId || !r.source || !r.target || (r.kind == Kind::Contains && !l.parentTypeId))
                continue;
            auto node = [&](std::size_t t, std::size_t c, const EndpointGuard& guard)
            {
                std::string name = ObjectId('T', t) + "/";
                std::uint64_t count = 0;
                const auto append = [&](std::size_t id)
                {
                    if (!name.ends_with('/'))
                        name += ",";
                    name += ObjectId('C', id);
                    count += run.report.hypotheses.at(t - 1).types.at(id - 1).count;
                };
                if (guard.categories.empty())
                    append(c);
                else
                    for (auto category : guard.categories)
                        append(category);
                nodes[name] = count;
                return name;
            };
            edges.push_back({l.id, node(l.parentTypeId ? l.parentTypeId : l.typeId, r.source, r.sourceCondition),
                             node(l.typeId, r.target, r.targetCondition), false, false});
            continue;
        }
        auto add = [&](const auto& entries)
        {
            for (const auto& d : entries)
            {
                if ((r.kind == Kind::Pair && !d.unique) ||
                    (d.state != Outcome::Matched && d.state != Outcome::Ambiguous))
                    continue;
                const auto name = [&](std::size_t scope, std::uint64_t number)
                { return std::format("{}:{}:{}", ObjectId('F', d.file + 1), ObjectId('S', scope), number); };
                const auto from = r.kind == Kind::Contains ? run.report.scopes[l.scopeId - 1].parentId : l.scopeId;
                auto bits = r.key ? d.targets : 0;
                do
                {
                    if (edges.size() >= budget)
                    {
                        limited = true;
                        return;
                    }
                    const auto target = bits ? d.ordinal + 1 + std::countr_zero(bits) : d.target;
                    if (bits)
                        bits &= bits - 1;
                    auto a = name(from, d.ordinal), b = name(l.scopeId, target);
                    nodes[a] = d.ordinal;
                    nodes[b] = target;
                    edges.push_back({l.id, std::move(a), std::move(b), d.unique, d.validation});
                } while (bits);
            }
        };
        add(l.decisions);
        limited |= l.limited;
        for (const auto& x : l.external)
        {
            add(x.decisions);
            limited |= x.limited;
        }
    }
    std::map<std::string, FlowNode> topology;
    std::set<std::string> linked;
    if (q.view == "TYPE_GRAPH")
    {
        for (const auto& e : edges)
        {
            linked.insert(e.a);
            linked.insert(e.b);
        }
        for (const auto& h : run.report.hypotheses)
        {
            const std::string prefix = ObjectId('T', h.id) + "/";
            const auto view = DescribeFlow(h);
            for (const auto& node : view)
            {
                const auto name = prefix + ObjectId('C', node.category);
                if (nodes.size() >= budget && !nodes.contains(name))
                {
                    limited = true;
                    continue;
                }
                nodes[name] = h.types.at(node.category - 1).count;
                topology.emplace(name, node);
            }
        }
        out.Put("state_basis", "OBSERVED_TYPE_TRANSITIONS");
        out.Put("descriptive_only", true);
    }
    out.List("nodes", nodes,
             [&](Json& item, const auto& n)
             {
                 item.Put("id", n.first);
                 item.Put(q.view == "TYPE_GRAPH" ? "count" : "record_ordinal", n.second);
                 if (const auto it = topology.find(n.first); it != topology.end())
                 {
                     const auto& node = it->second;
                     item.Put("segment_starts", node.starts);
                     item.Put("segment_ends", node.ends);
                     item.Put("predecessors", node.incoming);
                     item.Put("successors", node.outgoing);
                     item.Put("cyclic", node.cyclic);
                     item.Put("transition_component",
                              n.first.substr(0, n.first.find('/') + 1) + ObjectId('C', node.component));
                     item.Put("isolated_in_view", !linked.contains(n.first));
                 }
             });
    out.List("edges", edges,
             [&](Json& item, const Edge& e)
             {
                 const auto& l = f.relationships[e.id - 1];
                 item.Put("relation_id", ObjectId('L', l.id));
                 item.Put("scope_id", ObjectId('S', l.scopeId));
                 item.Put("kind", MethodName(l.rule.kind));
                 item.Put("source", e.a);
                 item.Put("target", e.b);
                 item.Put("evidence", Grade(l.support));
                 if (q.view == "TYPE_GRAPH")
                 {
                     item.Put("matches", l.validation.prediction.matched);
                     item.Put("unique_pairs", l.validation.unique);
                 }
                 else
                 {
                     item.Put("validation", e.validation);
                     item.Put("unique", e.unique);
                 }
             });
    out.Put("truncated", limited);
}
void Machine(Json& out, const Lookup& find)
{
    const auto& run = find.run;
    const auto& f = find.f;
    const auto& q = find.q;
    if (q.view == "FULL")
        agent::RelationContext(out, run);
    Meta(out, run, q);
    if (q.view == "FULL" || q.view == "SUMMARY")
        return Overview(out, run, q);
    if (q.view.ends_with("_GRAPH"))
        return Graph(out, run, q);
    if (!find.upstream.target.empty())
    {
        out.Object("upstream", [&](Json& entry) { agent::Upstream(entry, run, find.upstream); });
        return;
    }
    if (q.view == "COMPARE")
        return CompareLinks(out, *find.link, *find.rival);
    if (find.sample)
    {
        out.Put("relation_id", ObjectId('L', find.link->id));
        agent::LinkExample(out, *find.sample);
    }
    else if (find.fact)
        Fact(out, *find.link, *find.fact, find.id - find.link->firstFact);
    else if (find.path)
        Path(out, f, *find.path);
    else if (find.group)
    {
        Group(out, f, *find.group);
        out.List("members", find.group->members,
                 [&](Json& item, std::size_t id) { Card(item, f, f.relationships[id - 1]); });
    }
    else if (find.action)
        Action(out, run, q, *find.action);
    else if (find.object)
    {
        out.Put("file_id", q.target);
        out.Put("name", run.report.files[find.id - 1]);
        out.Put("context_ranges", run.report.contextRanges[find.id - 1]);
        out.Put("role", find.id == 1 ? "PRIMARY" : "VALIDATION");
    }
    else if (find.link)
    {
        if (q.view == "DETAIL")
            agent::LinkDetail(out, run, *find.link);
        else if (q.view == "EVIDENCE")
        {
            const auto& l = *find.link;
            out.Put("kind", MethodName(l.rule.kind));
            out.Put("evidence", Grade(l.support));
            out.Put("local_evidence", Grade(l.localSupport));
            out.Object("validation", [&](Json& item) { agent::LinkStats(item, l.validation); });
            Profile(out, run, l);
        }
        else
            return Events(out, *find.link, q);
        Actions(out, run, q);
    }
}

void PrintEvent(std::ostream& out, const RelationExample& event)
{
    const auto end = [](const Endpoint& point, ByteRange span)
    { return !span.Size() ? std::string{"-"} : std::format("#{} [{}, {})", point.ordinal, span.begin, span.end); };
    std::println(out, "  {}  {}  {} → {}  {}  {}", event.id ? ObjectId(event.failure ? 'X' : 'M', event.id) : "-",
                 ObjectId('F', event.from.context.file + 1), end(event.from, event.source), end(event.to, event.target),
                 event.validation ? "held out" : "discovery",
                 event.reason.empty() ? (event.unique ? "UNIQUE" : "MATCH") : event.reason);
    if (event.value)
    {
        std::print(out, "      Key {:X} [{}, {})", *event.value, event.sourceField.begin, event.sourceField.end);
        if (event.other)
            std::print(out, " → {:X} [{}, {})", *event.other, event.targetField.begin, event.targetField.end);
        out << '\n';
    }
    for (const auto& c : event.competitors)
        std::println(out, "      {}  #{} [{}, {})", c.reason, c.ordinal, c.raw.begin, c.raw.end);
}

void PrintTransaction(std::ostream& out, const Findings& f, const Transaction& path)
{
    std::println(out, "{}  {}  {}  {}  {}  {}", ObjectId('U', &path - f.transactions.data() + 1),
                 ObjectId('F', path.file + 1), ObjectId('S', path.scope), path.pattern, path.status,
                 Grade(path.support));
    std::print(out, "  Records");
    for (auto number : path.records)
        std::print(out, "  #{}", number);
    std::print(out, "   Rules");
    for (auto id : path.links)
        std::print(out, "  {}", ObjectId('L', id));
    out << '\n';
}

void PrintGraph(std::ostream& out, const Findings& f, std::string_view view)
{
    std::println(out, "{}", view);
    if (view == "TRANSACTION_GRAPH")
    {
        for (const auto& path : f.transactions | std::views::take(32))
            PrintTransaction(out, f, path);
        if (f.transactionLimit || f.transactions.size() > 32)
            std::println(out, "  Preview limited. Inspect individual transaction IDs or use --format=json.");
        return;
    }
    unsigned shown = 0;
    for (const auto& l : f.relationships)
    {
        if (l.disposition == "REJECTED")
            continue;
        const auto& r = l.rule;
        if (view == "TYPE_GRAPH")
        {
            if (!l.typeId || !r.source || !r.target || (r.kind == Kind::Contains && !l.parentTypeId))
                continue;
            std::println(out, "  {}  {}/{} → {}/{}  {}  {}", ObjectId('L', l.id),
                         ObjectId('T', l.parentTypeId ? l.parentTypeId : l.typeId), ObjectId('C', r.source),
                         ObjectId('T', l.typeId), ObjectId('C', r.target), MethodName(r.kind), Grade(l.support));
            ++shown;
        }
        else
            for (const auto& entry : l.decisions)
            {
                if (!entry.target || (r.kind == Kind::Pair && !entry.unique))
                    continue;
                std::println(out, "  {}  {}  {}  #{} → #{}  {}", ObjectId('L', l.id), ObjectId('F', entry.file + 1),
                             ObjectId('S', l.scopeId), entry.ordinal, entry.target,
                             entry.unique                        ? "UNIQUE"
                             : entry.state == Outcome::Ambiguous ? "AMBIGUOUS"
                                                                 : "MATCH");
                if (++shown >= 32)
                    break;
            }
        if (shown >= 32)
        {
            std::println(out, "  First 32 edges. Use --format=json for the complete retained graph.");
            return;
        }
    }
}

void PrintDelta(std::ostream& out, const Contrast& c)
{
    std::println(out, "  {}  Common {}  Same {}  Different {}  Only here {}  Only there {}", c.kind, c.common, c.same,
                 c.different, c.left, c.right);
    if (c.window)
        std::println(out, "    Window {}   Observations {}  Unique {}", c.window, c.totals.eligible, c.totals.unique);
    if (c.limited)
        std::println(out, "    Comparison limited by retained origins.");
    for (std::size_t i = 0; i + 1 < c.disagreements.size(); i += 2)
        std::println(out, "    {}  #{} → #{} / #{}", ObjectId('F', c.disagreements[i].file + 1),
                     c.disagreements[i].ordinal, c.disagreements[i].target, c.disagreements[i + 1].target);
}

void Human(std::ostream& out, const Lookup& find)
{
    const auto& q = find.q;
    const auto& run = find.run;
    const auto& f = find.f;
    if (!find.upstream.target.empty())
        return RunReportWriter::Write(out, run, find.upstream);
    std::println(out, "Relation run  {}    {}", run.state.id, q.offline ? "QUERY" : f.mode);
    std::println(out, "Relation conclusion  {}    Search  {}", f.targeted ? "-" : f.conclusion,
                 f.targeted                ? "NOT_REQUESTED"
                 : f.search.limits.empty() ? "COMPLETE"
                                           : "SEARCH_INCOMPLETE");
    const auto describe = [&](const Relationship& l)
    {
        const auto& r = l.rule;
        const auto& e = l.validation;
        std::println(out, "{}  {}  {}    {} → {}    {}  {}", ObjectId('L', l.id), MethodName(r.kind),
                     ObjectId('S', l.scopeId), r.source ? ObjectId('C', r.source) : "*",
                     r.target ? ObjectId('C', r.target) : "*", Grade(l.support), l.disposition);
        if (r.key)
            std::println(out, "  Keys  {} → {}    Window  {}", Selector(r, true), Selector(r, false), r.window);
        std::println(out, "  Held out  {}/{}    Unique  {}    Ambiguous  {}    Unmatched  {}    Orphans  {}",
                     e.prediction.matched, e.prediction.eligible, e.unique, e.ambiguous, e.unmatched, e.orphanTargets);
        if (e.prediction.controls)
            std::println(out, "  Background  {}/{}    Independent gain  {:+.2f}%", e.prediction.background,
                         e.prediction.controls, 100 * e.IndependentGain());
    };
    if (q.view == "FULL" || q.view == "SUMMARY")
    {
        if (q.view == "FULL")
            agent::RelationTable(out, run);
        std::println(out, "\n{} relationships in {} groups, {} transaction samples", f.relationships.size(),
                     f.groups.size(), f.transactions.size());
        for (auto* link : Preview(run))
            describe(*link);
        std::size_t next = 0;
        for (const auto& step : f.actions | std::views::take(3))
            std::println(out, "  {}  {}  {}", ObjectId('A', ++next), step.kind, step.reason);
        return;
    }
    if (find.link && (q.view == "DETAIL" || q.view == "EVIDENCE") && find.kind == 'L')
    {
        describe(*find.link);
        for (const auto& item : f.facts[find.id - 1])
            std::println(out, "  {}  {:<15}  {}  {}",
                         ObjectId('E', find.link->firstFact + (&item - f.facts[find.id - 1].data())), item.direction,
                         item.code, item.reference);
        for (const auto& x : find.link->external)
            std::println(out, "  {}  Framing {}  Type {}  Relation {}", ObjectId('F', x.file), x.framing, x.types,
                         x.status);
        const auto& stats = find.link->significance;
        std::println(out, "  Permutations {}   Adjusted p {}", stats.trials,
                     stats.adjusted ? std::format("{:.4f}", *stats.adjusted) : "-");
        for (const auto& c : find.link->contrasts)
            PrintDelta(out, c);
        if (q.view == "DETAIL")
        {
            std::println(out, "\n  Matches");
            for (const auto& item : find.link->examples)
                PrintEvent(out, item);
            std::println(out, "  Failures and competing origins");
            for (const auto& item : find.link->failures)
                PrintEvent(out, item);
            for (const auto& item : find.link->orphans)
                PrintEvent(out, item);
        }
        return;
    }
    if (q.view.ends_with("_GRAPH"))
        return PrintGraph(out, f, q.view);
    std::println(out, "{}  {}", q.view, q.target);
    if (find.sample)
        PrintEvent(out, *find.sample);
    else if (find.fact)
    {
        std::println(out, "  {}  {}  {}  {}  {}", ObjectId('L', find.link->id), find.fact->direction, find.fact->code,
                     find.fact->source, find.fact->effect);
        if (find.fact->observed)
            std::println(out, "  Observed {}    Threshold {}", *find.fact->observed,
                         find.fact->threshold ? std::format("{}", *find.fact->threshold) : "-");
    }
    else if (find.action)
    {
        const auto& action = *find.action;
        std::println(out, "  {}  {}  {}  {}", action.kind, action.priority, action.cost, action.state);
        if (action.target)
            std::println(out, "  Relation  {}  {}", ObjectId('L', action.target), action.reference);
        std::println(out, "  Reason  {}    Expected  {}", action.reason, action.observation);
    }
    else if (find.object)
        std::println(out, "  {}  {}    Context ranges {}", run.report.files[find.id - 1],
                     find.id == 1 ? "PRIMARY" : "VALIDATION", run.report.contextRanges[find.id - 1]);
    else if (find.path)
        PrintTransaction(out, f, *find.path);
    else if (find.group)
    {
        std::println(out, "  {}  Representative {}", find.group->decision, ObjectId('L', find.group->representative));
        for (auto id : find.group->members)
            describe(f.relationships[id - 1]);
    }
    else if (find.rival)
    {
        describe(*find.link);
        describe(*find.rival);
        PrintDelta(out, Compare(*find.link, *find.rival));
    }
    else if (find.link)
    {
        const Page page(*find.link, q);
        std::println(out, "  Showing {} of {} events", page.events.size(), page.total);
        for (const auto* event : page.events)
            PrintEvent(out, *event);
        if (page.needsInput)
            std::println(out, "  Supply the referenced capture for additional original observations.");
    }
}
} // namespace

void agent::LinkAudit(Json& root, const AnalysisRun& run, const Relationship& link)
{
    Profile(root, run, link);
}

Result<void> RelationReportWriter::Check(const AnalysisRun& run, const AssociationQuery& q)
{
    if (!run.relations)
        return std::unexpected(Error::From(RunFailure::Kind));
    return Lookup(run, q).Check();
}

void RelationReportWriter::Write(std::ostream& out, const AnalysisRun& run, const AssociationQuery& q)
{
    const Lookup find(run, q);
    if (q.lines)
    {
        const Page page(*find.link, q);
        for (const auto* event : page.events)
        {
            Json(out).Nested(
                [&](Json& item)
                {
                    item.Put("run_id", run.state.id);
                    item.Put("relation_id", q.target);
                    item.Put("scope_id", ObjectId('S', find.link->scopeId));
                    agent::LinkExample(item, *event);
                });
            out << '\n';
        }
        return;
    }
    if (!q.json)
        return Human(out, find);
    Json(out).Nested([&](Json& root) { Machine(root, find); });
    out << '\n';
}
} // namespace protolens::cli
