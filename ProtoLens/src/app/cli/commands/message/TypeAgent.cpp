// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Present indexed rule evidence and bounded, directly queryable agent
 * views.
 */
module protolens.cli.commands.message.reports;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.run;
import protolens.analysis.message.validation;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.cli.commands.message.evidence;

namespace protolens::cli
{
namespace
{
using namespace analysis::message;
using namespace analysis::message::type;
using namespace evidence;

constexpr std::array views{"FULL", "SUMMARY", "DETAIL", "EVIDENCE", "COUNTEREXAMPLES"};
constexpr std::array outcomes{"ASSIGNED",  "UNSEEN_VALUE", "MISSING_FIELD", "UNKNOWN_VALUE",
                              "AMBIGUOUS", "UNCLASSIFIED", "NOT_APPLICABLE"};

std::string Canonical(const TypeRule& rule)
{
    if (const auto* field = std::get_if<Field>(&rule))
        return Expression(*field);
    if (const auto* pair = std::get_if<CompositeRule>(&rule))
        return Expression(pair->major) + "," + Expression(pair->minor);
    return Describe(rule);
}

const RuleAudit& Primary(const AnalysisRun& run, const TypeHypothesis& h)
{
    const auto& audits = run.report.audits;
    const auto found =
        std::ranges::find_if(audits, [&](const auto& audit)
                             { return audit.hypothesis == h.id && audit.rule.trial == h.rules.front().trial; });
    return audits.at(static_cast<std::size_t>(found - audits.begin()));
}

std::vector<const RuleAudit*> Rules(const AnalysisRun& run, std::string_view target)
{
    const auto id = ObjectNumber(target, "TR");
    std::vector<const RuleAudit*> result;
    if (!id)
        return result;
    if (target.front() == 'R')
    {
        if (id <= run.report.audits.size())
            result.push_back(&run.report.audits[id - 1]);
        return result;
    }
    if (id > run.report.hypotheses.size())
        return result;
    result.push_back(&Primary(run, run.report.hypotheses[id - 1]));
    for (const auto& audit : run.report.audits)
        if (audit.hypothesis == id && &audit != result.front())
            result.push_back(&audit);
    return result;
}

std::size_t FailureBase(const AnalysisRun& run, const RuleAudit& audit)
{
    std::size_t base = 0;
    for (const RuleAudit& other : run.report.audits)
    {
        if (other.id == audit.id)
            break;
        base += other.failures.examples.size();
    }
    return base;
}

std::size_t DependencyBase(const AnalysisRun& run, std::size_t scope)
{
    std::size_t base = 0;
    for (std::size_t i = 0; i + 1 < scope; ++i)
        base += run.report.diagnostics.at(i).dependencies.size();
    return base;
}

void Include(std::vector<std::string>& list, const std::string& item)
{
    if (!std::ranges::contains(list, item))
        list.push_back(item);
}

void Reasons(Json& object, const Explanation& chain, bool compact)
{
    std::vector<std::string> positive, negative, gaps, refs;
    for (const auto& fact : chain.facts)
    {
        if (fact.direction == "SUPPORTING")
            Include(positive, fact.code);
        else if (fact.direction == "CONTRADICTING")
            Include(negative, fact.code);
        else if (fact.direction == "GAP")
            Include(gaps, fact.code);
        refs.push_back(ObjectId('E', fact.id));
    }
    object.Put("supporting_evidence", positive);
    object.Put("contradicting_evidence", negative);
    object.Put("evidence_gaps", gaps);
    object.Put("alternative_explanations", chain.alternatives);
    const auto put = [&](std::string_view name, const std::vector<std::string>& values)
    {
        if (!compact || values.size() <= 12)
            object.Put(name, values);
        else
        {
            object.Put(name, std::vector<std::string>(values.begin(), values.begin() + 12));
            object.Put(std::string(name) + "_omitted", values.size() - 12);
        }
    };
    put("related_dependencies", chain.dependencies);
    put("related_periodic", chain.periodic);
    put("related_checksums", chain.checksums);
    put("evidence_refs", refs);
}

void Observation(Json& object, const Fact& fact, bool compact = false)
{
    object.Put("id", ObjectId('E', fact.id));
    object.Put("code", fact.code);
    if (!compact)
    {
        object.Put("direction", fact.direction);
        object.Put("source", fact.source);
    }
    object.Put("effect", fact.effect);
    if (!fact.reference.empty())
        object.Put("reference", fact.reference);
    if (fact.component)
        object.Put("component", *fact.component);
    if (!compact)
    {
        if (!fact.field.empty())
            object.Put("field", fact.field);
        if (!fact.basis.empty())
            object.Put("basis", fact.basis);
        if (fact.eligible)
        {
            object.Put("comparable", fact.eligible);
            object.Put("matched", fact.matches);
        }
    }
    if (fact.observed)
        object.Put("observed", *fact.observed);
    if (fact.threshold)
        object.Put("threshold", *fact.threshold);
}

void Example(Json& object, const TypeExample& sample, std::size_t id, const RuleAudit& audit)
{
    object.Put("id", ObjectId('X', id));
    object.Put("rule_id", ObjectId('R', audit.id));
    object.Put("scope_id", ObjectId('S', audit.scopeId));
    object.Put("file_id", ObjectId('F', sample.file + 1));
    object.Put("record_ordinal", sample.ordinal);
    object.Range("record_range", sample.range);
    if (sample.parent.Size())
        object.Range("parent_range", sample.parent);
    object.Put("dataset", sample.file ? "EXTERNAL" : sample.validation ? "VALIDATION" : "DISCOVERY");
    object.Put("reason", sample.reason);
    object.Put("assignment", outcomes[std::to_underlying(sample.state)]);
    if (sample.label)
        object.Put("class_id", ObjectId('C', sample.label));
    if (sample.state == Assignment::Assigned || sample.state == Assignment::UnseenValue)
        object.Put("value", sample.value);
    auto indices = std::views::iota(std::size_t{0}, sample.fields.size()) |
                   std::views::filter([&](std::size_t part)
                                      { return sample.fields[part].Size() != 0 || sample.operands[part].has_value(); });
    object.List("selector", indices,
                [&](Json& item, std::size_t part)
                {
                    if (sample.operands[part])
                        item.Put("expression", Expression(*sample.operands[part]));
                    if (sample.fields[part].Size())
                    {
                        item.Range("raw_range", sample.fields[part]);
                        if (std::holds_alternative<Field>(audit.rule.rule) ||
                            std::holds_alternative<CompositeRule>(audit.rule.rule) ||
                            std::holds_alternative<Hierarchy>(audit.rule.rule) ||
                            std::holds_alternative<ConditionalField>(audit.rule.rule))
                            item.Put("value", sample.parts[part]);
                    }
                });
    if (sample.target)
        object.Object("target",
                      [&](Json& target)
                      {
                          TargetDescription(target, *sample.target);
                          if (sample.witnessRange.Size())
                              target.Range("raw_range", sample.witnessRange);
                          target.Integer("expected", sample.expected);
                          target.Integer("observed", sample.observed);
                      });
    object.Put("hex", sample.preview);
}

void Errors(Json& object, const AnalysisRun& run, const RuleAudit& audit, std::size_t limit)
{
    const auto& failures = audit.failures;
    std::uint64_t total = 0;
    object.Object("by_reason",
                  [&](Json& reasons)
                  {
                      for (const auto& [cause, count] : failures.reasons)
                      {
                          total += count;
                          reasons.Put(cause, count);
                      }
                  });
    const auto shown = std::min(limit, failures.examples.size());
    object.Put("total_events", total);
    object.Put("affected_records", failures.records);
    object.Put("retained", failures.examples.size());
    object.Put("shown", shown);
    object.Put("omitted", total - shown);
    object.Put("truncated", total > shown);
    std::size_t index = FailureBase(run, audit);
    object.List("examples", std::span(failures.examples).first(shown),
                [&](Json& item, const auto& sample) { Example(item, sample, ++index, audit); });
}

void SummaryRule(Json& object, const AnalysisRun& run, const RuleAudit& audit)
{
    const auto& v = audit.validation;
    const auto& chain = run.explanations[audit.id - 1];
    object.Put("rule_id", ObjectId('R', audit.id));
    object.Put("scope_id", ObjectId('S', audit.scopeId));
    object.Put("selector", Canonical(audit.rule.rule));
    object.Put("method", Method(audit.rule.rule));
    object.Put("disposition", audit.disposition);
    object.Put("evidence", signals::Strength(audit.rule.support));
    object.Put("types", audit.rule.values.size());
    object.Put("independent_targets", v.independentTargets);
    object.Number("independent_gain", v.aggregate.controls ? std::optional<double>{v.independentGain} : std::nullopt);
    object.Number("adjusted_p", v.permutation.adjustedP);
    std::vector<std::string> risks;
    if (audit.disposition == "REJECTED" || audit.disposition == "NOT_EVALUATED")
    {
        object.Put("reasons", audit.rule.reasons);
        if (audit.stage != "VALIDATION")
            object.Put("validation_status", "NOT_RUN");
        for (const auto& reason : audit.rule.reasons)
            Include(risks, reason);
    }
    for (const auto& fact : chain.facts)
        if (fact.direction == "CONTRADICTING" || fact.direction == "GAP")
            Include(risks, fact.code);
    if (risks.size() > 5)
    {
        object.Put("risks_omitted", risks.size() - 5);
        risks.resize(5);
    }
    object.Put("risks", risks);
    if (audit.origin)
        object.Put("origin_rule", ObjectId('R', audit.origin));
}

void Candidate(Json& object, const AnalysisRun& run, const TypeHypothesis& h)
{
    const auto& primary = Primary(run, h);
    object.Put("id", ObjectId('T', h.id));
    object.Put("rank", h.id);
    object.Put("primary_rule", ObjectId('R', primary.id));
    SummaryRule(object, run, primary);
    object.Put("equivalent_rules", h.rules.size() - 1);
    object.Put("selector_unique", h.rules.size() == 1);
}

void Validation(Json& object, const AnalysisRun& run, const RuleAudit& audit, bool compact)
{
    const auto& v = audit.validation;
    object.Put("status", audit.stage == "VALIDATION" ? "COMPLETED" : "NOT_RUN");
    object.Put("records", v.records);
    object.Put("classified", v.classified);
    object.Put("coverage", Rate(v.classified, v.applicable));
    if (compact)
    {
        object.Put("independent_rows", v.independentRows);
        object.Put("independent_targets", v.independentTargets);
        object.Number("independent_gain",
                      v.aggregate.controls ? std::optional<double>{v.independentGain} : std::nullopt);
        object.Put("control_matches", v.aggregate.background);
        object.Put("control_trials", v.aggregate.controls);
        Permutations(object, v.permutation);
        object.List("targets", v.structural,
                    [](Json& item, const Separation& test)
                    {
                        TargetDescription(item, test.target);
                        item.Number("separation", test.separation);
                        item.Put("informative", test.informative);
                    });
        object.List("checks", v.checks | std::views::take(8),
                    [](Json& item, const ValidationCheck& check)
                    {
                        item.Put("kind", check.kind);
                        item.Put("status", check.status);
                        item.Put("records", check.records);
                        if (!check.file.empty())
                            item.Put("file", check.file);
                    });
        object.Put("checks_omitted", v.checks.size() > 8 ? v.checks.size() - 8 : 0);
    }
    else
        StructuralTests(object, v);
    object.Object(
        "statistical_context",
        [&](Json& stats)
        {
            stats.Put("selection_mode", audit.purpose == "REPLAY" ? "FROZEN_REPLAY"
                                        : run.state.adaptive      ? "POST_SELECTION"
                                                                  : audit.purpose);
            stats.Put("comparison_family_id",
                      std::format("{}/S{:03}", audit.comparisonRun.empty() ? run.state.id : audit.comparisonRun,
                                  audit.scopeId));
            stats.Put("original_comparisons", v.permutation.comparisons);
            stats.Put("current_comparisons", audit.purpose == "REPLAY"
                                                 ? run.state.scopes.at(audit.scopeId - 1).models.size()
                                                 : v.permutation.comparisons);
            stats.Number("original_adjusted_p", v.permutation.adjustedP);
            stats.Put("held_out_reused", audit.origin != 0 || run.state.adaptive);
            const bool stable =
                !audit.rule.external.empty() &&
                std::ranges::all_of(audit.rule.external, [](const auto& result) { return result.status == "PASSED"; });
            stats.Put("independent_confirmation", stable);
            stats.Put("confirmation_status", stable               ? "EXTERNALLY_VALIDATED"
                                             : run.state.adaptive ? "EXPLORATORY"
                                             : audit.origin       ? "REPRODUCED"
                                                                  : "PRIMARY_ONLY");
        });
    if (!audit.phases.empty())
    {
        std::size_t phase = 0;
        object.Put("phase_period", audit.phases.size());
        object.Put("phases_omitted", compact && audit.phases.size() > 8 ? audit.phases.size() - 8 : 0);
        object.List("phase_results", audit.phases | std::views::take(compact ? 8 : 4096),
                    [&](Json& item, const Prediction& p)
                    {
                        item.Put("phase", phase++);
                        Evidence(item, p);
                        item.Number("residual_gain", p.controls ? std::optional<double>{p.Gain()} : std::nullopt);
                    });
    }
}

void Decisions(Json& object, const AnalysisRun& run, const RuleAudit& audit)
{
    std::vector<std::string> steps;
    if (audit.origin)
    {
        steps.emplace_back("RESTORED");
        if (audit.purpose == "CONDITIONAL")
            steps.emplace_back("PHASE_CONTROL");
        if (run.state.scopes.at(audit.scopeId - 1).primaryReused)
            steps.emplace_back("PRIMARY_REUSED");
    }
    else
    {
        steps.emplace_back(audit.purpose == "DISCOVERED" ? "GENERATED" : "SPECIFIED");
        if (audit.stage == "VALIDATION" || audit.rule.observations)
            steps.push_back("DECODED");
        if (!audit.rule.roles.empty() || audit.stage == "VALIDATION")
            steps.push_back("ROLE_ANALYZED");
        if (!audit.rule.dependencies.empty() || audit.stage == "VALIDATION")
            steps.push_back("DEPENDENCY_CHECKED");
        if (audit.stage == "VALIDATION")
            steps.append_range(std::array{"SCREENED", "FROZEN"});
    }
    if (audit.stage == "VALIDATION")
    {
        if (run.state.appended)
            steps.emplace_back("EXTERNAL_VALIDATION");
        if (!run.state.scopes.at(audit.scopeId - 1).primaryReused)
            steps.emplace_back("VALIDATED");
        if (!std::ranges::contains(audit.rule.reasons, "INCOMPATIBLE_FRAMING"))
            steps.emplace_back("ASSESSED");
    }
    steps.push_back(audit.disposition);
    if (audit.hypothesis && Primary(run, run.report.hypotheses.at(audit.hypothesis - 1)).id != audit.id)
        steps.push_back("EQUIVALENT");
    object.Put("decision_path", steps);
    object.Put("stage", audit.stage);
    object.Put("disposition", audit.disposition);
}

void RuleDetails(Json& object, const AnalysisRun& run, const RuleAudit& audit, const RunQuery& query)
{
    const auto& chain = run.explanations.at(audit.id - 1);
    object.Put("rule_id", ObjectId('R', audit.id));
    object.Put("scope_id", ObjectId('S', audit.scopeId));
    if (audit.hypothesis)
        object.Put("hypothesis_id", ObjectId('T', audit.hypothesis));
    object.Put("rule_key", chain.key);
    object.Put("purpose", audit.purpose);
    object.Put("selector", Canonical(audit.rule.rule));
    object.Put("method", Method(audit.rule.rule));
    object.Put("evidence", signals::Strength(audit.rule.support));
    if (audit.origin)
        object.Object("origin",
                      [&](Json& item)
                      {
                          item.Put("run_id", run.state.parent);
                          item.Put("rule_id", ObjectId('R', audit.origin));
                          if (audit.parentHypothesis)
                              item.Put("hypothesis_id", ObjectId('T', audit.parentHypothesis));
                      });
    Decisions(object, run, audit);
    Reasons(object, chain, query.compact);
    std::vector<const Fact*> displayed;
    std::set<std::string> codes;
    for (const auto& fact : chain.facts)
        if (!query.compact || codes.insert(fact.code).second)
            displayed.push_back(&fact);
    object.Put("evidence_chain_omitted", chain.facts.size() - displayed.size());
    object.List("evidence_chain", displayed,
                [&](Json& item, const Fact* fact) { Observation(item, *fact, query.compact); });
    if (!query.compact || query.view == RunView::Detail)
        object.Object("expression", [&](Json& expression) { Selector(expression, audit.rule.rule); });
    if (!query.compact || audit.rule.ablation)
        RuleTests(object, audit.rule);
    object.Put("observations", audit.rule.observations);
    if (!audit.branches.empty())
    {
        const std::size_t n = query.compact ? std::min<std::size_t>(6, audit.branches.size()) : audit.branches.size();
        object.Put("branches_omitted", audit.branches.size() - n);
        object.List("conditional_contribution", audit.branches | std::views::take(n),
                    [](Json& branch, const auto& entry)
                    {
                        const auto& c = entry.second;
                        branch.Put("major", entry.first);
                        branch.Put("subtypes", c.support.size());
                        branch.Put("eligible_records", c.records);
                        branch.Number("incremental_gain", c.comparison.controls
                                                              ? std::optional<double>{c.comparison.Gain()}
                                                              : std::nullopt);
                        branch.Put("status", c.Status());
                    });
    }
    if (!query.compact || query.view == RunView::Detail)
    {
        object.Put("class_values", audit.rule.values);
        object.Object("assignments",
                      [&](Json& item)
                      {
                          for (std::size_t i = 0; i < audit.assignments.size(); ++i)
                              item.Put(outcomes[i], audit.assignments[i]);
                      });
        object.Object("order", [&](Json& item) { Order(item, audit.order); });
    }
    object.Object("validation", [&](Json& item) { Validation(item, run, audit, query.compact); });
    const auto total = audit.excluded.size();
    const auto shown = query.compact ? std::min<std::size_t>(total, 4) : total;
    object.Put("excluded_targets_omitted", total - shown);
    object.List("excluded_targets", std::span(audit.excluded).first(shown),
                [&](Json& item, const TargetExclusion& excluded)
                {
                    TargetDescription(item, excluded.target);
                    item.Put("reason", excluded.reason);
                    std::vector<std::string> path;
                    const auto base = DependencyBase(run, audit.scopeId);
                    for (std::size_t index : excluded.path)
                        path.push_back(ObjectId('D', base + index));
                    item.Put("dependency_path", path);
                });
    object.Object("counterexamples",
                  [&](Json& item) { Errors(item, run, audit, query.compact ? 0 : MessageBudget::Failures); });
}

void Action(Json& object, const AnalysisRun& run, const RunQuery& query, const NextAction& action)
{
    const std::string id = ObjectId('A', action.id);
    object.Put("action_id", id);
    object.Put("action", action.kind);
    if (action.target)
        object.Put("target", ObjectId('R', action.target));
    if (action.scope)
        object.Put("scope_id", ObjectId('S', action.scope));
    object.Put("reason", action.reason);
    if (!action.reference.empty())
        object.Put("reference", action.reference);
    std::vector<std::string> causes;
    if (action.target)
        for (const auto& fact : run.explanations.at(action.target - 1).facts)
            if (fact.code == action.reason || (!action.reference.empty() && fact.reference == action.reference))
            {
                causes.push_back(ObjectId('E', fact.id));
                if (query.compact)
                    break;
            }
    object.Put("evidence_refs", causes);
    object.Put("priority", action.priority);
    object.Put("confidence", action.reason == "CHECKSUM_CONFIRMED" || action.kind == "INSPECT_COUNTEREXAMPLES" ? "HIGH"
                             : !causes.empty() ? "MEDIUM"
                                               : "LOW");
    object.Put("cost", action.cost);
    const char* expected = action.period                                 ? "RESIDUAL_PHASE_GAIN"
                           : action.kind == "VERIFY_CHECKSUM_REGION"     ? "STORAGE_AND_COVERAGE_MATCHES"
                           : action.kind == "VERIFY_PERIODIC_IDENTIFIER" ? "SCHEDULE_MATCHES"
                           : action.kind == "ANALYZE_SUBREGION" || action.kind == "EXCLUDE_KNOWN_REGION"
                               ? "INNER_PARTITIONS"
                           : action.kind == "VERIFY_SELECTOR"         ? "INDEPENDENT_GAIN"
                           : action.kind == "ABLATE_COMPONENTS"       ? "INCREMENTAL_GAIN"
                           : action.kind == "VERIFY_SINGLE_COMPONENT" ? "COMPONENT_NECESSITY"
                           : action.kind == "INSPECT_COUNTEREXAMPLES" ? "FAILURE_LOCATIONS"
                           : action.kind == "DISAMBIGUATE_RULES"      ? "SELECTOR_DISAGREEMENT"
                           : action.kind == "COLLECT_MORE_SAMPLES"    ? "ADDITIONAL_SUPPORT"
                           : action.kind == "VALIDATE_EXTERNAL"       ? "CROSS_FILE_STABILITY"
                                                                      : "CONDITIONAL_CONTRIBUTION";
    object.Put("expected_information", std::vector<std::string_view>{expected});
    const bool inspect = action.kind == "INSPECT_COUNTEREXAMPLES";
    std::string state = action.state;
    if (state == "READY" && query.snapshot.empty())
        state = "NEEDS_RUN";
    if (state == "READY" && !inspect && query.input.empty())
        state = "NEEDS_INPUT";
    object.Put("state", state);
    object.Object("parameters",
                  [&](Json& params)
                  {
                      if (action.selector)
                          params.Put("selector", Canonical(*action.selector));
                      if (action.region)
                      {
                          if (action.kind == "EXCLUDE_KNOWN_REGION")
                              params.Range("exclude_region", {0, action.region->begin});
                          params.Put("start", action.region->begin);
                          if (action.region->end == std::numeric_limits<std::uint64_t>::max())
                              params.Put("end", "end");
                          else
                              params.Put("end", action.region->end);
                      }
                      if (action.period)
                      {
                          params.Put("axis", "RECORD_ORDINAL");
                          params.Put("period", action.period);
                          params.Put("phases", "ALL_PHASES");
                          params.Put("reset", "SEQUENCE_BOUNDARY");
                      }
                      if (action.kind == "VERIFY_CHECKSUM_REGION")
                      {
                          for (const auto& h : run.state.scopes.at(action.scope - 1).checksums)
                          {
                              if (ObjectId('K', h.id) != action.reference || h.examples.empty())
                                  continue;
                              params.Range("example_storage", h.examples.front().storage);
                              params.List("example_coverage", h.examples.front().coverage,
                                          [](Json& item, ByteRange range) { item.Range("raw_range", range); });
                          }
                      }
                  });
    if (state == "READY")
    {
        std::vector<std::string> argv{"message", "type"};
        const bool literal = query.input.starts_with('-');
        if (!inspect && !literal)
            argv.push_back(query.input);
        if (query.snapshot.starts_with('-'))
            argv.push_back("--from-run=" + query.snapshot);
        else
            argv.append_range(std::array<std::string, 2>{"--from-run", query.snapshot});
        if (inspect)
            argv.append_range(std::array<std::string, 2>{"--counterexamples", ObjectId('R', action.target)});
        else
            argv.append_range(std::array<std::string, 2>{"--apply-action", id});
        argv.emplace_back("--format=agent");
        if (literal && !inspect)
            argv.append_range(std::array<std::string, 2>{"--", query.input});
        object.Put("argv", argv);
    }
    else if (state == "NEEDS_INPUT")
        object.Put("required_input", action.state == "READY" ? "PRIMARY_CAPTURE" : "INDEPENDENT_CAPTURE");
    else if (state == "NEEDS_RUN")
        object.Put("required_input", "SAVED_ANALYSIS");
}

void Actions(Json& object, const AnalysisRun& run, const RunQuery& query)
{
    std::vector<const NextAction*> selected;
    const auto target = Rules(run, query.target);
    std::set<std::string> kinds;
    std::size_t total = 0;
    for (const auto& action : run.actions)
    {
        if (!target.empty() &&
            std::ranges::none_of(target, [&](const RuleAudit* rule) { return rule->id == action.target; }))
            continue;
        ++total;
        if (query.compact && (selected.size() >= (query.target.empty() ? 3u : 2u) || !kinds.insert(action.kind).second))
            continue;
        selected.push_back(&action);
    }
    object.Put("actions_omitted", total - selected.size());
    object.List("next_actions", selected,
                [&](Json& item, const NextAction* action) { Action(item, run, query, *action); });
}

void ScopeDetails(Json& item, const AnalysisRun& run, std::size_t id)
{
    const auto& scope = run.report.scopes.at(id - 1);
    const auto& archive = run.state.scopes.at(id - 1);
    item.Put("scope_id", ObjectId('S', id));
    item.Put("active", archive.active);
    item.Put("boundary_id", scope.boundaryId);
    item.Range("range", scope.range);
    item.Put("validation_start", scope.validationStart);
    item.Put("records", scope.records);
    item.Put("validation_records", scope.validation);
    item.Put("dimension", scope.dimension);
    item.Put("category", scope.category);
    item.Put("nested_path", scope.path);
    if (scope.parentId)
        item.Put("parent_scope_id", ObjectId('S', scope.parentId));
    item.Put("primary_measurements_reused", archive.primaryReused);
    item.Put("role_graph_reused", archive.graphReused);
    item.Put("signal_search_reused", archive.signalsReused);
    item.List("searched_record_starts", archive.searched,
              [](Json& part, ByteRange interval) { part.Range("range", interval); });
    item.Put("conclusion", ConclusionCode(run.report.diagnostics[id - 1].conclusion));
    item.Put("limits", run.report.diagnostics[id - 1].limits);
}

void Metadata(Json& object, const AnalysisRun& run, const RunQuery& query)
{
    const auto& state = run.state;
    const auto& report = run.report;
    const bool targeted = !state.source.empty();
    object.Put("schema", query.compact ? "protolens.message.type.agent.v1" : "protolens.message.type.v1");
    object.Put("run_id", state.id);
    object.Put("view", views[std::to_underlying(query.view)]);
    object.Put("mode", state.operation);
    if (!state.parent.empty())
        object.Put("parent_run_id", state.parent);
    if (!state.source.empty())
        object.Put("source", state.source);
    if (!state.action.empty())
        object.Put("applied_action", state.action);
    if (state.scope)
        object.Put("selected_scope", ObjectId('S', state.scope));
    if (state.scope && state.scopes[state.scope - 1].review)
    {
        const auto& result = *state.scopes[state.scope - 1].review;
        object.Object("signal_verification",
                      [&](Json& detail)
                      {
                          detail.Put("origin_run", state.parent);
                          detail.Put("reference", result.reference);
                          detail.Put("method", result.method);
                          detail.Put("status", result.status);
                          detail.Put("validation_records", result.records);
                          detail.Put("comparable", result.comparable);
                          detail.Put("matched", result.matched);
                          detail.Put("independent_confirmation", false);
                          if (result.period)
                              detail.Put("period", result.period);
                          if (result.eventScore)
                              detail.Put("event_f1", *result.eventScore);
                          if (result.storage.Size())
                          {
                              detail.Range("example_storage", result.storage);
                              detail.List("example_coverage", result.coverage,
                                          [](Json& item, ByteRange part) { item.Range("range", part); });
                          }
                          detail.List("failures", result.failures,
                                      [](Json& item, ByteRange part) { item.Range("range", part); });
                      });
    }
    if (state.phase && state.scope && !report.audits.empty())
    {
        const auto& audit = report.audits.front();
        object.Object(
            "phase_control",
            [&](Json& phase)
            {
                phase.Put("period", state.phase);
                phase.Number("gain_before", state.scopes[state.scope - 1].priorGain);
                phase.Number("residual_gain", audit.validation.aggregate.controls
                                                  ? std::optional<double>{audit.validation.independentGain}
                                                  : std::nullopt);
                phase.Put("phases_scored",
                          std::ranges::count_if(audit.phases, [](const Prediction& p) { return p.controls > 0; }));
                std::size_t i = 0;
                phase.List("phases", audit.phases | std::views::take(query.compact ? 8 : 4096),
                           [&](Json& part, const Prediction& stats)
                           {
                               part.Put("phase", i++);
                               part.Put("comparisons", stats.controls);
                               part.Number("gain", stats.controls ? std::optional<double>{stats.Gain()} : std::nullopt);
                           });
                phase.Put("omitted", audit.phases.size() - i);
            });
    }
    if (targeted || state.scope || !state.window.ranges.empty())
        object.Null("global_conclusion");
    else
        object.Put("global_conclusion", ConclusionCode(report.conclusion));
    object.Put("search_status", targeted                       ? "NOT_REQUESTED"
                                : report.search.limits.empty() ? "COMPLETE"
                                                               : "SEARCH_INCOMPLETE");
    object.Put("source_verification", query.offline ? "NOT_REQUESTED" : "CONTENT_CHECKED");
    object.Put("adaptive_selection", state.adaptive);
    object.Put("search_limits", report.search.limits);
    object.List("regions", state.window.ranges,
                [](Json& item, ByteRange part)
                {
                    item.Put("begin", part.begin);
                    if (part.end == std::numeric_limits<std::uint64_t>::max())
                        item.Put("end", "end");
                    else
                        item.Put("end", part.end);
                });
    object.Object("execution",
                  [&](Json& item)
                  {
                      item.Put("operation", query.offline ? "QUERY" : state.operation);
                      item.Put("boundary_reused", !query.offline && state.boundaryReused);
                      item.Put("primary_measurements_reused",
                               !query.offline && std::ranges::any_of(state.scopes, &ScopeCache::primaryReused));
                      std::uint64_t replayed = 0;
                      if (!query.offline)
                          for (const auto& scope : report.scopes)
                              if (state.scopes.at(scope.id - 1).active && !state.scopes.at(scope.id - 1).primaryReused)
                                  replayed += scope.records;
                      item.Put("primary_records_replayed", replayed);
                      item.Put("scopes_evaluated",
                               query.offline ? 0 : std::ranges::count(state.scopes, true, &ScopeCache::active));
                      item.Put("field_graphs_reused",
                               query.offline ? 0 : std::ranges::count(state.scopes, true, &ScopeCache::graphReused));
                      item.Put("signals_reused",
                               query.offline ? 0 : std::ranges::count(state.scopes, true, &ScopeCache::signalsReused));
                      item.Put("global_candidates_generated", targeted || query.offline ? 0 : report.search.tested);
                      item.Put("requested_rules",
                               query.offline ? 0
                                             : std::ranges::count_if(report.audits,
                                                                     [](const RuleAudit& r) {
                                                                         return !r.purpose.starts_with("CONTROL") &&
                                                                                r.purpose != "DISCOVERED";
                                                                     }));
                      item.Put("control_rules",
                               query.offline ? 0
                                             : std::ranges::count_if(report.audits, [](const RuleAudit& r)
                                                                     { return r.purpose.starts_with("CONTROL"); }));
                      item.Put("verified_rules", query.offline ? 0 : report.search.verified);
                      item.Put("new_validation_files", query.offline ? 0 : state.appended);
                  });
}

void Overview(Json& object, const AnalysisRun& run, const RunQuery& query)
{
    const auto& report = run.report;
    const auto& scopes = run.state.scopes;
    const std::size_t first = run.state.scope             ? run.state.scope - 1
                              : report.hypotheses.empty() ? 0
                                                          : report.hypotheses.front().scopeId - 1;
    if (!report.scopes.empty())
        object.Put("record_scope", ObjectId('S', first + 1));
    object.Put("conclusion", ConclusionCode(report.conclusion));
    object.Put("records", report.scopes.empty() ? 0 : report.scopes[first].records);
    object.Put("validation_records", report.scopes.empty() ? 0 : report.scopes[first].validation);
    object.Put("scopes", std::ranges::count(scopes, true, &ScopeCache::active));
    std::size_t checksums = 0, periods = 0, dependencies = 0;
    for (const auto& saved : scopes)
    {
        checksums += std::ranges::count(saved.checksums, true, &checksum::ChecksumHypothesis::confirmed);
        periods += std::ranges::count(saved.periods, true, &periodic::PeriodicHypothesis::confirmed);
    }
    for (const auto& diagnostics : report.diagnostics)
        dependencies += diagnostics.dependencies.size();
    object.Put("confirmed_checksums", checksums);
    object.Put("confirmed_periodic_rules", periods);
    object.Put("dependencies", dependencies);
    object.Put("strong", std::ranges::count(report.hypotheses, Support::Strong, &TypeHypothesis::support));
    object.Put("supported", std::ranges::count(report.hypotheses, Support::Supported, &TypeHypothesis::support));
    object.Put("weak", std::ranges::count(report.hypotheses, Support::Weak, &TypeHypothesis::support));
    const auto count = report.hypotheses.size();
    const auto shown = std::min<std::size_t>(count, 3);
    object.Put("hypotheses_total", count);
    object.Put("hypotheses_shown", shown);
    object.Put("truncated", count > shown);
    object.List("hypotheses", std::span(report.hypotheses).first(shown),
                [&](Json& item, const TypeHypothesis& h) { Candidate(item, run, h); });
    object.Put("rules_total", report.audits.size());
    if (!run.state.source.empty() && report.audits.empty())
        object.Put("requested_status", "NO_USABLE_BOUNDARY");
    if (!run.state.source.empty())
    {
        const auto budget = std::min<std::size_t>(query.compact ? 3 : report.audits.size(), report.audits.size());
        object.Put("rules_omitted", report.audits.size() - budget);
        std::vector<const RuleAudit*> ordered;
        for (const auto& audit : report.audits)
            ordered.push_back(&audit);
        if (query.compact && report.audits.size() > budget)
            std::ranges::stable_sort(ordered, {},
                                     [](const RuleAudit* rule) { return rule->purpose.starts_with("CONTROL"); });
        object.List("rules", std::span(ordered).first(budget),
                    [&](Json& item, const RuleAudit* rule)
                    {
                        const auto& audit = *rule;
                        SummaryRule(item, run, audit);
                        item.Put("purpose", audit.purpose);
                        item.Put("stage", audit.stage);
                        if (audit.rule.ablation)
                            item.Number("incremental_gain",
                                        audit.rule.ablation->conclusive
                                            ? std::optional<double>{audit.rule.ablation->incrementalGain}
                                            : std::nullopt);
                    });
    }
    else
    {
        std::vector<const RuleAudit*> rejected;
        for (const auto& rule : report.audits)
            if (rule.disposition == "REJECTED")
                rejected.push_back(&rule);
        object.Put("rejected_rules", rejected.size());
        object.List("rejected", rejected | std::views::take(2),
                    [&](Json& item, const RuleAudit* audit)
                    {
                        item.Put("id", ObjectId('R', audit->id));
                        item.Put("selector", Canonical(audit->rule.rule));
                        item.Put("reasons", audit->rule.reasons);
                    });
    }
    Actions(object, run, query);
}

/// Resolve linked IDs in the same deterministic order used by IndexRun.
struct Lookup
{
    const AnalysisRun& run;
    std::size_t id = 0;
    char kind = 0;
    const Dependency* dependency = nullptr;
    const periodic::PeriodicHypothesis* schedule = nullptr;
    const checksum::ChecksumHypothesis* constraint = nullptr;
    const Fact* fact = nullptr;
    const TypeExample* example = nullptr;
    const RuleAudit* rule = nullptr;
    std::size_t scope = 0;

    Lookup(const AnalysisRun& result, std::string_view reference) : run(result)
    {
        if (reference.empty())
            return;
        kind = reference.front();
        id = ObjectNumber(reference, "TRSKPDEAX");
        if (!id)
            return;
        if (kind == 'K' || kind == 'P' || kind == 'D')
        {
            std::size_t base = 0;
            for (std::size_t i = 0; i < run.state.scopes.size(); ++i)
            {
                const auto& saved = run.state.scopes[i];
                const auto& edges = run.report.diagnostics[i].dependencies;
                if (kind == 'D' && id > base && id <= base + edges.size())
                {
                    dependency = &edges[id - base - 1];
                    scope = i + 1;
                }
                base += edges.size();
                if (kind == 'K')
                    for (const auto& h : saved.checksums)
                        if (h.id == id)
                            constraint = &h;
                if (kind == 'P')
                    for (const auto& h : saved.periods)
                        if (h.id == id)
                            schedule = &h;
            }
        }
        if (kind == 'X' || kind == 'E')
        {
            std::size_t base = 0;
            for (const auto& current : run.report.audits)
            {
                if (kind == 'E')
                    for (const auto& entry : run.explanations[current.id - 1].facts)
                        if (entry.id == id)
                        {
                            fact = &entry;
                            rule = &current;
                        }
                if (kind == 'X' && id > base && id <= base + current.failures.examples.size())
                {
                    example = &current.failures.examples[id - base - 1];
                    rule = &current;
                }
                base += current.failures.examples.size();
            }
        }
    }

    bool Valid() const
    {
        return id && (dependency || schedule || constraint || fact || example ||
                      (kind == 'T' && id <= run.report.hypotheses.size()) ||
                      (kind == 'R' && id <= run.report.audits.size()) ||
                      (kind == 'S' && id <= run.report.scopes.size()) || (kind == 'A' && id <= run.actions.size()));
    }

    void Write(Json& item, const RunQuery& query) const
    {
        if (dependency)
        {
            item.Put("dependency_id", ObjectId('D', id));
            item.Put("scope_id", ObjectId('S', scope));
            Equation(item, *dependency);
        }
        else if (schedule)
        {
            item.Put("periodic_id", ObjectId('P', id));
            signals::Schedule(item, *schedule);
        }
        else if (constraint)
        {
            item.Put("checksum_id", ObjectId('K', id));
            signals::Constraint(item, *constraint);
        }
        else if (fact)
        {
            item.Put("rule_id", ObjectId('R', rule->id));
            item.Put("scope_id", ObjectId('S', rule->scopeId));
            Observation(item, *fact);
        }
        else if (example)
            Example(item, *example, id, *rule);
        else if (kind == 'S')
            ScopeDetails(item, run, id);
        else if (kind == 'A')
            Action(item, run, query, run.actions.at(id - 1));
    }
};

void Machine(Json& object, const AnalysisRun& run, const RunQuery& query)
{
    if (query.view != RunView::Full)
        Metadata(object, run, query);
    if (query.view == RunView::Summary)
        return Overview(object, run, query);
    if (query.view == RunView::Full)
    {
        agent::Full(object, run);
        Metadata(object, run, query);
        object.List("rule_ledger", run.report.audits,
                    [&](Json& item, const RuleAudit& audit) { RuleDetails(item, run, audit, query); });
        object.List("analysis_scopes", run.report.scopes,
                    [&](Json& item, const ScopeInfo& info)
                    {
                        ScopeDetails(item, run, info.id);
                        const auto& scope = run.state.scopes[info.id - 1];
                        item.List("checksums", scope.checksums, signals::Constraint);
                        item.List("periodic", scope.periods, signals::Schedule);
                        std::size_t base = DependencyBase(run, info.id);
                        item.List("dependencies", run.report.diagnostics[info.id - 1].dependencies,
                                  [&](Json& edge, const auto& d)
                                  {
                                      edge.Put("dependency_id", ObjectId('D', base + d.id));
                                      Equation(edge, d);
                                  });
                    });
        Actions(object, run, query);
        return;
    }
    object.Put("target", query.target);
    if (query.view == RunView::Counterexamples || query.view == RunView::Evidence || query.target.starts_with('X'))
        object.Put("input_files", run.report.files);
    const Lookup selected(run, query.target);
    if (selected.kind != 'T' && selected.kind != 'R')
        return object.Object("detail", [&](Json& item) { selected.Write(item, query); });
    const auto rules = Rules(run, query.target);
    std::vector<std::string> ids;
    for (const auto* rule : rules)
        ids.push_back(ObjectId('R', rule->id));
    object.Put("rule_ids", ids);
    if (query.view == RunView::Detail && selected.kind == 'T')
    {
        const auto& h = run.report.hypotheses.at(selected.id - 1);
        object.Object("hypothesis",
                      [&](Json& item)
                      {
                          if (!query.compact)
                              return agent::Detail(item, run, selected.id);
                          Candidate(item, run, h);
                          item.Put("classified", h.assignments[0]);
                          item.Put("partition_evidence", signals::Strength(h.partitionSupport));
                          item.Put("hierarchy_direction_ambiguous", h.levelAmbiguous);
                          item.List("classes", h.types | std::views::take(12),
                                    [&](Json& category, const MessageType& type)
                                    {
                                        category.Put("id", ObjectId('C', type.id));
                                        category.Put("value", Value(h.rules.front().rule, type.value));
                                        category.Put("count", type.count);
                                        category.Put("validation_records", type.validation);
                                    });
                          item.Put("classes_omitted", h.types.size() > 12 ? h.types.size() - 12 : 0);
                      });
    }
    const auto limit = query.compact ? (query.view == RunView::Counterexamples ? 3u : 1u) : rules.size();
    const std::size_t shown = std::min<std::size_t>(limit, rules.size());
    object.Put("rules_omitted", rules.size() - shown);
    object.List("rules", std::span(rules).first(shown),
                [&](Json& item, const RuleAudit* audit)
                {
                    if (query.view == RunView::Counterexamples)
                    {
                        item.Put("rule_id", ObjectId('R', audit->id));
                        Errors(item, run, *audit, query.compact && rules.size() > 1 ? 3 : MessageBudget::Failures);
                    }
                    else
                        RuleDetails(item, run, *audit, query);
                });
    if (query.view != RunView::Counterexamples)
        Actions(object, run, query);
}

void PrintRule(std::ostream& out, const AnalysisRun& run, const RuleAudit& audit, const RunQuery& query)
{
    std::println(out, "\n{}  S{:03}  {}  {}  {}", ObjectId('R', audit.id), audit.scopeId, Canonical(audit.rule.rule),
                 audit.disposition, signals::Strength(audit.rule.support));
    if (query.view != RunView::Counterexamples)
    {
        std::println(out, "  Stage {}   Observations {}   Independent targets {}   Gain {:+.4f}", audit.stage,
                     audit.rule.observations, audit.validation.independentTargets, audit.validation.independentGain);
        for (const auto& f : run.explanations.at(audit.id - 1).facts)
            std::println(out, "  E{:03}  {:14}  {}  {}  {}", f.id, f.direction, f.code, f.effect, f.reference);
        if (audit.rule.ablation)
        {
            const auto& a = *audit.rule.ablation;
            std::println(out, "  Ablation {}   Full gain {:+.4f}   Incremental {:+.4f}",
                         a.conclusive ? "CONCLUSIVE" : "INCONCLUSIVE", a.fullGain, a.incrementalGain);
            for (std::size_t i = 0; i < a.components.size(); ++i)
                std::println(out, "    Without {}   {} types   Gain {:+.4f}", Expression(a.components[i]), a.types[i],
                             a.reducedGain[i]);
        }
        for (const auto& [major, branch] : audit.branches)
            std::println(out, "  Major {}  {} subtypes  {} rows  {:+.4f}  {}", major, branch.support.size(),
                         branch.records, branch.comparison.Gain(), branch.Status());
        for (const auto& item : audit.excluded)
        {
            std::vector<std::string> path;
            for (const auto id : item.path)
                path.push_back(ObjectId('D', DependencyBase(run, audit.scopeId) + id));
            std::println(out, "  Excluded {}  {}  {}", Expression(item.target.field), item.reason, path);
        }
        for (const auto& check : audit.validation.checks)
            std::println(out, "  {}  {}  {}  {} records", check.kind, check.file, check.status, check.records);
        const auto& p = audit.validation.permutation;
        if (p.trials)
            std::println(out, "  Permutations {}  Family {}  Adjusted p {}", p.trials, p.comparisons,
                         p.adjustedP ? std::format("{:.4f}", *p.adjustedP) : "-");
    }
    if (query.view == RunView::Counterexamples)
    {
        std::println(out, "  Affected records {}   Retained examples {}", audit.failures.records,
                     audit.failures.examples.size());
        for (const auto& [reason, n] : audit.failures.reasons)
            std::println(out, "  {}  {}", reason, n);
        std::size_t id = FailureBase(run, audit);
        for (const auto& sample : audit.failures.examples)
        {
            std::println(out, "  X{:03}  F{:03}  #{}  [{},{})  {}", ++id, sample.file + 1, sample.ordinal,
                         sample.range.begin, sample.range.end, sample.reason);
            if (sample.target)
                std::println(out, "    {}  Expected {}  Observed {}", Expression(sample.target->field),
                             sample.expected.value_or(0), sample.observed.value_or(0));
        }
    }
}

void Human(std::ostream& out, const AnalysisRun& run, const RunQuery& query)
{
    if (query.view == RunView::Full)
        TypeReportWriter::Write(out, run.report, false);
    std::println(out, "Run  {}  {}  {}", run.state.id, run.state.operation, views[std::to_underlying(query.view)]);
    if (run.state.scope)
    {
        const auto& cache = run.state.scopes[run.state.scope - 1];
        if (cache.review)
            std::println(out, "Signal {}  {}  {}  {}/{}", cache.review->reference, cache.review->method,
                         cache.review->status, cache.review->matched, cache.review->comparable);
        if (cache.priorGain && !run.report.audits.empty())
            std::println(out, "Phase control  {} slots  Before {:+.4f}  Residual {:+.4f}", run.state.phase,
                         *cache.priorGain, run.report.audits.front().validation.independentGain);
    }
    if (!query.target.empty())
    {
        if (query.view == RunView::Detail && query.target.front() == 'T')
            agent::DescribeGroup(out, run.report.hypotheses.at(ObjectNumber(query.target, "T") - 1));
        const auto rows = Rules(run, query.target);
        if (rows.empty())
        {
            const Lookup selected(run, query.target);
            if (selected.schedule)
                return signals::Preview(out, *selected.schedule);
            if (selected.constraint)
                return signals::Preview(out, *selected.constraint);
            if (selected.fact)
                std::println(out, "{}  R{:03}  {}  {}  {}", query.target, selected.rule->id, selected.fact->code,
                             selected.fact->source, selected.fact->effect);
            else if (selected.dependency)
            {
                const auto& d = *selected.dependency;
                std::println(out, "{}  S{:03}  {}  {}/{} checks", query.target, selected.scope, Formula(d), d.hits,
                             d.checks);
            }
            else if (selected.example)
                std::println(out, "{}  F{:03}  #{}  [{},{})  {}", query.target, selected.example->file + 1,
                             selected.example->ordinal, selected.example->range.begin, selected.example->range.end,
                             selected.example->reason);
            else if (selected.kind == 'S')
            {
                const auto& scope = run.report.scopes.at(selected.id - 1);
                std::println(out, "{}  {} records  {} validation   {} {}", query.target, scope.records,
                             scope.validation, scope.dimension, scope.category);
            }
            else
            {
                const auto& action = run.actions.at(selected.id - 1);
                std::println(out, "{}  {}  {}  {}", query.target, action.kind, action.reason, action.state);
            }
            return;
        }
        for (const auto* row : rows)
            PrintRule(out, run, *row, query);
        return;
    }
    if (query.view == RunView::Summary)
        std::println(out, "{}   {} scopes   {} partitions   {} rules", ConclusionCode(run.report.conclusion),
                     run.report.scopes.size(), run.report.hypotheses.size(), run.report.audits.size());
    for (const auto& h : run.report.hypotheses | std::views::take(3))
    {
        const auto& audit = Primary(run, h);
        std::println(out, "  T{:03}  R{:03}  S{:03}  {}  {}  {} types", h.id, audit.id, h.scopeId,
                     Canonical(audit.rule.rule), signals::Strength(h.support), h.types.size());
    }
    if (!run.state.source.empty())
        for (const auto& audit : run.report.audits)
            if (audit.purpose == "REQUESTED" || audit.purpose.starts_with("CONTROL"))
                PrintRule(out, run, audit, query);
    if (!run.actions.empty())
        std::println(out, "\nNext actions");
    for (const auto& action : run.actions | std::views::take(3))
        std::println(out, "  A{:03}  {}  {}  {}", action.id, action.kind, action.reason,
                     query.snapshot.empty() && action.state == "READY" ? "NEEDS_RUN" : action.state);
}
} // namespace

void agent::Upstream(Json& root, const AnalysisRun& run, const RunQuery& query)
{
    Machine(root, run, query);
}

void agent::References(Json& object, const AnalysisRun& run, std::size_t index)
{
    const auto& h = run.report.hypotheses.at(index - 1);
    const auto& rule = Primary(run, h);
    object.Put("primary_rule", ObjectId('R', rule.id));
    object.Put("selector", Canonical(rule.rule.rule));
    object.Put("selector_unique", h.rules.size() == 1);
    Reasons(object, run.explanations.at(rule.id - 1), false);
}

Result<void> RunReportWriter::Check(const AnalysisRun& run, const RunQuery& query)
{
    if (query.target.empty() || Lookup(run, query.target).Valid())
        return {};
    const char kind = query.target.front();
    return std::unexpected(Error::From(kind == 'T'   ? RunFailure::Hypothesis
                                       : kind == 'R' ? RunFailure::Rule
                                       : kind == 'S' ? RunFailure::Scope
                                       : kind == 'A' ? RunFailure::Action
                                                     : RunFailure::Object));
}

void RunReportWriter::Write(std::ostream& out, const AnalysisRun& run, const RunQuery& query)
{
    if (!query.json)
        return Human(out, run, query);
    Json(out).Nested([&](Json& root) { Machine(root, run, query); });
    out << '\n';
}
} // namespace protolens::cli
