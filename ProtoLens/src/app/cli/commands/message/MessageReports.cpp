// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render the same owned message evidence in text and JSON.
 */
module protolens.cli.commands.message.reports;

import std;
import protolens.analysis.message.validation;
import protolens.analysis.message.run;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.coverage;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;
import protolens.cli.commands.message.evidence;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation.report;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.writer;

namespace protolens::cli
{
namespace
{
using namespace evidence;
using namespace analysis::message;
using namespace analysis::message::type;
using namespace analysis::message::relation;

std::string_view Name(MessageStatus status)
{
    constexpr std::array names{"INSUFFICIENT_DATA", "NO_SIGNAL",  "NO_USABLE_BOUNDARY",
                               "NO_CANDIDATE",      "LOCAL_ONLY", "CANDIDATES"};
    return names[std::to_underlying(status)];
}

std::string_view Name(Support support)
{
    constexpr std::array names{"STRONG", "SUPPORTED", "WEAK"};
    return names[std::to_underlying(support)];
}

std::string_view Name(Kind kind)
{
    constexpr std::array names{"NEXT", "FOLLOW", "CO_OCCURRENCE", "FIELD_MATCH",
                               "PAIR", "REPEAT", "SEQUENCE",      "CONTAINS"};
    return names[std::to_underlying(kind)];
}

std::string_view Name(Repeat repeat)
{
    constexpr std::array names{"EXACT_REPEAT", "LOGICAL_REPEAT", "STRUCTURAL_REPEAT"};
    return names[std::to_underlying(repeat)];
}

std::string_view Name(Cardinality value)
{
    constexpr std::array names{"UNRESOLVED", "ONE_TO_ONE", "ONE_TO_MANY", "MANY_TO_ONE", "MANY_TO_MANY"};
    return names[std::to_underlying(value)];
}

std::string_view Name(Comparison method)
{
    constexpr std::array names{"BYTE_EQUAL", "INTEGER_EQUAL", "MASKED_EQUAL", "CONSTANT_DELTA", "SEQUENCE_INCREMENT"};
    return names[std::to_underlying(method)];
}

std::string_view Name(Assignment assignment)
{
    constexpr std::array names{"ASSIGNED",  "UNSEEN_VALUE", "MISSING_FIELD", "UNKNOWN_VALUE",
                               "AMBIGUOUS", "UNCLASSIFIED", "NOT_APPLICABLE"};
    return names[std::to_underlying(assignment)];
}

void Questions(Json& object, const std::vector<Question>& questions)
{
    object.List("ambiguities", questions,
                [](Json& item, const Question& question)
                {
                    item.Put("kind", question.kind);
                    item.List("fields", question.fields, Position);
                });
    object.List("suggestions", questions,
                [](Json& item, const Question& question)
                {
                    item.Put("kind", question.kind);
                    item.Put("text", question.suggestion);
                });
}

void Summary(Json& object, const boundary::SearchSummary& search, bool bytes = false, bool targeted = false)
{
    object.Put("status", targeted ? "NOT_REQUESTED" : search.limits.empty() ? "COMPLETE" : "SEARCH_INCOMPLETE");
    object.Put("tested", search.tested);
    object.Put("anchored", search.anchored);
    object.Put("shortlisted", search.shortlisted);
    object.Put(bytes ? "sampled_bytes" : "sampled_records", search.sampled);
    object.Put("verified", search.verified);
    object.Put("rejected", search.rejected);
    object.Put("truncated", !search.limits.empty());
    object.Put("limits", search.limits);
}

void TypeSample(Json& object, const TypeExample& example)
{
    object.Range("range", example.range);
    object.Put("record_ordinal", example.ordinal);
    object.Put("file_id", ObjectId('F', example.file + 1));
    if (example.parent.Size())
        object.Range("parent_range", example.parent);
    object.Put("validation", example.validation);
    if (example.fields[0].Size())
        object.Range("field_range", example.fields[0]);
    object.List("fields", example.fields | std::views::filter([](const ByteRange& range) { return range.Size() != 0; }),
                [](Json& item, const ByteRange& range) { item.Range("range", range); });
    object.Put("hex", example.preview);
    object.Put("assignment", Name(example.state));
    if (!example.reason.empty())
        object.Put("reason", example.reason);
    if (example.expected)
    {
        object.Put("expected", *example.expected);
        object.Put("observed", *example.observed);
        if (example.witnessRange.Size())
            object.Range("witness_range", example.witnessRange);
    }
    if (example.state == Assignment::Assigned || example.state == Assignment::UnseenValue)
        object.Put("value", example.value);
}

void Column(Json& object, const Feature& feature)
{
    Position(object, feature.field);
    object.Put("mode_hex", std::format("{:02X}", feature.value));
    object.Put("stable_mask", std::format("{:02X}", feature.mask));
    object.Put("observations", feature.observations);
    object.Put("distinct", feature.distinct);
    object.Put("mode_rate", feature.rate);
    object.Put("entropy", feature.entropy);
}

void TypeGroup(Json& object, const TypeHypothesis& h, const ScopeInfo& scope, const AnalysisRun* run = nullptr)
{
    const TypeRule& primary = h.rules.front().rule;
    object.Put("id", h.id);
    object.Put("hypothesis_id", ObjectId('T', h.id));
    if (run)
        agent::References(object, *run, h.id);
    object.Put("scope_id", scope.id);
    object.Put("boundary_hypothesis_id", scope.boundaryId);
    object.Put("boundary_rule_ids", h.rules.front().ruleIds);
    object.Put("level", scope.path.size());
    object.Put("partition_evidence", Name(h.partitionSupport));
    object.Put("evidence", Name(h.support));
    object.Put("record_count", scope.records);
    Partition(object, h);
    object.Put("classified", h.assignments[0]);
    object.Put("unclassified", scope.records - h.assignments[0]);
    object.Object("assignments",
                  [&](Json& item)
                  {
                      for (std::size_t i = 0; i < h.assignments.size(); ++i)
                          item.Put(Name(static_cast<Assignment>(i)), h.assignments[i]);
                  });
    std::size_t id = 0;
    object.List("rules", h.rules,
                [&](Json& item, const RuleEvidence& rule)
                {
                    item.Put("id", ++id);
                    if (run)
                    {
                        const auto& audits = run->report.audits;
                        const auto found = std::ranges::find_if(
                            audits, [&](const RuleAudit& audit)
                            { return audit.hypothesis == h.id && audit.rule.trial == rule.trial; });
                        if (found != audits.end())
                            item.Put("rule_id", ObjectId('R', found->id));
                    }
                    Selector(item, rule.rule);
                    RuleTests(item, rule);
                    item.Put("boundary_rule_ids", rule.ruleIds);
                    item.Put("evidence", Name(rule.support));
                    item.Put("class_values", rule.values);
                    item.Put("observations", rule.observations);
                    item.Put("coverage", Rate(rule.observations, scope.records));
                    item.Put("width_counts", rule.widths);
                    item.Put("wide_validation", rule.wideValidation);
                    item.Object("discovery",
                                [&](Json& stats)
                                {
                                    stats.Put("distinct", rule.distinct);
                                    stats.Put("entropy", rule.entropy);
                                    stats.Put("dominant_rate", rule.dominantRate);
                                    stats.Put("singleton_rate", rule.singletonRate);
                                    stats.Put("repeat_rate", rule.repeatRate);
                                    stats.Put("monotonic_rate", rule.monotonicRate);
                                    stats.Put("wrap_count", rule.wraps);
                                });
                });
    object.List(
        "types", h.types,
        [&](Json& item, const MessageType& type)
        {
            item.Put("id", type.id);
            item.Put("class_id", ObjectId('C', type.id));
            item.Put("value", type.value);
            item.Put("display", Value(primary, type.value));
            if (std::holds_alternative<Field>(primary))
                item.Put("value_hex", Value(primary, type.value));
            if (std::holds_alternative<CompositeRule>(primary))
            {
                item.Put("major", type.value >> 32);
                item.Put("minor", static_cast<std::uint32_t>(type.value));
            }
            item.Object("order", [&](Json& order) { Order(order, type.order); });
            item.Put("count", type.count);
            item.Put("share", Rate(type.count, scope.records));
            item.Put("validation_records", type.validation);
            item.Put("evidence", Name(type.support));
            item.Object("lengths",
                        [&](Json& lengths)
                        {
                            lengths.Put("minimum", type.minimum);
                            lengths.Put("maximum", type.maximum);
                            lengths.Put("mean", Rate(type.total, type.count));
                            lengths.Put("distinct", type.lengths.size());
                            lengths.Put("distinct_capped", type.lengthsLimited);
                            lengths.List("counts", type.lengths,
                                         [](Json& value, const std::pair<const std::uint64_t, std::uint64_t>& entry)
                                         {
                                             value.Put("length", entry.first);
                                             value.Put("count", entry.second);
                                         });
                        });
            item.List("nested_structures", type.children,
                      [](Json& nested, const ChildDistribution& distribution)
                      {
                          nested.Put("scope_id", distribution.scopeId);
                          nested.List("counts", distribution.counts,
                                      [](Json& entry, const std::pair<const std::uint32_t, std::uint64_t>& count)
                                      {
                                          entry.Put("children", count.first);
                                          entry.Put("parents", count.second);
                                      });
                      });
            item.List("stable_features", type.stable, Column);
            item.List("variable_features", type.variable, Column);
            item.List("examples", type.examples, TypeSample);
        });
    object.Object("validation",
                  [&](Json& item)
                  {
                      const TypeValidation& v = h.validation;
                      item.Put("records", v.records);
                      item.Put("classified", v.classified);
                      item.Put("coverage", Rate(v.classified, v.applicable));
                      StructuralTests(item, v);
                      item.Put("stable_regions", v.stableRegions);
                      if (v.predictions.eligible)
                          item.Put("permutation_rate", v.permutationRate);
                      else
                          item.Null("permutation_rate");
                      item.Put("shifted_trials", v.shiftedTrials);
                      item.Put("shifted_matches", v.shiftedMatches);
                      if (v.witness)
                          item.Object("witness",
                                      [&](Json& witness)
                                      {
                                          Position(witness, *v.witness);
                                          witness.Put("presence", v.presence);
                                      });
                      item.Put("prediction_matches", v.predictions.matched);
                      item.Put("background_matches", v.predictions.background);
                      Evidence(item, v.predictions);
                  });
    object.List("counterexamples", h.failures, TypeSample);
    Questions(object, h.questions);
}

void Example(Json& object, const RelationExample& example)
{
    object.Range("source_range", example.source);
    if (example.target.Size())
        object.Range("target_range", example.target);
    if (example.sourceField.Size())
        object.Range("source_field_range", example.sourceField);
    if (example.targetField.Size())
        object.Range("target_field_range", example.targetField);
    if (example.id)
        object.Put("sample_id", ObjectId(example.failure ? 'X' : 'M', example.id));
    object.Put("file_id", ObjectId('F', example.from.context.file + 1));
    if (example.from.ordinal)
        object.Put("source_ordinal", example.from.ordinal);
    if (example.to.ordinal)
        object.Put("target_ordinal", example.to.ordinal);
    if (example.from.parent.Size())
        object.Range("parent_range", example.from.parent);
    if (example.from.label)
        object.Put("source_class", ObjectId('C', example.from.label));
    if (example.to.label)
        object.Put("target_class", ObjectId('C', example.to.label));
    if (example.from.second)
    {
        object.Put("source_second_key", *example.from.second);
        object.Range("source_second_field_range", example.from.secondField);
    }
    if (example.to.second)
    {
        object.Put("target_second_key", *example.to.second);
        object.Range("target_second_field_range", example.to.secondField);
    }
    if (example.value)
        object.Put("unique", example.unique);
    if (!example.competitors.empty())
        object.List("competitors", example.competitors,
                    [](Json& item, const Contender& c)
                    {
                        item.Put("record_ordinal", c.ordinal);
                        item.Range("range", c.raw);
                        item.Put("reason", c.reason);
                        item.Integer("key_value", c.value);
                    });
    const auto context = [&](std::string_view name, const Endpoint& endpoint)
    {
        const auto& c = endpoint.context;
        if (endpoint.ordinal && (c.timestamp || c.session || c.source || c.direction))
            object.Object(name,
                          [&](Json& item)
                          {
                              if (c.session)
                                  item.Put("session_id", c.session);
                              if (c.source)
                                  item.Put("source_id", c.source);
                              if (c.direction)
                                  item.Put("direction_id", c.direction);
                              if (c.timestamp)
                                  item.Put("timestamp_ns", *c.timestamp);
                          });
    };
    context("source_context", example.from);
    context("target_context", example.to);
    if (example.value)
        object.Put("key_hex", std::format("{:02X}", *example.value));
    if (example.other)
        object.Put("target_key_hex", std::format("{:02X}", *example.other));
    object.Put("validation", example.validation);
    if (example.distance)
        object.Put("distance", example.distance);
    if (!example.reason.empty())
        object.Put("reason", example.reason);
}

void RelationCounts(Json& object, const RelationEvidence& data)
{
    Evidence(object, data.prediction);
    if (data.prediction.controls && data.prediction.eligible)
        object.Put("independent_gain", data.IndependentGain());
    else
        object.Null("independent_gain");
    object.Put("matched_sources",
               data.unique + data.ambiguous ? data.unique + data.ambiguous : data.prediction.matched);
    object.Put("matching_edges", data.edgeCount);
    object.Put("eligible_targets", data.eligibleTargets);
    object.Put("orphan_targets", data.orphanTargets);
    object.Put("unknown_targets", data.unknownTargets);
    object.Put("incomplete_targets", data.incompleteTargets);
    object.Put("not_applicable", data.notApplicable);
    object.Put("matches_outside_condition", data.conditionHits);
    object.Put("controlled_hits", data.controlOnlyHits);
    object.List("outcomes", data.reasons,
                [](Json& entry, const auto& p)
                {
                    entry.Put("reason", p.first);
                    entry.Put("count", p.second);
                });
    if (data.counter.eligible)
        object.Object("counter_control", [&](Json& control) { Evidence(control, data.counter); });
    if (data.scheduled.eligible)
        object.Object("schedule_control", [&](Json& baseline) { Evidence(baseline, data.scheduled); });
    if (data.checksumPairs)
        object.Object("checksum_equality",
                      [&](Json& descriptive)
                      {
                          descriptive.Put("kind", "CHECKSUM_EQUALITY");
                          descriptive.Put("descriptive_only", true);
                          descriptive.Put("compared", data.checksumPairs);
                          descriptive.Put("equal", data.checksumEqual);
                      });
    object.Put("unique", data.unique);
    object.Put("ambiguous", data.ambiguous);
    object.Put("unmatched", data.unmatched);
    object.Put("incomplete", data.incomplete);
    object.Put("unknown", data.unknown);
    object.Put("multiple_sources", data.multipleSources);
    object.Put("multiple_targets", data.multipleTargets);
    object.Put("distinct_keys", data.distinct);
    object.Put("distinct_capped", data.distinctLimited);
    if (!data.distances.empty())
    {
        std::uint64_t total = 0;
        for (const auto& [distance, count] : data.distances)
            total += count;
        const auto quantile = [&](std::uint64_t rank)
        {
            std::uint64_t cumulative = 0;
            for (const auto& [distance, count] : data.distances)
            {
                cumulative += count;
                if (cumulative > rank)
                    return distance;
            }
            return data.distances.rbegin()->first;
        };
        object.Put("minimum_distance", data.distances.begin()->first);
        object.Put("median_distance", (quantile((total - 1) / 2) + quantile(total / 2)) / 2.0);
        object.Put("maximum_observed_distance", data.distances.rbegin()->first);
    }
    object.List("distances", data.distances,
                [](Json& item, const std::pair<const std::uint32_t, std::uint64_t>& entry)
                {
                    item.Put("distance", entry.first);
                    item.Put("count", entry.second);
                });
    object.List("target_counts", data.counts,
                [](Json& item, const std::pair<const std::uint32_t, std::uint64_t>& entry)
                {
                    item.Put("targets", entry.first);
                    item.Put("origins", entry.second);
                });
}

void Link(Json& object, const Relationship& link, const ScopeInfo& scope)
{
    const RelationRule& rule = link.rule;
    object.Put("id", link.id);
    object.Put("scope_id", scope.id);
    object.Put("boundary_hypothesis_id", scope.boundaryId);
    if (link.typeId)
        object.Put("type_hypothesis_id", link.typeId);
    if (link.parentTypeId)
        object.Put("parent_type_hypothesis_id", link.parentTypeId);
    object.Put("kind", Name(rule.kind));
    object.Put("periodic", rule.periodic);
    if (!rule.schedule.counters.empty())
        object.List("counter_models", rule.schedule.counters,
                    [](Json& model, const Progression& fit)
                    {
                        model.Put("intercept", fit.intercept);
                        model.Put("step", fit.step);
                        model.Put("wrap_mask", fit.mask);
                    });
    if (rule.periodic)
        object.Object("schedule",
                      [&](Json& schedule)
                      {
                          schedule.Put("phase_labels", rule.schedule.phases);
                          if (rule.key)
                          {
                              schedule.Put("source_key_modes", rule.schedule.sourceKeys);
                              schedule.Put("target_key_modes", rule.schedule.targetKeys);
                          }
                          schedule.Put("target_period", rule.schedule.period);
                          schedule.Put("target_phase", rule.schedule.phase);
                          schedule.Put("period_ns", rule.schedule.nanoseconds);
                          schedule.Put("epoch_ns", rule.schedule.epoch);
                          schedule.Put("tolerance_ns", rule.schedule.tolerance);
                      });
    object.Put("local_evidence", Name(link.localSupport));
    object.Put("evidence", Name(link.support));
    if (rule.window)
        object.Put("maximum_distance", rule.window);
    if (rule.kind == Kind::Repeat)
    {
        object.Put("repeat", Name(rule.repeat));
        if (rule.counter)
            object.Object("excluded_counter", [&](Json& item) { Position(item, *rule.counter); });
    }
    if (!rule.sequence.empty())
        object.Put("sequence", rule.sequence);
    object.Object("source",
                  [&](Json& item)
                  {
                      if (rule.source)
                          item.Put("type_id", rule.source);
                      if (rule.key)
                          item.Object("field", [&](Json& field) { Position(field, rule.key->source); });
                  });
    object.Object("target",
                  [&](Json& item)
                  {
                      if (rule.target)
                          item.Put("type_id", rule.target);
                      if (rule.key)
                          item.Object("field", [&](Json& field) { Position(field, rule.key->target); });
                  });
    if (rule.key)
    {
        object.Put("comparison", Name(rule.key->comparison));
        object.Put("delta", rule.key->delta);
        object.Put("cardinality", Name(link.cardinality));
        std::vector<std::size_t> ids;
        for (std::size_t i = 0; i < scope.ruleIds.size(); ++i)
            if (rule.key->rules & (1ull << i))
                ids.push_back(scope.ruleIds[i]);
        object.Put("boundary_rule_ids", ids);
    }
    if (link.keyRelationId)
        object.Put("key_relation_id", link.keyRelationId);
    object.Object("discovery", [&](Json& item) { RelationCounts(item, link.discovery); });
    object.Object("validation", [&](Json& item) { RelationCounts(item, link.validation); });
    object.List("examples", link.examples, Example);
    object.List("counterexamples", link.failures, Example);
    Questions(object, link.questions);
}

void TypeBudget(Json& item)
{
    item.Put("boundary_group_limit", MessageBudget::Groups);
    item.Put("type_rule_limit", MessageBudget::TypeRules);
    item.Put("type_count_limit", MessageBudget::Classes);
    item.Put("context_scope_limit", MessageBudget::ContextScopes);
    item.Put("independent_target_limit", MessageBudget::Targets);
    item.Put("permutation_row_limit", MessageBudget::ValidationRows);
    item.Put("decision_example_limit", MessageBudget::Failures);
    item.Put("sample_limit", MessageBudget::Samples);
    item.Put("byte_limit", MessageBudget::Bytes);
    item.Put("profile_sample_limit", 256);
}

void SignalScopeDetails(Json& item, const SignalScope& scope, bool timed)
{
    item.Put("conclusion", scope.conclusion);
    item.Put("fit", scope.fit);
    item.Put("confirmation", scope.confirmation);
    item.Put("validation", scope.validation);
    if (timed && scope.scopeId)
    {
        item.Put("timed_records", scope.timed);
        item.Put("timestamp_status", scope.timed ? "AVAILABLE" : "UNAVAILABLE");
    }
    item.Object("search", [&](Json& search) { Summary(search, scope.search, !scope.scopeId); });
    item.List("rejections", scope.rejected,
              [](Json& reason, const auto& entry)
              {
                  reason.Put("reason", entry.first);
                  reason.Put("count", entry.second);
              });
}

template <typename TReport>
void Context(Json& root, const TReport& types, const Findings* relations, const AnalysisRun* run = nullptr)
{
    const boundary::BoundaryReport& report = types.boundary;
    root.Object("input",
                [&](Json& item)
                {
                    item.Put("name", MessageOutput::FileName(report.name));
                    item.Put("size_bytes", report.sizeBytes);
                });
    root.Put("status", Name(relations ? relations->status : types.status));
    if constexpr (std::same_as<TReport, TypeReport>)
    {
        if (relations)
        {
            root.Put("type_conclusion", ConclusionCode(types.conclusion));
            if (relations->targeted)
                root.Null("conclusion");
            else
                root.Put("conclusion", relations->conclusion);
        }
        else
            root.Put("conclusion", ConclusionCode(types.conclusion));
    }
    else
    {
        root.Put("conclusion", types.conclusion);
        root.Put("search_status", types.search.limits.empty() ? "COMPLETE" : "SEARCH_INCOMPLETE");
    }
    root.Put("input_files", types.files);
    root.Put("context_ranges", types.contextRanges);
    root.Object("boundary",
                [&](Json& item)
                {
                    constexpr std::array statuses{"INSUFFICIENT_DATA", "NO_SIGNAL", "NO_CANDIDATE", "LOCAL_ONLY",
                                                  "CANDIDATES"};
                    item.Put("status", statuses[std::to_underlying(report.status)]);
                    item.Put("max_period", report.fixed.maxPeriod);
                    item.Put("sample_bytes", report.sampleBytes);
                    std::vector<std::size_t> ids;
                    for (const ScopeInfo& scope : types.scopes)
                        if (!std::ranges::contains(ids, scope.boundaryId))
                            ids.push_back(scope.boundaryId);
                    item.List("hypotheses", ids,
                              [&](Json& group, std::size_t id)
                              {
                                  const boundary::FramingHypothesis& hypothesis = report.hypotheses.at(id - 1);
                                  group.Put("id", id);
                                  group.Put("record_count", hypothesis.region.lengths.count);
                                  group.Put("coverage", hypothesis.Coverage(report.sizeBytes));
                                  group.Range("range", hypothesis.region.range);
                                  group.Range("prefix", hypothesis.region.prefix);
                                  group.Range("suffix", hypothesis.region.suffix);
                                  group.Put("evidence", Name(hypothesis.BestRule().support));
                                  std::size_t index = 0;
                                  group.List("rules", hypothesis.rules,
                                             [&](Json& rule, const boundary::RuleObservation& observation)
                                             {
                                                 rule.Put("id", ++index);
                                                 rule.Framing(observation.Rule());
                                                 rule.Put("evidence", Name(observation.support));
                                             });
                              });
                });
    root.Object("search",
                [&](Json& item)
                {
                    Summary(item, relations ? relations->search : types.search, false,
                            relations ? relations->targeted : run && !run->state.source.empty());
                    if constexpr (!std::same_as<TReport, TypeReport>)
                    {
                        item.Put("permutation_trials", MessageBudget::Permutations);
                        item.Put("control_rows", MessageBudget::ValidationRows);
                        item.Put("record_limit", MessageBudget::Samples);
                        if constexpr (std::same_as<TReport, periodic::PeriodicReport>)
                        {
                            item.Put("field_limit", periodic::Budget::Fields);
                            item.Put("max_record_lag", periodic::Budget::Period);
                            item.Put("lag_limit", periodic::Budget::Lags);
                            item.Put("lane_limit", periodic::Budget::Lanes);
                            item.Put("rule_limit", periodic::Budget::Rules);
                            item.Put("time_limit", periodic::Budget::Time);
                            item.Put("raw_marker_limit", periodic::Budget::Raw);
                        }
                        else
                        {
                            item.Put("algorithm_count", checksum::Profiles().size());
                            item.Put("location_limit", checksum::Budget::Locations);
                            item.Put("template_limit", checksum::Budget::Templates);
                            item.Put("rule_limit", checksum::Budget::Rules);
                            item.Put("output_limit", checksum::Budget::Outputs);
                            item.Put("byte_work_limit", checksum::Budget::Work);
                        }
                        return;
                    }
                    if (!relations)
                    {
                        TypeBudget(item);
                        return;
                    }
                    item.Put("maximum_distance", MessageBudget::Distance);
                    item.Put("key_limit", MessageBudget::Keys);
                    item.Put("sequence_limit", MessageBudget::Sequence);
                    item.Put("inline_repeat_bytes", MessageBudget::RepeatBytes);
                    item.Object("type",
                                [&](Json& sub)
                                {
                                    Summary(sub, types.search, false, !relations->sourceType.empty());
                                    TypeBudget(sub);
                                });
                });
    root.List("scopes", types.scopes,
              [&](Json& item, const ScopeInfo& scope)
              {
                  item.Put("id", scope.id);
                  item.Put("boundary_hypothesis_id", scope.boundaryId);
                  item.Put("rule_ids", scope.ruleIds);
                  item.Put("nested_path", scope.path);
                  if (!scope.dimension.empty())
                  {
                      item.Put("dimension", scope.dimension);
                      item.Put("category", scope.category);
                  }
                  if (scope.id <= types.diagnostics.size())
                  {
                      if constexpr (std::same_as<TReport, TypeReport>)
                          Audit(item, types.diagnostics[scope.id - 1]);
                      else
                          SignalScopeDetails(item, types.diagnostics[scope.id - 1],
                                             std::same_as<TReport, periodic::PeriodicReport>);
                  }
                  if (scope.parentId)
                  {
                      item.Put("parent_scope_id", scope.parentId);
                      item.Put("parent_rule_id", scope.parentRule);
                      const boundary::FramingHypothesis& group = report.hypotheses.at(scope.boundaryId - 1);
                      const boundary::NestedStructure* child = &group.nested.at(scope.path.front() - 1);
                      for (std::size_t index : scope.path | std::views::drop(1))
                          child = &child->children.at(index - 1);
                      item.Object("layout",
                                  [&](Json& layout)
                                  {
                                      layout.Put("after_field", child->layout.afterField);
                                      layout.Put("header", child->layout.header);
                                      layout.Put("trailer", child->layout.trailer);
                                  });
                      item.List("rules", scope.ruleIds,
                                [&](Json& rule, std::size_t id)
                                {
                                    rule.Put("id", id);
                                    rule.Framing(id == 1 ? child->rule : child->alternatives.at(id - 2));
                                });
                  }
                  item.Range("range", scope.range);
                  item.Put("evidence", Name(scope.support));
                  item.Put("local", scope.local);
                  item.Put("repeated_input", scope.periodic);
                  item.Put("phase_control_period", scope.phasePeriod);
                  if (scope.parentId || scope.phasePeriod)
                      item.Put("phase_control_unit", scope.parentId ? "SIBLING" : scope.wirePhase ? "BYTE" : "RECORD");
                  item.Put("sampled_records", scope.sampled);
                  item.Put("record_count", scope.records);
                  item.Put("validation_start", scope.validationStart);
                  item.Put("validation_records", scope.validation);
                  item.Put("truncated", scope.limited);
              });
    if constexpr (std::same_as<TReport, periodic::PeriodicReport>)
    {
        if (!types.diagnostics.empty() && !types.diagnostics.back().scopeId)
            root.Object("raw_bytes", [&](Json& item) { SignalScopeDetails(item, types.diagnostics.back(), false); });
        root.List("hypotheses", types.hypotheses, signals::Schedule);
    }
    else if constexpr (std::same_as<TReport, checksum::ChecksumReport>)
        root.List("hypotheses", types.hypotheses, signals::Constraint);
    else
    {
        if (relations)
            root.Put("type_status", Name(types.status));
        root.List(relations ? "type_hypotheses" : "hypotheses", types.hypotheses,
                  [&](Json& item, const TypeHypothesis& h)
                  { TypeGroup(item, h, types.scopes.at(h.scopeId - 1), run); });
        if (relations && !relations->sourceRun.empty())
            root.Object("type_reference",
                        [&](Json& item)
                        {
                            item.Put("run_id", relations->sourceRun);
                            item.Put("object_id", relations->sourceType);
                            const auto owner = std::ranges::find_if(types.audits, [&](const auto& a)
                                                                    { return a.scopeId != relations->parentScope; });
                            if (owner != types.audits.end())
                            {
                                const auto& audit = *owner;
                                if (audit.parentHypothesis)
                                    item.Put("hypothesis_id", ObjectId('T', audit.parentHypothesis));
                                item.Put("rule_id", ObjectId('R', audit.origin));
                                item.Put("scope_id", ObjectId('S', audit.scopeId));
                            }
                        });
        if (relations && relations->parentScope)
        {
            const auto outer = std::ranges::find(types.audits, relations->parentScope, &RuleAudit::scopeId);
            if (outer != types.audits.end())
                root.Object("parent_type_reference",
                            [&](Json& ref)
                            {
                                if (run)
                                    ref.Put("run_id", run->state.parent);
                                ref.Put("rule_id", ObjectId('R', outer->origin));
                                ref.Put("hypothesis_id", ObjectId('T', outer->parentHypothesis));
                                ref.Put("scope_id", ObjectId('S', outer->scopeId));
                            });
        }
        if (relations)
            root.List("relationships", relations->relationships,
                      [&](Json& item, const Relationship& link)
                      {
                          Link(item, link, types.scopes.at(link.scopeId - 1));
                          if (run)
                              agent::LinkAudit(item, *run, link);
                          if (!relations->sourceRun.empty() && link.typeId)
                          {
                              item.Object("type_reference",
                                          [&](Json& ref)
                                          {
                                              ref.Put("run_id", relations->sourceRun);
                                              ref.Put("object_id", relations->sourceType);
                                              const auto found =
                                                  std::ranges::find_if(types.audits,
                                                                       [&](const auto& audit) {
                                                                           return audit.scopeId == link.scopeId &&
                                                                                  audit.rule.trial == link.rule.trial;
                                                                       });
                                              if (found != types.audits.end())
                                              {
                                                  ref.Put("rule_id", ObjectId('R', found->origin));
                                                  if (found->parentHypothesis)
                                                      ref.Put("hypothesis_id", ObjectId('T', found->parentHypothesis));
                                              }
                                              if (link.rule.source)
                                                  ref.Put("source_class", ObjectId('C', link.rule.source));
                                              if (link.rule.target)
                                                  ref.Put("target_class", ObjectId('C', link.rule.target));
                                          });
                          }
                      });
    }
}

void Structured(std::ostream& out, const TypeReport& types, const Findings* relations)
{
    Json root(out);
    root.Nested([&](Json& object) { Context(object, types, relations); });
    out << '\n';
}

void Guidance(std::ostream& out, const std::vector<Question>& questions)
{
    for (const Question& question : questions | std::views::take(5))
        std::println(out, "    {}  {}", question.kind, question.suggestion);
}

std::string Trials(std::uint64_t hits, std::uint64_t total)
{
    return total ? std::format("{}/{}", hits, total) : "-";
}

std::string Gain(const Prediction& prediction)
{
    return prediction.eligible && prediction.controls ? std::format("{:+.2f}%", 100 * prediction.Gain()) : "-";
}

void Overview(std::ostream& out, const TypeReport& types, const Findings* relations)
{
    const MessageStatus status = relations ? relations->status : types.status;
    std::println(out, "{}  {} bytes  {}", MessageOutput::FileName(types.boundary.name), types.boundary.sizeBytes,
                 Name(status));
    switch (status)
    {
    case MessageStatus::InsufficientData:
        std::println(out, "Too few complete records for independent confirmation.");
        break;
    case MessageStatus::NoSignal:
        std::println(out, "All bytes are identical.");
        break;
    case MessageStatus::NoUsableBoundary:
        std::println(out, "No complete message sequence could be replayed.");
        break;
    case MessageStatus::NoCandidate:
        std::println(out, "No candidate passed the discovery checks.");
        break;
    case MessageStatus::LocalOnly:
        std::println(out, "Only part of the input supports the reported interpretations.");
        break;
    case MessageStatus::Candidates:
        break;
    }
    std::println(out, "Type conclusion  {}    Type search  {}", ConclusionCode(types.conclusion),
                 types.search.limits.empty() ? "COMPLETE" : "SEARCH_INCOMPLETE");
    if (types.scopes.empty())
        return;
    std::println(out, "\nMessage boundaries\n Scope  Hypothesis  Level  Records  Held out  Evidence");
    for (const ScopeInfo& scope : types.scopes | std::views::take(8))
        std::println(out, "{:6}  {:10}  {:5}  {:7}  {:8}  {}", scope.id, scope.boundaryId, scope.path.size(),
                     scope.records, scope.validation, Name(scope.support));
    if (!types.search.limits.empty())
        std::println(out, "Type search limits reached  {}", types.search.limits);
    if (relations && !relations->search.limits.empty())
        std::println(out, "Relation search limits reached  {}", relations->search.limits);
    AuditPreview(out, types);
    if (types.hypotheses.empty())
    {
        std::println(out, "\nNo repeatable type selector found.");
        return;
    }
    std::println(out, "\nType hypotheses\n  #  Scope  Method              Types  Classified    Gain    Evidence");
    for (const TypeHypothesis& h : types.hypotheses | std::views::take(8))
    {
        const ScopeInfo& scope = types.scopes.at(h.scopeId - 1);
        std::println(out, "{:3}  {:5}  {:18}  {:5}  {:>10}  {:>7}  {}", h.id, h.scopeId, Method(h.rules.front().rule),
                     h.types.size(), std::format("{}/{}", h.assignments[0], scope.records),
                     Gain(h.validation.aggregate), Name(h.support));
    }
}

void TypeDetails(std::ostream& out, const TypeHypothesis& h, bool compact)
{
    std::println(out, "\nType hypothesis {}  scope {}  {}", h.id, h.scopeId, Name(h.support));
    std::println(out, "  {}  {}", Method(h.rules.front().rule), Describe(h.rules.front().rule));
    if (h.partitionSupport != h.support)
        std::println(out, "  Local partition evidence {}  limited by framing or encoding", Name(h.partitionSupport));
    if (!compact && h.rules.size() > 1)
    {
        std::println(out, "  Equivalent rules");
        for (const RuleEvidence& rule : h.rules | std::views::drop(1) | std::views::take(6))
            std::println(out, "    {:18}  {}", Method(rule.rule), Describe(rule.rule));
    }
    ValidationPreview(out, h, compact);
    const Prediction& p = h.validation.predictions;
    if (!compact && p.eligible)
    {
        std::println(out, "  First target validation  {}/{}  background {}/{}  gain {:+.2f}%", p.matched, p.eligible,
                     p.background, p.controls, 100 * p.Gain());
        std::println(out, "  Random-label baseline {:.2f}%  adjacent fields {}", 100 * h.validation.permutationRate,
                     Trials(h.validation.shiftedMatches, h.validation.shiftedTrials));
        if (h.validation.witness)
            std::println(out, "  Predicted {}  {}", h.validation.presence ? "presence" : "field",
                         Describe(*h.validation.witness));
    }
    else if (!p.eligible)
        std::println(out, "  No independent structure prediction");
    if (!compact)
    {
        for (std::size_t i = 1; i < h.assignments.size(); ++i)
            if (h.assignments[i])
                std::println(out, "  {}  {}", Name(static_cast<Assignment>(i)), h.assignments[i]);
    }
    std::println(out, "  Type  Value          Records    Length    Evidence");
    for (const MessageType& type : h.types | std::views::take(12))
    {
        std::println(out, "  T{:<4} {:13} {:7}  {:>9}    {}", type.id, Value(h.rules.front().rule, type.value),
                     type.count, std::format("{}..{}", type.minimum, type.maximum), Name(type.support));
        if (compact || type.id > 4)
            continue;
        for (const ChildDistribution& distribution : type.children | std::views::take(3))
        {
            std::print(out, "        Child scope {}  ", distribution.scopeId);
            for (const auto& [count, parents] : distribution.counts | std::views::take(6))
                std::print(out, "  {} children in {} parents", count, parents);
            out << '\n';
        }
        if (!type.stable.empty())
        {
            out << "        Stable";
            for (const Feature& f : type.stable | std::views::take(6))
                std::print(out, "  +{} {:02X}/{:02X}", f.field.offset, f.value & f.mask, f.mask);
            out << '\n';
        }
        for (const TypeExample& example : type.examples)
            std::println(out, "        [{}, {})  {}{}", example.range.begin, example.range.end, example.preview,
                         example.validation ? "  (validation)" : "");
    }
    if (!compact)
    {
        for (const TypeExample& example : h.failures | std::views::take(2))
            std::println(out, "  Counterexample  [{}, {})  {}", example.range.begin, example.range.end,
                         example.state == Assignment::Assigned ? "PREDICTION_MISSED" : Name(example.state));
        Guidance(out, h.questions);
    }
}

std::string Label(std::uint32_t value)
{
    return value ? std::format("T{}", value) : "-";
}

// Give each kind one place before filling the remaining rows with
// alternative rules. Keep the report IDs so JSON lookups stay exact.
std::vector<const Relationship*> RelationPreview(const Findings& report)
{
    std::vector<const Relationship*> preview;
    // Compare order and key matches on the same endpoints whenever the
    // evidence permits it. A different partition may reuse T1 and T2.
    const Relationship* pair = nullptr;
    for (const Relationship& link : report.relationships)
        if (link.rule.kind == Kind::Pair && link.typeId)
        {
            pair = &link;
            break;
        }
    const auto priority = [&](const Relationship& link)
    {
        const bool samePair = pair && link.typeId == pair->typeId && link.rule.source == pair->rule.source &&
                              link.rule.target == pair->rule.target;
        return std::tuple{link.support, !link.validation.prediction.eligible, !samePair, link.typeId, link.id};
    };
    std::map<Kind, std::size_t> slots;
    for (const Relationship& link : report.relationships)
    {
        const auto [entry, inserted] = slots.try_emplace(link.rule.kind, preview.size());
        if (inserted)
            preview.push_back(&link);
        else if (priority(link) < priority(*preview[entry->second]))
            preview[entry->second] = &link;
    }
    for (const Relationship& link : report.relationships)
    {
        if (preview.size() == 16)
            break;
        if (!std::ranges::contains(preview, &link))
            preview.push_back(&link);
    }
    return preview;
}

void Relations(std::ostream& out, std::span<const Relationship* const> preview)
{
    if (preview.empty())
    {
        std::println(out, "\nNo repeatable relationships found.");
        return;
    }
    std::println(out, "\nRelationships\n  #  Scope  Type#  Kind           From  To    Matches    Background  Evidence");
    for (const Relationship* selected : preview)
    {
        const Relationship& link = *selected;
        const Prediction& p = link.validation.prediction;
        std::println(out, "{:3}  {:5}  {:5}  {:13}  {:4}  {:4}  {:>9}  {:>10}  {}", link.id, link.scopeId,
                     link.typeId ? std::to_string(link.typeId) : "-", Name(link.rule.kind), Label(link.rule.source),
                     Label(link.rule.target), Trials(p.matched, p.eligible), Trials(p.background, p.controls),
                     Name(link.support));
    }
    for (const Relationship* selected : preview | std::views::take(5))
    {
        const Relationship& link = *selected;
        const RelationRule& rule = link.rule;
        std::println(out, "\nRelationship {}  {}  {}", link.id, Name(rule.kind), Name(link.support));
        if (rule.key)
        {
            std::println(out, "  Source  {}  {}", Label(rule.source), Describe(rule.key->source));
            std::println(out, "  Target  {}  {}", Label(rule.target), Describe(rule.key->target));
            std::println(out, "  {}  delta {:+}  {}", Name(rule.key->comparison), rule.key->delta,
                         Name(link.cardinality));
        }
        if (link.parentTypeId)
            std::println(out, "  Parent type hypothesis {}  child type hypothesis {}", link.parentTypeId, link.typeId);
        if (link.keyRelationId)
            std::println(out, "  Matching fields  relationship {}", link.keyRelationId);
        if (rule.kind == Kind::Repeat)
            std::println(out, "  {}", Name(rule.repeat));
        if (!rule.sequence.empty())
            std::println(out, "  Type sequence  {}", rule.sequence);
        if (rule.window)
            std::println(out, "  Maximum distance  {} records", rule.window);
        const RelationEvidence& v = link.validation;
        std::println(out, "  Discovery   {}  validation {}  gain {}",
                     Trials(link.discovery.prediction.matched, link.discovery.prediction.eligible),
                     Trials(v.prediction.matched, v.prediction.eligible), Gain(v.prediction));
        if (rule.periodic)
            std::println(out, "  Schedule background {}  independent gain {:+.2f}%",
                         Trials(v.scheduled.background, v.scheduled.controls), 100 * v.IndependentGain());
        if (v.checksumPairs)
            std::println(out, "  CHECKSUM_EQUALITY  {}  descriptive only", Trials(v.checksumEqual, v.checksumPairs));
        if (link.localSupport != link.support)
            std::println(out, "  Local evidence {}  limited by upstream interpretation", Name(link.localSupport));
        if (rule.key)
        {
            const RelationEvidence& observed = v.prediction.eligible ? v : link.discovery;
            std::println(out, "  {}  unique {}  ambiguous {}  unmatched {}  incomplete {}",
                         v.prediction.eligible ? "Validation" : "Discovery", observed.unique, observed.ambiguous,
                         observed.unmatched, observed.incomplete);
        }
        for (const RelationExample& pair : link.examples)
        {
            std::print(out, "    [{}, {}) -> [{}, {})", pair.source.begin, pair.source.end, pair.target.begin,
                       pair.target.end);
            if (pair.value)
                std::print(out, "  key {:02X}", *pair.value);
            if (pair.distance)
                std::print(out, "  distance {}", pair.distance);
            if (pair.validation)
                out << "  (validation)";
            out << '\n';
        }
        for (const RelationExample& failed : link.failures | std::views::take(2))
            std::println(out, "  Counterexample  [{}, {})  {}", failed.source.begin, failed.source.end, failed.reason);
        Guidance(out, link.questions);
    }
    std::println(out, "\nOrder is relative to this file. Communication direction and timing are unknown.");
}
template <typename TReport> void WriteSignals(std::ostream& out, const TReport& report, bool json)
{
    if (json)
    {
        Json root(out);
        root.Nested([&](Json& object) { Context(object, report, nullptr); });
        out << '\n';
        return;
    }
    constexpr bool schedules = std::same_as<TReport, periodic::PeriodicReport>;
    std::println(out, "{}\nInput                  {} ({} bytes)\nStatus                 {}\nConclusion             {}",
                 schedules ? "Periodic identifier analysis" : "Checksum analysis",
                 MessageOutput::FileName(report.boundary.name), report.boundary.sizeBytes, Name(report.status),
                 report.conclusion);
    std::println(out, "Search                 {}  {} tested, {} verified",
                 report.search.limits.empty() ? "COMPLETE" : "SEARCH_INCOMPLETE", report.search.tested,
                 report.search.verified);
    if (!report.search.limits.empty())
        std::println(out, "Limits                 {}", report.search.limits);
    for (const SignalScope& scope : report.diagnostics)
    {
        if (scope.scopeId)
        {
            const ScopeInfo& info = report.scopes.at(scope.scopeId - 1);
            std::println(out, "Scope {}  {}  {}  boundary {}  {} records, {} held out  {} {}", scope.scopeId,
                         scope.conclusion, info.parentId ? "inner" : "outer", info.boundaryId, info.records,
                         info.validation, info.dimension, info.category);
            if constexpr (schedules)
                std::println(out, "  Time evidence  {}  {} timestamped records",
                             scope.timed ? "AVAILABLE" : "UNAVAILABLE", scope.timed);
        }
        else
            std::println(out, "Raw bytes  {}  {} held out", scope.conclusion, scope.validation);
    }
    if (report.hypotheses.empty())
    {
        std::println(out, "\nNo repeatable candidates met the discovery criteria.");
        return;
    }
    const std::size_t limit = schedules ? 12 : 8;
    std::set<std::size_t> shown;
    const auto show = [&](const auto& h)
    {
        if (shown.size() < limit && shown.insert(h.id).second)
            signals::Preview(out, h);
    };
    // Reserve space for alternative axes and local views in the preview.
    if constexpr (schedules)
    {
        std::set<periodic::Kind> seen;
        for (const periodic::PeriodicHypothesis& h : report.hypotheses)
            if (seen.insert(h.rule.kind).second)
                show(h);
    }
    for (const auto& h : report.hypotheses)
        show(h);
    if (shown.size() < report.hypotheses.size())
        std::println(out, "\n{} more hypotheses in --format=json.", report.hypotheses.size() - shown.size());
}
} // namespace

void PeriodicReportWriter::Write(std::ostream& out, const periodic::PeriodicReport& report, bool json)
{
    WriteSignals(out, report, json);
}

void ChecksumReportWriter::Write(std::ostream& out, const checksum::ChecksumReport& report, bool json)
{
    WriteSignals(out, report, json);
}

void agent::Full(Json& object, const AnalysisRun& run)
{
    Context(object, run.report, nullptr, &run);
}

void agent::Detail(Json& object, const AnalysisRun& run, std::size_t index)
{
    const auto& h = run.report.hypotheses.at(index - 1);
    TypeGroup(object, h, run.report.scopes.at(h.scopeId - 1), &run);
}

void agent::DescribeGroup(std::ostream& out, const analysis::message::type::TypeHypothesis& group)
{
    TypeDetails(out, group, false);
}

void TypeReportWriter::Write(std::ostream& out, const TypeReport& report, bool json)
{
    if (json)
        return Structured(out, report, nullptr);
    Overview(out, report, nullptr);
    for (const TypeHypothesis& hypothesis : report.hypotheses | std::views::take(3))
        TypeDetails(out, hypothesis, false);
    if (report.hypotheses.size() > 3)
        std::println(out, "\nUse --format=json to inspect all {} type hypotheses.", report.hypotheses.size());
}

void agent::RelationContext(Json& root, const AnalysisRun& run)
{
    Context(root, run.report, &*run.relations, &run);
}

void agent::LinkDetail(Json& root, const AnalysisRun& run, const Relationship& link)
{
    Link(root, link, run.report.scopes.at(link.scopeId - 1));
    LinkAudit(root, run, link);
}

void agent::LinkExample(Json& root, const RelationExample& event)
{
    Example(root, event);
}
void agent::LinkStats(Json& root, const RelationEvidence& stats)
{
    RelationCounts(root, stats);
}

void PrintRelations(std::ostream& out, const TypeReport& types, const Findings& report)
{
    Overview(out, types, &report);
    if (!report.sourceRun.empty())
        std::println(out, "Frozen type  {}  {}", report.sourceRun, report.sourceType);
    const std::vector<const Relationship*> preview = RelationPreview(report);
    std::vector<std::size_t> typeIds;
    const auto include = [&](std::size_t id)
    {
        if (id && typeIds.size() < 3 && !std::ranges::contains(typeIds, id))
            typeIds.push_back(id);
    };
    if (!types.hypotheses.empty())
        include(1);
    for (const Relationship* link : preview | std::views::take(5))
    {
        include(link->parentTypeId);
        include(link->typeId);
    }
    for (const TypeHypothesis& hypothesis : types.hypotheses | std::views::take(3))
        include(hypothesis.id);
    for (std::size_t id : typeIds)
        TypeDetails(out, types.hypotheses.at(id - 1), true);
    Relations(out, preview);
    if (report.relationships.size() > 5)
        std::println(out, "Use --format=json to inspect all {} relationships.", report.relationships.size());
}

void agent::RelationTable(std::ostream& out, const AnalysisRun& run)
{
    PrintRelations(out, run.report, *run.relations);
}
void RelationReportWriter::Write(std::ostream& out, const RelationReport& report, bool json)
{
    if (json)
        return Structured(out, report.types, &report);
    PrintRelations(out, report.types, report);
}
} // namespace protolens::cli
