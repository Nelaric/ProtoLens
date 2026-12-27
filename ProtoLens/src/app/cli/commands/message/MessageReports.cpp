// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render the same owned message evidence in text and JSON.
 */
module protolens.cli.commands.message.reports;

import std;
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

std::string_view Name(Anchor anchor)
{
    constexpr std::array names{"RECORD_START", "FIELD_END", "PAYLOAD_START", "RECORD_END"};
    return names[std::to_underlying(anchor)];
}

std::string_view Name(Encoding encoding)
{
    constexpr std::array names{"UINT8", "UINT16_LE", "UINT16_BE", "UINT32_LE", "UINT32_BE", "ULEB128"};
    return names[std::to_underlying(encoding)];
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
    constexpr std::array names{"ASSIGNED",      "UNSEEN_VALUE", "MISSING_FIELD",
                               "UNKNOWN_VALUE", "AMBIGUOUS",    "UNCLASSIFIED"};
    return names[std::to_underlying(assignment)];
}

std::string_view Method(const TypeRule& rule)
{
    if (const Field* field = std::get_if<Field>(&rule))
    {
        if (field->encoding == Encoding::Uleb128)
            return "VARINT_FIELD";
        return field->mask == 255 ? "INTEGER_FIELD" : "BIT_FIELD";
    }
    if (std::holds_alternative<CompositeRule>(rule))
        return "COMPOSITE_FIELD";
    if (std::holds_alternative<StructuralRule>(rule))
        return "STRUCTURAL_GROUP";
    return "LENGTH_GROUP";
}

std::string Value(const TypeRule& rule, std::uint64_t value)
{
    if (std::holds_alternative<CompositeRule>(rule))
        return std::format("{:02X}/{:02X}", value >> 32, static_cast<std::uint32_t>(value));
    if (std::holds_alternative<LengthGroup>(rule))
        return std::format("{} bytes", value);
    if (std::holds_alternative<StructuralRule>(rule))
        return std::format("shape {}", value);
    return std::format("{:02X}", value);
}

std::string Describe(const Field& field)
{
    std::string result = std::format("{} {:+} {}", Name(field.anchor), field.offset, Name(field.encoding));
    if (field.mask != 255)
        result += std::format(" mask {:02X}", field.mask);
    return result;
}

std::string Describe(const TypeRule& rule)
{
    if (const Field* field = std::get_if<Field>(&rule))
        return Describe(*field);
    if (const CompositeRule* composite = std::get_if<CompositeRule>(&rule))
        return Describe(composite->major) + " / " + Describe(composite->minor);
    if (const StructuralRule* shape = std::get_if<StructuralRule>(&rule))
    {
        std::string result;
        for (const ShapeTerm& term : shape->terms)
        {
            if (!result.empty())
                result += " / ";
            result += Describe(term.field);
            result += term.expected ? std::format(" = {:02X}", *term.expected) : " present";
        }
        return result;
    }
    return "logical length";
}

/// Each object owns its comma state. Only fixed member names are literal.
class Json final
{
public:
    explicit Json(std::ostream& out) : out_(out)
    {
    }

    template <typename T> void Put(std::string_view name, const T& value)
    {
        Key(name);
        if constexpr (std::convertible_to<const T&, std::string_view>)
            out_ << '"' << MessageOutput::Escape(value) << '"';
        else
            std::print(out_, "{}", value);
    }

    void Framing(const boundary::FramingRule& rule)
    {
        if (!first_)
            out_ << ',';
        first_ = false;
        BoundaryReportWriter::WriteRuleMembers(out_, rule);
    }

    void Null(std::string_view name)
    {
        Key(name);
        out_ << "null";
    }

    void Range(std::string_view name, ByteRange range)
    {
        Key(name);
        std::print(out_, "[{},{}]", range.begin, range.end);
    }

    template <typename TWrite> void Object(std::string_view name, TWrite write)
    {
        Key(name);
        Nested(write);
    }

    template <typename TRange, typename TWrite> void List(std::string_view name, TRange&& values, TWrite write)
    {
        Key(name);
        out_ << '[';
        bool first = true;
        for (const std::ranges::range_value_t<TRange>& value : values)
        {
            if (!first)
                out_ << ',';
            first = false;
            Nested([&](Json& item) { write(item, value); });
        }
        out_ << ']';
    }

    template <typename TWrite> void Nested(TWrite write)
    {
        out_ << '{';
        Json child(out_);
        write(child);
        out_ << '}';
    }

private:
    void Key(std::string_view key)
    {
        if (!first_)
            out_ << ',';
        first_ = false;
        out_ << '"' << key << "\":";
    }

    std::ostream& out_;
    bool first_ = true;
};

void Position(Json& object, const Field& field)
{
    object.Put("anchor", Name(field.anchor));
    object.Put("offset", field.offset);
    object.Put("encoding", Name(field.encoding));
    if (field.mask != 255)
        object.Put("mask", std::format("{:02X}", field.mask));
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

void Summary(Json& object, const boundary::SearchSummary& search)
{
    object.Put("tested", search.tested);
    object.Put("shortlisted", search.shortlisted);
    object.Put("sampled_records", search.sampled);
    object.Put("verified", search.verified);
    object.Put("rejected", search.rejected);
    object.Put("truncated", !search.limits.empty());
    object.Put("limits", search.limits);
}

void Evidence(Json& object, const Prediction& p)
{
    object.Put("eligible", p.eligible);
    object.Put("matched", p.matched);
    object.Put("control_trials", p.controls);
    object.Put("control_matches", p.background);
    object.Put("rate", Rate(p.matched, p.eligible));
    object.Put("background_rate", Rate(p.background, p.controls));
    object.Put("gain", p.Gain());
    if (p.background && p.eligible)
        object.Put("lift", Rate(p.matched, p.eligible) / Rate(p.background, p.controls));
    else
        object.Null("lift");
}

void Selector(Json& object, const TypeRule& rule)
{
    object.Put("kind", Method(rule));
    if (const Field* field = std::get_if<Field>(&rule))
        Position(object, *field);
    if (const CompositeRule* pair = std::get_if<CompositeRule>(&rule))
    {
        object.Object("major", [&](Json& item) { Position(item, pair->major); });
        object.Object("minor", [&](Json& item) { Position(item, pair->minor); });
    }
    if (const StructuralRule* shape = std::get_if<StructuralRule>(&rule))
        object.List("terms", shape->terms,
                    [](Json& item, const ShapeTerm& term)
                    {
                        Position(item, term.field);
                        if (term.expected)
                            item.Put("equals", *term.expected);
                        else
                            item.Put("present", true);
                    });
}

void TypeSample(Json& object, const TypeExample& example)
{
    object.Range("range", example.range);
    object.Put("validation", example.validation);
    if (example.fields[0].Size())
        object.Range("field_range", example.fields[0]);
    object.List("fields", example.fields | std::views::filter([](const ByteRange& range) { return range.Size() != 0; }),
                [](Json& item, const ByteRange& range) { item.Range("range", range); });
    object.Put("hex", example.preview);
    object.Put("assignment", Name(example.state));
    if (example.expected)
    {
        object.Put("reason", "PREDICTION_MISSED");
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

void TypeGroup(Json& object, const TypeHypothesis& h, const ScopeInfo& scope)
{
    const TypeRule& primary = h.rules.front().rule;
    object.Put("id", h.id);
    object.Put("scope_id", scope.id);
    object.Put("boundary_hypothesis_id", scope.boundaryId);
    object.Put("boundary_rule_ids", h.rules.front().ruleIds);
    object.Put("level", scope.path.size());
    object.Put("partition_evidence", Name(h.partitionSupport));
    object.Put("evidence", Name(h.support));
    object.Put("record_count", scope.records);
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
                    Selector(item, rule.rule);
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
            item.Put("value", type.value);
            item.Put("display", Value(primary, type.value));
            if (std::holds_alternative<Field>(primary))
                item.Put("value_hex", Value(primary, type.value));
            if (std::holds_alternative<CompositeRule>(primary))
            {
                item.Put("major", type.value >> 32);
                item.Put("minor", static_cast<std::uint32_t>(type.value));
            }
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
                      item.Put("coverage", Rate(v.classified, v.records));
                      item.Put("stable_regions", v.stableRegions);
                      item.Put("permutation_rate", v.permutationRate);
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

void Context(Json& root, const TypeReport& types, const RelationReport* relations)
{
    const boundary::BoundaryReport& report = types.boundary;
    root.Object("input",
                [&](Json& item)
                {
                    item.Put("name", MessageOutput::FileName(report.name));
                    item.Put("size_bytes", report.sizeBytes);
                });
    root.Put("status", Name(relations ? relations->status : types.status));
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
                    Summary(item, relations ? relations->search : types.search);
                    item.Put("boundary_group_limit", MessageBudget::Groups);
                    item.Put("type_rule_limit", MessageBudget::TypeRules);
                    item.Put("type_count_limit", MessageBudget::Classes);
                    item.Put("sample_limit", MessageBudget::Samples);
                    item.Put("byte_limit", MessageBudget::Bytes);
                    item.Put("profile_sample_limit", 256);
                    if (relations)
                    {
                        item.Put("maximum_distance", MessageBudget::Distance);
                        item.Put("key_limit", MessageBudget::Keys);
                        item.Put("sequence_limit", MessageBudget::Sequence);
                        item.Put("inline_repeat_bytes", MessageBudget::RepeatBytes);
                        item.Object("type", [&](Json& sub) { Summary(sub, types.search); });
                    }
                });
    root.List("scopes", types.scopes,
              [&](Json& item, const ScopeInfo& scope)
              {
                  item.Put("id", scope.id);
                  item.Put("boundary_hypothesis_id", scope.boundaryId);
                  item.Put("rule_ids", scope.ruleIds);
                  item.Put("nested_path", scope.path);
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
                  item.Put("sampled_records", scope.sampled);
                  item.Put("record_count", scope.records);
                  item.Put("validation_start", scope.validationStart);
                  item.Put("validation_records", scope.validation);
                  item.Put("truncated", scope.limited);
              });
    if (relations)
        root.Put("type_status", Name(types.status));
    root.List(relations ? "type_hypotheses" : "hypotheses", types.hypotheses,
              [&](Json& item, const TypeHypothesis& h) { TypeGroup(item, h, types.scopes.at(h.scopeId - 1)); });
    if (relations)
        root.List("relationships", relations->relationships,
                  [&](Json& item, const Relationship& link) { Link(item, link, types.scopes.at(link.scopeId - 1)); });
}

void Structured(std::ostream& out, const TypeReport& types, const RelationReport* relations)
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

void Overview(std::ostream& out, const TypeReport& types, const RelationReport* relations)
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
                     Gain(h.validation.predictions), Name(h.support));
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
    const Prediction& p = h.validation.predictions;
    if (!compact && p.eligible)
    {
        std::println(out, "  Validation  {}/{}  background {}/{}  gain {:+.2f}%", p.matched, p.eligible, p.background,
                     p.controls, 100 * p.Gain());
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
std::vector<const Relationship*> RelationPreview(const RelationReport& report)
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
} // namespace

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

void RelationReportWriter::Write(std::ostream& out, const RelationReport& report, bool json)
{
    if (json)
        return Structured(out, report.types, &report);
    Overview(out, report.types, &report);
    const std::vector<const Relationship*> preview = RelationPreview(report);
    std::vector<std::size_t> typeIds;
    const auto include = [&](std::size_t id)
    {
        if (id && typeIds.size() < 3 && !std::ranges::contains(typeIds, id))
            typeIds.push_back(id);
    };
    if (!report.types.hypotheses.empty())
        include(1);
    for (const Relationship* link : preview | std::views::take(5))
    {
        include(link->parentTypeId);
        include(link->typeId);
    }
    for (const TypeHypothesis& hypothesis : report.types.hypotheses | std::views::take(3))
        include(hypothesis.id);
    for (std::size_t id : typeIds)
        TypeDetails(out, report.types.hypotheses.at(id - 1), true);
    Relations(out, preview);
    if (report.relationships.size() > 5)
        std::println(out, "Use --format=json to inspect all {} relationships.", report.relationships.size());
}
} // namespace protolens::cli
