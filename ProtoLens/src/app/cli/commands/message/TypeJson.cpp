// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render frozen selectors and the evidence for each partition.
 */
module protolens.cli.commands.message.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::cli::evidence
{
using namespace analysis::message;
using namespace analysis::message::type;

namespace
{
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

std::string_view SkipName(Skip skip)
{
    constexpr std::array names{"LENGTH", "TOKEN", "VARINT"};
    return names[std::to_underlying(skip)];
}

std::string_view Axis(Dimension dimension)
{
    constexpr std::array names{"LENGTH", "STABLE_FIELD", "VARIABLE_FIELD", "OPTIONAL_FIELD",
                               "LAYOUT", "PAYLOAD",      "NESTED",         "VALUE_CONSTRAINT"};
    return names[std::to_underlying(dimension)];
}

void FeatureSpec(Json& item, const Target& target)
{
    item.Put("dimension", Axis(target.dimension));
    if (target.dimension == Dimension::Nested)
        item.Put("measure", target.parameter ? "CHILD_LENGTH_PATTERN" : "CHILD_COUNT");
    if (target.dimension == Dimension::Optional && target.parameter)
        item.Put("marker", target.parameter - 1);
    if (target.dimension != Dimension::Length && target.dimension != Dimension::Nested)
    {
        Position(item, target.field);
        item.Put("width", target.width);
        item.Put("parameter", target.parameter);
    }
}
} // namespace

std::string_view ConclusionCode(Conclusion conclusion)
{
    constexpr std::array names{"IDENTIFIED", "CANDIDATES", "AMBIGUOUS", "NO_TYPE_EVIDENCE", "INSUFFICIENT_DATA"};
    return names[std::to_underlying(conclusion)];
}

std::string_view Method(const TypeRule& rule)
{
    if (const Field* field = std::get_if<Field>(&rule))
    {
        if (field->encoding == Encoding::Uleb128)
            return "VARINT_FIELD";
        if (field->mask == 255)
            return "INTEGER_FIELD";
        const unsigned bits = field->mask >> std::countr_zero(static_cast<unsigned>(field->mask));
        return bits & (bits + 1) ? "FLAG_COMBINATION" : "BIT_FIELD";
    }
    if (std::holds_alternative<CompositeRule>(rule))
        return "COMPOSITE_FIELD";
    if (std::holds_alternative<ByteSequence>(rule))
        return "BYTE_SEQUENCE";
    if (std::holds_alternative<StringToken>(rule))
        return "STRING_TOKEN";
    if (std::holds_alternative<EnumRange>(rule))
        return "ENUM_RANGE";
    if (std::holds_alternative<ConditionalField>(rule))
        return "CONDITIONAL_FIELD";
    if (std::holds_alternative<VariableOffset>(rule))
        return "VARIABLE_OFFSET";
    if (std::holds_alternative<Hierarchy>(rule))
        return "HIERARCHICAL_TYPE";
    if (std::holds_alternative<Clusters>(rule))
        return "IMPLICIT_TYPE";
    return std::holds_alternative<StructuralRule>(rule) ? "STRUCTURAL_TYPE" : "LENGTH_BASED_TYPE";
}

std::string Value(const TypeRule& rule, std::uint64_t value)
{
    if (const StringToken* token = std::get_if<StringToken>(&rule))
        return value && value <= token->tokens.size() ? token->tokens[value - 1] : "?";
    if (const ByteSequence* bytes = std::get_if<ByteSequence>(&rule))
        return std::format("{:0{}X}", value, 2 * bytes->width);
    if (const Hierarchy* tree = std::get_if<Hierarchy>(&rule); tree && tree->leaf)
        return std::format("{:02X}/{:02X}/{:02X}", value >> 48, (value >> 32) & 65535,
                           static_cast<std::uint32_t>(value));
    if (std::holds_alternative<CompositeRule>(rule) || std::holds_alternative<Hierarchy>(rule))
        return std::format("{:02X}/{:02X}", value >> 32, static_cast<std::uint32_t>(value));
    if (std::holds_alternative<LengthGroup>(rule))
        return std::format("{} bytes", value);
    if (std::holds_alternative<StructuralRule>(rule))
        return std::format("shape {}", value);
    if (std::holds_alternative<Clusters>(rule))
        return std::format("family {}", value);
    if (const EnumRange* bins = std::get_if<EnumRange>(&rule))
    {
        const std::uint64_t lower = value ? bins->upper.at(value - 1) + 1ull : 0;
        if (value == bins->upper.size())
            return std::format(">={}", lower);
        return std::format("{}..{}", lower, bins->upper.at(value));
    }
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

    if (const ByteSequence* bytes = std::get_if<ByteSequence>(&rule))
        return std::format("{}  {} bytes", Describe(bytes->start), bytes->width);
    if (const StringToken* word = std::get_if<StringToken>(&rule))
        return std::format("{}  {} tokens", Describe(word->start), word->tokens.size());
    if (const EnumRange* ranges = std::get_if<EnumRange>(&rule))
        return std::format("{}  upper bounds {}", Describe(ranges->field), ranges->upper);
    if (const ConditionalField* gate = std::get_if<ConditionalField>(&rule))
        return std::format("if {} = {:02X} then {} else {}", Describe(gate->guard), gate->expected,
                           Describe(gate->present), gate->alternate ? Describe(*gate->alternate) : "not applicable");
    if (const VariableOffset* offset = std::get_if<VariableOffset>(&rule))
        return std::format("{} prefix at {}  skip {:+}", SkipName(offset->skip), Describe(offset->prefix),
                           offset->extra);
    if (const Hierarchy* hierarchy = std::get_if<Hierarchy>(&rule))
        return Describe(hierarchy->major) + " / " + Describe(hierarchy->minor) +
               (hierarchy->leaf ? " / " + Describe(*hierarchy->leaf) : "");
    if (const Clusters* clusters = std::get_if<Clusters>(&rule))
        return std::format("{} families  {} features  stability {:.2f}  radius {:.2f}", clusters->medoids.size(),
                           clusters->features.size(), clusters->stability, clusters->radius);
    return "logical length";
}

void Position(Json& object, const Field& field)
{
    object.Put("anchor", Name(field.anchor));
    object.Put("offset", field.offset);
    object.Put("encoding", Name(field.encoding));
    if (field.mask != 255)
        object.Put("mask", std::format("{:02X}", field.mask));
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

    if (const ByteSequence* bytes = std::get_if<ByteSequence>(&rule))
    {
        Position(object, bytes->start);
        object.Put("width", bytes->width);
    }
    if (const StringToken* word = std::get_if<StringToken>(&rule))
    {
        Position(object, word->start);
        object.Put("tokens", word->tokens);
    }
    if (const EnumRange* bins = std::get_if<EnumRange>(&rule))
    {
        Position(object, bins->field);
        object.Put("inclusive_upper_bounds", bins->upper);
    }
    if (const ConditionalField* conditional = std::get_if<ConditionalField>(&rule))
    {
        object.Object("guard", [&](Json& item) { Position(item, conditional->guard); });
        object.Put("equals", conditional->expected);
        object.Object("then", [&](Json& item) { Position(item, conditional->present); });
        if (conditional->alternate)
            object.Object("else", [&](Json& item) { Position(item, *conditional->alternate); });
        else
            object.Null("else");
    }
    if (const VariableOffset* offset = std::get_if<VariableOffset>(&rule))
    {
        object.Object("prefix", [&](Json& item) { Position(item, offset->prefix); });
        object.Put("skip", SkipName(offset->skip));
        object.Put("extra", offset->extra);
    }
    if (const Hierarchy* hierarchy = std::get_if<Hierarchy>(&rule))
    {
        object.Object("major", [&](Json& item) { Position(item, hierarchy->major); });
        object.Object("minor", [&](Json& item) { Position(item, hierarchy->minor); });
        object.List("branches", hierarchy->branches,
                    [](Json& item, const auto& entry)
                    {
                        item.Put("major_value", entry.first);
                        Position(item, entry.second);
                    });
        if (hierarchy->leaf)
            object.Object("leaf", [&](Json& item) { Position(item, *hierarchy->leaf); });
    }
    if (const Clusters* clusters = std::get_if<Clusters>(&rule))
    {
        object.List("features", clusters->features, FeatureSpec);
        object.Put("medoids", clusters->medoids);
        object.Put("rejection_radius", clusters->radius);
        object.Put("stability", clusters->stability);
        object.Put("separation", clusters->separation);
        object.Put("coherence", clusters->coherence);
    }
}

namespace
{
void Removal(Json& object, const Ablation& result)
{
    object.Put("conclusive", result.conclusive);
    object.Put("eligible_records", result.eligible);
    object.Put("full_types", result.fullTypes);
    object.Put("full_gain", result.fullGain);
    object.Put("incremental_gain", result.incrementalGain);
    std::size_t i = 0;
    object.List("without", result.components,
                [&](Json& entry, const Field& field)
                {
                    entry.Object("removed", [&](Json& f) { Position(f, field); });
                    entry.Put("types", result.types[i]);
                    entry.Put("gain", result.reducedGain[i]);
                    entry.Put("contribution", result.contribution[i]);
                    ++i;
                });
}

void Branches(Json& object, const Branch& branch)
{
    Position(object, branch.field);
    object.Put("value", branch.value);
    object.Put("count", branch.count);
    if (branch.type)
        object.Put("type_id", branch.type);
    object.List("children", branch.children, Branches);
}

void CheckResult(Json& item, const ValidationCheck& check)
{
    item.Put("kind", check.kind);
    item.Put("status", check.status);
    if (!check.file.empty())
        item.Put("file", check.file);
    item.Put("folds", check.folds);
    item.Put("passed", check.passed);
    item.Put("records", check.records);
    item.Put("classified", check.classified);
    if (check.kind == "LEAVE_ONE_TYPE")
        item.Put("unknown_rejected", check.records - check.classified);
    if (check.prediction.eligible)
        item.Object("prediction", [&](Json& score) { Evidence(score, check.prediction); });
}

void DependencyItem(Json& item, const Dependency& edge)
{
    constexpr std::array operations{"EQUAL", "ADD",         "MULTIPLY",    "XOR",
                                    "MASK",  "SHIFT_RIGHT", "EQUAL_DELTA", "RECORD_LENGTH"};
    item.Put("id", edge.id);
    item.Put("operation", operations[std::to_underlying(edge.operation)]);
    item.Object("output", [&](Json& field) { Position(field, edge.output); });
    if (edge.input)
        item.Object("input", [&](Json& field) { Position(field, *edge.input); });
    if (edge.other)
        item.Object("other", [&](Json& field) { Position(field, *edge.other); });
    else if (edge.operation != Operation::Equal && edge.operation != Operation::Delta)
        item.Put("constant", edge.constant);
    if (!edge.domain.empty())
        item.Put("length_domain", edge.domain);
    if (edge.modulus)
        item.Put("modulus", edge.modulus);
    item.Put("matched", edge.matched);
    item.Put("eligible", edge.eligible);
    item.Put("validation_matched", edge.hits);
    item.Put("validation_eligible", edge.checks);
    item.Put("status", !edge.checks ? "UNTESTED" : edge.checks == edge.hits ? "CONFIRMED" : "CONTRADICTED");
    item.List("counterexamples", edge.failures, [](Json& example, ByteRange range) { example.Range("range", range); });
}
} // namespace

void Equation(Json& object, const Dependency& edge)
{
    DependencyItem(object, edge);
}

void TargetDescription(Json& object, const Target& target)
{
    FeatureSpec(object, target);
}

void RuleTests(Json& object, const RuleEvidence& rule)
{
    std::vector<std::string_view> roles;
    for (Role role : rule.roles)
        roles.push_back(RoleCode(role));
    object.Put("roles", roles);
    object.Put("dependency_ids", rule.dependencies);
    object.Put("penalty", rule.penalty);
    object.Put("reasons", rule.reasons);
    object.Number("cluster_agreement", rule.clusterAgreement);
    if (!rule.external.empty())
        object.List("cross_file", rule.external, CheckResult);
    if (rule.ablation)
        object.Object("ablation", [&](Json& item) { Removal(item, *rule.ablation); });
}

void Order(Json& object, const Recurrence& order)
{
    object.Put("segments", order.segments);
    object.Put("timed_segments", order.timedSegments);
    object.Put("run_count", order.runs);
    object.Put("mean_run_length", order.meanRunLength);
    object.Put("median_run_length", order.medianRunLength);
    object.Put("maximum_run_length", order.maximumRunLength);
    object.Number("recurrence", order.recurrence);
    object.Number("transition_rate", order.transitionRate);
    object.Number("position_correlation", order.positionCorrelation);
    object.Number("temporal_coverage", order.temporalCoverage);
    object.Put("reappearance_count", order.reappearances);
    object.Put("period", order.period);
    object.Put("periodicity", order.periodicity);
}

void StructuralTests(Json& object, const TypeValidation& validation)
{
    object.Put("applicable", validation.applicable);
    object.Put("independent_targets", validation.independentTargets);
    object.Put("independent_rows", validation.independentRows);
    object.Put("raw_gain", validation.rawGain);
    object.Put("independent_gain", validation.independentGain);
    object.Object("independent_prediction", [&](Json& item) { Evidence(item, validation.aggregate); });
    object.Object("structural_validation",
                  [&](Json& summary)
                  {
                      constexpr std::array axes{"length_separation",         "stable_field_separation",
                                                "variable_field_separation", "optional_field_separation",
                                                "layout_separation",         "payload_separation",
                                                "nested_separation",         "value_constraint_separation"};
                      for (std::size_t i = 0; i < axes.size(); ++i)
                      {
                          std::uint64_t predictedLoss = 0;
                          std::uint64_t baselineLoss = 0;
                          for (const Separation& feature : validation.structural)
                          {
                              if (feature.target.dimension == static_cast<Dimension>(i) && feature.separation)
                              {
                                  predictedLoss += feature.counts.eligible - feature.counts.matched;
                                  baselineLoss += feature.counts.controls - feature.counts.background;
                              }
                          }
                          if (baselineLoss)
                              summary.Put(axes[i], 1 - Rate(predictedLoss, baselineLoss));
                          else
                              summary.Null(axes[i]);
                      }
                      summary.List("targets", validation.structural,
                                   [](Json& item, const Separation& feature)
                                   {
                                       FeatureSpec(item, feature.target);
                                       Evidence(item, feature.counts);
                                       item.Number("separation", feature.separation);
                                       item.Put("raw_gain", feature.rawGain);
                                       item.Put("informative", feature.informative);
                                   });
                  });
    Permutations(object, validation.permutation);
    object.List("checks", validation.checks, CheckResult);
}

void Permutations(Json& object, const PermutationTest& test)
{
    object.Put("permutation_trials", test.trials);
    object.Put("permutation_rows", test.rows);
    object.Put("simultaneous_tests", test.comparisons);
    object.Number("permutation_observed", test.observed);
    object.Number("permutation_mean", test.mean);
    object.Number("permutation_percentile", test.percentile);
    object.Number("adjusted_gain", test.adjustedGain);
    object.Number("p_value", test.pValue);
    object.Number("adjusted_p_value", test.adjustedP);
    object.Put("statistical_significance", test.significance);
}

void Partition(Json& object, const TypeHypothesis& hypothesis)
{
    object.Put("implicit", hypothesis.implicit);
    object.Put("selector_ambiguous", hypothesis.selectorAmbiguous);
    object.Put("hierarchy_direction_ambiguous", hypothesis.levelAmbiguous);
    object.List("hierarchy", hypothesis.hierarchy, Branches);
    object.Object("order", [&](Json& item) { Order(item, hypothesis.order); });
    object.List("transitions", hypothesis.transitions,
                [](Json& entry, const Transition& transition)
                {
                    entry.Put("from", transition.from);
                    entry.Put("to", transition.to);
                    entry.Put("count", transition.count);
                    entry.Put("probability", transition.probability);
                });
    object.List("comparison", hypothesis.comparison,
                [](Json& entry, const ColumnComparison& column)
                {
                    entry.Put("offset", column.offset);
                    entry.Put("inference", column.inference);
                    entry.List("types", column.cells,
                               [](Json& item, const ComparisonCell& cell)
                               {
                                   item.Put("type_id", cell.type);
                                   item.Put("known", cell.known);
                                   item.Put("unknown", cell.unknown);
                                   item.Put("missing", cell.missing);
                                   if (cell.known)
                                   {
                                       item.Put("mode_hex", std::format("{:02X}", cell.value));
                                       item.Put("stable_mask", std::format("{:02X}", cell.mask));
                                       item.Put("entropy", cell.entropy);
                                   }
                               });
                });
}

void Audit(Json& object, const Diagnostics& diagnostics)
{
    object.Put("conclusion", ConclusionCode(diagnostics.conclusion));
    object.Put("search_status", diagnostics.limits.empty() ? "COMPLETE" : "SEARCH_INCOMPLETE");
    object.Put("search_limits", diagnostics.limits);
    object.List("field_roles", diagnostics.roles,
                [](Json& item, const RoleEvidence& role)
                {
                    Position(item, role.field);
                    item.Put("role", RoleCode(role.role));
                    item.Put("octets", role.width);
                    item.Put("confirmed", role.confirmed);
                    item.Put("basis", role.basis);
                    item.Put("eligible", role.eligible);
                    item.Put("matches", role.matches);
                    item.Put("step", role.step);
                    item.Put("wraps", role.wraps);
                });
    object.List("signals", diagnostics.signals,
                [](Json& item, const SignalEvidence& signal)
                {
                    item.Put("family", signal.family);
                    item.Put("scope_trial", signal.scopeTrial);
                    item.Put("method", signal.method);
                    item.Put("conclusion", signal.conclusion);
                    item.Put("discovery_confirmed", signal.confirmed);
                    if (signal.selector)
                    {
                        item.Object("selector", [&](Json& value) { Selector(value, *signal.selector); });
                        item.Put("period", signal.period);
                        item.Put("axis", signal.axis);
                        item.Integer("identifier", signal.identifier);
                    }
                    if (signal.storage.Size())
                        item.Range("storage_example", signal.storage);
                    constexpr std::array levels{"STRONG", "SUPPORTED", "WEAK"};
                    item.Put("evidence", levels[std::to_underlying(signal.support)]);
                    item.Put("comparable", signal.comparable);
                    item.Put("matched", signal.matched);
                    item.Put("reasons", signal.reasons);
                });
    object.List("dependencies", diagnostics.dependencies, DependencyItem);
    object.List("candidate_decisions", diagnostics.decisions,
                [](Json& item, const CandidateDecision& decision)
                {
                    item.Put("stage", decision.stage);
                    item.Put("disposition", decision.disposition);
                    item.Put("reason", decision.reason);
                    item.Put("count", decision.count);
                    item.Put("dependency_ids", decision.dependencies);
                    item.Put("retained", decision.examples.size());
                    item.Put("omitted", decision.count - decision.examples.size());
                    item.List("examples", decision.examples, Selector);
                    if (!decision.ablations.empty())
                        item.List("ablations", decision.ablations, Removal);
                });
}
} // namespace protolens::cli::evidence
