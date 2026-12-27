// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind measured evidence to individual frozen selectors before
 * creating query views.
 */
module protolens.analysis.message.run;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message
{
namespace
{
using namespace type;

void Include(std::vector<std::string>& values, std::string_view value)
{
    if (!std::ranges::contains(values, value))
        values.emplace_back(value);
}

int Width(Field f)
{
    constexpr std::array sizes{1, 2, 2, 4, 4, 1};
    return sizes[std::to_underlying(f.encoding)];
}

bool Overlap(Field a, Field b)
{
    if (a.anchor != b.anchor || a.offset >= b.offset + Width(b) || b.offset >= a.offset + Width(a))
        return false;
    return Width(a) != 1 || Width(b) != 1 || (a.mask & b.mask);
}

bool Touches(const checksum::ChecksumHypothesis& h, Field field)
{
    using enum checksum::Base;
    const auto& pos = h.rule.location;
    const bool same = (pos.base == RecordStart && field.anchor == Anchor::RecordStart) ||
                      (pos.base == RecordEnd && field.anchor == Anchor::RecordEnd) ||
                      (pos.base == PayloadStart && field.anchor == Anchor::PayloadStart) ||
                      (pos.base == FieldEnd && field.anchor == Anchor::FieldEnd);
    if (same)
        return field.offset < static_cast<std::int64_t>(pos.offset) + h.rule.Width() &&
               pos.offset < field.offset + Width(field);
    // Only compare literal wire coordinates where the rule has that domain.
    if (h.rule.domain != checksum::Domain::Wire || field.anchor != Anchor::RecordStart || field.offset < 0)
        return false;
    return std::ranges::any_of(h.examples,
                               [&](const auto& example)
                               {
                                   const auto begin = example.record.begin + field.offset;
                                   return example.storage.Size() && begin < example.storage.end &&
                                          example.storage.begin < begin + Width(field);
                               });
}

bool Gap(std::string_view reason)
{
    return reason == "POST_SELECTION_REQUIRES_CONFIRMATION" || reason.starts_with("NO_INDEPENDENT") ||
           reason == "ABLATION_INCONCLUSIVE" || reason == "INSUFFICIENT_VALIDATION" || reason == "LOW_TYPE_SUPPORT" ||
           reason == "INSUFFICIENT_DATA" || reason == "SIGNIFICANCE_NOT_ESTABLISHED" || reason == "LOW_COVERAGE" ||
           reason == "NO_WIDE_VALIDATION" || reason == "FIELD_MISSING" || reason == "FIELD_UNAVAILABLE" ||
           reason == "ANCHOR_UNAVAILABLE" || reason == "UPSTREAM_LIMIT" || reason == "TYPE_CLASSES";
}

/**
 * @brief The assessment outcome owns the grade. This projection only
 * explains its inputs.
 */
class ExplainRule final
{
public:
    ExplainRule(const AnalysisRun& run, const RuleAudit& audit, Explanation& out, std::size_t& next)
        : run_(run), audit_(audit), out_(out), next_(next), rule_(audit.rule), v_(audit.validation)
    {
    }

    void Collect(std::size_t dependencyBase)
    {
        const auto& scope = run_.report.scopes.at(audit_.scopeId - 1);
        const auto& diagnostics = run_.report.diagnostics.at(audit_.scopeId - 1);
        out_.key = RuleIdentity(rule_.rule, scope, run_.report.boundary.hypotheses.at(scope.boundaryId - 1));
        for (std::size_t edge : rule_.dependencies)
            if (edge && edge <= diagnostics.dependencies.size())
                out_.dependencies.push_back(ObjectId('D', dependencyBase + edge));
        operands_ = Operands(rule_.rule);
        Signals(run_.state.scopes.at(audit_.scopeId - 1));
        for (Role role : rule_.roles)
        {
            Include(out_.alternatives, RoleCode(role));
            const bool rejected =
                audit_.disposition == "REJECTED" && std::ranges::contains(rule_.reasons, RoleCode(role));
            const bool warning =
                role == Role::PeriodicIdentifier || role == Role::InterleavedId || role == Role::ChecksumConstraint;
            auto& fact = Add(RoleCode(role), "CONTRADICTING", "FIELD_ROLE",
                             rejected  ? "REJECT_RULE"
                             : warning ? "REQUIRE_VALIDATION"
                                       : "LOWER_PRIORITY");
            for (const auto& candidate : diagnostics.roles)
            {
                if (role != candidate.role && !(role == Role::CounterProjection &&
                                                (candidate.role == Role::Counter || candidate.role == Role::Sequence)))
                    continue;
                const auto match =
                    std::ranges::find_if(operands_, [&](Field field) { return Overlap(field, candidate.field); });
                if (match == operands_.end())
                    continue;
                fact.component = static_cast<std::size_t>(match - operands_.begin());
                fact.field = Expression(candidate.field);
                fact.basis = candidate.basis;
                fact.eligible = candidate.eligible;
                fact.matches = candidate.matches;
                break;
            }
            if (role == Role::OrderCorrelated)
            {
                fact.observed = audit_.order.positionCorrelation;
                fact.threshold = 0.75;
            }
        }
        for (const auto& cause : rule_.reasons)
        {
            if (cause == "FRAMING_PHASE_CONTROL")
            {
                Add(cause, "OBSERVATION", "CONTROL", "INFORMATION_ONLY");
                continue;
            }
            const std::string source = cause == "NO_INDEPENDENT_TARGET" ? "FREEZE"
                                       : cause == "DEPENDENT_FIELDS"    ? "DEPENDENCY"
                                       : cause == "UNNECESSARY_COMPOSITE" || cause == "NO_INCREMENTAL_GAIN" ||
                                               cause == "REDUNDANT_COMPONENT" || cause == "ABLATION_INCONCLUSIVE"
                                           ? "ABLATION"
                                           : audit_.stage;
            const std::string effect = audit_.disposition == "REJECTED" ? "REJECT_RULE"
                                       : cause == "ORDER_CORRELATED"    ? "LOWER_PRIORITY"
                                       : Gap(cause)                     ? "REQUIRE_VALIDATION"
                                                                        : "CAP_EVIDENCE";
            std::optional<double> observed;
            std::optional<double> threshold;
            if (cause == "NOT_SIGNIFICANT")
            {
                observed = v_.permutation.adjustedP;
                threshold = 0.05;
            }
            else if (cause == "LOW_INDEPENDENT_GAIN")
            {
                const bool raw = v_.independentGain < 0.2;
                observed = raw ? std::optional<double>{v_.independentGain} : v_.permutation.adjustedGain;
                threshold = raw ? 0.2 : 0.15;
            }
            else if (cause == "INSUFFICIENT_VALIDATION")
            {
                observed = static_cast<double>(std::min(v_.aggregate.controls, v_.independentRows));
                threshold = 16;
            }
            else if (cause == "LOW_COVERAGE" && v_.applicable)
            {
                const auto classified = Rate(v_.classified, v_.applicable);
                observed = classified < 0.8 ? classified : Rate(v_.independentRows, v_.applicable);
                threshold = classified < 0.8 ? 0.8 : 0.6;
            }
            else if (cause == "DEGENERATE_BASELINE")
            {
                if (v_.aggregate.controls)
                    observed = std::max(v_.permutationRate, Rate(v_.aggregate.background, v_.aggregate.controls));
                threshold = 1;
            }
            else if (cause == "NO_INCREMENTAL_GAIN" && rule_.ablation)
            {
                observed = rule_.ablation->incrementalGain;
                threshold = 0.02;
            }
            else if (cause == "NO_INDEPENDENT_EVIDENCE")
            {
                observed = static_cast<double>(v_.independentTargets);
                threshold = 1;
            }
            Add(cause, Gap(cause) ? "GAP" : "CONTRADICTING", source, effect, {}, observed, threshold);
        }
        for (const auto& limit : diagnostics.limits)
            if (limit.starts_with("DEPENDENCY_"))
                Add("INCOMPLETE_DEPENDENCY_COVERAGE", "GAP", "DEPENDENCY", "REQUIRE_VALIDATION");
        if (audit_.failures.reasons.contains("EQUIVALENCE_BROKEN"))
            Add("EQUIVALENCE_BROKEN", "CONTRADICTING", "CROSS_FILE", "REQUIRE_VALIDATION", {},
                static_cast<double>(audit_.failures.reasons.at("EQUIVALENCE_BROKEN")));
        if (audit_.stage != "VALIDATION")
            return;
        if (audit_.order.reappearances && audit_.order.recurrence.value_or(0) >= 0.35)
            Add("RECURRENT_ASSIGNMENTS", "SUPPORTING", "RECURRENCE", "INFORMATION_ONLY", {}, audit_.order.recurrence,
                0.35);
        if (v_.independentTargets)
        {
            if (v_.independentGain >= 0.2)
                Add("INDEPENDENT_GAIN", "SUPPORTING", "VALIDATION", "SUPPORT_RULE", {}, v_.independentGain, 0.2);
            if (v_.permutation.adjustedP && *v_.permutation.adjustedP <= 0.05)
                Add("SIGNIFICANT_PERMUTATION", "SUPPORTING", "PERMUTATION", "SUPPORT_RULE", {},
                    v_.permutation.adjustedP, 0.05);
            constexpr std::array dimensions{"LENGTH_SEPARATION",         "STABLE_FIELD_SEPARATION",
                                            "VARIABLE_FIELD_SEPARATION", "OPTIONAL_FIELD_SEPARATION",
                                            "LAYOUT_SEPARATION",         "PAYLOAD_SEPARATION",
                                            "NESTED_SEPARATION",         "CONSTRAINT_SEPARATION"};
            for (const auto& test : v_.structural)
                if (test.informative && test.counts.Gain() > 0)
                {
                    Add("STRUCTURAL_SEPARATION", "SUPPORTING", "VALIDATION", "SUPPORT_RULE");
                    Add(dimensions[std::to_underlying(test.target.dimension)], "SUPPORTING", "VALIDATION",
                        "INFORMATION_ONLY", {}, test.counts.Gain());
                }
        }
        if (rule_.ablation && rule_.ablation->conclusive && rule_.ablation->incrementalGain > 0.02)
            Add("INCREMENTAL_GAIN", "SUPPORTING", "ABLATION", "SUPPORT_RULE", {}, rule_.ablation->incrementalGain,
                0.02);
        if (std::ranges::any_of(audit_.branches,
                                [](const auto& branch) { return branch.second.Status() == "CONTRIBUTION_OBSERVED"; }))
            Add("CONDITIONAL_SUBTYPE", "SUPPORTING", "ABLATION", "INFORMATION_ONLY");
        if (rule_.clusterAgreement && *rule_.clusterAgreement >= 0.9)
            Add("CLUSTER_AGREEMENT", "SUPPORTING", "STRUCTURE", "INFORMATION_ONLY", {}, rule_.clusterAgreement, 0.9);
        std::size_t external = 0;
        for (const auto& check : v_.checks)
        {
            std::string file;
            if (check.kind == "CROSS_FILE" && !check.file.empty())
                file = ObjectId('F', ++external + 1);
            const auto gain = check.prediction.controls ? std::optional<double>{check.prediction.Gain()} : std::nullopt;
            if (check.status == "PASSED")
                Add(check.kind + "_STABLE", "SUPPORTING", "VALIDATION", "SUPPORT_RULE", file, gain);
            else if (check.status == "UNSTABLE")
                Add(check.kind + "_UNSTABLE", "CONTRADICTING", "VALIDATION", "REQUIRE_VALIDATION", file, gain);
            else if (!file.empty())
                Add(check.kind + "_" + check.status, check.status == "FRAMING_MISMATCH" ? "CONTRADICTING" : "GAP",
                    "VALIDATION", "REQUIRE_VALIDATION", file);
        }
        if (!external)
            Add("NO_EXTERNAL_VALIDATION", "GAP", "CROSS_FILE", "REQUIRE_VALIDATION");
        if (run_.state.adaptive)
            Add("POST_SELECTION", "OBSERVATION", "PROVENANCE", "REQUIRE_VALIDATION");
    }

private:
    Fact& Add(std::string_view code, std::string_view direction, std::string_view source, std::string_view effect,
              std::string_view reference = {}, std::optional<double> observed = {},
              std::optional<double> threshold = {})
    {
        const auto found = std::ranges::find_if(out_.facts, [&](const Fact& item)
                                                { return item.code == code && item.reference == reference; });
        if (found != out_.facts.end())
            return *found;
        out_.facts.push_back({++next_, std::string(code), std::string(direction), std::string(source),
                              std::string(effect), std::string(reference), observed, threshold});
        return out_.facts.back();
    }

    void Signals(const ScopeCache& scope)
    {
        const auto& fields = operands_;
        for (const auto& h : scope.periods)
        {
            const auto operands = Operands(h.rule.selector);
            const auto match = std::ranges::find_if(
                fields, [&](Field field)
                { return std::ranges::any_of(operands, [&](Field part) { return Overlap(field, part); }); });
            if (match == fields.end())
                continue;
            const auto id = ObjectId('P', h.id);
            out_.periodic.push_back(id);
            if (!h.confirmed || h.conclusion == "INCONSISTENT")
                continue;
            Include(out_.alternatives, "PERIODIC_IDENTIFIER");
            auto& fact =
                Add("PERIODIC_COMPONENT", "CONTRADICTING", "PERIODIC_ANALYSIS", "REQUIRE_VALIDATION", id,
                    h.validation.comparable ? std::optional<double>{Rate(h.validation.matched, h.validation.comparable)}
                                            : std::nullopt);
            fact.eligible = h.validation.comparable;
            fact.matches = h.validation.matched;
            fact.field = Expression(*match);
            fact.component = static_cast<std::size_t>(match - fields.begin());
            fact.basis = h.role;
        }
        for (const auto& h : scope.checksums)
        {
            const auto match = std::ranges::find_if(fields, [&](Field field) { return Touches(h, field); });
            if (match == fields.end())
                continue;
            const auto id = ObjectId('K', h.id);
            out_.checksums.push_back(id);
            if (!h.confirmed && h.conclusion == "INCONSISTENT")
                continue;
            const bool hard = h.confirmed && !h.locationAmbiguous;
            Include(out_.alternatives, "CHECKSUM");
            auto& fact = Add(hard                  ? "CHECKSUM_CONFIRMED"
                             : h.locationAmbiguous ? "CHECKSUM_CONSTRAINT"
                                                   : "CHECKSUM_SUSPECTED",
                             "CONTRADICTING", "CHECKSUM_ANALYSIS",
                             hard && std::ranges::contains(rule_.reasons, "CHECKSUM_CONFIRMED") ? "REJECT_RULE"
                                                                                                : "REQUIRE_VALIDATION",
                             id);
            fact.field = Expression(*match);
            fact.component = static_cast<std::size_t>(match - fields.begin());
            fact.eligible = h.validation.comparable;
            fact.matches = h.validation.matched;
            if (h.conclusion == "INCONSISTENT")
                Add("FROZEN_EXCLUSION_CONTRADICTED", "CONTRADICTING", "CHECKSUM_ANALYSIS", "REQUIRE_VALIDATION", id);
        }
    }

    const AnalysisRun& run_;
    const RuleAudit& audit_;
    Explanation& out_;
    std::size_t& next_;
    const RuleEvidence& rule_;
    const TypeValidation& v_;
    std::vector<Field> operands_;
};
} // namespace

void LinkSignals(const AnalysisRun& run, const relation::Relationship& link, std::vector<relation::EvidenceItem>& facts)
{
    const auto& rule = link.rule;
    const auto& cache = run.state.scopes.at(link.scopeId - 1);
    const auto& diag = run.report.diagnostics.at(link.scopeId - 1);
    std::vector<Field> fields;
    for (const auto* key : {&rule.key, &rule.secondary})
        if (*key)
        {
            fields.push_back((*key)->source);
            fields.push_back((*key)->target);
        }
    for (const auto* g : {&rule.sourceCondition, &rule.targetCondition})
        if (g->field)
            fields.push_back(*g->field);
    const auto touches = [&](Field f) { return std::ranges::any_of(fields, [&](Field x) { return Overlap(x, f); }); };
    const auto add = [&](std::string code, std::string source, std::string ref, bool adverse)
    {
        if (std::ranges::none_of(facts, [&](const auto& fact) { return fact.code == code && fact.reference == ref; }))
            facts.push_back({std::move(code), adverse ? "CONTRADICTING" : "CONTEXT", std::move(source),
                             adverse ? "REQUIRE_VALIDATION" : "INFORMATION_ONLY", std::move(ref)});
    };
    for (const auto& role : diag.roles)
    {
        if (!touches(role.field))
            continue;
        switch (role.role)
        {
        case Role::Counter:
        case Role::CounterProjection:
        case Role::Sequence:
            add("COUNTER_SYNCHRONIZATION", "FIELD_ROLE", "", true);
            break;
        case Role::SessionId:
            add("SESSION_IDENTIFIER", "FIELD_ROLE", "", true);
            break;
        case Role::EndpointId:
            add("ENDPOINT_IDENTIFIER", "FIELD_ROLE", "", true);
            break;
        case Role::DerivedField:
            add("DERIVED_KEY", "FIELD_ROLE", "", true);
            break;
        case Role::Length:
        case Role::Timestamp:
            add(std::string(RoleCode(role.role)), "FIELD_ROLE", "", true);
            break;
        default:
            break;
        }
    }
    std::size_t base = 0;
    for (std::size_t k = 1; k < link.scopeId; ++k)
        base += run.report.diagnostics[k - 1].dependencies.size();
    // Follow only the inputs of a derived endpoint. Two endpoints on
    // different records can still carry a genuine transaction identifier.
    std::set<std::size_t> visited;
    for (int depth = 0; depth < 8; ++depth)
    {
        const auto prior = visited.size();
        for (const auto& d : diag.dependencies)
        {
            if (visited.size() >= 32 || !touches(d.output) || !visited.insert(d.id).second)
                continue;
            add("DERIVED_KEY", "FIELD_DEPENDENCY", ObjectId('D', base + d.id), d.checks && d.checks == d.hits);
            if (d.input)
                fields.push_back(*d.input);
            if (d.other)
                fields.push_back(*d.other);
        }
        if (visited.size() == prior)
            break;
    }
    for (const auto& h : cache.periods)
    {
        const auto& r = h.rule;
        const auto operands = Operands(r.selector);
        const bool timing =
            rule.periodic && ((r.axis == periodic::Axis::Timestamp && rule.schedule.nanoseconds == r.period) ||
                              (r.axis == periodic::Axis::RecordOrdinal &&
                               (rule.schedule.period == r.period || rule.schedule.phases.size() == r.period)));
        if (!timing && !std::ranges::any_of(operands, touches))
            continue;
        add(rule.key ? "PERIODIC_KEY_COMPONENT" : "PERIODIC_SEQUENCE", "PERIODIC_ANALYSIS", ObjectId('P', h.id),
            h.confirmed);
    }
    for (const auto& h : cache.checksums)
        if (std::ranges::any_of(fields, [&](Field f) { return Touches(h, f); }))
        {
            const bool excluded = link.rejection == "CHECKSUM_CONFIRMED" ||
                                  link.discovery.reasons.contains("CHECKSUM_CONFIRMED") ||
                                  link.validation.reasons.contains("CHECKSUM_CONFIRMED");
            add(h.confirmed && !h.locationAmbiguous && excluded ? "CHECKSUM_CONFIRMED" : "CHECKSUM_SUSPECTED",
                "CHECKSUM_ANALYSIS", ObjectId('K', h.id), excluded || !h.confirmed);
        }
}

void IndexRun(AnalysisRun& run)
{
    run.state.id = RunIdentity(run);
    std::vector<std::size_t> dependencyBase;
    std::size_t dependencies = 0, checksums = 0, periods = 0, evidence = 0;
    for (std::size_t i = 0; i < run.state.scopes.size(); ++i)
    {
        dependencyBase.push_back(dependencies);
        dependencies += run.report.diagnostics.at(i).dependencies.size();
        for (auto& h : run.state.scopes[i].checksums)
            h.id = ++checksums;
        for (auto& h : run.state.scopes[i].periods)
            h.id = ++periods;
    }
    run.explanations.clear();
    for (const RuleAudit& audit : run.report.audits)
        ExplainRule(run, audit, run.explanations.emplace_back(), evidence)
            .Collect(dependencyBase.at(audit.scopeId - 1));
    if (run.relations)
        IndexRelations(run);
    else
        PlanActions(run);
}
} // namespace protolens::analysis::message
