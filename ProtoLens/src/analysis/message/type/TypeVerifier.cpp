// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check fixed predictions and compare complete assignment streams.
 */
module protolens.analysis.message.type;

import std;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.prediction;
import protolens.analysis.message.type.permutation;
import protolens.analysis.message.type.order;
import protolens.analysis.message.replay;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.utils.math;

namespace protolens::analysis::message::type
{
namespace
{
struct Profile
{
    MessageType type;
    std::array<std::vector<std::byte>, 32> features;
    std::array<ComparisonCell, 32> cells{};
    std::vector<std::size_t> offsets;
    std::bitset<32> selectorColumns;

    void Observe(const MessageRecord& row, const Selection& selected)
    {
        if (!type.count || row.length < type.minimum)
            type.minimum = row.length;
        type.maximum = std::max(type.maximum, row.length);
        type.total += row.length;
        ++type.count;
        type.validation += row.validation;
        if (type.lengths.size() < 64 || type.lengths.contains(row.length))
            ++type.lengths[row.length];
        else
            type.lengthsLimited = true;
        if (TypeExample* example = ExampleSlot(type.examples, row.validation))
        {
            *example = {row.raw, selected.spans, row.Preview(), Assignment::Assigned, selected.value, row.validation};
            example->ordinal = row.ordinal;
            example->parent = row.parent;
            example->parts = selected.parts;
            example->operands = selected.operands;
            example->label = type.id;
        }
        // Histograms describe the bounded preview population, never the
        // evidence for a prediction. Exact class and length totals stream.
        if (type.count <= 256)
        {
            for (std::size_t i = 0; i < offsets.size(); ++i)
            {
                ComparisonCell& cell = cells[i];
                cell.type = type.id;
                const auto offset = offsets[i];
                const Symbol* part = row.At(offset);
                if (offset >= row.length)
                    ++cell.missing;
                else if (!part || !part->known)
                    ++cell.unknown;
                else
                {
                    ++cell.known;
                    features[i].push_back(part->value);
                    if (std::ranges::any_of(selected.spans,
                                            [&](ByteRange span) {
                                                return span.begin < part->begin + part->width && part->begin < span.end;
                                            }))
                        selectorColumns.set(i);
                }
            }
        }
    }

    MessageType Finish(Support partition)
    {
        type.support = type.validation < 4
                           ? Support::Weak
                           : std::max(partition, type.validation < 12 ? Support::Supported : Support::Strong);
        for (std::size_t i = 0; i < offsets.size(); ++i)
        {
            const std::vector<std::byte>& values = features[i];
            if (values.empty())
                continue;
            std::array<unsigned, 256> histogram{};
            unsigned different = 0;
            unsigned distinct = 0;
            for (const std::byte value : values)
            {
                different |= std::to_integer<unsigned>(values.front() ^ value);
                distinct += !histogram[std::to_integer<unsigned>(value)]++;
            }
            const std::array<unsigned, 256>::const_iterator best = std::ranges::max_element(histogram);
            const std::uint8_t mask = static_cast<std::uint8_t>(~different);
            const Feature feature{{Anchor::RecordStart, static_cast<int>(offsets[i])},
                                  static_cast<std::uint8_t>(best - histogram.cbegin()),
                                  mask,
                                  distinct,
                                  values.size(),
                                  Rate(*best, values.size()),
                                  utils::math::ShannonEntropy(values)};
            cells[i].mask = mask;
            cells[i].value = feature.value;
            cells[i].entropy = feature.entropy;
            if (values.size() >= 2 && (feature.rate >= 0.95 || std::popcount(mask) >= 4))
                type.stable.push_back(feature);
            if (distinct > 1)
                type.variable.push_back(feature);
        }
        return std::move(type);
    }
};

void Hit(Prediction& p, bool correct, bool control)
{
    ++p.eligible;
    ++p.controls;
    p.matched += correct;
    p.background += control;
}

std::optional<Measurement> Independent(const TypeModel& model, const Predictor& target, const MessageRecord& row,
                                       const Selection& selection, Sources& taken)
{
    const std::optional<Measurement> value = Measure(row, target.target);
    if (!value || !(value->rules & target.rules & selection.rules & model.mask) || selection.Uses(*value))
        return {};
    if (model.fields && model.fields->Excluded(value->inputs, target.target.field.mask))
        return {};
    const Sources source = model.fields ? model.fields->Origins(value->inputs) : value->inputs;
    if ((taken & source).any())
        return {};
    taken |= source;
    return value;
}

/**
 * @brief Counts every event. Keep rare failure kinds even when the first
 * rows all fail alike.
 */
struct FailureLog
{
    Failures counts;
    std::optional<std::pair<std::uint32_t, std::uint64_t>> previous;

    void Record(const MessageRecord& row, const Selection& selection, Assignment state, std::uint32_t label = 0,
                const Target* target = nullptr, const Measurement* observed = nullptr, std::uint64_t expected = 0,
                std::string_view reason = {})
    {
        constexpr std::array codes{"PREDICTION_MISSED",    "UNSEEN_VALUE", "MISSING_FIELD", "UNKNOWN_VALUE",
                                   "AMBIGUOUS_ASSIGNMENT", "UNCLASSIFIED", "NOT_APPLICABLE"};
        if (reason.empty())
        {
            reason = codes[std::to_underlying(state)];
            if (state == Assignment::Unclassified)
            {
                if (selection.failure == FieldState::Invalid)
                    reason = "INVALID_ENCODING";
                if (selection.failure == FieldState::Excluded)
                    reason = "FIELD_EXCLUDED";
                if (selection.failure == FieldState::Unavailable)
                    reason = "FIELD_UNAVAILABLE";
                if (selection.failure == FieldState::Structural)
                    reason = "FIELD_PROTECTED";
            }
        }
        const bool first = !counts.reasons[std::string(reason)]++;
        const std::pair identity{row.context.file, row.raw.begin};
        if (previous != identity)
            ++counts.records;
        previous = identity;
        TypeExample* example = ExampleSlot(counts.examples, row.validation, MessageBudget::Failures);
        if (!example && first)
        {
            for (TypeExample& item : counts.examples)
            {
                if (std::ranges::count(counts.examples, item.reason, &TypeExample::reason) > 1)
                {
                    example = &item;
                    break;
                }
            }
        }
        if (!example)
            return;
        *example = {row.raw, selection.spans, row.Preview(), state, selection.value, row.validation};
        example->file = row.context.file;
        example->parent = row.parent;
        example->ordinal = row.ordinal;
        example->parts = selection.parts;
        example->operands = selection.operands;
        example->label = label;
        example->reason = reason;
        if (target && observed)
        {
            example->target = *target;
            example->witnessRange = observed->raw;
            example->expected = expected;
            example->observed = observed->value;
        }
    }
};

ValidationCheck External(const TypeModel& model, std::string_view file, std::span<const MessageRecord> rows,
                         std::string_view status, FailureLog& failures, std::vector<std::uint8_t>& decisions,
                         std::span<const std::uint8_t> reference)
{
    ValidationCheck check{};
    check.kind = "CROSS_FILE";
    check.file = file;
    check.status = status;
    if (rows.empty())
        return check;
    check.folds = 1;
    for (const MessageRecord& row : rows)
    {
        const Selection selection = Select(model.evidence.rule, row);
        const std::uint32_t label = model.Label(selection);
        const auto state =
            !label && selection.state == Assignment::Assigned ? Assignment::UnseenValue : selection.state;
        decisions.push_back(
            static_cast<std::uint8_t>(label ? label : MessageBudget::Classes + std::to_underlying(state)));
        if (!reference.empty() && decisions.back() != reference[decisions.size() - 1])
            failures.Record(row, selection, state, label, nullptr, nullptr, 0, "EQUIVALENCE_BROKEN");
        if (state == Assignment::NotApplicable)
            continue;
        ++check.records;
        if (!label)
        {
            failures.Record(row, selection, state);
            continue;
        }
        ++check.classified;
        Sources taken = model.fields ? model.fields->Origins(selection.inputs) : selection.inputs;
        for (const Predictor& target : model.targets)
        {
            const std::optional<Measurement> observed = Independent(model, target, row, selection, taken);
            if (!observed || target.modes[label - 1] == std::numeric_limits<std::uint64_t>::max())
                continue;
            Hit(check.prediction, target.modes[label - 1] == observed->value, target.Control(row) == observed->value);
            if (target.modes[label - 1] != observed->value)
                failures.Record(row, selection, Assignment::Assigned, label, &target.target, &*observed,
                                target.modes[label - 1], "CROSS_FILE_DISAGREEMENT");
        }
    }
    check.passed = check.records >= 16 && Rate(check.classified, check.records) >= 0.8 &&
                   check.prediction.eligible >= 16 && check.prediction.Gain() >= 0.2;
    check.status = check.records < 16 ? "INSUFFICIENT_DATA" : check.passed ? "PASSED" : "UNSTABLE";
    return check;
}

/// A trial owns its observations. The selector and predictions are frozen.
struct Trial
{
    const TypeModel& model;
    TypeHypothesis hypothesis{};
    std::vector<Profile> profiles;
    std::unique_ptr<OrderProfile> order;
    std::vector<std::uint64_t> pooled;
    Prediction batch;
    std::uint64_t batchRows = 0;
    std::map<std::uint64_t, std::uint64_t> predicted;
    std::map<std::uint64_t, std::uint64_t> actual;
    std::uint64_t predictionRules = ~0ull;
    std::uint64_t validMask;
    std::uint32_t group = 0;
    std::uint32_t label = 0;
    std::vector<std::size_t> offsets;
    FailureLog failures;
    FailureLog external;
    Failures primaryFailures;
    std::vector<double> reducedHits;
    bool restored = false;
    std::vector<Prediction> phases;
    std::map<std::uint32_t, SubtypeContribution> branches;

    Trial(const TypeModel& frozen, const ReplayPlan& plan)
        : model(frozen), profiles(frozen.vocabulary.size()), order(std::make_unique<OrderProfile>(profiles.size())),
          pooled(frozen.targets.size()), validMask(frozen.mask)
    {
        // Histograms and comparison columns use logical positions in the same
        // selected interval as the detector, including sparse interior ranges.
        if (plan.window)
            for (const auto& field : plan.window->starts)
                if (field.anchor == Anchor::RecordStart && field.offset >= 0 && plan.window->Contains(field.offset) &&
                    offsets.size() < 32)
                    offsets.push_back(field.offset);
        if (!plan.window || plan.window->ranges.empty())
            for (std::size_t i = 0; offsets.size() < 32; ++i)
                if (!std::ranges::contains(offsets, i))
                    offsets.push_back(i);
        phases.resize(frozen.phaseControl);
        external.counts = frozen.priorFailures;
        hypothesis.rules.push_back(frozen.evidence);
        RuleEvidence& evidence = hypothesis.rules.front();
        evidence.observations = 0;
        if (evidence.ablation && evidence.ablation->components.size() == 2 &&
            (std::holds_alternative<CompositeRule>(evidence.rule) || std::holds_alternative<Hierarchy>(evidence.rule)))
            for (const auto value : evidence.values)
                branches[static_cast<std::uint32_t>(value >> 32)].support.try_emplace(static_cast<std::uint32_t>(value),
                                                                                      0);
        TypeValidation& v = hypothesis.validation;
        v.checks = frozen.checks;
        for (const Predictor& predictor : frozen.targets)
        {
            predictionRules &= predictor.rules;
            v.structural.emplace_back().target = predictor.target;
        }
        if (!frozen.targets.empty())
        {
            const Target& first = frozen.targets.front().target;
            if (first.dimension != Dimension::Length && first.dimension != Dimension::Nested)
                v.witness = first.field;
            v.presence = first.dimension == Dimension::Optional;
            for (std::uint64_t mode : frozen.targets.front().modes)
                actual.emplace(mode, 0);
        }
        for (std::size_t i = 0; i < profiles.size(); ++i)
        {
            profiles[i].offsets = offsets;
            profiles[i].type.id = static_cast<std::uint32_t>(i + 1);
            profiles[i].type.value = evidence.values[i];
        }
    }

    void Restore(const TypeReport& prior, const ReplayPlan& plan)
    {
        const RuleAudit& audit = prior.audits.at(model.origin - 1);
        const auto& partition = prior.hypotheses.at(audit.hypothesis - 1);
        auto& rule = hypothesis.rules.front();
        rule.observations = audit.rule.observations;
        rule.widths = audit.rule.widths;
        rule.wideValidation = audit.rule.wideValidation;
        if (rule.ablation)
            rule.ablation->reducedGain = audit.reducedHits;
        validMask = 0;
        for (std::size_t i = 0; i < plan.info.ruleIds.size(); ++i)
            if (std::ranges::contains(audit.rule.ruleIds, plan.info.ruleIds[i]))
                validMask |= 1ull << i;
        predictionRules = audit.predictionRules;
        phases = audit.phases;
        branches = audit.branches;
        failures.counts = audit.primaryFailures;
        // The partition owns shared class statistics. Wire examples, values,
        // comparison roles and predictors belong to the actual selector.
        hypothesis.types = partition.types;
        for (std::size_t i = 0; i < hypothesis.types.size(); ++i)
        {
            auto& category = hypothesis.types[i];
            category.value = rule.values.at(i);
            category.examples = audit.classExamples.at(i);
            category.support = category.validation < 4    ? Support::Weak
                               : category.validation < 12 ? Support::Supported
                                                          : Support::Strong;
        }
        hypothesis.assignments = audit.assignments;
        hypothesis.order = audit.order;
        hypothesis.transitions = partition.transitions;
        hypothesis.comparison = partition.comparison;
        for (std::size_t i = 0; i < hypothesis.comparison.size(); ++i)
            hypothesis.comparison[i].inference = audit.columnRoles.at(i);
        hypothesis.validation = audit.validation;
        std::erase_if(hypothesis.validation.checks,
                      [](const ValidationCheck& check) { return check.kind == "CROSS_FILE" && check.file.empty(); });
        restored = true;
    }

    void FirstTarget(const MessageRecord& row, const Selection& selection, const Predictor& predictor,
                     const Measurement& value, std::uint64_t expected)
    {
        ++predicted[expected];
        if (actual.contains(value.value))
            ++actual.at(value.value);
        if (predictor.target.dimension == Dimension::Stable)
        {
            for (const int shift : {-1, 1})
            {
                Field alternate = predictor.target.field;
                alternate.offset += shift;
                const Reading adjacent = row.Read(alternate);
                if (adjacent && (adjacent.rules & predictionRules & validMask) && !selection.Uses(adjacent))
                {
                    ++hypothesis.validation.shiftedTrials;
                    hypothesis.validation.shiftedMatches += adjacent.value == expected;
                }
            }
        }
    }

    void CheckPredictions(const MessageRecord& row, const Selection& selection, RandomizationRow* random)
    {
        TypeValidation& v = hypothesis.validation;
        RuleEvidence& evidence = hypothesis.rules.front();
        Sources taken = model.fields ? model.fields->Origins(selection.inputs) : selection.inputs;
        const std::uint64_t before = v.aggregate.eligible;
        auto* branch = branches.empty() ? nullptr : &branches.at(selection.parts[0]);
        for (std::size_t i = 0; i < model.targets.size(); ++i)
        {
            const Predictor& target = model.targets[i];
            const std::uint64_t expected = target.modes[label - 1];
            if (expected == std::numeric_limits<std::uint64_t>::max())
                continue;
            const std::optional<Measurement> observed = Independent(model, target, row, selection, taken);
            if (!observed || !(observed->rules & predictionRules & validMask))
                continue;
            predictionRules &= observed->rules;
            const std::uint64_t value = observed->value;
            const std::uint64_t control = target.Control(row);
            Hit(v.structural[i].counts, expected == value, control == value);
            Hit(v.aggregate, expected == value, control == value);
            if (!phases.empty())
                Hit(phases[row.phase.value_or(0) % phases.size()], expected == value, control == value);
            if (branch && target.reduced.size() == 2)
            {
                // Removing operand 1 leaves the major-only control. Compare
                // on exactly the rows eligible for the full pair.
                if (v.aggregate.eligible == before + 1)
                {
                    ++branch->records;
                    ++branch->support.at(selection.parts[1]);
                }
                Hit(branch->comparison, expected == value, target.reduced[1][label - 1] == value);
            }
            if (expected != value)
                failures.Record(row, selection, Assignment::Assigned, label, &target.target, &*observed, expected);
            Hit(batch, expected == value, control == value);
            pooled[i] += value == target.background;
            if (random)
                random->Compare(target.modes, value, control);
            if (evidence.ablation)
                for (std::size_t j = 0; j < target.reduced.size(); ++j)
                    evidence.ablation->reducedGain[j] += target.reduced[j][label - 1] == value;
            if (!i)
                FirstTarget(row, selection, target, *observed, expected);
        }
        if (v.aggregate.eligible == before)
            return;
        ++v.independentRows;
        if (++batchRows == 32)
        {
            v.stableRegions += batch.Gain() >= 0.2;
            batch = {};
            batchRows = 0;
        }
    }

    void Observe(const MessageRecord& row, RandomizationRow* random)
    {
        RuleEvidence& evidence = hypothesis.rules.front();
        const Selection selection = Select(model.evidence.rule, row);
        Assignment state = selection.state;
        label = model.Label(selection);
        order->Observe(row, label);
        hypothesis.validation.records += row.validation;
        hypothesis.validation.applicable += row.validation && state != Assignment::NotApplicable;
        if (random)
        {
            *random = {};
            random->label = static_cast<std::uint8_t>(label);
        }
        if (selection.state == Assignment::Assigned)
        {
            ++evidence.observations;
            if (selection.width && selection.width <= evidence.widths.size())
                ++evidence.widths[selection.width - 1];
            evidence.wideValidation += row.validation && selection.width > 1;
            if (!label)
                state = selection.rules & model.mask ? Assignment::UnseenValue : Assignment::Ambiguous;
            else
                validMask &= selection.rules;
        }
        ++hypothesis.assignments[std::to_underlying(state)];
        if (!label)
        {
            label = static_cast<std::uint32_t>(MessageBudget::Classes) + std::to_underlying(state);
            if (state != Assignment::NotApplicable)
                failures.Record(row, selection, state);
            return;
        }
        profiles[label - 1].Observe(row, selection);
        if (row.validation)
        {
            ++hypothesis.validation.classified;
            CheckPredictions(row, selection, random);
        }
    }

    void Compare(const Diagnostics* diagnostics)
    {
        for (std::size_t i = 0; i < offsets.size(); ++i)
        {
            const auto offset = offsets[i];
            ColumnComparison column{offset, "STRUCTURAL_DIFFERENCE", {}};
            bool constant = true;
            bool any = false;
            for (const Profile& profile : profiles)
            {
                const ComparisonCell& cell = profile.cells[i];
                any |= cell.known || cell.unknown;
                constant &= cell.mask == 255 && !cell.missing && !cell.unknown &&
                            (column.cells.empty() || column.cells.front().value == cell.value);
                column.cells.push_back(cell);
            }
            if (!any)
                continue;
            if (constant)
                column.inference = "COMMON_CONSTANT";
            if (diagnostics)
            {
                for (const RoleEvidence& role : diagnostics->roles)
                {
                    if (role.field.anchor == Anchor::RecordStart && role.field.offset >= 0 &&
                        offset >= static_cast<std::size_t>(role.field.offset) &&
                        offset - role.field.offset < role.width && (role.confirmed || role.role == Role::Length))
                    {
                        column.inference = RoleCode(role.role);
                        break;
                    }
                }
            }
            if (std::ranges::any_of(profiles, [&](const Profile& profile) { return profile.selectorColumns[i]; }))
                column.inference = "TYPE_CANDIDATE";
            hypothesis.comparison.push_back(std::move(column));
        }
    }

    void Summarize()
    {
        TypeValidation& v = hypothesis.validation;
        std::uint64_t pooledHits = 0;
        for (std::size_t i = 0; i < v.structural.size(); ++i)
        {
            Separation& feature = v.structural[i];
            const Prediction& p = feature.counts;
            pooledHits += pooled[i];
            feature.rawGain = Rate(p.matched, p.eligible) - Rate(pooled[i], p.controls);
            if (p.controls > p.background)
            {
                feature.separation = 1 - Rate(p.eligible - p.matched, p.controls - p.background);
                feature.informative = p.eligible >= 16 && p.Gain() >= 0.1;
                v.independentTargets += feature.informative;
            }
        }
        if (!v.structural.empty())
            v.predictions = v.structural.front().counts;
        v.independentGain = v.aggregate.Gain();
        v.rawGain = Rate(v.aggregate.matched, v.aggregate.eligible) - Rate(pooledHits, v.aggregate.controls);
        for (const auto& [value, count] : predicted)
            v.permutationRate += Rate(actual.at(value), v.predictions.eligible) * Rate(count, v.predictions.eligible);
        ValidationCheck ordered{};
        ordered.kind = "ORDERED_HOLDOUT";
        ordered.records = v.applicable;
        ordered.classified = v.classified;
        ordered.prediction = v.aggregate;
        ordered.folds = v.records != 0;
        ordered.passed = v.independentRows >= 16 && v.independentGain >= 0.2 && Rate(v.classified, v.applicable) >= 0.8;
        ordered.status = v.applicable < 16 ? "INSUFFICIENT_DATA" : ordered.passed ? "PASSED" : "UNSTABLE";
        v.checks.insert(v.checks.begin(), ordered);
        if (std::ranges::none_of(v.checks, [](const ValidationCheck& check) { return check.kind == "CROSS_FILE"; }))
            v.checks.push_back(ValidationCheck{"CROSS_FILE"});
    }

    void Finish(const ReplayPlan& plan, const Diagnostics* diagnostics)
    {
        RuleEvidence& e = hypothesis.rules.front();
        hypothesis.scopeId = plan.info.id;
        e.ruleIds.clear();
        for (std::size_t i = 0; i < plan.info.ruleIds.size(); ++i)
            if (validMask & (1ull << i))
                e.ruleIds.push_back(plan.info.ruleIds[i]);
        if (!restored)
        {
            for (Profile& profile : profiles)
                hypothesis.types.push_back(profile.Finish(Support::Strong));
            std::move(*order).Finish(hypothesis);
            Compare(diagnostics);
            Summarize();
        }
        primaryFailures = failures.counts;
        // Older independent inputs need not be reopened just to recount their
        // failures. Their file indexes remain disjoint from the primary.
        failures.counts.records += external.counts.records;
        for (const auto& [reason, n] : external.counts.reasons)
            failures.counts.reasons[reason] += n;
        const auto& additional = external.counts.examples;
        const auto reserve = std::min(additional.size(), MessageBudget::Failures / 2);
        if (failures.counts.examples.size() > MessageBudget::Failures - reserve)
            failures.counts.examples.resize(MessageBudget::Failures - reserve);
        failures.counts.examples.append_range(
            additional | std::views::take(MessageBudget::Failures - failures.counts.examples.size()));
        hypothesis.failures = failures.counts.examples;
        if (e.ablation)
            reducedHits = e.ablation->reducedGain;
        Assess(hypothesis, plan, validMask & predictionRules);
        if (model.exploratory && (e.external.empty() || std::ranges::any_of(e.external, [](const auto& check)
                                                                            { return check.status != "PASSED"; })))
        {
            e.reasons.push_back("POST_SELECTION_REQUIRES_CONFIRMATION");
            e.support = hypothesis.support = Support::Weak;
        }
    }
};

std::string_view Disposition(const RuleEvidence& rule)
{
    if (std::ranges::contains(rule.reasons, "UNNECESSARY_COMPOSITE"))
        return "REJECTED";
    if (rule.support == Support::Weak ||
        std::ranges::any_of(rule.reasons, [](const auto& reason) { return reason.ends_with("_UNSTABLE"); }))
        return "INCONCLUSIVE";
    return "ACCEPTED";
}

bool Publish(Trial& trial, Diagnostics* report, boundary::SearchSummary& search)
{
    const RuleEvidence& e = trial.hypothesis.rules.front();
    const bool redundant = std::ranges::contains(e.reasons, "UNNECESSARY_COMPOSITE");
    if (report)
    {
        const std::string_view decision = Disposition(e);
        if (e.reasons.empty())
            report->Record("VALIDATION", decision, "INDEPENDENT_EVIDENCE", e.rule);
        for (const std::string& reason : e.reasons)
        {
            CandidateDecision& item = report->Record("VALIDATION", decision, reason, e.rule, e.dependencies);
            if (e.ablation && item.ablations.size() < MessageBudget::Failures)
                item.ablations.push_back(*e.ablation);
        }
    }
    if (redundant)
        ++search.rejected;
    return !redundant;
}
} // namespace

struct TypeVerifier::State
{
    const ReplayPlan& plan;
    Diagnostics* diagnostics;
    std::stop_token stop;
    std::vector<Trial> trials;
    std::vector<std::uint32_t> previous;
    std::vector<RandomizationSample> samples;
    Randomizations random;
    DependencyVerifier dependencies;

    State(const ReplayPlan& scope, Diagnostics* report, std::stop_token token)
        : plan(scope), diagnostics(report), stop(token),
          dependencies(report ? std::span(report->dependencies) : std::span<Dependency>{})
    {
    }
};

TypeVerifier::TypeVerifier(const ReplayPlan& plan, std::span<const TypeModel> models, Diagnostics* diagnostics,
                           std::stop_token stop)
    : state_(std::make_unique<State>(plan, diagnostics, stop))
{
    state_->trials.reserve(models.size());
    state_->previous.resize(models.size());
    state_->samples.resize(models.size());
    for (const TypeModel& model : models)
        state_->trials.emplace_back(model, plan);
}

TypeVerifier::~TypeVerifier() = default;

void TypeVerifier::RestorePrimary(const TypeReport& prior)
{
    for (Trial& trial : state_->trials)
        trial.Restore(prior, state_->plan);
}

void TypeVerifier::Validate(std::string_view file, std::span<const MessageRecord> rows, std::string_view status,
                            std::size_t ruleBit)
{
    // Discovery reports primary equivalence alongside the disagreement. An
    // explicit revalidation refines that parent partition on new assignments.
    std::map<std::uint32_t, std::vector<std::uint8_t>> representatives;
    std::map<std::pair<std::uint32_t, std::vector<std::uint8_t>>, std::uint32_t> groups;
    for (Trial& trial : state_->trials)
        if (trial.model.ValidationRule() == ruleBit)
        {
            std::vector<std::uint8_t> decisions;
            auto& reference = representatives[trial.group];
            const ValidationCheck outcome =
                External(trial.model, file, rows, status, trial.external, decisions, reference);
            if (reference.empty())
                reference = decisions;
            if (trial.model.origin)
            {
                const auto index = static_cast<std::uint32_t>(&trial - state_->trials.data());
                const auto entry = groups.try_emplace(std::pair{trial.group, std::move(decisions)}, index);
                trial.group = entry.first->second;
            }
            trial.hypothesis.validation.checks.push_back(outcome);
            trial.hypothesis.rules.front().external.push_back(outcome);
        }
}

void TypeVerifier::Observe(const MessageRecord& row)
{
    std::vector<Trial>& trials = state_->trials;
    std::vector<std::uint32_t>& previous = state_->previous;
    std::optional<std::size_t> position;
    if (row.validation)
    {
        if (row.restricted)
        {
            // The region limits type evidence, while equations crossing its
            // boundary still need to be checked on the original observations.
            MessageRecord full = row;
            full.restricted = false;
            state_->dependencies.Observe(full);
        }
        else
            state_->dependencies.Observe(row);
        position = state_->random.Capture(row);
    }
    for (std::size_t i = 0; i < trials.size(); ++i)
    {
        Trial& trial = trials[i];
        RandomizationSample& sample = state_->samples[i];
        if (position && sample.size() <= *position)
            sample.resize(*position + 1);
        trial.Observe(row, position ? &sample[*position] : nullptr);
        // Split a group at its first unequal label or error. Never merge
        // two streams merely because they agree again on later records.
        previous[i] = trial.group;
        trial.group = static_cast<std::uint32_t>(i);
        for (std::size_t j = 0; j < i; ++j)
        {
            if (previous[j] == previous[i] && trials[j].label == trial.label)
            {
                trial.group = trials[j].group;
                break;
            }
        }
    }
}

std::vector<TypeHypothesis> TypeVerifier::Finish(boundary::SearchSummary& search, std::vector<RuleAudit>* audits) &&
{
    std::vector<Trial>& trials = state_->trials;
    // Post-selection replay retains the original max-statistic family. Dropping
    // the unselected competitors must never produce a more favorable p-value.
    const bool replay =
        std::ranges::all_of(trials, [](const Trial& trial) { return trial.model.calibration.has_value(); });
    const auto tests = replay ? std::vector<PermutationTest>{} : state_->random.Run(state_->samples, state_->stop);
    std::vector<TypeHypothesis> results;
    std::map<std::uint32_t, std::size_t> groups;
    std::vector<double> merits;
    for (std::size_t i = 0; i < trials.size(); ++i)
    {
        Trial& trial = trials[i];
        const auto retain = [&](std::string_view disposition)
        {
            if (!audits)
                return;
            RuleAudit& audit = audits->emplace_back();
            audit.scopeId = state_->plan.info.id;
            audit.origin = trial.model.origin;
            audit.parentHypothesis = trial.model.parentHypothesis;
            audit.comparisonRun = trial.model.comparisonRun;
            audit.externalFailures = std::move(trial.external.counts);
            audit.primaryFailures = std::move(trial.primaryFailures);
            audit.predictionRules = trial.predictionRules;
            audit.reducedHits = std::move(trial.reducedHits);
            for (const auto& category : trial.hypothesis.types)
                audit.classExamples.push_back(category.examples);
            for (const auto& column : trial.hypothesis.comparison)
                audit.columnRoles.push_back(column.inference);
            audit.purpose = trial.model.purpose;
            audit.stage = "VALIDATION";
            audit.disposition = disposition;
            audit.rule = trial.hypothesis.rules.front();
            audit.validation = trial.hypothesis.validation;
            audit.order = trial.hypothesis.order;
            audit.assignments = trial.hypothesis.assignments;
            audit.excluded = trial.model.excluded;
            audit.failures = std::move(trial.failures.counts);
            audit.phases = std::move(trial.phases);
            audit.branches = std::move(trial.branches);
        };
        ++search.verified;
        if (!trial.validMask)
        {
            ++search.rejected;
            trial.hypothesis.rules.front().reasons.push_back("INCOMPATIBLE_FRAMING");
            retain("REJECTED");
            if (state_->diagnostics)
                state_->diagnostics->Record("VALIDATION", "REJECTED", "INCOMPATIBLE_FRAMING",
                                            trial.model.evidence.rule);
            continue;
        }
        trial.hypothesis.validation.permutation = replay ? *trial.model.calibration : tests[i];
        trial.Finish(state_->plan, state_->diagnostics);
        const bool publish = Publish(trial, state_->diagnostics, search);
        retain(Disposition(trial.hypothesis.rules.front()));
        // Component controls participate in the comparison family and audit,
        // but cannot turn a rejected requested composite into an identification.
        if (!publish || trial.model.purpose.starts_with("CONTROL"))
            continue;
        const auto [entry, first] = groups.emplace(trial.group, results.size());
        if (first)
        {
            results.push_back(std::move(trial.hypothesis));
            merits.push_back(trial.model.merit);
            continue;
        }
        TypeHypothesis& group = results[entry->second];
        double& merit = merits[entry->second];
        if (trial.hypothesis.support < group.support ||
            (trial.hypothesis.support == group.support && trial.model.merit > merit))
        {
            std::swap(group, trial.hypothesis);
            merit = trial.model.merit;
        }
        if (state_->diagnostics)
            state_->diagnostics->Record("MERGE", "EQUIVALENT", "SAME_ASSIGNMENTS", trial.hypothesis.rules.front().rule);
        group.rules.append_range(std::move(trial.hypothesis.rules));
    }
    for (TypeHypothesis& h : results)
        Explain(h, state_->plan);
    std::ranges::stable_sort(
        results, {},
        [&](const TypeHypothesis& h)
        {
            const std::size_t index = h.rules.front().trial - 1;
            const double risk = std::ranges::contains(h.rules.front().roles, Role::OrderCorrelated) ? 8 : 0;
            return std::tuple{h.support, -h.validation.independentGain, risk - trials[index].model.merit, index};
        });
    return results;
}
} // namespace protolens::analysis::message::type
