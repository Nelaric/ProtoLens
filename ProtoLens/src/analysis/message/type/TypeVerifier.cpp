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
            *example = {row.raw, selected.spans, row.Preview(), Assignment::Assigned, selected.value, row.validation};
        // Histograms describe the bounded preview population, never the
        // evidence for a prediction. Exact class and length totals stream.
        if (type.count <= 256)
        {
            for (std::size_t i = 0; i < features.size(); ++i)
            {
                ComparisonCell& cell = cells[i];
                cell.type = type.id;
                if (i >= row.length)
                    ++cell.missing;
                else if (!row.symbols[i].known)
                    ++cell.unknown;
                else
                {
                    ++cell.known;
                    features[i].push_back(row.symbols[i].value);
                }
            }
        }
    }

    MessageType Finish(Support partition)
    {
        type.support = type.validation < 4
                           ? Support::Weak
                           : std::max(partition, type.validation < 12 ? Support::Supported : Support::Strong);
        for (std::size_t i = 0; i < features.size(); ++i)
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
            const Feature feature{{Anchor::RecordStart, static_cast<int>(i)},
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

ValidationCheck External(const TypeModel& model, std::string_view file, std::span<const MessageRecord> rows,
                         std::string_view status)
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
        if (selection.state == Assignment::NotApplicable)
            continue;
        ++check.records;
        const std::uint32_t label = model.Label(selection);
        if (!label)
            continue;
        ++check.classified;
        Sources taken = model.fields ? model.fields->Origins(selection.inputs) : selection.inputs;
        for (const Predictor& target : model.targets)
        {
            const std::optional<Measurement> observed = Independent(model, target, row, selection, taken);
            if (!observed || target.modes[label - 1] == std::numeric_limits<std::uint64_t>::max())
                continue;
            Hit(check.prediction, target.modes[label - 1] == observed->value, target.Control(row) == observed->value);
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
    Sources positions;

    explicit Trial(const TypeModel& frozen)
        : model(frozen), profiles(frozen.vocabulary.size()), order(std::make_unique<OrderProfile>(profiles.size())),
          pooled(frozen.targets.size()), validMask(frozen.mask)
    {
        hypothesis.rules.push_back(frozen.evidence);
        RuleEvidence& evidence = hypothesis.rules.front();
        evidence.observations = 0;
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
            profiles[i].type.id = static_cast<std::uint32_t>(i + 1);
            profiles[i].type.value = evidence.values[i];
        }
    }

    TypeExample* Counterexample(const MessageRecord& row, const Selection& selection, Assignment state)
    {
        TypeExample* example = ExampleSlot(hypothesis.failures, row.validation, MessageBudget::Failures);
        if (example)
            *example = {row.raw, selection.spans, row.Preview(), state, selection.value, row.validation};
        return example;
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
        if (value.value != expected)
        {
            if (TypeExample* example = Counterexample(row, selection, Assignment::Assigned))
            {
                example->witnessRange = value.raw;
                example->expected = expected;
                example->observed = value.value;
            }
        }
    }

    void CheckPredictions(const MessageRecord& row, const Selection& selection, RandomizationRow* random)
    {
        TypeValidation& v = hypothesis.validation;
        RuleEvidence& evidence = hypothesis.rules.front();
        Sources taken = model.fields ? model.fields->Origins(selection.inputs) : selection.inputs;
        const std::uint64_t before = v.aggregate.eligible;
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
                Counterexample(row, selection, state);
            return;
        }
        positions |= selection.inputs;
        profiles[label - 1].Observe(row, selection);
        if (row.validation)
        {
            ++hypothesis.validation.classified;
            CheckPredictions(row, selection, random);
        }
    }

    void Compare(const Diagnostics* diagnostics)
    {
        for (std::size_t i = 0; i < 32; ++i)
        {
            ColumnComparison column{i, "STRUCTURAL_DIFFERENCE", {}};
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
                        i >= static_cast<std::size_t>(role.field.offset) && i - role.field.offset < role.width &&
                        (role.confirmed || role.role == Role::Length))
                    {
                        column.inference = RoleCode(role.role);
                        break;
                    }
                }
            }
            if (positions[i])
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
        for (Profile& profile : profiles)
            hypothesis.types.push_back(profile.Finish(Support::Strong));
        std::move(*order).Finish(hypothesis);
        Compare(diagnostics);
        Summarize();
        Assess(hypothesis, plan, validMask & predictionRules);
    }
};

bool Publish(Trial& trial, Diagnostics* report, boundary::SearchSummary& search)
{
    const RuleEvidence& e = trial.hypothesis.rules.front();
    const bool redundant = std::ranges::contains(e.reasons, "UNNECESSARY_COMPOSITE");
    if (report)
    {
        const std::string_view decision = redundant                    ? "REJECTED"
                                          : e.support == Support::Weak ? "INCONCLUSIVE"
                                                                       : "ACCEPTED";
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
        state_->trials.emplace_back(model);
}

TypeVerifier::~TypeVerifier() = default;

void TypeVerifier::Validate(std::string_view file, std::span<const MessageRecord> rows, std::string_view status,
                            std::size_t ruleBit)
{
    for (Trial& trial : state_->trials)
        if (trial.model.ValidationRule() == ruleBit)
        {
            const ValidationCheck outcome = External(trial.model, file, rows, status);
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

std::vector<TypeHypothesis> TypeVerifier::Finish(boundary::SearchSummary& search) &&
{
    std::vector<Trial>& trials = state_->trials;
    const std::vector<PermutationTest> tests = state_->random.Run(state_->samples, state_->stop);
    std::vector<TypeHypothesis> results;
    std::map<std::uint32_t, std::size_t> groups;
    std::vector<double> merits;
    for (std::size_t i = 0; i < trials.size(); ++i)
    {
        Trial& trial = trials[i];
        ++search.verified;
        if (!trial.validMask)
        {
            ++search.rejected;
            if (state_->diagnostics)
                state_->diagnostics->Record("VALIDATION", "REJECTED", "INCOMPATIBLE_FRAMING",
                                            trial.model.evidence.rule);
            continue;
        }
        trial.hypothesis.validation.permutation = tests[i];
        trial.Finish(state_->plan, state_->diagnostics);
        if (!Publish(trial, state_->diagnostics, search))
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
