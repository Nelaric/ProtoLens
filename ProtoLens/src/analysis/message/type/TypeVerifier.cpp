// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check fixed predictions and compare complete assignment streams.
 */
module protolens.analysis.message.type;

import std;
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
            for (std::size_t i = 0; i < features.size() && i < row.length; ++i)
                if (row.symbols[i].known)
                    features[i].push_back(row.symbols[i].value);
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
            if (values.size() >= 2 && (feature.rate >= 0.95 || std::popcount(mask) >= 4))
                type.stable.push_back(feature);
            if (distinct > 1)
                type.variable.push_back(feature);
        }
        return std::move(type);
    }
};

Support Assess(const TypeHypothesis& hypothesis, const RuleEvidence& e, bool periodic)
{
    const TypeValidation& validation = hypothesis.validation;
    const Prediction& p = validation.predictions;
    if (periodic || e.monotonicRate > 0.85 || p.eligible < 16 || p.controls < 16 || !validation.records)
        return Support::Weak;
    const double coverage = Rate(validation.classified, validation.records);
    const double accuracy = Rate(p.matched, p.eligible);
    if (coverage < 0.8 || accuracy < 0.8 || p.Gain() < 0.2 || accuracy - validation.permutationRate < 0.2 ||
        Rate(p.eligible, validation.records) < 0.6)
        return Support::Weak;
    std::uint32_t repeated = 0;
    std::uint32_t abundant = 0;
    for (const MessageType& type : hypothesis.types)
    {
        repeated += type.validation >= 4;
        abundant += type.validation >= 12;
    }
    if (repeated < 2)
        return Support::Weak;
    if (abundant >= 2 && p.eligible >= 64 && p.controls >= 64 && coverage >= 0.95 && accuracy >= 0.95 &&
        p.Gain() >= 0.35 && validation.stableRegions >= 2)
        return Support::Strong;
    return Support::Supported;
}

struct Trial
{
    const TypeModel& model;
    TypeHypothesis hypothesis{};
    std::vector<Profile> profiles;
    Prediction batch;
    std::array<std::uint64_t, 256> predicted{};
    std::array<std::uint64_t, 256> actual{};
    std::uint64_t predictionRules = ~0ull;
    std::uint64_t validMask;
    std::uint32_t group = 0;
    std::uint32_t label = 0;

    explicit Trial(const TypeModel& frozen) : model(frozen), profiles(frozen.vocabulary.size()), validMask(frozen.mask)
    {
        hypothesis.rules.push_back(frozen.evidence);
        RuleEvidence& evidence = hypothesis.rules.front();
        evidence.observations = 0;
        if (frozen.predictor)
        {
            predictionRules = frozen.predictor->rules;
            hypothesis.validation.witness = frozen.predictor->field;
            hypothesis.validation.presence = frozen.predictor->presence;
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

    void CheckPrediction(const MessageRecord& row, const Selection& selection)
    {
        if (!model.predictor)
            return;
        const Predictor& predictor = *model.predictor;
        const Reading observed = row.Read(predictor.field);
        if (!observed && !(predictor.presence && observed.state == FieldState::Missing))
            return;
        const std::uint32_t expected = predictor.modes[label - 1];
        if (expected >= 256 || selection.Uses(observed) ||
            (observed && !(observed.rules & validMask & predictionRules)))
            return;
        if (observed)
            predictionRules &= observed.rules;
        const std::uint32_t value = predictor.presence ? static_cast<unsigned>(bool(observed)) : observed.value;
        const std::map<std::uint64_t, std::uint32_t>::const_iterator it = predictor.lengths.find(row.length);
        ++predicted[expected];
        ++actual[value];
        const bool hit = value == expected;
        if (!predictor.presence)
        {
            for (const int shift : {-1, 1})
            {
                Field alternate = predictor.field;
                alternate.offset += shift;
                const Reading adjacent = row.Read(alternate);
                if (adjacent && (adjacent.rules & predictionRules & validMask) && !selection.Uses(adjacent))
                {
                    ++hypothesis.validation.shiftedTrials;
                    hypothesis.validation.shiftedMatches += adjacent.value == expected;
                }
            }
        }
        const bool control = value == (it == predictor.lengths.end() ? predictor.background : it->second);
        for (Prediction* evidence : {&hypothesis.validation.predictions, &batch})
        {
            ++evidence->eligible;
            ++evidence->controls;
            evidence->matched += hit;
            evidence->background += control;
        }
        if (!hit)
        {
            if (TypeExample* example = Counterexample(row, selection, Assignment::Assigned))
            {
                example->witnessRange = observed.raw;
                example->expected = expected;
                example->observed = value;
            }
        }
        if (batch.eligible == 32)
        {
            hypothesis.validation.stableRegions += batch.Gain() >= 0.2 && Rate(batch.matched, batch.eligible) >= 0.8;
            batch = {};
        }
    }

    void Observe(const MessageRecord& row)
    {
        RuleEvidence& evidence = hypothesis.rules.front();
        const Selection selection = Select(model.evidence.rule, row);
        Assignment state = selection.state;
        label = model.Label(selection);
        hypothesis.validation.records += row.validation;
        if (selection.state == Assignment::Assigned)
        {
            ++evidence.observations;
            if (selection.width)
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
            Counterexample(row, selection, state);
            return;
        }
        profiles[label - 1].Observe(row, selection);
        if (row.validation)
        {
            ++hypothesis.validation.classified;
            CheckPrediction(row, selection);
        }
    }

    void Finish(const ReplayPlan& plan)
    {
        RuleEvidence& e = hypothesis.rules.front();
        hypothesis.scopeId = plan.info.id;
        e.ruleIds.clear();
        for (std::size_t i = 0; i < plan.info.ruleIds.size(); ++i)
            if (validMask & (1ull << i))
                e.ruleIds.push_back(plan.info.ruleIds[i]);
        for (Profile& profile : profiles)
            hypothesis.types.push_back(profile.Finish(Support::Strong));
        // The exact expected match rate under label permutations uses
        // the two marginals. It needs no RNG or stored validation stream.
        const std::uint64_t trials = hypothesis.validation.predictions.eligible;
        for (std::size_t i = 0; i < actual.size(); ++i)
            hypothesis.validation.permutationRate += Rate(actual[i], trials) * Rate(predicted[i], trials);
        hypothesis.partitionSupport = Assess(hypothesis, e, plan.info.periodic);
        e.support = std::max(hypothesis.partitionSupport, plan.Strength(validMask & predictionRules));
        if (const Field* field = std::get_if<Field>(&e.rule);
            field && field->encoding == Encoding::Uleb128 && !e.wideValidation)
            e.support = Support::Weak;
        hypothesis.support = e.support;
    }
};

void Questions(TypeHypothesis& hypothesis, const ReplayPlan& plan)
{
    std::vector<Question>& questions = hypothesis.questions;
    const RuleEvidence& first = hypothesis.rules.front();
    std::vector<Field> fields;
    bool width = false;
    bool mask = false;
    bool encoding = false;
    bool location = false;
    for (const RuleEvidence& rule : hypothesis.rules)
    {
        if (const Field* field = std::get_if<Field>(&rule.rule))
        {
            if (!fields.empty())
            {
                const Field& base = fields.front();
                mask |= base.mask != field->mask;
                location |= base.anchor != field->anchor || base.offset != field->offset;
                encoding |= base.encoding != field->encoding;
                if (field->encoding != Encoding::Uleb128 && base.encoding != Encoding::Uleb128)
                    width |=
                        boundary::FixedIntegerField::Width(static_cast<boundary::IntegerEncoding>(field->encoding)) !=
                        boundary::FixedIntegerField::Width(static_cast<boundary::IntegerEncoding>(base.encoding));
            }
            fields.push_back(*field);
        }
    }
    if (location)
        questions.push_back(
            {"EQUIVALENT_TYPE_FIELDS", "Find records where the candidate fields change independently.", fields});
    if (mask)
        questions.push_back(
            {"TYPE_MASK", "Change bits outside the proposed mask while keeping the selected bits fixed.", fields});
    if (width)
        questions.push_back({"TYPE_FIELD_WIDTH", "Find a message where the upper byte of the code changes.", fields});
    if (encoding)
        questions.push_back(
            {"TYPE_ENCODING", "Check a known code above 127 or with distinct high and low bytes.", fields});
    if (first.ruleIds.size() < plan.info.ruleIds.size())
        questions.push_back(
            {"BOUNDARY_DEPENDENT", "Distinguish the competing framing fields before using this selector.", fields});
    if (std::ranges::any_of(hypothesis.rules,
                            [](const RuleEvidence& r) { return std::holds_alternative<LengthGroup>(r.rule); }))
        questions.push_back(
            {"TYPE_OR_LENGTH", "Compare different values carried in messages of the same length.", fields});
    if (first.monotonicRate > 0.8)
        questions.push_back({"TYPE_OR_COUNTER", "Capture a longer run including a reset or counter wrap.", fields});
    if (std::holds_alternative<CompositeRule>(first.rule))
        questions.push_back({"TYPE_HIERARCHY", "Vary the minor code independently under each major code.", fields});
    if (std::ranges::any_of(hypothesis.types, [](const MessageType& t) { return t.count < 4; }))
        questions.push_back({"RARE_TYPE", "Capture more records with the rare selector value.", fields});
    if (hypothesis.assignments[std::to_underlying(Assignment::UnseenValue)])
        questions.push_back({"UNSEEN_VALUE", "Repeat the previously unseen code to test the new category.", fields});
    if (!hypothesis.validation.predictions.eligible)
        questions.push_back(
            {"NO_INDEPENDENT_VALIDATION", "Collect a longer stream with repeated codes and varying payloads.", fields});
    if (hypothesis.types.size() == 2 && !fields.empty())
        questions.push_back({"TYPE_OR_FLAG", "Change the flag while preserving the payload structure.", fields});
    if (plan.info.periodic)
        questions.push_back({"PERIODIC_SEQUENCE", "Capture records outside the repeated byte cycle.", {}});
}
} // namespace

struct TypeVerifier::State
{
    const ReplayPlan& plan;
    std::vector<Trial> trials;
    std::vector<std::uint32_t> previous;
    explicit State(const ReplayPlan& scope) : plan(scope)
    {
    }
};

TypeVerifier::TypeVerifier(const ReplayPlan& plan, std::span<const TypeModel> models)
    : state_(std::make_unique<State>(plan))
{
    state_->trials.reserve(models.size());
    state_->previous.resize(models.size());
    for (const TypeModel& model : models)
        state_->trials.emplace_back(model);
}

TypeVerifier::~TypeVerifier() = default;

void TypeVerifier::Observe(const MessageRecord& row)
{
    std::vector<Trial>& trials = state_->trials;
    std::vector<std::uint32_t>& previous = state_->previous;
    for (std::size_t i = 0; i < trials.size(); ++i)
    {
        Trial& trial = trials[i];
        trial.Observe(row);
        // Canonical labels use first occurrence. Split a group on the first
        // unequal label or error and never merge it on later agreements.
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
    std::vector<TypeHypothesis> results;
    std::map<std::uint32_t, std::size_t> groups;
    std::vector<double> merits;
    for (Trial& trial : trials)
    {
        ++search.verified;
        if (!trial.validMask)
        {
            ++search.rejected;
            continue;
        }
        trial.Finish(state_->plan);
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
        group.rules.append_range(std::move(trial.hypothesis.rules));
    }
    for (TypeHypothesis& h : results)
    {
        Questions(h, state_->plan);
        for (MessageType& type : h.types)
            type.support = std::max(type.support, h.support);
    }
    std::ranges::stable_sort(results, {},
                             [&](const TypeHypothesis& h)
                             {
                                 const std::size_t index = h.rules.front().trial - 1;
                                 return std::tuple{h.support, -h.validation.predictions.Gain(),
                                                   -trials[index].model.merit, index};
                             });
    return results;
}
} // namespace protolens::analysis::message::type
