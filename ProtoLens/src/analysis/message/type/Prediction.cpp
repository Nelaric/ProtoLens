// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare type-conditioned modes against disjoint controls.
 */
module protolens.analysis.message.type.prediction;

import std;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::type
{
std::uint64_t Predictor::Control(const MessageRecord& row) const
{
    if (!phases.empty())
    {
        const std::size_t index = row.phase     ? *row.phase % phases.size()
                                  : row.sibling ? row.sibling - 1
                                                : (wirePhase ? row.raw.begin : row.ordinal - 1) % phases.size();
        const std::uint64_t baseline =
            index < phases.size() ? phases[index] : std::numeric_limits<std::uint64_t>::max();
        if (baseline != std::numeric_limits<std::uint64_t>::max())
            return baseline;
    }
    const auto found = lengths.find(row.length);
    return found == lengths.end() ? background : found->second;
}

namespace
{
using Rows = std::span<const MessageRecord>;
using Values = std::vector<std::uint64_t>;
constexpr std::uint64_t Missing = std::numeric_limits<std::uint64_t>::max();

std::uint64_t Mode(Values& values)
{
    if (values.empty())
        return Missing;
    if (std::ranges::all_of(values, [&](std::uint64_t value) { return value == values.front(); }))
        return values.front();
    std::ranges::sort(values);
    std::size_t best = 0;
    std::uint64_t mode = values.front();
    for (std::size_t i = 0; i < values.size();)
    {
        const std::size_t begin = i++;
        while (i < values.size() && values[i] == values[begin])
            ++i;
        if (i - begin > best)
        {
            best = i - begin;
            mode = values[begin];
        }
    }
    return mode;
}

FeatureColumn Sample(Rows rows, Target target, const FieldAnalysis& fields)
{
    FeatureColumn column{};
    column.target = target;
    column.observations.reserve(rows.size());
    std::unordered_set<std::uint64_t> values;
    for (const MessageRecord& row : rows)
    {
        const std::optional<Measurement> value = Measure(row, target);
        if (!value)
        {
            column.observations.emplace_back();
            continue;
        }
        column.inputs |= value->inputs;
        column.rules &= value->rules;
        ++column.available;
        values.insert(value->value);
        column.observations.push_back(*value);
    }
    if (!column.rules || fields.Excluded(column.inputs, target.field.mask))
        return {};
    column.distinct = values.size();
    return column;
}

bool Independent(const TrainingLabels& labels, const FeatureColumn& column, const FieldAnalysis& fields)
{
    if (!(column.rules & labels.rules))
        return false;
    if (column.target.dimension == Dimension::Optional && !column.target.parameter &&
        (column.target.field.anchor == Anchor::RecordStart || column.target.field.anchor == Anchor::RecordEnd))
        return false;
    // A tail-relative address itself moves with length. It cannot
    // independently corroborate a length or presence selector.
    if (labels.byLength && (column.inputs[SizeSource] || column.target.field.anchor == Anchor::RecordEnd))
        return false;
    for (std::size_t i = 0; i < labels.labels.size(); ++i)
    {
        const Measurement& measurement = column.observations[i];
        if (!labels.labels[i] || !measurement.rules)
            continue;
        const Selection& selector = labels.selections[i];
        if (selector.Uses(measurement) || fields.Dependent(selector.inputs, measurement.inputs))
            return false;
    }
    return true;
}

struct Fit
{
    Predictor predictor;
    Prediction performance;
};

/**
 * @brief Empty fold IDs train on the complete discovery sample. A nonempty
 * vector excludes both the requested fold and all rows without metadata.
 */
Fit Train(Rows rows, const TrainingLabels& labels, const FeatureColumn& column, std::span<const unsigned> folds = {},
          unsigned withheld = 0)
{
    Fit fit{};
    Predictor& predictor = fit.predictor;
    predictor.target = column.target;
    predictor.wirePhase = labels.wirePhase;
    predictor.rules = column.rules;
    predictor.inputs = column.inputs;
    Values pooled;
    const bool children = !rows.empty() && rows.front().sibling && !rows.front().phase;
    std::vector<Values> phases(children ? 32 : labels.phasePeriod);
    std::vector<Values> classes(labels.classes);
    std::map<std::uint64_t, Values> lengths;
    const bool conditioned = !labels.byLength && column.target.dimension != Dimension::Length;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (!folds.empty() && (!folds[i] || folds[i] == withheld))
            continue;
        const Measurement& observed = column.observations[i];
        if (!labels.labels[i] || !observed.rules)
            continue;
        classes[labels.labels[i] - 1].push_back(observed.value);
        pooled.push_back(observed.value);
        if (!phases.empty())
        {
            const std::size_t position =
                rows[i].phase     ? *rows[i].phase % phases.size()
                : rows[i].sibling ? rows[i].sibling - 1
                                  : (labels.wirePhase ? rows[i].raw.begin : rows[i].ordinal - 1) % phases.size();
            if (position < phases.size())
                phases[position].push_back(observed.value);
        }
        if (conditioned && (lengths.size() < 64 || lengths.contains(rows[i].length)))
            lengths[rows[i].length].push_back(observed.value);
    }
    predictor.background = Mode(pooled);
    for (Values& values : phases)
        predictor.phases.push_back(values.size() >= 3 ? Mode(values) : Missing);
    for (Values& values : classes)
        predictor.modes.push_back(Mode(values));
    for (auto& [length, values] : lengths)
        if (values.size() >= 2)
            predictor.lengths.emplace(length, Mode(values));
    // Keep the stronger training baseline. In particular, a positional
    // control must never displace an exact same-length explanation.
    if (!predictor.phases.empty())
    {
        std::uint64_t byPhase = 0;
        std::uint64_t byLength = 0;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            if (!folds.empty() && (!folds[i] || folds[i] == withheld))
                continue;
            const Measurement& m = column.observations[i];
            if (!labels.labels[i] || !m.rules)
                continue;
            byPhase += m.value == predictor.Control(rows[i]);
            const auto control = predictor.lengths.find(rows[i].length);
            byLength += m.value == (control == predictor.lengths.end() ? predictor.background : control->second);
        }
        if (byLength >= byPhase)
            predictor.phases.clear();
    }
    Prediction& score = fit.performance;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (!folds.empty() && folds[i] != withheld)
            continue;
        const Measurement& observed = column.observations[i];
        if (!labels.labels[i] || !observed.rules)
            continue;
        const std::uint64_t expected = predictor.modes[labels.labels[i] - 1];
        if (expected == Missing)
            continue;
        ++score.eligible;
        ++score.controls;
        score.matched += observed.value == expected;
        score.background += observed.value == predictor.Control(rows[i]);
    }
    predictor.gain = score.Gain();
    return fit;
}

std::vector<Field> Components(const TypeRule& rule)
{
    if (const CompositeRule* pair = std::get_if<CompositeRule>(&rule))
        return {pair->major, pair->minor};
    if (const Hierarchy* hierarchy = std::get_if<Hierarchy>(&rule))
    {
        std::vector<Field> fields{hierarchy->major, hierarchy->minor};
        if (hierarchy->leaf)
            fields.push_back(*hierarchy->leaf);
        return fields;
    }
    return {};
}

void Reduce(const TrainingLabels& labels, const FeatureColumn& column, Predictor& predictor, Ablation& ablation)
{
    // Train each reduced classifier on the very same records and targets.
    // A full class maps to exactly one reduced class for each deletion.
    for (std::size_t removed = 0; removed < ablation.components.size(); ++removed)
    {
        using Key = std::array<std::uint32_t, 3>;
        std::map<Key, Values> groups;
        std::vector<Key> mapping(labels.classes);
        for (std::size_t i = 0; i < labels.labels.size(); ++i)
        {
            if (!labels.labels[i])
                continue;
            Key key = labels.selections[i].parts;
            key[removed] = 0;
            mapping[labels.labels[i] - 1] = key;
            Values& bucket = groups[key];
            if (column.observations[i].rules)
                bucket.push_back(column.observations[i].value);
        }
        std::map<Key, std::uint64_t> modes;
        for (auto& [key, values] : groups)
            modes.emplace(key, Mode(values));
        ablation.types[removed] = groups.size();
        Values& reduced = predictor.reduced.emplace_back();
        for (const Key& key : mapping)
            reduced.push_back(modes.at(key));
    }
}

double Merit(std::span<const Predictor> targets)
{
    if (targets.empty())
        return 0;
    const double gain = std::accumulate(targets.begin(), targets.end(), 0.0,
                                        [](double sum, const Predictor& predictor) { return sum + predictor.gain; });
    return 150 * targets.front().gain + 35 * std::min(1.0, gain) + 3 * std::min<std::size_t>(3, targets.size());
}

void Merge(Prediction& total, const Prediction& score)
{
    total.eligible += score.eligible;
    total.controls += score.controls;
    total.matched += score.matched;
    total.background += score.background;
}

/**
 * @brief These diagnostics refit target modes inside each training fold. The
 * final ordered hold-out remains untouched during selector selection.
 */
ValidationCheck Split(Rows rows, const TrainingLabels& labels, std::span<const FeatureColumn> columns,
                      std::string_view kind)
{
    ValidationCheck result{};
    result.kind = kind;
    if (labels.applicable < 16 || columns.empty())
        return result;
    std::vector<unsigned> folds(rows.size());
    std::map<std::uint32_t, unsigned> groups;
    const bool blocked = kind == "BLOCKED";
    const std::size_t count = std::min<std::size_t>(5, labels.applicable / 8);
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (labels.selections[i].state == Assignment::NotApplicable)
            continue;
        const unsigned key = blocked                   ? static_cast<unsigned>(i * count / rows.size() + 1)
                             : kind == "CROSS_SESSION" ? rows[i].context.session
                                                       : rows[i].context.source;
        if (key)
            folds[i] = groups.try_emplace(key, static_cast<unsigned>(groups.size() % 5 + 1)).first->second;
    }
    if (groups.size() < 2)
        return result;
    for (unsigned held = 1; held <= std::min<std::size_t>(groups.size(), 5); ++held)
    {
        Prediction score{};
        std::array<bool, MessageBudget::Classes + 1> seen{};
        for (std::size_t i = 0; i < rows.size(); ++i)
            if (folds[i] && folds[i] != held && labels.labels[i])
                seen[labels.labels[i]] = true;
        std::size_t known = 0;
        std::size_t tests = 0;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            if (folds[i] != held)
                continue;
            ++tests;
            known += seen[labels.labels[i]];
        }
        for (const FeatureColumn& column : columns)
            Merge(score, Train(rows, labels, column, folds, held).performance);
        result.records += tests;
        result.classified += known;
        ++result.folds;
        result.passed += score.eligible >= 4 && score.Gain() >= 0.15 && Rate(known, tests) >= 0.8;
        Merge(result.prediction, score);
    }
    result.status = result.passed * 5 >= result.folds * 4 ? "PASSED" : "UNSTABLE";
    return result;
}

ValidationCheck Unknown(Rows rows, const TrainingLabels& labels, const TypeRule& rule)
{
    ValidationCheck result{};
    result.kind = "LEAVE_ONE_TYPE";
    if (labels.classes < 2)
        return result;
    // A lexical selector has a closed dictionary. Removing a cluster
    // instead leaves a geometric decision, which may absorb the novel row.
    const Clusters* clusters = std::get_if<Clusters>(&rule);
    std::map<std::uint64_t, std::uint8_t> dictionary;
    for (std::size_t i = 0; i < rows.size(); ++i)
        if (labels.labels[i])
            dictionary.emplace(labels.selections[i].value, labels.labels[i]);
    for (const auto& [value, held] : dictionary)
    {
        std::map<std::uint64_t, std::uint8_t> reduced = dictionary;
        reduced.erase(value);
        TypeRule remaining = rule;
        if (clusters)
        {
            Clusters& residual = std::get<Clusters>(remaining);
            residual.medoids.erase(residual.medoids.begin() + value - 1);
        }
        const std::uint64_t before = result.classified;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            if (labels.labels[i] != held)
                continue;
            ++result.records;
            if (clusters)
                result.classified += Select(remaining, rows[i]).state == Assignment::Assigned;
            else
                result.classified += reduced.contains(labels.selections[i].value);
        }
        ++result.folds;
        result.passed += before == result.classified;
    }
    result.status = result.classified ? "ABSORBED_UNKNOWN" : "REJECTED_UNKNOWN";
    return result;
}
} // namespace

std::vector<FeatureColumn> Features(Rows rows, const FieldAnalysis& fields)
{
    std::vector<FeatureColumn> columns;
    const auto add = [&](const Target& target)
    {
        FeatureColumn column = Sample(rows, target, fields);
        if (column.distinct >= 2 && column.available >= std::min<std::size_t>(rows.size(), 3))
            columns.push_back(std::move(column));
    };
    add({Dimension::Length});
    add({Dimension::Nested});
    add({Dimension::Nested, {}, 1, 1});
    std::vector<std::vector<std::uint64_t>> addresses;
    for (Field position : FieldPositions(rows))
    {
        std::vector<std::uint64_t> locations;
        std::vector<std::uint32_t> values;
        bool missing = false;
        for (const MessageRecord& row : rows)
        {
            const Reading part = row.Read(position);
            locations.push_back(part ? part.index + 1 : 0);
            missing |= part.state == FieldState::Missing;
            if (part)
                values.push_back(part.value);
        }
        if (values.empty() || std::ranges::contains(addresses, locations))
            continue;
        addresses.push_back(std::move(locations));
        if (missing)
            add({Dimension::Optional, position});
        if (values.size() < 3)
            continue;
        std::ranges::sort(values);
        if (values.front() != values.back())
        {
            add({Dimension::Stable, position});
            Sources observed;
            for (const MessageRecord& row : rows)
                observed |= Inputs(row, row.Read(position));
            const std::uint8_t counter = fields.CounterBits(observed);
            if (counter && counter != 15 && counter != 127)
            {
                Field code = position;
                code.mask = static_cast<std::uint8_t>(~counter);
                add({Dimension::Stable, code});
            }
            for (const unsigned mask : {240u, 15u, 128u})
            {
                Field part = position;
                part.mask = static_cast<std::uint8_t>(mask);
                add({Dimension::Stable, part});
            }
            add({Dimension::Variable, position});
            add({Dimension::Variable, position, 1, 5});
            const std::uint32_t lower = values[(values.size() - 1) / 2];
            if (lower != values.back())
                add({Dimension::Constraint, position, 1, lower});
        }
        if (position.offset % 2 == 0)
        {
            add({Dimension::Layout, position, 2});
            add({Dimension::Layout, position, 4, 1});
            if (position.offset % 4 == 0)
            {
                // Presence inside a fixed-width region is observable even
                // when every message has exactly the same logical size.
                for (unsigned delimiter : {0u, 44u, 58u, 61u, 124u})
                    add({Dimension::Optional, position, 4, delimiter + 1});
                add({Dimension::Payload, position, 4});
                add({Dimension::Payload, position, 8});
            }
        }
    }
    return columns;
}

Predictions Screen(Rows rows, const TrainingLabels& labels, std::span<const FeatureColumn> columns,
                   const FieldAnalysis& fields)
{
    Predictions result;
    std::vector<Predictor> ranked;
    for (const FeatureColumn& column : columns)
    {
        if (column.available * 5 < labels.applicable * 3 || !Independent(labels, column, fields))
        {
            result.dependent = true;
            continue;
        }
        Fit fit = Train(rows, labels, column);
        if (fit.performance.eligible * 2 < labels.applicable || fit.predictor.gain < 0.04)
            continue;
        ranked.push_back(std::move(fit.predictor));
    }
    std::ranges::stable_sort(ranked, std::greater{}, &Predictor::gain);
    Sources taken;
    std::uint64_t rules = labels.rules;
    for (Predictor& predictor : ranked)
    {
        const Sources origin = fields.Origins(predictor.inputs);
        if ((origin & taken).any() || !(rules & predictor.rules))
            continue;
        rules &= predictor.rules;
        taken |= origin;
        result.targets.push_back(std::move(predictor));
        if (result.targets.size() >= MessageBudget::Targets)
            break;
    }
    result.merit = Merit(result.targets);
    return result;
}

Predictions FreezePredictions(Rows rows, const TrainingLabels& labels, const Predictions& proposal,
                              const TypeRule& rule, const FieldAnalysis& fields)
{
    Predictions result;
    result.dependent = proposal.dependent;
    const std::vector<Field> components = labels.parts.empty() ? Components(rule) : labels.parts;
    if (!components.empty())
    {
        Ablation& ablation = result.ablation.emplace();
        ablation.components = components;
        ablation.fullTypes = labels.classes;
        ablation.types.resize(components.size());
        ablation.contribution.resize(components.size());
        ablation.reducedGain.resize(components.size());
    }
    Sources taken;
    std::uint64_t rules = labels.rules;
    std::vector<FeatureColumn> columns;
    for (const Predictor& nominated : proposal.targets)
    {
        FeatureColumn column = Sample(rows, nominated.target, fields);
        if (column.distinct < 2 || column.available * 5 < labels.applicable * 3 || !(column.rules & rules))
            continue;
        const Sources origin = fields.Origins(column.inputs);
        if ((origin & taken).any() || !Independent(labels, column, fields))
            continue;
        Fit fit = Train(rows, labels, column);
        // Preserve the same targets under phase control. A feature explained
        // completely by phase must still report its zero residual gain.
        const bool conditioned = !rows.empty() && rows.front().phase.has_value();
        if (!conditioned && (fit.predictor.gain < 0.04 || fit.performance.eligible * 2 < labels.applicable))
            continue;
        // With many mask candidates a weak in-sample mode can be pure
        // selection noise. A target must improve held-out training blocks
        // before it is allowed to dilute or reinforce the final statistic.
        if (!conditioned && labels.applicable >= 32)
        {
            const ValidationCheck check = Split(rows, labels, std::span(&column, 1), "BLOCKED");
            if (check.prediction.eligible < 16 || check.prediction.Gain() < 0.08)
                continue;
        }
        if (result.ablation)
            Reduce(labels, column, fit.predictor, *result.ablation);
        rules &= column.rules;
        taken |= origin;
        result.targets.push_back(std::move(fit.predictor));
        columns.push_back(std::move(column));
    }
    result.merit = Merit(result.targets);
    for (const std::string_view kind : {"BLOCKED", "CROSS_SESSION", "CROSS_SOURCE"})
        result.checks.push_back(Split(rows, labels, columns, kind));
    result.checks.push_back(Unknown(rows, labels, rule));
    return result;
}
} // namespace protolens::analysis::message::type
