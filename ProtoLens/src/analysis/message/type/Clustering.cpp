// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Fit bounded medoids without labels or a required cluster count.
 */
module protolens.analysis.message.type.proposals;

import std;
import protolens.analysis.message.type.prediction;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;

namespace protolens::analysis::message::type
{
namespace
{
using Layout = std::vector<std::uint64_t>;
using Matrix = std::vector<std::vector<double>>;
using Indices = std::vector<std::size_t>;

/// Prefer repeated shape properties over exact high-cardinality octets.
int Priority(const FeatureColumn& column)
{
    switch (column.target.dimension)
    {
    case Dimension::Length:
    case Dimension::Nested:
        return 0;
    case Dimension::Layout:
        return column.target.parameter ? 1 : 3;
    case Dimension::Payload:
        return 2;
    case Dimension::Optional:
        return 4;
    case Dimension::Stable:
        return column.target.field.mask == 255 ? 6 : 5;
    default:
        return 7;
    }
}

/// Compact canonical values let us compare disjoint feature partitions.
struct Signature
{
    const FeatureColumn* column;
    Sources inputs;
    std::vector<unsigned> labels;
    std::size_t pairs = 0;
    double agreement = 0;

    Signature(const FeatureColumn& feature, const FieldAnalysis& fields)
        : column(&feature), inputs(fields.Origins(feature.inputs))
    {
        std::map<std::uint64_t, unsigned> vocabulary;
        std::array<unsigned, 16> histogram{};
        for (const Measurement& m : feature.observations)
        {
            const unsigned label =
                vocabulary.try_emplace(m.value, static_cast<unsigned>(vocabulary.size())).first->second;
            pairs += histogram[label]++;
            labels.push_back(label);
        }
    }
};

// Chance-adjust co-membership. A collection of independent random bits
// can otherwise be partitioned into perfectly stable discrete corners.
double Agreement(const Signature& left, const Signature& right)
{
    if ((left.inputs & right.inputs).any())
        return 0;
    std::array<unsigned, 256> joint{};
    std::size_t common = 0;
    for (std::size_t i = 0; i < left.labels.size(); ++i)
        common += joint[left.labels[i] * 16 + right.labels[i]]++;
    const double n = static_cast<double>(left.labels.size());
    const double expected = 2.0 * left.pairs * right.pairs / (n * (n - 1));
    const double scale = (left.pairs + right.pairs) / 2.0 - expected;
    return scale > 0 ? (common - expected) / scale : 0.0;
}

ClusterTraining SelectFeatures(std::span<const FeatureColumn> columns, std::size_t count, const FieldAnalysis& fields,
                               std::vector<Layout>& layouts)
{
    std::vector<Signature> options;
    for (const FeatureColumn& column : columns)
    {
        if (column.available != count || column.distinct > std::min<std::size_t>(16, count / 3))
            continue;
        if (column.target.dimension == Dimension::Constraint || column.target.dimension == Dimension::Variable)
            continue;
        options.emplace_back(column, fields);
    }
    ClusterTraining training;
    for (std::size_t i = 0; i < options.size(); ++i)
    {
        for (std::size_t j = i + 1; j < options.size(); ++j)
        {
            const double score = Agreement(options[i], options[j]);
            options[i].agreement = std::max(options[i].agreement, score);
            options[j].agreement = std::max(options[j].agreement, score);
            training.rule.coherence = std::max(training.rule.coherence, score);
        }
    }
    std::ranges::stable_sort(options, {},
                             [](const Signature& option)
                             {
                                 const FeatureColumn* c = option.column;
                                 return std::tuple{-option.agreement, Priority(*c), c->distinct, c->target.field};
                             });
    Sources used;
    std::uint64_t rules = ~0ull;
    std::array<unsigned, 8> perDimension{};
    for (const Signature& option : options)
    {
        const FeatureColumn* column = option.column;
        const Sources origins = option.inputs;
        if (option.agreement < 0.15 && training.rule.coherence >= 0.4)
            continue;
        const auto index = std::to_underlying(column->target.dimension);
        if ((used & origins).any() || !(rules & column->rules) || perDimension[index] >= 3)
            continue;
        // Keep a disjoint explanatory column available for confirmation
        // when two measurements have virtually identical partitions.
        if (std::ranges::any_of(training.rule.features,
                                [&](const Target& target)
                                {
                                    const auto selected = std::ranges::find_if(
                                        options, [&](const Signature& item) { return item.column->target == target; });
                                    return selected != options.end() && Agreement(*selected, option) > 0.98;
                                }))
            continue;
        ++perDimension[index];
        used |= origins;
        rules &= column->rules;
        training.rule.features.push_back(column->target);
        training.sources.push_back(origins);
        for (std::size_t i = 0; i < count; ++i)
            layouts[i].push_back(column->observations[i].value);
        if (training.rule.features.size() == 10)
            break;
    }
    return training;
}

/// Assign to the nearest actual sample and retain separation from a rival.
struct Nearest
{
    std::size_t group = 0;
    double best = 2;
    double next = 2;
};

Nearest Locate(const std::vector<double>& distances, const Indices& medoids)
{
    Nearest result;
    for (std::size_t i = 0; i < medoids.size(); ++i)
    {
        const double distance = distances[medoids[i]];
        if (distance < result.best)
        {
            result.next = result.best;
            result.best = distance;
            result.group = i;
        }
        else if (distance < result.next)
            result.next = distance;
    }
    return result;
}

Indices Fit(const Matrix& distances, std::size_t count, std::size_t limit)
{
    Indices medoids{0};
    while (medoids.size() < count)
    {
        std::size_t farthest = 0;
        double radius = 0;
        for (std::size_t i = 0; i < limit; ++i)
        {
            const double distance = Locate(distances[i], medoids).best;
            if (distance > radius)
            {
                radius = distance;
                farthest = i;
            }
        }
        if (radius <= 0)
            return {};
        medoids.push_back(farthest);
    }
    for (unsigned pass = 0; pass < 3; ++pass)
    {
        std::vector<Indices> members(count);
        for (std::size_t i = 0; i < limit; ++i)
            members[Locate(distances[i], medoids).group].push_back(i);
        bool changed = false;
        for (std::size_t group = 0; group < count; ++group)
        {
            if (members[group].size() < std::max<std::size_t>(3, limit / 40))
                return {};
            double best = static_cast<double>(limit) + 1;
            std::size_t chosen = medoids[group];
            for (std::size_t i : members[group])
            {
                double cost = 0;
                for (std::size_t j : members[group])
                    cost += distances[i][j];
                if (cost < best)
                {
                    best = cost;
                    chosen = i;
                }
            }
            changed |= chosen != medoids[group];
            medoids[group] = chosen;
        }
        if (!changed)
            break;
    }
    return medoids;
}

/**
 * @brief Symmetric pair agreement discounts the large number of different
 * pairs produced by a fragmented partition.
 */
double AgreementScore(std::span<const std::uint8_t> left, std::span<const std::uint8_t> right)
{
    std::array<unsigned, MessageBudget::Classes + 1> rows{};
    std::array<unsigned, MessageBudget::Classes + 1> columns{};
    std::map<std::pair<unsigned, unsigned>, unsigned> cells;
    std::size_t common = 0;
    std::size_t sameLeft = 0;
    std::size_t sameRight = 0;
    for (std::size_t i = 0; i < left.size(); ++i)
    {
        if (!left[i] || !right[i])
            continue;
        sameLeft += rows[left[i]]++;
        sameRight += columns[right[i]]++;
        common += cells[{left[i], right[i]}]++;
    }
    return Rate(2 * common, sameLeft + sameRight);
}
} // namespace

std::optional<ClusterTraining> ClusterLayouts(std::span<const MessageRecord> rows,
                                              std::span<const FeatureColumn> columns, const FieldAnalysis& fields,
                                              std::stop_token stop)
{
    if (rows.size() < 16)
        return {};
    std::vector<Layout> layouts(rows.size());
    ClusterTraining training = SelectFeatures(columns, rows.size(), fields, layouts);
    if (training.rule.features.empty())
        return {};
    Matrix distances(rows.size(), std::vector<double>(rows.size()));
    for (std::size_t i = 0; i < rows.size(); ++i)
        for (std::size_t j = 0; j < i; ++j)
            distances[i][j] = distances[j][i] = Distance(training.rule.features, layouts[i], layouts[j]);
    // The one-group null wins unless two repeated, separated groups
    // survive a second fit without the final quarter of the probe.
    double best = 0.4;
    for (std::size_t k = 2; k <= 8 && k * 4 <= rows.size(); ++k)
    {
        if (stop.stop_requested())
            return {};
        const Indices full = Fit(distances, k, rows.size());
        const Indices partial = Fit(distances, k, rows.size() * 3 / 4);
        if (full.empty() || partial.empty())
            continue;
        std::vector<std::uint8_t> first;
        std::vector<std::uint8_t> second;
        std::vector<double> residuals;
        double separation = 0;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            const Nearest hit = Locate(distances[i], full);
            const Nearest test = Locate(distances[i], partial);
            first.push_back(static_cast<std::uint8_t>(hit.group + 1));
            second.push_back(static_cast<std::uint8_t>(test.group + 1));
            residuals.push_back(hit.best);
            if (hit.next > 0)
                separation += (hit.next - hit.best) / hit.next;
        }
        separation /= rows.size();
        const double stability = AgreementScore(first, second);
        const double merit = stability * separation - 0.04 * (k - 2);
        if (stability < 0.75 || separation < 0.5 || merit <= best)
            continue;
        best = merit;
        std::ranges::sort(residuals);
        training.rule.radius = std::clamp(residuals[residuals.size() * 95 / 100] + 0.05, 0.05, 0.6);
        training.rule.stability = stability;
        training.rule.separation = separation;
        training.rule.medoids.clear();
        for (std::size_t prototype : full)
            training.rule.medoids.push_back(layouts[prototype]);
    }
    if (training.rule.medoids.empty())
        return {};
    return training;
}

std::optional<double> ClusterTraining::Agreement(std::span<const MessageRecord> rows, const TrainingLabels& labels,
                                                 const FieldAnalysis& fields) const
{
    Sources used;
    for (const Selection& selection : labels.selections)
        used |= selection.inputs;
    used = fields.Origins(used);
    Clusters reduced = rule;
    for (std::size_t i = sources.size(); i-- > 0;)
    {
        if ((sources[i] & used).none())
            continue;
        reduced.features.erase(reduced.features.begin() + i);
        for (Layout& layout : reduced.medoids)
            layout.erase(layout.begin() + i);
    }
    if (reduced.features.empty())
        return {};
    const TypeRule frozen = std::move(reduced);
    std::vector<std::uint8_t> other;
    for (const MessageRecord& row : rows)
    {
        const Selection selected = Select(frozen, row);
        other.push_back(selected.state == Assignment::Assigned ? static_cast<std::uint8_t>(selected.value) : 0);
    }
    if (std::ranges::count(other, 0) * 5 > static_cast<std::ptrdiff_t>(rows.size()))
        return {};
    return AgreementScore(labels.labels, other);
}
} // namespace protolens::analysis::message::type
