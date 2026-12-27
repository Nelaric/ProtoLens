// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Conditional, reproducible null tests for association rules.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::relation
{
namespace
{
constexpr std::size_t Runs = MessageBudget::Permutations;

struct Scores
{
    std::uint64_t n = 0, hits = 0, pairs = 0, controls = 0, baseline = 0;
};

struct Simulation
{
    Significance* test;
    std::array<double, Runs> scores{};
};

std::uint64_t Next(std::uint64_t& seed)
{
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

/// A cell never crosses a capture, segment, phase or metadata stratum.
struct Cell
{
    std::vector<std::size_t> positions;
    std::uint64_t seed = 0;
};

class Experiment
{
public:
    Experiment(const TestBlock& data, const RelationRule& rule) : original_(data.rows), rows_(data.rows), rule_(rule)
    {
        using Group = std::tuple<std::uint64_t, std::uint32_t, std::uint32_t, std::uint64_t, std::uint64_t>;
        std::map<Group, std::vector<std::size_t>> buckets;
        for (std::size_t i = 0; i < rows_.size(); ++i)
        {
            const auto& a = rows_[i];
            if (rule.kind == Kind::Repeat || (rule.key && !a.targetKnown) ||
                (!rule.key && rule.kind != Kind::Contains && !a.label))
                continue;
            const auto chunk = (data.origin + i - 1) / 64;
            buckets[{chunk, a.direction, a.sender, a.phase, a.targetMask}].push_back(i);
        }
        for (auto& [group, positions] : buckets)
        {
            if (positions.size() < 2)
                continue;
            auto seed = 0x9e3779b97f4a7c15ull ^ (data.origin + positions.front() + 1) * 0xd1342543de82ef95ull;
            cells_.push_back({std::move(positions), seed});
        }
        origin_ = data.origin;
    }

    void Add(Scores& score, std::size_t repeat)
    {
        auto* row = rows_.data();
        const auto size = rows_.size();
        if (rule_.kind == Kind::Repeat)
        {
            // Swap matched and displaced horizons together for each block.
            for (std::size_t i = 0; i < size; ++i)
            {
                if (!row[i].sourceMask)
                    continue;
                std::uint64_t seed =
                    ((i + origin_ - 1) / 8 + 1) * 0xe7037ed1a0b428dbull ^ repeat * 0x8ebc6af09c88c6e3ull;
                const bool flip = repeat && (Next(seed) >> 63);
                ++score.n;
                ++score.controls;
                score.hits += flip ? row[i].target : row[i].value;
                score.baseline += flip ? row[i].value : row[i].target;
            }
            return;
        }
        if (repeat)
        {
            for (auto& cell : cells_)
            {
                auto seed = cell.seed ^ repeat * 0x8ebc6af09c88c6e3ull;
                const auto* pos = cell.positions.data();
                // Reset to the frozen column so trial k is independent of
                // traversal order, parallelism and earlier simulations.
                for (std::size_t k = 0; k < cell.positions.size(); ++k)
                {
                    const auto index = pos[k];
                    const auto swap = pos[Next(seed) % (k + 1)];
                    if (rule_.key || rule_.kind == Kind::Contains)
                    {
                        row[index].target = row[swap].target;
                        row[swap].target = original_[index].target;
                    }
                    else
                    {
                        row[index].label = row[swap].label;
                        row[swap].label = original_[index].label;
                    }
                }
            }
        }
        if (rule_.key)
        {
            BuildGrid(rows_, rule_.window, rule_.SharedRole(), edges_);
            const auto* edges = edges_.data();
            for (std::size_t i = 0; i < size; ++i)
            {
                if (!row[i].owned || !row[i].eligible || edges[i].opaqueTarget)
                    continue;
                ++score.n;
                score.hits += edges[i].outgoing != 0;
                score.pairs += edges[i].unique;
            }
            return;
        }
        const auto w = rule_.window;
        for (std::size_t i = 0; i < size; ++i)
        {
            if (!row[i].owned || !row[i].sourceKnown || !row[i].label)
                continue;
            bool hit = false;
            if (rule_.kind == Kind::Contains)
                hit = row[i].target != 0;
            else
            {
                const bool both = rule_.kind == Kind::CoOccurrence;
                if (i + w >= size || (both && i < w))
                    continue;
                bool known = true;
                for (std::size_t k = 1; k <= w; ++k)
                {
                    if (rule_.kind == Kind::Sequence && k < w)
                    {
                        if (row[i + k].label != rule_.sequence[k])
                        {
                            known = false;
                            break;
                        }
                        continue;
                    }
                    known &= row[i + k].label != 0;
                    hit |= row[i + k].targetKnown && rule_.To(row[i + k].label);
                    if (both)
                    {
                        known &= row[i - k].label != 0;
                        hit |= row[i - k].targetKnown && rule_.To(row[i - k].label);
                    }
                }
                if (!known)
                    continue;
            }
            if (rule_.From(row[i].label))
            {
                ++score.n;
                score.hits += hit;
            }
            else
            {
                ++score.controls;
                score.baseline += hit;
            }
        }
    }

private:
    const std::vector<TestRow>& original_;
    std::vector<TestRow> rows_;
    const RelationRule& rule_;
    std::vector<Cell> cells_;
    std::vector<Neighbours> edges_;
    std::uint64_t origin_ = 0;
};

void Evaluate(Simulation& stat, const std::array<Scores, Runs + 1>& scores, bool keyed, bool pairing, double background)
{
    auto& test = *stat.test;
    const auto measure = [&](const Scores& s)
    { return Rate(pairing ? s.pairs : s.hits, s.n) - (keyed ? background : Rate(s.baseline, s.controls)); };
    test.rows = static_cast<std::uint32_t>(scores.front().n);
    if (test.rows < 16 || (!keyed && scores.front().controls < 16))
    {
        test.reason = "INSUFFICIENT_VALIDATION";
        return;
    }
    const double observed = measure(scores.front());
    test.observed = observed;
    for (std::size_t k = 0; k < Runs; ++k)
    {
        const auto& s = scores[k + 1];
        if (!s.n || (!keyed && !s.controls))
        {
            test.reason = "INSUFFICIENT_EXCHANGEABILITY";
            return;
        }
        stat.scores[k] = measure(s);
    }
    test.trials = Runs;
    const auto [low, high] = std::ranges::minmax(stat.scores);
    const double mean = std::accumulate(stat.scores.begin(), stat.scores.end(), 0.0) / Runs;
    test.mean = mean;
    test.gain = observed - mean;
    if (high - low < 1e-12)
    {
        test.reason = "DEGENERATE_PERMUTATION";
        return;
    }
    const auto below = std::ranges::count_if(stat.scores, [&](double x) { return x < observed - 1e-12; });
    test.percentile = Rate(below, Runs);
    test.p = Rate(1 + Runs - below, Runs + 1);
}

void Correct(std::span<Simulation> family)
{
    std::array<double, Runs> maxima;
    maxima.fill(-2.0);
    std::uint32_t count = 0;
    for (auto& item : family)
    {
        if (!item.test->p)
            continue;
        ++count;
        for (std::size_t i = 0; i < Runs; ++i)
            maxima[i] = std::max(maxima[i], item.scores[i] - *item.test->mean);
    }
    for (auto& item : family)
    {
        auto& t = *item.test;
        t.family = count;
        if (t.p)
            t.adjusted =
                Rate(1 + std::ranges::count_if(maxima, [&](double x) { return x >= *t.gain - 1e-12; }), Runs + 1);
    }
}
} // namespace

void Calibrate(std::span<Trial*> trials, boundary::SearchSummary& search, std::stop_token stop)
{
    std::map<std::string, std::vector<Simulation>> families;
    for (auto* trial : trials)
    {
        auto& link = trial->result;
        const auto& rule = link.rule;
        auto& test = link.significance;
        const auto& p = link.validation.prediction;
        const bool key = rule.key.has_value();
        const std::string_view scheme = key                           ? "KEYS"
                                        : rule.kind == Kind::Repeat   ? "REPEAT"
                                        : rule.kind == Kind::Contains ? "PARENT"
                                                                      : "ORDER";
        test.familyKey =
            std::format("{}/{}/{}/{}", scheme, rule.trial, key ? rule.target : 0, rule.schedule.targetKeys.size());
        trial->pairSignificance.familyKey = test.familyKey;
        if (p.eligible < 16 || p.controls < 16 || trial->sample.empty())
        {
            test.reason = p.controls ? "INSUFFICIENT_VALIDATION" : "NO_INDEPENDENT_CONTROL";
            trial->pairSignificance.reason = test.reason;
            continue;
        }
        std::vector<Experiment> blocks;
        for (const auto& data : trial->sample)
            blocks.emplace_back(data, rule);
        std::array<Scores, Runs + 1> scores{};
        for (std::size_t r = 0; r <= Runs; ++r)
        {
            if (stop.stop_requested())
                return;
            for (auto& block : blocks)
                block.Add(scores[r], r);
        }
        auto& family = families[test.familyKey];
        Evaluate(family.emplace_back(&test), scores, key, false, Rate(p.background, p.controls));
        if (key && rule.key->comparison != Comparison::SequenceIncrement)
            Evaluate(family.emplace_back(&trial->pairSignificance), scores, true, true,
                     Rate(trial->pairBackground[1], p.controls));
        if (test.rows && test.rows < p.eligible && trial->sampled >= MessageBudget::ValidationRows)
            search.Limit("RELATION_PERMUTATION_BUDGET");
    }
    for (auto& [name, items] : families)
        Correct(items);
}
} // namespace protolens::analysis::message::relation
