// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare frozen predictions to stratified randomized controls.
 */
module protolens.analysis.message.validation;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.evidence;

namespace protolens::analysis::message
{
DiscoverySplit::DiscoverySplit(std::span<const MessageRecord> rows)
    : fit(rows.first(rows.size() - rows.size() / 4)), confirm(rows.last(rows.size() / 4))
{
}

void ControlSample::Add(ControlPair pair)
{
    if (pairs.size() < MessageBudget::ValidationRows)
        pairs.push_back(pair);
}

std::optional<double> ControlSample::Background() const
{
    if (pairs.empty())
        return {};
    double hits = 0;
    for (const auto group : pairs | std::views::chunk_by([](const ControlPair& a, const ControlPair& b)
                                                         { return a.segment == b.segment; }))
    {
        std::map<std::uint64_t, std::size_t> counts;
        for (const ControlPair& pair : group)
            ++counts[pair.observed];
        for (const ControlPair& pair : group)
            hits += Rate(counts[pair.expected], group.size());
    }
    return hits / pairs.size();
}

namespace
{
struct Statistic
{
    std::vector<std::pair<std::size_t, std::size_t>> groups;
    std::size_t plan = 0;
    double base = 0;
    double observed = 0;
    double sum = 0;
    bool varied = false;
    unsigned exceed = 0;
    unsigned joint = 0;
};

struct ShufflePlan
{
    std::vector<std::pair<std::size_t, std::size_t>> groups;
    bool blocked;
    std::vector<std::pair<std::size_t, std::size_t>> blocks;
    std::vector<std::size_t> order;

    // Permute whole runs with varying widths. Fixed even-width blocks
    // alone would leave any two-phase schedule completely unchanged.
    void Shuffle(std::uint64_t seed)
    {
        std::minstd_rand generator{static_cast<std::uint32_t>(seed)};
        order.resize(groups.back().second);
        for (const auto& [begin, end] : groups)
        {
            const std::size_t n = end - begin;
            blocks.clear();
            for (std::size_t start = begin; start < end;)
            {
                const std::size_t width = blocked && n >= 6 ? 2 + generator() % 4 : 1;
                const std::size_t last = std::min(end, start + width);
                blocks.emplace_back(start, last);
                start = last;
            }
            std::shuffle(blocks.begin(), blocks.end(), generator);
            std::size_t pos = begin;
            for (const auto& [first, last] : blocks)
            {
                for (std::size_t k = first; k < last; ++k)
                    order[pos++] = k;
            }
        }
    }

    double Score(std::span<const ControlPair> pairs, double base) const
    {
        unsigned hits = 0;
        for (std::size_t k = 0; k < order.size(); ++k)
            hits += pairs[k].expected == pairs[order[k]].observed;
        return Rate(hits, pairs.size()) - base;
    }
};
} // namespace

std::vector<type::PermutationTest> Calibrate(std::span<const ControlSample> family, std::stop_token stop)
{
    std::vector<type::PermutationTest> results(family.size());
    std::vector<Statistic> stats(family.size());
    std::vector<std::size_t> active;
    std::vector<ShufflePlan> plans;
    for (std::size_t i = 0; i < family.size(); ++i)
    {
        const std::vector<ControlPair>& pairs = family[i].pairs;
        results[i].rows = pairs.size();
        if (pairs.size() < 16)
            continue;
        Statistic& stat = stats[i];
        stat.base = family[i].Background().value_or(1);
        std::size_t hits = 0;
        bool contrast = false;
        for (std::size_t k = 0; k < pairs.size(); ++k)
        {
            hits += pairs[k].expected == pairs[k].observed;
            if (!k || pairs[k].segment != pairs[k - 1].segment)
                stat.groups.emplace_back(k, k + 1);
            else
            {
                stat.groups.back().second = k + 1;
                contrast |= pairs[k].observed != pairs[k - 1].observed;
            }
        }
        if (!contrast || stat.base >= 1)
            continue;
        stat.observed = Rate(hits, pairs.size()) - stat.base;
        const auto found =
            std::ranges::find_if(plans, [&](const ShufflePlan& plan)
                                 { return plan.blocked == family[i].blocked && plan.groups == stat.groups; });
        stat.plan = found - plans.begin();
        if (found == plans.end())
            plans.push_back({stat.groups, family[i].blocked});
        active.push_back(i);
    }
    if (active.empty())
        return results;
    std::mt19937 generator{0x504c5347};
    for (std::size_t trial = 0; trial < MessageBudget::Permutations; ++trial)
    {
        if (stop.stop_requested())
            return results;
        const std::uint64_t seed = generator();
        for (ShufflePlan& plan : plans)
            plan.Shuffle(seed);
        double maximum = -1;
        for (const std::size_t i : active)
        {
            Statistic& stat = stats[i];
            const double gain = plans[stat.plan].Score(family[i].pairs, stat.base);
            stat.sum += gain;
            stat.exceed += gain >= stat.observed;
            stat.varied |= gain != stat.observed;
            maximum = std::max(maximum, gain);
        }
        for (const std::size_t i : active)
            stats[i].joint += maximum >= stats[i].observed;
    }
    for (const std::size_t i : active)
    {
        const Statistic& stat = stats[i];
        type::PermutationTest& result = results[i];
        result.trials = MessageBudget::Permutations;
        result.comparisons = active.size();
        result.observed = stat.observed;
        result.mean = stat.sum / result.trials;
        result.adjustedGain = stat.observed - *result.mean;
        if (!stat.varied)
            continue;
        result.percentile = 1 - Rate(stat.exceed, result.trials);
        result.pValue = Rate(stat.exceed + 1, result.trials + 1);
        result.adjustedP = Rate(stat.joint + 1, result.trials + 1);
        result.significance = *result.adjustedP <= 0.05 ? "SIGNIFICANT" : "NOT_SIGNIFICANT";
    }
    return results;
}
} // namespace protolens::analysis::message
