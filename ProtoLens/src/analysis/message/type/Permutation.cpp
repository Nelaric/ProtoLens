// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Calibrate controlled gains with a common maximum statistic.
 */
module protolens.analysis.message.type.permutation;

import std;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;

namespace protolens::analysis::message::type
{
void RandomizationRow::Compare(std::span<const std::uint64_t> modes, std::uint64_t actual, std::uint64_t control)
{
    ++targets;
    for (std::size_t i = 0; i < modes.size(); ++i)
        gains[i + 1] += static_cast<std::int8_t>((actual == modes[i]) - (actual == control));
}

std::optional<std::size_t> Randomizations::Capture(const MessageRecord& row)
{
    constexpr std::size_t width = 32;
    constexpr std::size_t blocks = MessageBudget::ValidationRows / width;
    const std::uint64_t block = rows_ / width;
    const std::size_t position = rows_++ % width;
    if (!position)
        bucket_ = block < blocks ? block : std::uniform_int_distribution<std::uint64_t>(0, block)(generator_);
    if (sequence_ != row.Sequence() || ordinal_ + 1 != row.ordinal)
        ++segment_;
    ordinal_ = row.ordinal;
    sequence_ = row.Sequence();
    if (bucket_ >= blocks)
        return {};
    const std::size_t index = bucket_ * width + position;
    if (strata_.size() <= index)
        strata_.resize(index + 1);
    strata_[index] = {segment_, block, row.context.source, row.phase.value_or(0)};
    return index;
}

namespace
{
struct Statistic
{
    std::size_t targets = 0;
    std::size_t rows = 0;
    std::size_t exceeded = 0;
    std::size_t maximumExceeded = 0;
    bool varied = false;
    double observed = 0;
    double sum = 0;
};

double Score(const RandomizationSample& sample, std::span<const std::size_t> indices, std::size_t targets)
{
    int hits = 0;
    for (std::size_t i = 0; i < indices.size(); ++i)
        hits += sample[i].gains[sample[indices[i]].label];
    return static_cast<double>(hits) / targets;
}
} // namespace

std::vector<PermutationTest> Randomizations::Run(std::span<const RandomizationSample> samples,
                                                 std::stop_token stop) const
{
    std::vector<PermutationTest> results(samples.size());
    std::vector<Statistic> stats(samples.size());
    using Block = std::pair<Stratum, std::uint64_t>;
    std::map<Block, std::vector<std::size_t>> groups;
    std::vector<std::size_t> indices(strata_.size());
    std::iota(indices.begin(), indices.end(), 0);
    std::vector<std::size_t> active;
    for (std::size_t i = 0; i < samples.size(); ++i)
    {
        Statistic& stat = stats[i];
        for (const RandomizationRow& row : samples[i])
        {
            stat.rows += row.targets > 0;
            stat.targets += row.targets;
        }
        results[i].rows = stat.rows;
        if (stat.rows < 16)
            continue;
        stat.observed = Score(samples[i], indices, stat.targets);
        active.push_back(i);
    }
    if (active.empty())
        return results;
    // Keep the observed missingness pattern fixed. Otherwise moving an
    // unknown label onto a scored row would reduce the null artificially.
    for (std::size_t position = 0; position < strata_.size(); ++position)
    {
        std::uint64_t eligible = 0;
        for (std::size_t i : active)
            if (samples[i][position].targets)
                eligible |= 1ull << i;
        groups[{strata_[position], eligible}].push_back(position);
    }
    std::mt19937_64 generator{0x4d534754595045ull};
    for (std::size_t trial = 0; trial < MessageBudget::Permutations; ++trial)
    {
        if ((trial % 32 == 0) && stop.stop_requested())
            return results;
        // Shuffle only the indices of the original stratum. Composing
        // independent Fisher-Yates permutations keeps every draw uniform.
        for (const auto& [stratum, slots] : groups)
        {
            for (std::size_t n = slots.size(); n > 1; --n)
            {
                const std::size_t j = std::uniform_int_distribution<std::size_t>(0, n - 1)(generator);
                std::swap(indices[slots[n - 1]], indices[slots[j]]);
            }
        }
        double maximum = -1;
        for (std::size_t i : active)
        {
            Statistic& stat = stats[i];
            const double value = Score(samples[i], indices, stat.targets);
            maximum = std::max(maximum, value);
            stat.sum += value;
            stat.varied |= value != stat.observed;
            stat.exceeded += value >= stat.observed;
        }
        for (std::size_t i : active)
            stats[i].maximumExceeded += maximum >= stats[i].observed;
    }
    for (std::size_t i : active)
    {
        const Statistic& stat = stats[i];
        PermutationTest& result = results[i];
        result.trials = MessageBudget::Permutations;
        result.comparisons = active.size();
        result.observed = stat.observed;
        result.mean = stat.sum / result.trials;
        result.adjustedGain = stat.observed - *result.mean;
        if (!stat.varied)
            continue;
        result.percentile = 1 - Rate(stat.exceeded, result.trials);
        result.pValue = Rate(stat.exceeded + 1, result.trials + 1);
        result.adjustedP = Rate(stat.maximumExceeded + 1, result.trials + 1);
        result.significance = *result.adjustedP <= 0.05 ? "SIGNIFICANT" : "NOT_SIGNIFICANT";
    }
    return results;
}
} // namespace protolens::analysis::message::type
