// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reduce exact integer statistics for a common scan layout.
 */
module protolens.analysis.message.boundary.statistics;

import std;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::boundary
{
void FrequencyStats::Add(std::span<std::uint64_t> into, std::span<const std::uint64_t> from)
{
    std::transform(into.begin(), into.end(), from.begin(), into.begin(), std::plus<>{});
}

void FrequencyStats::Merge(const FrequencyStats& other)
{
    for (std::size_t i = 0; i < intervals.size(); ++i)
    {
        Add(intervals[i], other.intervals[i]);
    }
}

bool FrequencyStats::IsConstant() const
{
    ByteCounts counts{};
    for (const ByteCounts& bin : intervals)
    {
        Add(counts, bin);
    }
    return std::ranges::count_if(counts, [](std::uint64_t n) { return n != 0; }) == 1;
}

double FrequencyStats::Background(std::span<const ByteRange> bins, ByteRange region) const
{
    ByteCounts counts{};
    for (std::size_t i = 0; i < bins.size(); ++i)
    {
        if (bins[i].begin >= region.begin && bins[i].end <= region.end)
        {
            Add(counts, intervals[i]);
        }
    }
    double probability = 0;
    for (const std::uint64_t count : counts)
    {
        const double frequency = static_cast<double>(count) / static_cast<double>(region.Size());
        probability += frequency * frequency;
    }
    return probability;
}
} // namespace protolens::analysis::message::boundary
