// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reduce exact integer statistics for a common scan layout.
 */
module protolens.analysis.inspect.statistics;

import std;
import protolens.analysis.inspect.report;

namespace protolens::analysis::inspect
{
namespace
{
void Add(std::span<std::uint64_t> into, std::span<const std::uint64_t> from)
{
    std::transform(into.begin(), into.end(), from.begin(), into.begin(), std::plus<>{});
}
} // namespace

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

void GapHistogram::Merge(const GapHistogram& other)
{
    Add(votes, other.votes);
}

void RegionStats::Merge(const RegionStats& other)
{
    matches += other.matches;
    comparisons += other.comparisons;
    for (std::size_t i = 0; i < mismatchMask.size(); ++i)
    {
        mismatchMask[i] |= other.mismatchMask[i];
    }
}

void BatchStats::Merge(const BatchStats& other)
{
    for (std::size_t i = 0; i < distances.size(); ++i)
    {
        DistanceStats& target = distances[i];
        const DistanceStats& source = other.distances[i];
        target.global.Merge(source.global);
        for (std::size_t j = 0; j < target.segments.size(); ++j)
        {
            target.segments[j].Merge(source.segments[j]);
        }
    }
}
} // namespace protolens::analysis::inspect
