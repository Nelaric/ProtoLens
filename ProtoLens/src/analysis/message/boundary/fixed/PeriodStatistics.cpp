// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reduce fixed-distance counts and phase masks.
 */
module protolens.analysis.message.boundary.fixed.statistics;

import std;

namespace protolens::analysis::message::boundary
{
void GapHistogram::Merge(const GapHistogram& other)
{
    std::transform(votes.begin(), votes.end(), other.votes.begin(), votes.begin(), std::plus<>{});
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
} // namespace protolens::analysis::message::boundary
