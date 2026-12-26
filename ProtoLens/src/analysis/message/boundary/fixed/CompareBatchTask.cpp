// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare absolute byte pairs with per-region mismatch masks.
 */
module protolens.analysis.message.boundary.fixed.compare;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.core.task;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.fixed.statistics;

namespace protolens::analysis::message::boundary
{
void CompareBatchTask::CompareRange(const BlockBuffer& input, ByteRange range, std::uint32_t distance,
                                    RegionStats& global, RegionStats* local)
{
    if (range.begin >= range.end)
    {
        return;
    }
    const std::byte* right = input.data.data() + (range.begin - input.spec.read.begin);
    const std::byte* left = right - distance;
    std::uint64_t matches = 0;
    const std::size_t count = range.Size();
    if (global.mismatchMask.empty())
    {
        // Controls need just the total, and can use a vectorized loop.
        for (std::size_t i = 0; i < count; ++i)
        {
            matches += left[i] == right[i];
        }
    }
    else
    {
        std::size_t i = 0;
        std::size_t phase = range.begin % distance;
        while (i < count)
        {
            // Aggregate up to one word before touching either mask.
            const std::size_t word = phase / 64;
            const std::size_t bit = phase % 64;
            const std::size_t width = std::min({count - i, 64 - bit, distance - phase});
            std::uint64_t different = 0;
            for (std::size_t j = 0; j < width; ++j)
            {
                different |= static_cast<std::uint64_t>(left[i + j] != right[i + j]) << j;
            }
            matches += width - std::popcount(different);
            global.mismatchMask[word] |= different << bit;
            if (local)
            {
                local->mismatchMask[word] |= different << bit;
            }
            i += width;
            phase += width;
            if (phase == distance)
            {
                phase = 0;
            }
        }
    }
    global.comparisons += count;
    global.matches += matches;
    if (local)
    {
        local->comparisons += count;
        local->matches += matches;
    }
}

void CompareBatchTask::CompareStripe(const BlockBuffer& input, ByteRange stripe, const DistanceSpec& spec,
                                     DistanceStats& stats)
{
    const std::uint32_t d = spec.distance;
    stripe.begin = std::max<std::uint64_t>(stripe.begin, d);
    if (spec.segments.empty())
    {
        CompareRange(input, stripe, d, stats.global, nullptr);
        return;
    }
    for (std::size_t i = 0; i < spec.segments.size(); ++i)
    {
        const ByteRange segment = spec.segments[i];
        const std::uint64_t begin = std::max(segment.begin, stripe.begin);
        const std::uint64_t end = std::min(segment.end, stripe.end);
        if (begin >= end)
        {
            continue;
        }
        // Pairs spanning a statistical boundary still count globally.
        const std::uint64_t split = std::clamp(segment.begin + d, begin, end);
        CompareRange(input, {begin, split}, d, stats.global, nullptr);
        CompareRange(input, {split, end}, d, stats.global, &stats.segments[i]);
    }
}

CompareBatchTask::CompareBatchTask(const BlockBuffer& input, const DistanceBatch& batch, BatchStats& output)
    : input_(input), batch_(batch), output_(output)
{
}

Result<void> CompareBatchTask::Execute(std::stop_token stop) const
{
    const ByteRange core = input_.spec.core;
    for (std::uint64_t begin = core.begin; begin < core.end; begin += 16384)
    {
        if (stop.stop_requested())
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        const ByteRange stripe{begin, std::min(core.end, begin + 16384)};
        for (std::size_t i = 0; i < batch_.size(); ++i)
        {
            CompareStripe(input_, stripe, batch_[i], output_.distances[i]);
        }
    }
    return {};
}
} // namespace protolens::analysis::message::boundary
