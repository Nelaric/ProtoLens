// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Count byte values and nearest repeats with bounded lookback.
 */
module protolens.analysis.message.boundary.fixed.discovery;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.core.task;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed.layout;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.merge;
import protolens.analysis.message.boundary.fixed.statistics;

namespace protolens::analysis::message::boundary
{
namespace
{
class ByteHistogramTask final : public Task
{
public:
    ByteHistogramTask(const BlockBuffer& input, const FixedLayout& layout, FrequencyStats& output)
        : input_(input), layout_(layout), output_(output)
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        const BlockSpec& block = input_.spec;
        for (std::size_t i = 0; i < layout_.intervals.size(); ++i)
        {
            const ByteRange bin = layout_.intervals[i];
            const std::uint64_t end = std::min(block.core.end, bin.end);
            ByteCounts& counts = output_.intervals[i];
            for (std::uint64_t j = std::max(block.core.begin, bin.begin); j < end; ++j)
            {
                if ((j & 65535) == 0 && stop.stop_requested())
                {
                    return std::unexpected(Error::From(TaskCancelled{}));
                }
                ++counts[std::to_integer<unsigned>(input_.data[j - block.read.begin])];
            }
        }
        return {};
    }

    const BlockBuffer& input_;
    const FixedLayout& layout_;
    FrequencyStats& output_;
};

// One- and two-byte keys index the table directly. Four-byte keys share
// buckets, with exact equality checked along a bounded chain of positions.
class GapHistogramTask final : public Task
{
public:
    GapHistogramTask(const BlockBuffer& input, GapHistogram& output) : input_(input), output_(output)
    {
    }

private:
    template <std::size_t Width> Result<void> Count(std::stop_token stop) const
    {
        const BlockSpec& block = input_.spec;
        const std::size_t begin = block.core.begin - block.read.begin;
        const std::size_t end = block.core.end - block.read.begin;
        const std::size_t limit = output_.votes.size() - 1;
        const std::size_t none = std::numeric_limits<std::size_t>::max();
        std::vector<std::size_t> last(Width == 1 ? 256 : 65536, none);
        std::vector<std::size_t> previous(Width == 4 ? limit + 1 : 0);
        const std::byte* data = input_.data.data();

        // Warm the table from the halo but count only starts in the core.
        for (std::size_t i = 0; i < end && i + Width <= input_.data.size(); ++i)
        {
            if ((i & 65535) == 0 && stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            std::uint32_t key = std::to_integer<std::uint32_t>(data[i]);
            for (std::size_t byte = 1; byte < Width; ++byte)
            {
                key = (key << 8) | std::to_integer<std::uint32_t>(data[i + byte]);
            }
            if constexpr (Width == 4)
            {
                key = (key * 2654435761u) >> 16;
            }
            std::size_t prior = std::exchange(last[key], i);
            if constexpr (Width == 4)
            {
                previous[i % previous.size()] = prior;
                while (prior != none && i - prior <= limit && std::memcmp(data + prior, data + i, 4) != 0)
                {
                    prior = previous[prior % previous.size()];
                }
            }
            if (i >= begin && prior != none && i - prior >= 2 && i - prior <= limit)
            {
                ++output_.votes[i - prior];
            }
        }
        return {};
    }

    Result<void> Execute(std::stop_token stop) const override
    {
        switch (output_.width)
        {
        case 1:
            return Count<1>(stop);
        case 2:
            return Count<2>(stop);
        default:
            return Count<4>(stop);
        }
    }

    const BlockBuffer& input_;
    GapHistogram& output_;
};

} // namespace

std::vector<std::uint32_t> FixedDiscoveryPlan::TopSpacings(const GapHistogram& gaps, bool& truncated)
{
    std::vector<std::uint32_t> distances;
    for (std::uint32_t d = 2; d < gaps.votes.size(); ++d)
    {
        if (gaps.votes[d] >= 2)
        {
            distances.push_back(d);
        }
    }
    std::ranges::sort(distances,
                      [&](std::uint32_t left, std::uint32_t right)
                      {
                          if (gaps.votes[left] != gaps.votes[right])
                          {
                              return gaps.votes[left] > gaps.votes[right];
                          }
                          return left < right;
                      });
    if (distances.size() > 8)
    {
        truncated = true;
        distances.resize(8);
    }
    return distances;
}

TaskPlan FixedDiscoveryPlan::Build(const InputFile& input, const FixedLayout& layout, ByteRange blocks,
                                   DiscoveryWorkspace& slots)
{
    TaskPlan plan;
    SlotTails tails(slots.size());
    if (blocks.begin == 0)
    {
        for (DiscoverySlot& slot : slots)
        {
            slot.frequencies.intervals.resize(layout.intervals.size());
            for (std::size_t i = 0; i < slot.gaps.size(); ++i)
            {
                slot.gaps[i].width = 1u << i;
                slot.gaps[i].votes.resize(layout.maxPeriod + 1);
            }
        }
    }
    for (std::uint64_t i = blocks.begin; i < blocks.end; ++i)
    {
        const std::size_t index = i % slots.size();
        DiscoverySlot& slot = slots[index];
        std::vector<TaskHandle>& readers = tails[index];
        const TaskHandle read = plan.EmplaceTask<ReadBlockTask>(readers, input, layout.Block(i), slot.buffer);
        readers.clear();
        readers.push_back(plan.EmplaceTask<ByteHistogramTask>(std::array{read}, slot.buffer, layout, slot.frequencies));
        for (GapHistogram& gap : slot.gaps)
        {
            readers.push_back(plan.EmplaceTask<GapHistogramTask>(std::array{read}, slot.buffer, gap));
        }
    }
    if (blocks.end == layout.BlockCount())
    {
        SlotReduction::Reduce(plan, tails, 0, [&](std::size_t i) -> FrequencyStats& { return slots[i].frequencies; });
        for (std::size_t w = 0; w < 3; ++w)
        {
            SlotReduction::Reduce(plan, tails, w + 1, [&](std::size_t i) -> GapHistogram& { return slots[i].gaps[w]; });
        }
    }
    return plan;
}

Candidates FixedDiscoveryPlan::Select(const std::array<GapHistogram, 3>& gaps)
{
    Candidates result;
    const std::uint32_t limit = static_cast<std::uint32_t>(gaps.front().votes.size() - 1);
    if (limit <= 64)
    {
        result.periods.resize(limit - 1);
        std::iota(result.periods.begin(), result.periods.end(), 2u);
        return result;
    }

    const auto nominate = [&](std::uint32_t distance, std::size_t cap)
    {
        if (distance > limit || std::ranges::contains(result.periods, distance))
        {
            return;
        }
        if (result.periods.size() == cap)
        {
            result.truncated = true;
            return;
        }
        result.periods.push_back(distance);
    };
    const std::array ranked{TopSpacings(gaps[2], result.truncated), TopSpacings(gaps[1], result.truncated),
                            TopSpacings(gaps[0], result.truncated)};
    for (std::size_t rank = 0; rank < 8; ++rank)
    {
        for (const std::vector<std::uint32_t>& distances : ranked)
        {
            if (rank < distances.size())
            {
                nominate(distances[rank], 12);
            }
        }
    }
    const std::size_t direct = result.periods.size();
    for (std::size_t i = 0; i < direct; ++i)
    {
        const std::uint32_t d = result.periods[i];
        nominate(d * 2, 24);
        nominate(d * 3, 24);
        for (std::uint32_t divisor = 2; divisor <= d / 2; ++divisor)
        {
            if (d % divisor == 0)
            {
                nominate(divisor, 24);
            }
        }
    }
    return result;
}
} // namespace protolens::analysis::message::boundary
