// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Score and align each candidate when its own reduction finishes.
 */
module protolens.analysis.message.boundary.fixed.verification;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.core.task;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed.layout;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.fixed.statistics;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.merge;
import protolens.analysis.message.boundary.fixed.compare;

namespace protolens::analysis::message::boundary
{
namespace
{
class ScorePeriodTask final : public Task
{
public:
    ScorePeriodTask(const FixedLayout& layout, const FrequencyStats& frequencies, const DistanceSpec& spec,
                    const DistanceStats& stats, PeriodResult& output)
        : layout_(layout), frequencies_(frequencies), spec_(spec), stats_(stats), output_(output)
    {
    }

private:
    RegionScore Score(ByteRange range, const RegionStats& stats) const
    {
        const double rate = static_cast<double>(stats.matches) / static_cast<double>(stats.comparisons);
        const double background = frequencies_.Background(layout_.intervals, range);
        const double gain = rate - background;
        return {range, stats.matches, stats.comparisons, rate, background, gain, gain >= 0.05 && stats.matches >= 3};
    }

    Result<void> Execute(std::stop_token) const override
    {
        output_.global = Score(layout_.stream, stats_.global);
        std::size_t support = 0;
        for (std::size_t i = 0; i < spec_.segments.size(); ++i)
        {
            const RegionScore score = Score(spec_.segments[i], stats_.segments[i]);
            output_.segments.push_back(score);
            support += score.supported;
        }
        if (output_.global.supported && spec_.segments.empty())
        {
            output_.evidence = PeriodEvidence::ShortSample;
        }
        else if (output_.global.supported && support * 4 >= spec_.segments.size() * 3)
        {
            output_.evidence = PeriodEvidence::Distributed;
        }
        else
        {
            output_.evidence = support ? PeriodEvidence::Local : PeriodEvidence::Rejected;
        }
        return {};
    }

    const FixedLayout& layout_;
    const FrequencyStats& frequencies_;
    const DistanceSpec& spec_;
    const DistanceStats& stats_;
    PeriodResult& output_;
};

class InferLayoutsTask final : public Task
{
public:
    InferLayoutsTask(ByteRange stream, const DistanceSpec& spec, const DistanceStats& stats,
                     std::vector<RegionLayouts>& output)
        : stream_(stream), spec_(spec), stats_(stats), output_(output)
    {
    }

private:
    static std::uint64_t FirstOffset(ByteRange range, std::uint32_t phase, std::uint32_t period)
    {
        return range.begin + (phase + period - range.begin % period) % period;
    }

    RegionLayouts Infer(ByteRange range, const RegionStats& stats) const
    {
        RegionLayouts result{range, {}, {}};
        const std::uint32_t period = spec_.distance;
        // Consecutive observations of a phase form a chain. A zero bit
        // means every adjacent pair agreed throughout this region.
        const auto fixed = [&](std::uint32_t phase)
        {
            const std::uint64_t offset = FirstOffset(range, phase, period);
            return range.end - offset > 2 * period &&
                   (stats.mismatchMask[phase / 64] & (std::uint64_t{1} << (phase % 64))) == 0;
        };
        // Begin just after a nonconstant position so a run through zero
        // stays intact. All-constant periods have no preferred rotation.
        std::uint32_t pivot = 0;
        while (pivot < period && fixed(pivot))
        {
            ++pivot;
        }
        std::uint32_t consumed = 0;
        while (consumed < period)
        {
            const std::uint32_t phase = (pivot + consumed) % period;
            if (!fixed(phase))
            {
                ++consumed;
                continue;
            }
            std::uint32_t length = 1;
            while (consumed + length < period && fixed((phase + length) % period))
            {
                ++length;
            }
            const std::uint64_t first = FirstOffset(range, phase, period);
            const std::uint64_t count = 1 + (range.end - first - length) / period;
            FixedRun run{phase, length, {}, count, {}};
            for (std::uint64_t i = 0; i < std::min<std::uint64_t>(8, count); ++i)
            {
                run.offsets.push_back(first + i * period);
            }
            result.fixedRuns.push_back(std::move(run));
            consumed += length;
        }
        if (result.fixedRuns.empty() || pivot == period)
        {
            return result;
        }

        std::ranges::sort(
            result.fixedRuns, [](const FixedRun& left, const FixedRun& right)
            { return left.length != right.length ? left.length > right.length : left.phase < right.phase; });
        const auto add = [&](std::uint32_t phase, LayoutBasis basis)
        {
            const std::uint64_t start = FirstOffset(range, phase, period);
            const std::uint64_t count = (range.end - start) / period;
            const std::uint64_t end = start + count * period;
            if (!std::ranges::contains(result.layouts, start, &RecordLayout::start))
            {
                result.layouts.push_back({basis, start, count, {range.begin, start}, {end, range.end}, {}});
            }
        };
        for (const FixedRun& run : result.fixedRuns | std::views::take(3))
        {
            add(run.phase, LayoutBasis::FixedPrefix);
        }
        const FixedRun& first = result.fixedRuns.front();
        add((first.phase + first.length) % period, LayoutBasis::FixedSuffix);
        return result;
    }

    Result<void> Execute(std::stop_token stop) const override
    {
        output_.push_back(Infer(stream_, stats_.global));
        for (std::size_t i = 0; i < spec_.segments.size(); ++i)
        {
            if (stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            output_.push_back(Infer(spec_.segments[i], stats_.segments[i]));
        }
        return {};
    }

    ByteRange stream_;
    const DistanceSpec& spec_;
    const DistanceStats& stats_;
    std::vector<RegionLayouts>& output_;
};

} // namespace

BatchStats FixedVerificationPlan::MakeStats(const DistanceBatch& batch)
{
    BatchStats stats;
    for (const DistanceSpec& spec : batch)
    {
        DistanceStats& distance = stats.distances.emplace_back();
        if (spec.candidate)
        {
            distance.global.mismatchMask.resize((spec.distance + 63) / 64);
            distance.segments.resize(spec.segments.size(), distance.global);
        }
    }
    return stats;
}

VerificationPlan FixedVerificationPlan::Batches(const FixedLayout& layout, std::span<const std::uint32_t> periods)
{
    std::map<std::uint32_t, std::optional<std::size_t>> distances;
    for (std::size_t i = 0; i < periods.size(); ++i)
    {
        const std::uint32_t d = periods[i];
        distances[d] = i;
        if (d > 2)
        {
            distances.try_emplace(d - 1);
        }
        if (d < layout.maxPeriod)
        {
            distances.try_emplace(d + 1);
        }
    }

    VerificationPlan batches;
    for (const auto& [distance, index] : distances)
    {
        if (batches.empty() || batches.back().size() == 4)
        {
            batches.emplace_back();
        }
        DistanceSpec& spec = batches.back().emplace_back();
        spec.distance = distance;
        spec.candidate = index;
        if (index)
        {
            spec.segments = layout.Segments(distance);
        }
    }
    return batches;
}

TaskPlan FixedVerificationPlan::Build(const InputFile& input, const FixedLayout& layout, ByteRange blocks,
                                      const VerificationPlan& batches, const FrequencyStats& frequencies,
                                      VerificationWorkspace& workspace)
{
    TaskPlan plan;
    SlotTails tails(workspace.slots.size());
    if (blocks.begin == 0)
    {
        for (VerificationSlot& slot : workspace.slots)
        {
            for (const DistanceBatch& batch : batches)
            {
                slot.batches.push_back(MakeStats(batch));
            }
        }
    }
    for (std::uint64_t i = blocks.begin; i < blocks.end; ++i)
    {
        const std::size_t index = i % workspace.slots.size();
        VerificationSlot& slot = workspace.slots[index];
        std::vector<TaskHandle>& readers = tails[index];
        const TaskHandle read = plan.EmplaceTask<ReadBlockTask>(readers, input, layout.Block(i), slot.buffer);
        readers.clear();
        for (std::size_t b = 0; b < batches.size(); ++b)
        {
            readers.push_back(
                plan.EmplaceTask<CompareBatchTask>(std::array{read}, slot.buffer, batches[b], slot.batches[b]));
        }
    }
    if (blocks.end != layout.BlockCount())
    {
        return plan;
    }

    for (std::size_t b = 0; b < batches.size(); ++b)
    {
        const TaskHandle root = SlotReduction::Reduce(plan, tails, b, [&](std::size_t slot) -> BatchStats&
                                                      { return workspace.slots[slot].batches[b]; });
        for (std::size_t i = 0; i < batches[b].size(); ++i)
        {
            const DistanceSpec& spec = batches[b][i];
            if (spec.candidate)
            {
                const DistanceStats& stats = workspace.slots.front().batches[b].distances[i];
                PeriodResult& output = workspace.periods[*spec.candidate];
                output.period = spec.distance;
                plan.EmplaceTask<ScorePeriodTask>(std::array{root}, layout, frequencies, spec, stats, output);
                plan.EmplaceTask<InferLayoutsTask>(std::array{root}, layout.stream, spec, stats, output.regions);
            }
        }
    }
    return plan;
}
} // namespace protolens::analysis::message::boundary
