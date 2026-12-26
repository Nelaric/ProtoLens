// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reduce the final slot writers into slot zero by balanced pairs.
 */
export module protolens.analysis.message.boundary.merge;

import std;
import protolens.core.task;
import protolens.analysis.engine;

export namespace protolens::analysis::message::boundary
{
/**
 * @brief Accumulate one disjoint partial in place.
 * @tparam TStats Counters implementing Merge for matching layouts.
 */
template <class TStats> class MergeStatsTask final : public Task
{
public:
    /**
     * @brief Borrow two partials until the plan finishes.
     * @param[in,out] destination Exclusive left input and output.
     * @param source Right input, stable after its last writer.
     */
    MergeStatsTask(TStats& destination, const TStats& source) : destination_(destination), source_(source)
    {
    }

private:
    /**
     * @brief Combine bounded summaries with no shared counters.
     * @param stop Checked before and after this reduction by Run.
     * @return Success when the merge completes.
     */
    Result<void> Execute([[maybe_unused]] std::stop_token stop) const override
    {
        destination_.Merge(source_);
        return {};
    }

    TStats& destination_;  ///< Left subtree root.
    const TStats& source_; ///< Right subtree root.
};

/// Last writers per slot, in the order the readers were registered.
using SlotTails = std::vector<std::vector<TaskHandle>>;

/// Balanced reduction over the last writers of a scan window.
class SlotReduction final
{
public:
    /**
     * @brief Join a column of slot outputs, carrying odd leaves forward.
     * @tparam TAccessor Maps a slot number to its mutable accumulator.
     * @param[in,out] plan Plan owning the last writers.
     * @param[in,out] tails Updated at the left root of each pair.
     * @param column Consumer index in each slot.
     * @param stats Accessor used only during construction.
     * @pre Every slot has contributed to this plan.
     * @return Last writer of the combined accumulator in slot zero.
     */
    template <class TAccessor>
    static TaskHandle Reduce(TaskPlan& plan, SlotTails& tails, std::size_t column, TAccessor stats)
    {
        using Stats = std::remove_reference_t<decltype(stats(0))>;
        for (std::size_t stride = 1; stride < tails.size(); stride *= 2)
        {
            for (std::size_t left = 0; left + stride < tails.size(); left += stride * 2)
            {
                const std::size_t right = left + stride;
                const std::array parents{tails[left][column], tails[right][column]};
                tails[left][column] = plan.EmplaceTask<MergeStatsTask<Stats>>(parents, stats(left), stats(right));
            }
        }
        return tails.front()[column];
    }
};
} // namespace protolens::analysis::message::boundary
