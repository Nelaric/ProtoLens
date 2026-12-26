// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover repeated spacings without sharing mutable histograms.
 */
export module protolens.analysis.message.boundary.fixed.discovery;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed.layout;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.fixed.statistics;

export namespace protolens::analysis::message::boundary
{
/// One reader and four independent accumulators per active slot.
struct DiscoverySlot
{
    BlockBuffer buffer;               ///< Overwritten after use.
    FrequencyStats frequencies;       ///< Counts by subinterval.
    std::array<GapHistogram, 3> gaps; ///< Widths 1, 2 and 4.
};

/// Stable slot addresses owned by the calling thread.
using DiscoveryWorkspace = std::vector<DiscoverySlot>;

/// Lengths selected by the discovery stage, in nomination order.
struct Candidates
{
    std::vector<std::uint32_t> periods; ///< Unique legal periods.
    bool truncated = false;             ///< Hit a nomination cap.
};

/// Construct deterministic discovery tasks for fixed periods.
class FixedDiscoveryPlan final
{
public:
    /**
     * @brief Register a bounded window of blocks in the discovery scan.
     * @param input Shared input file.
     * @param layout Source of core and overlap ranges.
     * @param blocks Half-open range of logical block indices.
     * @param[in,out] slots Retained until all windows have joined.
     * @pre The final window covers every slot.
     * @return Plan that reduces into the first slot on the last window.
     */
    [[nodiscard]] static TaskPlan Build(const InputFile& input, const FixedLayout& layout, ByteRange blocks,
                                        DiscoveryWorkspace& slots);

    /**
     * @brief Nominate repeated spacings and their divisors and multiples.
     * @param gaps Global votes in increasing order of fragment width.
     * @return Deterministic shortlist or exhaustive small search space.
     */
    [[nodiscard]] static Candidates Select(const std::array<GapHistogram, 3>& gaps);

private:
    /**
     * @brief Select a bounded list of frequently observed distances.
     * @param gaps Counts for one key width.
     * @param[in,out] truncated Set if candidates were omitted.
     * @return Distances in decreasing vote order.
     */
    static std::vector<std::uint32_t> TopSpacings(const GapHistogram& gaps, bool& truncated);
};
} // namespace protolens::analysis::message::boundary
