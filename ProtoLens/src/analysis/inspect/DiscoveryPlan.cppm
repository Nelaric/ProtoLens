// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover repeated spacings without sharing mutable histograms.
 */
export module protolens.analysis.inspect.discovery;

import std;
import protolens.analysis.engine;
import protolens.analysis.inspect.report;
import protolens.analysis.inspect.input;
import protolens.analysis.inspect.layout;
import protolens.analysis.inspect.read_block;
import protolens.analysis.inspect.statistics;

export namespace protolens::analysis::inspect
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

/**
 * @brief Register a bounded window of blocks in the discovery scan.
 * @param input Shared input file.
 * @param layout Source of core and overlap ranges.
 * @param blocks Half-open range of logical block indices.
 * @param[in,out] slots Retained until all windows have joined.
 * @pre The final window covers every slot.
 * @return Plan that reduces into the first slot on the last window.
 */
[[nodiscard]] TaskPlan BuildDiscoveryPlan(const InputFile& input, const ScanLayout& layout, ByteRange blocks,
                                          DiscoveryWorkspace& slots);

/**
 * @brief Nominate repeated spacings and their divisors and multiples.
 * @param gaps Global votes in increasing order of fragment width.
 * @return Deterministic shortlist or exhaustive small search space.
 */
[[nodiscard]] Candidates SelectCandidates(const std::array<GapHistogram, 3>& gaps);
} // namespace protolens::analysis::inspect
