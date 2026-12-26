// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Run the two fixed-period scans and assemble their observations.
 */
export module protolens.analysis.message.boundary.fixed;

import std;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;

export namespace protolens::analysis::message::boundary
{
/// Score periodic evidence independently of header-based predictions.
class FixedLengthDetector final
{
public:
    /**
     * @brief Discover and verify constant strides.
     * @param engine Borrowed worker pool.
     * @param input Stable input snapshot.
     * @param maxPeriod Validated inclusive period bound.
     * @return Per-period evidence, or the first failed scan.
     */
    [[nodiscard]] Result<FixedDiscovery> Detect(const AnalysisEngine& engine, const InputFile& input,
                                                std::uint32_t maxPeriod) const;
};
} // namespace protolens::analysis::message::boundary
