// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Assemble independent nominations in a fixed family order.
 */
export module protolens.analysis.message.boundary.discovery;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
export import protolens.analysis.message.boundary.candidate;

export namespace protolens::analysis::message::boundary
{
/// Own the training buffers through all discovery sessions.
class CandidateDiscovery final
{
public:
    /**
     * @brief Read one prefix, share its index and freeze parser families.
     * @param engine Executor borrowed from outside the pool.
     * @param input Stable file snapshot.
     * @param[in,out] report Fixed results and empty discovery counters.
     * @return Up to the combined trial budget or the originating error.
     */
    [[nodiscard]] Result<std::vector<FrozenCandidate>> Discover(const AnalysisEngine& engine, const InputFile& input,
                                                                BoundaryReport& report) const;
};
} // namespace protolens::analysis::message::boundary
