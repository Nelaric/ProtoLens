// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify a bounded set of parsers against one shared file snapshot.
 */
export module protolens.analysis.message.boundary.verification;

import std;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.candidate;
export import protolens.analysis.message.boundary.trial;

export namespace protolens::analysis::message::boundary
{
/// The caller joins all tasks before advancing the core window.
class BoundaryVerifier final
{
public:
    /**
     * @brief Borrow a stable input and its shared worker pool.
     * @param engine Pool that outlives the verifier.
     * @param input Open file, unchanged for the duration of verification.
     */
    BoundaryVerifier(const AnalysisEngine& engine, const InputFile& input) : engine_(engine), input_(input)
    {
    }

    /**
     * @brief Collect exact equivalent chains and per-rule observations.
     * @param candidates Frozen starts and parsers in nomination order.
     * @param[in,out] report Supplies size and training extent.
     * @param blockSize Positive owned bytes per block.
     * @pre Run on a controlling thread with supported field offsets.
     * @return Success or the first input or task failure.
     */
    [[nodiscard]] Result<void> Verify(std::span<const FrozenCandidate> candidates, BoundaryReport& report,
                                      std::uint32_t blockSize = 256 * 1024) const;

private:
    const AnalysisEngine& engine_; ///< Shared worker pool.
    const InputFile& input_;       ///< Borrowed snapshot.
};
} // namespace protolens::analysis::message::boundary
