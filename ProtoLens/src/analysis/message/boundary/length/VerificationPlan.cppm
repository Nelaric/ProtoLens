// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Advance bounded parallel parsers over common input blocks.
 */
export module protolens.analysis.message.boundary.length.verification;

import std;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.length.discovery;

export namespace protolens::analysis::message::boundary
{
/**
 * @brief Compare actual cuts while advancing frozen length rules.
 * @param engine Shared executor, joined by this calling thread.
 * @param input Stable input source.
 * @param candidates At most VerificationLimit discovered rules.
 * @param[in,out] report Holds training bounds and receives observations.
 * @param blockSize Core bytes per comparison, adjustable in tests.
 * @pre Rules use supported offsets and input-relative start positions.
 * @return Success or the originating input or task error.
 */
[[nodiscard]] Result<void> VerifyLengths(const AnalysisEngine& engine, const InputFile& input,
                                         std::span<const LengthCandidate> candidates, BoundaryReport& report,
                                         std::uint32_t blockSize = 256 * 1024);
} // namespace protolens::analysis::message::boundary
