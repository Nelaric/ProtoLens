// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Nominate bounded sets of linear length predictors.
 */
export module protolens.analysis.message.boundary.length.discovery;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.pattern;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
export import protolens.analysis.message.boundary.candidate;

export namespace protolens::analysis::message::boundary
{
/// The direct search starts at these many leading byte positions.
inline constexpr std::uint32_t StartCount = 64;
/// Inclusive upper bound on a direct (non-marker) adjustment.
inline constexpr std::int64_t MaxBias = 64;
/// The verification plan and its boundary buffers use this cap.
inline constexpr std::size_t VerificationLimit = AnalysisBudget::Fields;

/// A size rule nominated at a specific absolute offset.
struct LengthCandidate
{
    std::uint64_t start;     ///< First record.
    LengthFieldRule rule;    ///< Frozen formula.
    std::uint32_t votes = 0; ///< Supporting marker gaps.
    /// A constant non-field column learned only in the training prefix.
    std::optional<std::pair<std::uint32_t, std::byte>> feature;
    /// Exclude any additional training probes from validation.
    std::uint64_t trainedThrough = 0;
};

/// Retain the specialized fixed-integer search and sparse header probes.
class LengthFieldDetector final
{
public:
    /**
     * @brief Discover proposals without consulting held-out data.
     * @param engine Borrowed task executor.
     * @param input Stable, opened stream.
     * @param sample Resident prefix borrowed until the tasks join.
     * @param patterns Repeated positions learned in the prefix.
     * @param[in,out] discovery Initially empty search counters.
     * @return Frozen finalists or an input or task failure.
     */
    [[nodiscard]] Result<std::vector<LengthCandidate>> Discover(const AnalysisEngine& engine, const InputFile& input,
                                                                DiscoverySample sample, const PatternIndex& patterns,
                                                                SearchSummary& discovery) const;
};
} // namespace protolens::analysis::message::boundary
