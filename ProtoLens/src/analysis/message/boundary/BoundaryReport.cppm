// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Own discovery data and the resulting framing hypotheses.
 */
export module protolens.analysis.message.boundary.report;

import std;
export import protolens.core.result;
export import protolens.analysis.message.boundary.hypothesis;

export namespace protolens::analysis::message::boundary
{
/// Self-contained output with no references into scan buffers.
struct BoundaryReport
{
    std::filesystem::path name; ///< Input basename.
    std::uint64_t sizeBytes;    ///< File size.
    BoundaryStatus status;      ///< Combined search result.
    FixedDiscovery fixed;       ///< Period observations.
    LengthDiscovery length;     ///< Field search summary.
    /// Ranked groups, each with at least one proposed rule.
    std::vector<FramingHypothesis> hypotheses;
};

/// Failure before a complete inspection report could be produced.
enum class BoundaryFailure : std::uint32_t
{
    InvalidPeriod, ///< Limit outside bounds.
    Open,          ///< Unreadable input.
    Read,          ///< Incomplete file read.
    Changed        ///< Metadata changed.
};
} // namespace protolens::analysis::message::boundary

export namespace protolens
{
/// Store the failure reason independently of the input stream.
template <> struct ErrorTraits<analysis::message::boundary::BoundaryFailure>
{
    /// Domain-local code for an inspection failure.
    static constexpr ErrorId Id{ErrorDomain::MessageBoundary, 1};

    /**
     * @brief Encode the failure reason in the first word.
     * @param reason Failed operation.
     * @return Owned context.
     */
    static constexpr Error::Context Encode(analysis::message::boundary::BoundaryFailure reason) noexcept
    {
        return {std::to_underlying(reason), 0, 0};
    }

    /**
     * @brief Recover the failed operation.
     * @param words Context from Encode.
     * @return Original failure reason.
     */
    static constexpr analysis::message::boundary::BoundaryFailure Decode(const Error::Context& words) noexcept
    {
        return static_cast<analysis::message::boundary::BoundaryFailure>(words[0]);
    }
};
} // namespace protolens
