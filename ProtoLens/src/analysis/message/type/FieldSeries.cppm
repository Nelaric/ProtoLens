// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Collect full-cardinality numeric streams for role analysis.
 */
export module protolens.analysis.message.type.series;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
export import protolens.analysis.message.type.fields;

/// Intermediate observations owned only for the duration of discovery.
export namespace protolens::analysis::message::type
{
/// An unpruned scalar column in discovery row order.
struct FieldSeries
{
    Field field;                         ///< Resolved expression.
    Sources inputs;                      ///< Physical positions.
    Sources changing;                    ///< Varying positions.
    std::uint32_t variation = 0;         ///< Changed value bits.
    std::uint32_t width = 1;             ///< Encoded octets.
    std::uint64_t rules = 0;             ///< Applicable framings.
    std::size_t distinct = 0;            ///< Unique values.
    std::size_t known = 0;               ///< Available samples.
    std::vector<std::uint32_t> values;   ///< Unsigned readings.
    std::vector<std::uint8_t> available; ///< Known values only.
};

/// Role findings and columns share the exact same sample coordinates.
struct FieldInventory
{
    std::vector<FieldSeries> series;                 ///< Dependency inputs.
    std::vector<Mark> marks;                         ///< Penalty footprints.
    std::array<std::uint8_t, SourceCount> varying{}; ///< Changing bits.
};

/**
 * @brief Discover alternative roles even for entirely unique counters.
 * @param rows Ordered training observations.
 * @param[in,out] diagnostics Receives roles and length formulas.
 * @param stop Cooperative cancellation between candidate positions.
 * @return Streams eligible for field-to-field dependency detection.
 */
[[nodiscard]] FieldInventory InspectFields(std::span<const MessageRecord> rows, Diagnostics& diagnostics,
                                           std::stop_token stop);

/**
 * @brief Evaluate one named length basis without conflating wire sizes.
 * @param row One observation.
 * @param domain Frozen choice of length basis.
 * @return Byte count, or no value for an unavailable anchor.
 */
[[nodiscard]] std::optional<std::uint64_t> Extent(const MessageRecord& row, std::string_view domain);
} // namespace protolens::analysis::message::type
