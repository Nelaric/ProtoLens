// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Resolve guarded checksum expressions and trace their wire ranges.
 */
export module protolens.analysis.message.checksum.coverage;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.rule;
export import protolens.analysis.message.checksum.report;

export namespace protolens::analysis::message::checksum
{
/// Deterministic search limits, independent of worker concurrency.
struct Budget
{
    static constexpr std::size_t Locations = 64;      ///< Per width.
    static constexpr std::size_t Templates = 32;      ///< Per location.
    static constexpr std::size_t Rules = 64;          ///< Full trials.
    static constexpr std::size_t Outputs = 4;         ///< Distinct groups.
    static constexpr std::size_t Probe = 32;          ///< Sampled rows.
    static constexpr std::uint64_t Work = 2ull << 30; ///< Discovery octets.
    static constexpr std::size_t Diversity = 8 << 20; ///< Per-scope bytes.
    static constexpr std::size_t Chunk = 65536;       ///< Streaming block.
};

/// Unavailable checks and inactive guards have different denominators.
enum class Outcome
{
    Match,         ///< Recomputed exactly.
    Mismatch,      ///< Known contradiction.
    NotApplicable, ///< False guard.
    Missing,       ///< Output outside row.
    Unknown,       ///< Opaque value.
    Invalid,       ///< Incompatible ranges.
    Readable       ///< Awaiting prediction.
};

/// Transient result used by a discovery probe or full verification.
struct Comparison
{
    Outcome state = Outcome::Invalid;     ///< Guard and check result.
    ByteRange storage{};                  ///< Domain-relative range.
    ByteRange raw{};                      ///< Absolute wire range.
    std::array<ByteRange, 3> parts{};     ///< Input fragments.
    unsigned count = 0;                   ///< Known fragment count.
    std::uint32_t stored = 0;             ///< Decoded output.
    std::uint32_t computed = 0;           ///< Prediction.
    std::optional<std::uint32_t> residue; ///< Register if tested.
    std::uint64_t bytes = 0;              ///< Input byte count.

    /**
     * @brief Test whether both input and stored output were observed.
     * @return True for either an exact hit or a contradiction.
     */
    [[nodiscard]] bool Comparable() const noexcept
    {
        return state == Outcome::Match || state == Outcome::Mismatch;
    }
};

/// Borrow one record and lazily materialize only bounded domain views.
class CoverageReader final
{
public:
    /**
     * @brief Reuse one source buffer across all rules testing this row.
     * @param row Immutable replay projection.
     * @param rules Local framing choices indexed by ChecksumRule::bit.
     * @param input Optional snapshot for records outside inline windows.
     * @param stop Cancellation between file reads.
     */
    CoverageReader(const MessageRecord& row, std::span<const boundary::FramingRule> rules,
                   const boundary::InputFile* input = nullptr, std::stop_token stop = {});

    /**
     * @brief Resolve the guard and output without reading all payload.
     * @param rule Frozen representation and position.
     * @return Readable value and span, unavailability or input failure.
     */
    [[nodiscard]] Result<Comparison> ReadStorage(const ChecksumRule& rule);

    /**
     * @brief Reuse an output while varying the calculation.
     * @param rule Formula to evaluate on this record.
     * @param stored Observation returned by ReadStorage for this location.
     * @param[out] bytes Optional covered bytes for exact deduplication.
     * @pre Storage, width, framing, domain and condition are identical.
     * @return Comparison or originating input error.
     */
    [[nodiscard]] Result<Comparison> EvaluateStored(const ChecksumRule& rule, const Comparison& stored,
                                                    std::vector<std::byte>* bytes = nullptr);

    /**
     * @brief Recompute one checksum on exact ordered positions.
     * @param rule Frozen formula with a valid catalogue entry.
     * @param[out] bytes Optional covered bytes for exact deduplication.
     * @return Observed result or an originating read or cancellation error.
     */
    [[nodiscard]] Result<Comparison> Evaluate(const ChecksumRule& rule, std::vector<std::byte>* bytes = nullptr);

    /**
     * @brief Resolve the storage location without evaluating the input.
     * @param rule Frozen formula.
     * @return Domain-relative interval if representable.
     */
    [[nodiscard]] std::optional<ByteRange> Location(const ChecksumRule& rule) const;

private:
    struct Image
    {
        std::vector<std::byte> bytes;
        std::vector<std::uint32_t> cuts;
        std::vector<std::uint32_t> unknown;
    };

    [[nodiscard]] std::uint64_t Size(Domain domain) const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> Resolve(const ChecksumRule& rule, Position pos, ByteRange storage) const;
    [[nodiscard]] Result<void> Prepare(Domain domain);
    [[nodiscard]] Result<bool> Visit(Domain domain, ByteRange range, ByteRange& raw,
                                     const std::function<void(std::span<const std::byte>)>& consume);
    [[nodiscard]] Result<bool> Stream(Domain domain, ByteRange range, ByteRange& raw,
                                      const std::function<void(std::span<const std::byte>)>& consume);

    const MessageRecord& row_;                     ///< Borrowed row.
    std::span<const boundary::FramingRule> rules_; ///< Scope alternatives.
    const boundary::InputFile* input_;             ///< Long rows only.
    std::stop_token stop_;                         ///< Cancellation.
    std::vector<std::byte> wire_;                  ///< Bounded raw cache.
    std::optional<Image> logical_;                 ///< Decoded coordinates.
};
} // namespace protolens::analysis::message::checksum
