// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Detect non-type roles before reducing the selector vocabulary.
 */
export module protolens.analysis.message.type.fields;

import std;
import protolens.analysis.message.boundary.hypothesis;
export import protolens.analysis.message.type.report;

/// Discovery-time lineage and deterministic dependency verification.
export namespace protolens::analysis::message::type
{
/// One measured alternative role mapped to its varying input bits.
struct Mark
{
    Sources inputs;      ///< Observed logical bytes.
    Role role;           ///< Possible explanation.
    std::uint8_t mask;   ///< Relevant bit mask.
    bool confirmed;      ///< High-confidence role.
    bool moving = false; ///< Variable original offset.
};

/**
 * @brief Directed parentage. A joint expression inherits both inputs without
 * declaring the two operands dependent on one another.
 */
class FieldAnalysis final
{
public:
    /**
     * @brief Analyze unpruned scalar streams and their derivations.
     * @param rows Discovery records only, in original order.
     * @param[in,out] diagnostics Scope ledger and field evidence.
     * @param[in,out] search Receives exhausted dependency limits.
     * @param stop Cooperative cancellation between columns.
     */
    FieldAnalysis(std::span<const MessageRecord> rows, Diagnostics& diagnostics, boundary::SearchSummary& search,
                  std::stop_token stop);

    /**
     * @brief Include all transitive inputs of a proposed expression.
     * @param direct Logical footprint in the same view.
     * @return Original footprint and all known ancestors.
     */
    [[nodiscard]] Sources Origins(Sources direct) const noexcept;

    /**
     * @brief Locate confirmed counter bits coexisting with other bits.
     * @param inputs Physical footprint of one scalar selector.
     * @return Confirmed changing bits in that byte, zero if uncertain.
     */
    [[nodiscard]] std::uint8_t CounterBits(Sources inputs) const noexcept;

    /**
     * @brief Decide if a target is eligible independently of selectors.
     * @param inputs Physical input positions.
     * @param mask Selected bits of a scalar byte.
     * @return True for confirmed non-type roles.
     */
    [[nodiscard]] bool Excluded(Sources inputs, std::uint8_t mask = 255) const noexcept;

    /**
     * @brief Penalize risks and distinguish exclusions from suspicions.
     * @param[in,out] evidence Selector and its discovery annotations.
     * @param inputs Direct input positions in the discovery rows.
     * @return True when all varying bits have a confirmed nuisance role.
     */
    [[nodiscard]] bool Annotate(RuleEvidence& evidence, Sources inputs) const;

    /**
     * @brief Determine if two disjoint positions can validate one another.
     * @param left First input.
     * @param right Second input.
     * @return True for shared parents or a common byte.
     */
    [[nodiscard]] bool Dependent(Sources left, Sources right) const noexcept;

private:
    std::array<Sources, 128> parents_{};      ///< Input closure.
    std::array<std::uint8_t, 128> varying_{}; ///< Changing bits.
    std::vector<Mark> marks_;                 ///< Scoped warnings.
    std::vector<Sources> edges_;              ///< Ordered edge footprints.
    Sources active_;                          ///< Bytes with ancestors.
};

/// Check frozen equations on held-out rows without learning new constants.
class DependencyVerifier final
{
public:
    /**
     * @brief Borrow an already frozen dependency list.
     * @param dependencies Mutable counters owned by this scope.
     */
    explicit DependencyVerifier(std::span<Dependency> dependencies) : dependencies_(dependencies)
    {
    }

    /**
     * @brief Count comparisons, contradictions and unavailable values.
     * @param row Held-out record in file order.
     */
    void Observe(const MessageRecord& row);

private:
    std::span<Dependency> dependencies_;    ///< Owned by scope.
    std::optional<MessageRecord> previous_; ///< Adjacent deltas only.
};
} // namespace protolens::analysis::message::type
