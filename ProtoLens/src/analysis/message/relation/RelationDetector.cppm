// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Freeze a bounded relation plan and score ordered blocks.
 */
export module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.type;
export import protolens.analysis.message.relation.report;

export namespace protolens::analysis::message::relation
{
/// Labels and selector spans in the same order as their training rows.
struct LabeledRows
{
    std::span<const MessageRecord> rows;     ///< Borrowed rows.
    std::vector<std::uint32_t> labels;       ///< Zero for unknown.
    std::vector<type::Selection> selectors;  ///< Occupied bytes.
    std::vector<std::size_t> segments;       ///< Contiguous run IDs.
    const type::TypeModel* frozen = nullptr; ///< Borrowed lineage.
    std::size_t trial = 0;                   ///< Zero for untyped.
    std::uint64_t mask = 0;                  ///< Compatible rules.

    /**
     * @brief Classify one contiguous block for frozen tests.
     * @param messages Same scope and data split.
     * @param model Null tests untyped field associations.
     */
    LabeledRows(std::span<const MessageRecord> messages, const type::TypeModel* model);

    /**
     * @brief Check sequence membership before comparing positions.
     * @param i First index in rows.
     * @param j Second index in rows.
     * @return True within one uninterrupted session and parent.
     */
    [[nodiscard]] bool Together(std::size_t i, std::size_t j) const noexcept;

    /**
     * @brief Exclude the current selector from a proposed key.
     * @param index Row being read.
     * @param field Frozen scalar expression.
     * @return Usable observation, or a failed reading.
     */
    [[nodiscard]] Reading Key(std::size_t index, Field field) const;
};

/// A frozen rule set with scoped counters for streaming verification.
struct Trial
{
    Relationship result;                               ///< Accumulating evidence.
    std::array<std::set<std::uint32_t>, 2> values;     ///< Distinct keys.
    std::array<std::set<std::uint32_t>, 2> uniqueKeys; ///< Paired keys.
    std::array<bool, 2> keysLimited{};                 ///< Paired count capped.
    /// Distance counts for the unique subset only, by data split.
    std::array<std::map<std::uint32_t, std::uint64_t>, 2> uniqueDistances;
    std::vector<std::uint8_t> pairs;             ///< Unique gap per origin.
    std::size_t pairingGroup = 0;                ///< Equal pairs so far.
    std::vector<RelationExample> uniqueExamples; ///< Unambiguous only.
    std::uint64_t validMask = ~0ull;             ///< Layout intersection.
};

/// One core with context at both ends. Only core origins contribute.
struct RelationBlock
{
    const LabeledRows& data; ///< Contains both halos.
    std::size_t begin;       ///< First owned index.
    std::size_t end;         ///< Exclusive core limit.
    bool validation;         ///< Single split.
};

/**
 * @brief Propose bounded scalar matches on discovery data.
 * @param data Only training rows.
 * @param limit Number of keys permitted for this partition.
 * @param[in,out] search Discovery statistics.
 * @param stop Cancellation between field pairs.
 * @return Candidate matches in deterministic order.
 */
[[nodiscard]] std::vector<RelationRule> DiscoverKeys(const LabeledRows& data, std::size_t limit,
                                                     boundary::SearchSummary& search, std::stop_token stop);

/**
 * @brief Compare keys, all rival instances and displaced target keys.
 * @param block Ordered rows from a single parent.
 * @param[in,out] trial Retains counts and bounded example ranges.
 */
void MatchKeys(const RelationBlock& block, Trial& trial);

/**
 * @brief Select windows and sequences on the discovery prefix.
 * @param data Frozen partition or untyped rows.
 * @param[in,out] search Discovery statistics.
 * @return Candidate transitions, repeats and ordered patterns.
 */
[[nodiscard]] std::vector<RelationRule> DiscoverOrder(const LabeledRows& data, boundary::SearchSummary& search);

/**
 * @brief Score predictions using only positions in this sequence.
 * @param block A contiguous window of classified records.
 * @param[in,out] trial Receives observations for its rule.
 */
void ObserveOrder(const RelationBlock& block, Trial& trial);

/// One discovery and verification session per logical scope.
class RelationDetector final
{
public:
    /**
     * @brief Freeze hypotheses before consuming any held-out record.
     * @param info Current scope and split.
     * @param models Type models retained until Finish.
     * @param parent Optional frozen model for the enclosing scope.
     * @param discovery Discovery rows only, borrowed during construction.
     * @param[in,out] search Per-scope search accounting.
     * @param stop Cooperative cancellation for all methods.
     */
    RelationDetector(const ScopeInfo& info, std::span<const type::TypeModel> models, const type::TypeModel* parent,
                     std::span<const MessageRecord> discovery, boundary::SearchSummary& search, std::stop_token stop);
    /// Release all window data when the session ends.
    ~RelationDetector();

    /**
     * @brief Append a complete record in file order.
     * @param row Projected features copied into a bounded block.
     * @param parent Immediate parent row, or null at root.
     */
    void Observe(const MessageRecord& row, const MessageRecord* parent);

    /**
     * @brief Close the final sequence and derive unique pair reports.
     * @param[in,out] search Complete verification counters.
     * @return Scoped relations before global ID assignment.
     */
    [[nodiscard]] std::vector<Relationship> Finish(boundary::SearchSummary& search) &&;

private:
    /// Ownership of sliding windows and comparison state.
    struct State;
    std::unique_ptr<State> state_; ///< Exclusive session.
};
} // namespace protolens::analysis::message::relation
