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
import protolens.analysis.message.periodic.report;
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

/// Projection kept only for deterministic null simulations.
struct TestRow
{
    std::uint64_t sourceMask = 0; ///< Valid origin cuts.
    std::uint64_t targetMask = 0; ///< Valid target cuts.
    /// Expected comparison word.
    std::uint64_t value = 0;
    /// Observed comparison word.
    std::uint64_t target = 0;
    /// Frozen message category.
    std::uint32_t label = 0;
    /// Sender stratum.
    std::uint32_t direction = 0;
    /// Device stratum.
    std::uint32_t sender = 0;
    /// Conditional ordinal.
    std::uint64_t phase = 0;
    /// Usable source field.
    bool sourceKnown = false;
    /// Usable target field.
    bool targetKnown = false;
    /// Unresolved competitor.
    bool unknownSource = false;
    /// Unresolved competitor.
    bool unknownTarget = false;
    /// Owned origin.
    bool owned = false;
    /// Originally comparable.
    bool eligible = false;
};
/// Do not splice sequences in the sampled permutation test.
struct TestBlock
{
    /// Full contiguous context.
    std::vector<TestRow> rows;
    /// First row ordinal.
    std::uint64_t origin = 0;
};

/// A frozen rule set with scoped counters for streaming verification.
struct Trial
{
    Relationship result;                               ///< Accumulating evidence.
    std::array<std::set<std::uint64_t>, 2> values;     ///< Distinct keys.
    std::array<std::set<std::uint64_t>, 2> uniqueKeys; ///< Paired keys.
    std::array<bool, 2> keysLimited{};                 ///< Paired count capped.
    /// Distance counts for the unique subset only, by data split.
    std::array<std::map<std::uint32_t, std::uint64_t>, 2> uniqueDistances;
    std::array<std::uint64_t, 2> scheduledPairs{}; ///< Phase-only pairs.
    std::vector<std::uint8_t> pairs;               ///< Unique gap per origin.
    std::size_t pairingGroup = 0;                  ///< Equal pairs so far.
    std::vector<RelationExample> uniqueExamples;   ///< Unambiguous only.
    std::vector<External> pairFiles;               ///< Per-file uniqueness.
    std::size_t validationBit = 0;                 ///< Selected framing rule.
    std::array<std::uint64_t, 2> counterPairs{};   ///< Clock-only pairs.
    std::array<std::uint64_t, 2> pairBackground{}; ///< Unique null.
    std::array<std::uint64_t, 2> pairHits{};       ///< Comparable pairs.
    Significance pairSignificance;                 ///< Unique-pair calibration.
    std::vector<TestBlock> sample;                 ///< Contiguous simulations.
    std::size_t sampled = 0;                       ///< Positions retained.
    TraceRequest trace;                            ///< Optional trace view.
    std::span<const std::string> labels;           ///< Capture dictionary.
    bool specified = false;                        ///< Keep failed hypotheses.
    bool requirePair = false;                      ///< Requested pairing.
    std::uint64_t validMask = ~0ull;               ///< Layout intersection.
};

/// One bit per possible distance, including rivals outside a block core.
struct Neighbours
{
    std::uint32_t outgoing = 0; ///< Matching later records.
    std::uint32_t incoming = 0; ///< Matching prior records.
    bool opaqueTarget = false;  ///< Potential later rival.
    bool opaqueSource = false;  ///< Potential prior rival.
    bool roleConflict = false;  ///< Incompatible dual use.
    bool unique = false;        ///< Bidirectional match.
};

/**
 * @brief Rebuild the whole bounded graph after each displacement.
 * @param rows One continuous sequence, including its context.
 * @param window Horizon from one to thirty-two.
 * @param sameRole Both endpoints use the same type.
 * @param[out] edges One entry per position, reused across simulations.
 */
void BuildGrid(std::span<const TestRow> rows, std::uint32_t window, bool sameRole, std::vector<Neighbours>& edges);

/// One core with context at both ends. Only core origins contribute.
struct RelationBlock
{
    const LabeledRows& data;  ///< Contains both halos.
    std::size_t begin;        ///< First owned index.
    std::size_t end;          ///< Exclusive core limit.
    bool validation;          ///< Single split.
    std::uint64_t origin = 1; ///< First sequence ordinal.
};

/**
 * @brief Propose bounded scalar matches on discovery data.
 * @param data Only training rows.
 * @param limit Number of keys permitted for this partition.
 * @param[in,out] search Discovery statistics.
 * @param stop Cancellation between field pairs.
 * @param[out] diagnostics Optional scope counts before shortlisting.
 * @return Candidate matches in deterministic order.
 */
[[nodiscard]] std::vector<RelationRule> DiscoverKeys(const LabeledRows& data, std::size_t limit,
                                                     boundary::SearchSummary& search, std::stop_token stop,
                                                     std::map<std::string, std::uint64_t>* diagnostics = nullptr);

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
 * @brief Freeze competing phase and time models on the original prefix.
 * @param[in,out] rules Order predictions for one type vocabulary.
 * @param data All discovery rows and the selected type model.
 * @param schedules Confirmed time and individual occurrence candidates.
 */
void ControlOrder(std::span<RelationRule> rules, const LabeledRows& data,
                  std::span<const periodic::PeriodicHypothesis> schedules);

/**
 * @brief Score predictions using only positions in this sequence.
 * @param block A contiguous window of classified records.
 * @param[in,out] trial Receives observations for its rule.
 */
void ObserveOrder(const RelationBlock& block, Trial& trial);

/**
 * @brief Capture an original coordinate, including its parent and metadata.
 * @param row Source record.
 * @param label Frozen assignment.
 * @return Endpoint independent of the borrowed input.
 */
[[nodiscard]] Endpoint Locate(const MessageRecord& row, std::uint32_t label);

/**
 * @brief Add one classified observation with its complete-sample counters.
 * @param[in,out] trial Collects bounded decisions.
 * @param row Original origin.
 * @param decision Outcome in the current split.
 * @param example Retainable explanation.
 */
void RecordDecision(Trial& trial, const MessageRecord& row, Decision decision, const RelationExample& example);

/**
 * @brief Store one representative failure or matching trace.
 * @param[in,out] trial Receives the sample if selected.
 * @param sample Classified event with endpoint coordinates.
 */
void RecordTrace(Trial& trial, const RelationExample& sample);

/**
 * @brief Calibrate each retained rule against its original family.
 * @param trials All frozen trials for a scope.
 * @param[in,out] search Tracks sampling limits.
 * @param stop Cancellation at simulation boundaries.
 */
void Calibrate(std::span<Trial*> trials, boundary::SearchSummary& search, std::stop_token stop);

/**
 * @brief Compare decisions on their common eligible origins.
 * @param left Reference rule.
 * @param right Competing rule.
 * @param validationOnly Compare primary holdout opportunities only.
 * @return Paired measurements and bounded distinguishing records.
 */
[[nodiscard]] Contrast Compare(const Relationship& left, const Relationship& right, bool validationOnly = false);

/**
 * @brief Evaluate one bounded guard.
 * @param condition Frozen categorical, scalar and metadata constraints.
 * @param row Current message.
 * @param label Frozen category.
 * @param origin First ordinal of its sequence.
 * @param labels Interned capture labels.
 * @return Absent when the guard is unreadable.
 */
[[nodiscard]] std::optional<bool> Applies(const EndpointGuard& condition, const MessageRecord& row, std::uint32_t label,
                                          std::uint64_t origin, std::span<const std::string> labels);

/// Descriptive transition topology for one frozen class.
struct FlowNode
{
    /// One-based class.
    std::uint32_t category = 0;
    /// Smallest mutually reachable class.
    std::uint32_t component = 0;
    /// First after a sequence break.
    std::uint64_t starts = 0;
    /// Last before a break.
    std::uint64_t ends = 0;
    /// Distinct predecessors.
    std::size_t incoming = 0;
    /// Distinct successors.
    std::size_t outgoing = 0;
    /// A return path exists.
    bool cyclic = false;
};

/**
 * @brief Summarize observed transitions without inferring hidden states.
 * @param partition One class vocabulary with segmented transitions.
 * @return Node degrees, segment boundaries and mutual reachability.
 */
[[nodiscard]] std::vector<FlowNode> DescribeFlow(const type::TypeHypothesis& partition);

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
     * @param schedules Pre-validation event and timing predictions.
     * @param request Optional explicit rule or bound replay.
     * @param labels Interned capture metadata shared by all files.
     */
    RelationDetector(const ScopeInfo& info, std::span<const type::TypeModel> models, const type::TypeModel* parent,
                     std::span<const MessageRecord> discovery, boundary::SearchSummary& search, std::stop_token stop,
                     std::span<const periodic::PeriodicHypothesis> schedules = {}, const Request* request = nullptr,
                     std::span<const std::string> labels = {});
    /**
     * @brief Identify all cuts needed by the selected association rules.
     * @return Zero-based framing bits.
     */
    [[nodiscard]] std::set<std::size_t> RequiredBits() const;

    /**
     * @brief Start an isolated external sequence with frozen rules only.
     * @param bit One compatible cut of each applicable rule.
     * @return True if this cut has any relationships to check.
     */
    [[nodiscard]] bool BeginFile(std::size_t bit);

    /**
     * @brief Publish external results only once the entire file is checked.
     * @param file One-based original file number.
     * @param status Empty on complete replay, otherwise failure reason.
     */
    void EndFile(std::size_t file, std::string_view status);

    /**
     * @brief Read the counts of failed or skipped proposals.
     * @return Scope-local aggregate before presentation truncation.
     */
    [[nodiscard]] const std::map<std::string, std::uint64_t>& Rejections() const;

    /// Release all window data when the session ends.
    ~RelationDetector();

    /**
     * @brief Append a complete record in file order.
     * @param row Projected features copied into a bounded block.
     * @param parent Immediate parent row, or null at root.
     */
    void Observe(const MessageRecord& row, const MessageRecord* parent);

    /**
     * @brief Account for parent records which yielded no child rows.
     * @param parent Original parent with mapped capture and validation split.
     * @param reason A known empty payload, an unavailable layout or failed cut.
     */
    void ObserveParent(const MessageRecord& parent, std::string_view reason);

    /**
     * @brief Close the final sequence and derive unique pair reports.
     * @param[in,out] search Complete verification counters.
     * @return Scoped relations before global ID assignment.
     */
    [[nodiscard]] std::vector<Relationship> Finish(boundary::SearchSummary& search) &&;

private:
    /// Ownership of sliding windows and comparison state.
    struct State;
    std::unique_ptr<State> external_; ///< Isolated replay.
    std::unique_ptr<State> state_;    ///< Exclusive session.
};
} // namespace protolens::analysis::message::relation
