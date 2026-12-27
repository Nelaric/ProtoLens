// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Freeze a vocabulary on training rows and replay all decisions.
 */
export module protolens.analysis.message.type;

import std;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.record;
export import protolens.analysis.message.type.report;

export namespace protolens::analysis::message::type
{
/// A modal prediction at one independent column.
struct Predictor
{
    Field field;                                    ///< Held-out target.
    bool presence = false;                          ///< Predict presence only.
    std::uint32_t background = 0;                   ///< Pooled mode.
    std::map<std::uint64_t, std::uint32_t> lengths; ///< Length controls.
    std::vector<std::uint32_t> modes;               ///< Per-class modes.
    std::uint64_t rules = ~0ull;                    ///< Independent layouts.
    double gain = 0;                                ///< Training gain.
};

/// Discovery-only mapping shared with relationship analysis.
struct TypeModel
{
    RuleEvidence evidence;                             ///< Frozen expression.
    std::map<std::uint64_t, std::uint32_t> vocabulary; ///< Value to class.
    std::optional<Predictor> predictor;                ///< Independent target.
    std::uint64_t mask = 0;                            ///< Valid framing rules.
    std::size_t family = 0;                            ///< Training partition.
    double merit = 0;                                  ///< Training rank.

    /**
     * @brief Look up a frozen code without extending the vocabulary.
     * @param selection Expression evaluated against a single record.
     * @return One-based label or zero for an unassigned record.
     */
    [[nodiscard]] std::uint32_t Label(const Selection& selection) const;

    /**
     * @brief Classify one message without consulting its neighbors.
     * @param row Projected message from this model's scope.
     * @return One-based class or zero.
     */
    [[nodiscard]] std::uint32_t Classify(const MessageRecord& row) const;
};

/**
 * @brief Propose selectors and witnesses using only discovery rows.
 * @param plan Scope and applicable framing rules.
 * @param rows Borrowed training features.
 * @param[in,out] summary Search counts and budget names.
 * @param stop Cooperative cancellation between candidate batches.
 * @return Deterministically ordered models, empty on cancellation.
 */
[[nodiscard]] std::vector<TypeModel> Discover(const ReplayPlan& plan, std::span<const MessageRecord> rows,
                                              boundary::SearchSummary& summary, std::stop_token stop);

/// Incremental trial state with fixed memory per model and class.
class TypeVerifier final
{
public:
    /**
     * @brief Bind frozen models to their physical scope.
     * @param plan Borrowed replay plan.
     * @param models Immutable vocabulary, alive through Finish.
     */
    TypeVerifier(const ReplayPlan& plan, std::span<const TypeModel> models);
    /// Release internal histograms and comparison state.
    ~TypeVerifier();

    /**
     * @brief Check every decision and accumulate held-out predictions.
     * @param row Complete message in ordinal order.
     */
    void Observe(const MessageRecord& row);

    /**
     * @brief Group equal assignments, rank and publish evidence once.
     * @param[in,out] search Receives trial and rejection counts.
     * @return Owned hypotheses without report IDs.
     */
    [[nodiscard]] std::vector<TypeHypothesis> Finish(boundary::SearchSummary& search) &&;

private:
    /// Per-pass observations. No mutable state escapes a verification.
    struct State;
    std::unique_ptr<State> state_; ///< Exclusive ownership.
};
} // namespace protolens::analysis::message::type
