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
export import protolens.analysis.message.type.prediction;

export namespace protolens::analysis::message::type
{
/// Discovery-only mapping shared with relationship analysis.
struct TypeModel
{
    RuleEvidence evidence;                             ///< Frozen expression.
    std::map<std::uint64_t, std::uint32_t> vocabulary; ///< Value to class.
    std::vector<Predictor> targets;                    ///< Disjoint features.
    std::vector<ValidationCheck> checks;               ///< Discovery splits.
    std::shared_ptr<const FieldAnalysis> fields;       ///< Shared lineage.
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
     * @brief Select one framing common to the code and every target.
     * @return Zero-based index in the enclosing scope's rule list.
     * @pre The model has already been frozen with a nonempty intersection.
     */
    [[nodiscard]] std::size_t ValidationRule() const noexcept;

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
 * @param[in,out] diagnostics Optional scope ledger and dependency list.
 * @return Deterministically ordered models, empty on cancellation.
 */
[[nodiscard]] std::vector<TypeModel> Discover(const ReplayPlan& plan, std::span<const MessageRecord> rows,
                                              boundary::SearchSummary& summary, std::stop_token stop,
                                              Diagnostics* diagnostics = nullptr);

/// Incremental trial state with fixed memory per model and class.
class TypeVerifier final
{
public:
    /**
     * @brief Bind frozen models to their physical scope.
     * @param plan Borrowed replay plan.
     * @param models Immutable vocabulary, alive through Finish.
     * @param[in,out] diagnostics Optional discovery ledger owned by scope.
     * @param stop Cancellation during randomized checks.
     */
    TypeVerifier(const ReplayPlan& plan, std::span<const TypeModel> models, Diagnostics* diagnostics = nullptr,
                 std::stop_token stop = {});
    /// Release internal histograms and comparison state.
    ~TypeVerifier();

    /**
     * @brief Check every decision and accumulate held-out predictions.
     * @param row Complete message in ordinal order.
     */
    void Observe(const MessageRecord& row);

    /**
     * @brief Test an independent file using only the primary models.
     * @param file Basename of the validation input.
     * @param rows Frozen-rule replay, empty on a framing mismatch.
     * @param status Framing outcome before classification.
     * @param ruleBit Specific frozen framing alternative under test.
     */
    void Validate(std::string_view file, std::span<const MessageRecord> rows, std::string_view status,
                  std::size_t ruleBit = 0);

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
/**
 * @brief Calibrate one partition before merging equivalent selectors.
 * @param[in,out] hypothesis Completed class profiles and predictions.
 * @param plan Upstream framing and sequence constraints.
 * @param rules Common framing bits of all independent targets.
 */
void Assess(TypeHypothesis& hypothesis, const ReplayPlan& plan, std::uint64_t rules);

/**
 * @brief Report ambiguities and any conditional hierarchy after merging.
 * @param[in,out] hypothesis Grouped assignments with all alternatives.
 * @param plan Originating scope.
 */
void Explain(TypeHypothesis& hypothesis, const ReplayPlan& plan);

/**
 * @brief Derive a conclusion without masking scope or search limitations.
 * @param hypotheses Ranked models for one scope.
 * @param info Verified scope counts.
 * @return Evidence state independent of search completeness.
 */
[[nodiscard]] Conclusion Conclude(std::span<const TypeHypothesis> hypotheses, const ScopeInfo& info);
} // namespace protolens::analysis::message::type
