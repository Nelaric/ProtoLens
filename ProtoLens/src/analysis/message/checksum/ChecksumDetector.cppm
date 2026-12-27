// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover guarded check fields and verify frozen predictions.
 */
export module protolens.analysis.message.checksum;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
export import protolens.analysis.message.checksum.report;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.input;
export import protolens.analysis.message.checksum.coverage;

export namespace protolens::analysis::message::checksum
{
/**
 * @brief Screen storage, algorithm and coverage combinations on fit rows.
 * @param plan Applicable framing alternatives.
 * @param fit Primary discovery prefix only.
 * @param input Optional snapshot for large rows.
 * @param[in,out] scope Search accounting and rejection reasons.
 * @param stop Cooperative cancellation.
 * @return Finite list of rules frozen before confirmation.
 */
[[nodiscard]] Result<std::vector<ChecksumRule>> Nominate(const ReplayPlan& plan, std::span<const MessageRecord> fit,
                                                         const boundary::InputFile* input, SignalScope& scope,
                                                         std::stop_token stop);

/// One independent scope with discovery-only decisions for consumers.
class ChecksumDetector final
{
public:
    /**
     * @brief Use the existing framing and its ordered primary sample.
     * @param plan Borrowed interpretation, alive until Finish.
     * @param input Optional positioned reader for long rows.
     * @param[in,out] scope Shared diagnostics for this detector.
     * @param stop Cancellation during reads and trials.
     */
    ChecksumDetector(const ReplayPlan& plan, const boundary::InputFile* input, SignalScope& scope,
                     std::stop_token stop = {});
    /// Release bounded input dictionaries and comparison state.
    ~ChecksumDetector();

    /**
     * @brief Fit and independently confirm rules before type discovery.
     * @param rows Ordered discovery sample only.
     * @param nominees Optional original comparison family for external replay.
     * @return Success or read or cancellation error.
     */
    [[nodiscard]] Result<void> Discover(std::span<const MessageRecord> rows,
                                        const std::vector<ChecksumRule>* nominees = nullptr);

    /**
     * @brief Restore exact storage protections for a matching primary replay.
     * @param frozen Original discovery constraints before any validation.
     * @pre Use on a fresh detector with the same scope and input.
     */
    void Restore(std::span<const ChecksumHypothesis> frozen);

    /**
     * @brief Bind previously measured constraints for new captures.
     * @param candidates Primary rules with their discovery input sets.
     * @pre Restore was called on the same frozen scope.
     */
    void Extend(std::span<const ChecksumHypothesis> candidates);

    /**
     * @brief Collect the ordered comparison family for future validation.
     * @return Original rules, including alternatives eliminated by confirmation.
     */
    [[nodiscard]] std::vector<ChecksumRule> Nominees() const;

    /**
     * @brief Inspect pre-validation candidates without learning from them.
     * @return Snapshot valid until the next mutating call.
     */
    [[nodiscard]] std::span<const ChecksumHypothesis> Frozen() const noexcept;

    /**
     * @brief Mark only unambiguously located, independently checked spans.
     * @param[in,out] row Copy for downstream selectors and keys.
     * @param input Optional independent validation file.
     * @return Success or an originating input error.
     */
    [[nodiscard]] Result<void> Protect(MessageRecord& row, const boundary::InputFile* input = nullptr) const;

    /**
     * @brief Accumulate one primary hold-out observation.
     * @param row Immutable primary row in wire order.
     * @return Success or originating read or cancellation failure.
     */
    [[nodiscard]] Result<void> Observe(const MessageRecord& row);

    /**
     * @brief Test independent data without modifying the frozen rules.
     * @param file File basename.
     * @param input External snapshot for long rows.
     * @param rows External observations with the original framing bit.
     * @param status Framing outcome if the input has no applicable rows.
     * @param bit Local index of the frozen framing.
     * @return Success or a file or cancellation error.
     */
    [[nodiscard]] Result<void> Validate(std::string_view file, const boundary::InputFile* input,
                                        std::span<const MessageRecord> rows, std::string_view status, std::size_t bit);

    /**
     * @brief Calibrate simultaneous rules and explain identifiability.
     * @return Ranked constraint groups with their alternatives.
     */
    [[nodiscard]] std::vector<ChecksumHypothesis> Finish() &&;

private:
    struct State;
    std::unique_ptr<State> state_; ///< Scoped verifier.
};
} // namespace protolens::analysis::message::checksum
