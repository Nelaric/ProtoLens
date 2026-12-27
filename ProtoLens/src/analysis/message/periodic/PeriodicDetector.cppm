// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover long ordinal cycles and independent physical schedules.
 */
export module protolens.analysis.message.periodic;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.replay;
import protolens.analysis.message.capture;
import protolens.analysis.message.type.fields;
export import protolens.analysis.message.periodic.evidence;
export import protolens.analysis.message.periodic.report;

export namespace protolens::analysis::message::periodic
{
/**
 * @brief Generate field, lane and individual event models on fit rows.
 * @param plan Compatible framing alternatives.
 * @param fit Complete ordered discovery prefix.
 * @param fields Non-type roles and directed dependencies.
 * @param[in,out] scope Work accounting and rejection reasons.
 * @param stop Cooperative cancellation.
 * @return Bounded, deterministic schedule candidates.
 */
[[nodiscard]] std::vector<PeriodicHypothesis> Nominate(const ReplayPlan& plan, std::span<const MessageRecord> fit,
                                                       const type::FieldAnalysis& fields, SignalScope& scope,
                                                       std::stop_token stop);

/**
 * @brief Look for repeatable raw markers even without usable framing.
 * @param input Snapshot used for framing.
 * @param report Byte-period observations and search limit.
 * @param capture Optional independent validation inputs.
 * @param[in,out] scope Raw scope diagnostics.
 * @param stop Cooperative cancellation between chunks.
 * @return Byte-domain hypotheses or a positioned read failure.
 */
[[nodiscard]] Result<std::vector<PeriodicHypothesis>> RawMarkers(const boundary::InputFile& input,
                                                                 const boundary::BoundaryReport& report,
                                                                 const CaptureContext* capture, SignalScope& scope,
                                                                 std::stop_token stop = {});

/// Own per-sequence state independently of any type partition.
class PeriodicDetector final
{
public:
    /**
     * @brief Freeze selectors, phase modes and clocks before validation.
     * @param plan Scope borrowed through Finish.
     * @param rows All sampled discovery rows in order.
     * @param fields Alternative roles, borrowed during construction.
     * @param[in,out] scope Diagnostics for the complete operation.
     * @param stop Cooperative cancellation.
     */
    PeriodicDetector(const ReplayPlan& plan, std::span<const MessageRecord> rows, const type::FieldAnalysis& fields,
                     SignalScope& scope, std::stop_token stop = {});
    /**
     * @brief Reuse fitted schedules for a matching primary and any new external
     * checks.
     * @param plan Original scope bound to a fresh input.
     * @param saved Verified primary schedules with frozen phase tables.
     * @param[in,out] scope Previously recorded search and coverage.
     * @param stop Cancellation during external validation.
     */
    PeriodicDetector(const ReplayPlan& plan, const std::vector<PeriodicHypothesis>& saved, SignalScope& scope,
                     std::stop_token stop);

    /// Release per-rule phase and occurrence state.
    ~PeriodicDetector();

    /**
     * @brief Query predictions for discovery-time annotations.
     * @return Borrowed trials in deterministic order.
     */
    [[nodiscard]] std::span<const PeriodicHypothesis> Frozen() const noexcept;

    /**
     * @brief Advance in original order, preserving unscored positions.
     * @param row Row from full primary replay, including the fit prefix.
     */
    void Observe(const MessageRecord& row);

    /**
     * @brief Test one independently framed capture with fresh cursors.
     * @param file Basename of the independent input.
     * @param rows Complete validation records in order.
     * @param status Framing outcome when the sample is empty.
     * @param bit Original rule index being tested.
     */
    void Validate(std::string_view file, std::span<const MessageRecord> rows, std::string_view status, std::size_t bit);

    /**
     * @brief Close all sequences and calibrate simultaneous predictions.
     * @return Ordered results for this scope.
     */
    [[nodiscard]] std::vector<PeriodicHypothesis> Finish() &&;

private:
    struct State;
    std::unique_ptr<State> state_; ///< Exclusive mutable state.
};
} // namespace protolens::analysis::message::periodic
