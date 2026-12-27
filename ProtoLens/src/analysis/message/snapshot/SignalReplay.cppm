// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Replay a single checksum coverage or periodic schedule on held-out
 * records.
 */
export module protolens.analysis.message.run.signal;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.run;

/// Exact, read-only signal verification for a registered action.
export namespace protolens::analysis::message
{
/// Borrow one parent's immutable signal and record actual holdout failures.
class SignalReplay final
{
public:
    /**
     * @brief Bind an existing signal to the same primary scope.
     * @param request Resolved action and parent reference.
     * @param cache Signal observations indexed in the parent run.
     * @param plan Matching live framing view.
     * @param input Primary file for checks spanning large records.
     * @param stop Cancellation during coverage reads.
     * @pre Borrowed objects remain valid through Finish.
     */
    SignalReplay(const RunRequest& request, const ScopeCache& cache, const ReplayPlan& plan,
                 const boundary::InputFile& input, std::stop_token stop);

    /**
     * @brief Advance the original sequence and score held-out records.
     * @param row Full message before user region restrictions.
     * @return Success, unresolved action or an originating read error.
     */
    [[nodiscard]] Result<void> Observe(const MessageRecord& row);

    /**
     * @brief Finalize holdout measurements without altering protections.
     * @return Owned measurements with a reference to the tested rule.
     */
    [[nodiscard]] SignalReview Finish() &&;

private:
    SignalReview result_;                           ///< Accumulated evidence.
    const ReplayPlan& plan_;                        ///< Matching scope.
    const boundary::InputFile& input_;              ///< Live primary.
    std::stop_token stop_;                          ///< Task cancellation.
    const checksum::ChecksumRule* check_ = nullptr; ///< Exact coverage.
    const periodic::PeriodicRule* cycle_ = nullptr; ///< Frozen schedule.
    periodic::Cursor cursor_;                       ///< Original sequence.
    std::optional<periodic::Meter> training_;       ///< Discovery epoch.
    std::optional<periodic::Meter> holdout_;        ///< Validation phase.
    periodic::PeriodicHypothesis witnesses_;        ///< Periodic counterexamples.
};
} // namespace protolens::analysis::message
