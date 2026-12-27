// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Share split accounting and randomization across message signals.
 */
export module protolens.analysis.message.validation;

import std;
export import protolens.analysis.message.record;
export import protolens.analysis.message.type.evidence;
export import protolens.analysis.message.boundary.report;

export namespace protolens::analysis::message
{
/// Discovery, confirmation and validation are disjoint ordered samples.
struct DiscoverySplit
{
    std::span<const MessageRecord> fit;     ///< Proposal prefix.
    std::span<const MessageRecord> confirm; ///< Untuned suffix.

    /**
     * @brief Reserve the last quarter of discovery for confirmation.
     * @param rows Ordered primary rows preceding the framing hold-out.
     */
    explicit DiscoverySplit(std::span<const MessageRecord> rows);
};

/// One control observation, with no imputed missing values.
struct ControlPair
{
    std::uint64_t expected; ///< Fixed prediction.
    std::uint64_t observed; ///< Actual held-out value.
    std::uint64_t segment;  ///< Contiguous population.
};

/// A bounded set of comparable, frozen predictions.
struct ControlSample
{
    std::vector<ControlPair> pairs; ///< Original order.
    bool blocked = false;           ///< Preserve short runs.

    /**
     * @brief Retain up to the common validation sample limit.
     * @param pair One eligible comparison.
     */
    void Add(ControlPair pair);

    /**
     * @brief Compute agreement of independent draws in each stratum.
     * @return Weighted marginal coincidence or no usable contrasts.
     */
    [[nodiscard]] std::optional<double> Background() const;
};

/**
 * @brief Calibrate all frozen rules with synchronized maximum statistics.
 * @param family Disjoint strata within each candidate's validation rows.
 * @param stop Cooperative cancellation during randomization.
 * @return One result per candidate, with undefined tests left unset.
 */
[[nodiscard]] std::vector<type::PermutationTest> Calibrate(std::span<const ControlSample> family, std::stop_token stop);

/// A result for one independent capture under a frozen framing.
struct CaptureCheck
{
    std::string file;                ///< External basename.
    std::size_t ruleId = 0;          ///< Framing rule.
    std::string status;              ///< Applicability or fit.
    std::uint64_t records = 0;       ///< Complete rows.
    std::uint64_t comparable = 0;    ///< Eligible tests.
    std::uint64_t matched = 0;       ///< Successful predictions.
    std::uint64_t novel = 0;         ///< New inputs or cycles.
    std::uint64_t missing = 0;       ///< Missing observations.
    std::uint64_t notApplicable = 0; ///< Inactive conditions.
};

/// Budgets and outcome for a single logical interpretation.
struct SignalScope
{
    std::size_t scopeId = 0;                       ///< Zero for raw bytes.
    std::string conclusion;                        ///< Independent of budgets.
    boundary::SearchSummary search;                ///< Work and limits.
    std::uint64_t fit = 0;                         ///< Discovery rows.
    std::uint64_t confirmation = 0;                ///< Frozen discovery checks.
    std::uint64_t validation = 0;                  ///< Primary hold-out.
    std::uint64_t timed = 0;                       ///< Timestamped rows.
    std::map<std::string, std::uint64_t> rejected; ///< Diagnostic counts.
};

/**
 * @brief Own scoped signal evidence and its original framing context.
 * @tparam TFinding One calibrated periodic or checksum hypothesis.
 */
template <class TFinding> struct SignalReport
{
    boundary::BoundaryReport boundary;                      ///< Upstream evidence.
    MessageStatus status = MessageStatus::InsufficientData; ///< Scope outcome.
    std::string conclusion;                                 ///< Global finding.
    boundary::SearchSummary search;                         ///< Enumeration budgets.
    std::vector<std::string> files;                         ///< Primary first.
    std::vector<std::uint64_t> contextRanges;               ///< Labels per file.
    std::vector<ScopeInfo> scopes;                          ///< Ordered views.
    std::vector<SignalScope> diagnostics;                   ///< Scope findings.
    std::vector<TFinding> hypotheses;                       ///< Stable scoped IDs.
};
} // namespace protolens::analysis::message
