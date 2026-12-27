// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Revisit verified messages independently of report previews.
 */
export module protolens.analysis.message.replay;

import std;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.capture;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
export import protolens.analysis.message.boundary.report;
export import protolens.analysis.message.record;

export namespace protolens::analysis::message
{
/// Borrowed path through immutable framing hypotheses.
struct ReplayPlan
{
    ScopeInfo info;                                     ///< Owned identity.
    const boundary::FramingHypothesis* group;           ///< Root, never null.
    std::vector<const boundary::NestedStructure*> path; ///< Parent to child.
    std::vector<boundary::FramingRule> rules;           ///< Compatible symbols.
    std::vector<Support> strengths;                     ///< Per rule.
    std::vector<ByteRange> parents;                     ///< Selected root samples.
    const CaptureContext* capture = nullptr;            ///< Borrowed metadata.
    std::uint32_t file = 0;                             ///< Independent file ID.
    /// Previously checked external inputs kept in the report.
    std::uint32_t priorFiles = 0;
    /// Explicit period in records. Zero disables phase analysis.
    std::uint32_t phaseControl = 0;
    /// User-selected logical coordinates.
    std::shared_ptr<const FieldWindow> window;
    std::size_t ruleBit = 0; ///< External rule index.
    /**
     * @brief Complete parent with a known empty payload, invalid inner layout or
     * an unobserved sample.
     */
    std::function<void(const MessageRecord&, std::string_view)> parentGap;

    /**
     * @brief Enumerate logical views without multiplying equal raw cuts.
     * @param report Owner of all referenced groups.
     * @param[in,out] summary Receives the names of exhausted budgets.
     * @return Preorder traversal valid while report stays unchanged.
     */
    [[nodiscard]] static std::vector<ReplayPlan> Select(const boundary::BoundaryReport& report,
                                                        boundary::SearchSummary& summary);

    /**
     * @brief Add local framing for explicit regions and metadata subsets.
     * @param[in,out] report Owner of all groups, including local ones.
     * @param[in,out] summary Work limits and skipped alternatives.
     * @param capture Immutable file and context index.
     * @param detector Reuses the caller's analysis engine.
     * @param input Original full input snapshot.
     * @pre Invoke before submitting scope tasks to the executor.
     * @return Frozen scopes or a region analysis error.
     * @invalidates Invalidates prior pointers into the report's groups.
     */
    [[nodiscard]] static Result<std::vector<ReplayPlan>>
    WithContext(boundary::BoundaryReport& report, boundary::SearchSummary& summary, const CaptureContext& capture,
                const boundary::BoundaryDetector& detector, const boundary::InputFile& input);

    /**
     * @brief Find the strongest applicable upstream explanation.
     * @param mask Bit set for each applicable rule.
     * @return Strength capped by all ancestor decisions.
     */
    [[nodiscard]] Support Strength(std::uint64_t mask) const noexcept;
};

/// Read-only visitor. False stops a discovery pass before verification.
using RecordVisitor = std::function<bool(const MessageRecord&, const MessageRecord*)>;

/// Stream complete records and short-lived parent features, in order.
class RecordReplay final
{
public:
    /**
     * @brief Borrow the original input and one frozen interpretation.
     * @param input Metadata captured before boundary discovery.
     * @param plan Owned by the caller until replay completes.
     */
    RecordReplay(const boundary::InputFile& input, const ReplayPlan& plan) : input_(input), plan_(plan)
    {
    }

    /**
     * @brief Rebuild verified cuts and compare totals on full passes.
     * @param visitor Processes one row and its optional immediate parent.
     * @param stop Cancellation checked at reads and between short batches.
     * @param blockSize Positive core width for streaming top-level input.
     * @validation Check all cut ends and delegate file reads to InputFile.
     * @return Completed count or input, replay or cancellation error.
     * @invalidates Each borrowed row expires when the visitor returns.
     */
    [[nodiscard]] Result<std::uint64_t> Visit(const RecordVisitor& visitor, std::stop_token stop,
                                              std::uint32_t blockSize = 1024 * 1024) const;

private:
    const boundary::InputFile& input_; ///< Borrowed through visit.
    const ReplayPlan& plan_;           ///< One logical view.
};
} // namespace protolens::analysis::message
