// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Own the immutable inputs, frozen inference state and provenance of
 * a type run.
 */
export module protolens.analysis.message.run;

import std;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.replay;
import protolens.analysis.message.validation;
import protolens.analysis.message.record;
import protolens.analysis.message.type.fields;
export import protolens.core.result;
export import protolens.analysis.message.capture;
export import protolens.analysis.message.type;
export import protolens.analysis.message.relation.report;
export import protolens.analysis.message.type.selector;
export import protolens.analysis.message.periodic.report;
export import protolens.analysis.message.checksum.report;

/// Stable references, action resolution and reusable run data.
export namespace protolens::analysis::message
{
/// Errors resolved after argument binding, before any report is published.
enum class RunFailure : std::uint32_t
{
    Open,          ///< Cannot open run.
    Corrupt,       ///< Invalid snapshot.
    Version,       ///< Unsupported schema.
    Input,         ///< Primary input changed.
    Context,       ///< Context changed.
    Duplicate,     ///< Repeated input.
    Scope,         ///< Unknown scope.
    Hypothesis,    ///< Unknown hypothesis.
    Rule,          ///< Unknown selector.
    Unfrozen,      ///< No frozen model.
    Object,        ///< Unknown reference.
    Action,        ///< Unavailable action.
    Region,        ///< Outside active region.
    Period,        ///< Framing limit changed.
    Limit,         ///< Snapshot too large.
    Kind,          ///< Unexpected run kind.
    Link,          ///< Unknown relationship.
    Category,      ///< Unknown class.
    Specification, ///< Invalid relation.
    Materialize,   ///< Requires original input.
    File           ///< Missing capture.
};

/// Remeasure one frozen signal and retain actual contradictions.
struct SignalReview
{
    std::string reference;            ///< Parent P or K identifier.
    std::string method;               ///< Measured selector.
    std::string status;               ///< Holdout outcome.
    std::uint64_t period = 0;         ///< Period, if applicable.
    std::uint64_t records = 0;        ///< Held-out records.
    std::uint64_t comparable = 0;     ///< Available comparisons.
    std::uint64_t matched = 0;        ///< Correct predictions.
    std::optional<double> eventScore; ///< Identifier F1.
    ByteRange storage{};              ///< Example storage range.
    std::vector<ByteRange> coverage;  ///< Covered wire spans.
    std::vector<ByteRange> failures;  ///< Mismatched messages.
};

/// Owned per-scope state without borrowed views.
struct ScopeCache
{
    /// Frozen support for each framing bit.
    std::vector<Support> strengths;
    /// Parent spans for nested replay.
    std::vector<ByteRange> parents;
    /// Vocabulary, disjoint targets and controls.
    std::vector<type::TypeModel> models;
    /// Directed origins and measured role masks.
    type::FieldGraph graph;
    /// Checksum limits and coverage.
    SignalScope checksumSearch;
    /// Periodicity limits and coverage.
    SignalScope periodicSearch;
    /// Original checksum comparison family.
    std::vector<checksum::ChecksumRule> nominees;
    /// Discovery-time exclusions.
    std::vector<checksum::ChecksumHypothesis> protection;
    /// Final storage and coverage evidence.
    std::vector<checksum::ChecksumHypothesis> checksums;
    /// Independently measured periodic signals.
    std::vector<periodic::PeriodicHypothesis> periods;
    /// Observed logical search windows.
    std::vector<ByteRange> searched;
    std::optional<SignalReview> review; ///< Explicit signal test.
    std::optional<double> priorGain;    ///< Before phase control.
    /// Framing phase before a conditional analysis.
    std::uint32_t originalPeriod = 0;
    /// Included in this run's analysis.
    bool active = false;
    bool primaryReused = false; ///< Reused primary findings.
    /// Discovery role graph was restored.
    bool graphReused = false;
    /// Signal nomination was skipped.
    bool signalsReused = false;
};

/// One reason with provenance and an optional measured threshold.
struct Fact
{
    /// Global evidence number in this snapshot.
    std::size_t id = 0;
    std::string code; ///< Stable interpretation.
    /// Supporting, contradicting or missing.
    std::string direction;
    /// Owning detector or validation process.
    std::string source;
    /// Scoring or decision impact.
    std::string effect;
    /// Specific signal, dependency or rule.
    std::string reference;
    /// Numeric measurement when available.
    std::optional<double> observed;
    /// Comparison boundary in the same units.
    std::optional<double> threshold;
    std::string field;                    ///< Original logical operand.
    std::string basis;                    ///< Observed mechanism.
    std::optional<std::size_t> component; ///< Zero-based operand.
    std::uint64_t eligible = 0;           ///< Comparable observations.
    std::uint64_t matches = 0;            ///< Observed matches.
};

/// One rule's derived references, reconstructed from frozen observations.
struct Explanation
{
    /// Machine-readable evidence chain.
    std::vector<Fact> facts;
    /// Other compatible explanations.
    std::vector<std::string> alternatives;
    /// Related schedule references.
    std::vector<std::string> periodic;
    /// Related storage constraints.
    std::vector<std::string> checksums;
    /// Direct and transitive equations.
    std::vector<std::string> dependencies;
    /// Canonical frozen selector identity.
    std::string key;
};

/**
 * @brief A proposed bounded operation. Only the registered kind and typed
 * fields can execute.
 */
struct NextAction
{
    std::size_t id = 0; ///< Immutable action number.
    /// Registered operation name.
    std::string kind;
    /// Rule reference, zero for scope-only suggestions.
    std::size_t target = 0;
    std::size_t scope = 0; ///< Source scope.
    /// Triggering fact or unresolved question.
    std::string reason;
    /// Detector, evidence or competing rule.
    std::string reference;
    /// Ready, needs input or advisory.
    std::string state;
    /// Relative value to the caller.
    std::string priority;
    std::string cost; ///< Relative work requested.
    /// Explicit hypothesis to freeze.
    std::optional<type::TypeRule> selector;
    /// Proposed logical subregion.
    std::optional<ByteRange> region;
    /// Ordinal strata, never a byte or timestamp period.
    std::uint32_t period = 0;
};

/// Immutable history for one run. No raw input path is opened from this data.
struct RunState
{
    /// Deterministic run identity.
    std::string id;
    std::string parent;                 ///< Direct parent identity.
    std::string operation = "DISCOVER"; ///< Executed mode.
    /// Parent object identifier or canonical expression.
    std::string source;
    /// Triggering registered action, if any.
    std::string action;
    /// Already attempted operations in the lineage.
    std::vector<std::string> history;
    /// Content identity in file index order.
    std::vector<std::string> fingerprints;
    /// All previously inspected contents, even across changed selectors.
    std::vector<std::string> seenInputs;
    std::vector<std::string> labels; ///< Capture label dictionary.
    /// Primary and external metadata.
    std::vector<std::vector<CaptureInterval>> intervals;
    /// One descriptor per original scope.
    std::vector<ScopeCache> scopes;
    /// Origin-preserving selector and target plan.
    FieldWindow window;
    /// Optional restricted scope, zero for all.
    std::size_t scope = 0;
    /// Original framing period budget.
    std::uint32_t maxPeriod = 4096;
    /// Conditional ordinal period, zero if absent.
    std::uint32_t phase = 0;
    /// Original framing hypotheses restored.
    bool boundaryReused = false;
    /// Selection follows inspection of the same input.
    bool adaptive = false;
    /// Newly supplied external files.
    std::size_t appended = 0;
};

/**
 * @brief Self-contained result plus transient, deterministically
 * reconstructed indexes.
 */
struct AnalysisRun
{
    /// Public measurements and per-rule decisions.
    type::TypeReport report;
    /// Persisted models and provenance.
    RunState state;
    /// Same order as the rule ledger.
    std::vector<Explanation> explanations;
    /// Ranked operations, never executed implicitly.
    std::vector<NextAction> actions;
    /// Present only for a relation snapshot.
    std::optional<relation::Findings> relations;
};

/**
 * @brief A request resolved against an optional borrowed parent before
 * starting any tasks.
 */
struct RunRequest
{
    /// The caller retains this object through analysis.
    const AnalysisRun* parent = nullptr;
    /// Single specified rule with automatic controls.
    std::optional<type::TypeRule> selector;
    /// User-selected original offsets.
    std::vector<ByteRange> regions;
    /// Zero means all applicable scopes.
    std::size_t scope = 0;
    /// A frozen hypothesis or rule reference.
    std::string verify;
    /// Proposed operation to execute.
    std::size_t action = 0;
    /// Explicit conditional phase.
    std::uint32_t phase = 0;
    std::string actionKind; ///< Resolved action name.
    /// Lineage key of the requested action.
    std::string actionKey;
    /// Specific periodic or checksum evidence to recheck.
    std::string reference;
    /// Selected parent rule numbers.
    std::vector<std::size_t> rules;
    /// Caller explicitly supplied a framing parameter.
    bool overridePeriod = false;
    /// Association request, independent of type selection.
    relation::Request links;
};

/**
 * @brief Format a compact, run-local ID.
 * @param kind Object namespace prefix.
 * @param number Positive one-based public number.
 * @return Prefix and zero-padded number.
 */
[[nodiscard]] std::string ObjectId(char kind, std::size_t number);

/**
 * @brief Validate a complete typed identifier.
 * @param text Identifier spelling.
 * @param kinds Allowed prefixes.
 * @return Positive index or zero for a syntax or range error.
 */
[[nodiscard]] std::size_t ObjectNumber(std::string_view text, std::string_view kinds);

/**
 * @brief Resolve saved IDs, actions and selector windows before work starts.
 * @param[in,out] request Bound input plan, discarded on error.
 * @validation Require a parent for all references and reject unsupported
 * combinations.
 * @return Success or an unresolved reference.
 */
[[nodiscard]] Result<void> Resolve(RunRequest& request);

/**
 * @brief Bind relation IDs, explicit hypotheses and registered follow-ups.
 * @param[in,out] request Complete invocation referencing a live parent.
 * @param append Whether external captures are being added.
 * @validation Reject incompatible scopes, classes and replay overrides.
 * @return Success or a binding error.
 */
[[nodiscard]] Result<void> ResolveRelations(RunRequest& request, bool append);

/**
 * @brief Compute an association identity independent of presentation rank.
 * @param run Run containing all referenced rules.
 * @param link One frozen prediction from a validated run.
 * @return Canonical fingerprint for a relationship.
 */
[[nodiscard]] std::string RelationIdentity(const AnalysisRun& run, const relation::Relationship& link);

/**
 * @brief Check content fingerprints and normalize the capture dictionary for
 * replay.
 * @param request Resolved execution plan.
 * @param primary Open primary file.
 * @param contextSupplied Whether the caller supplied a new capture sidecar.
 * @param[in,out] capture Live file handles and current capture labels.
 * @param[in,out] report Receives original or appended file identities.
 * @param[in,out] state Run metadata and projected window.
 * @return Success or incompatible input or scope.
 */
[[nodiscard]] Result<void> PrepareRun(const RunRequest& request, const boundary::InputFile& primary,
                                      bool contextSupplied, CaptureContext& capture, type::TypeReport& report,
                                      RunState& state);

/**
 * @brief Rebind immutable scope descriptors into a live boundary report.
 * @param state Restored plan descriptors.
 * @param report Report with matching hypotheses and original scopes.
 * @param capture Live input metadata.
 * @pre The data passed archive validation and the input identity check.
 * @return Borrowed plans tied to report and capture.
 */
[[nodiscard]] std::vector<ReplayPlan> RestorePlans(const RunState& state, const type::TypeReport& report,
                                                   const CaptureContext& capture);

/**
 * @brief Assign stable references and derive evidence and next actions.
 * @param[in,out] run Completed or decoded measurements in deterministic
 * order.
 * @validation References must already be validated or produced by the
 * analysis.
 */
void IndexRun(AnalysisRun& run);

/**
 * @brief Compute a content fingerprint over all input bytes.
 * @param input Open capture, checked for changes after the read.
 * @return Content identifier or an input error.
 */
[[nodiscard]] Result<std::string> Fingerprint(const boundary::InputFile& input);

/**
 * @brief Serialize an immutable analysis to a new binary output stream.
 * @param out Binary destination provided by the exclusive publisher.
 * @param run Completed measurements and frozen descriptors.
 * @failure Sets stream failure on output errors. No path is opened here.
 */
void WriteRun(std::ostream& out, const AnalysisRun& run);

/**
 * @brief Decode and validate a complete versioned run.
 * @param path Explicitly supplied local file.
 * @validation Check framing, bounds, version, checksum and model
 * relationships before use.
 * @return An indexed analysis or a run-level error.
 */
[[nodiscard]] Result<AnalysisRun> ReadRun(const std::filesystem::path& path);

/**
 * @brief Return the stable diagnostic name for a run failure.
 * @param failure Known run error.
 * @return ASCII code with static lifetime.
 */
[[nodiscard]] std::string_view RunError(RunFailure failure) noexcept;
} // namespace protolens::analysis::message

/**
 * @brief Private, deterministic identities used by the index and verified by
 * the archive reader.
 */
namespace protolens::analysis::message
{
/**
 * @brief Fingerprint an invocation including its normalized inputs and
 * provenance.
 * @param run Complete analysis.
 * @return Run-local identifier.
 */
std::string RunIdentity(const AnalysisRun& run);

/**
 * @brief Reconstruct relation facts, comparisons, transactions and actions.
 * @param[in,out] run Complete or verified association analysis.
 */
void IndexRelations(AnalysisRun& run);

/**
 * @brief Report ordered holdout, block and whole-group evaluations.
 * @param[in,out] link Frozen rule and scored observations.
 */
void CheckStability(relation::Relationship& link);

/**
 * @brief Bind the selected operands to actual upstream findings.
 * @param run Complete immutable upstream scope.
 * @param link Bound relationship.
 * @param[out] facts Receives related roles and equations.
 */
void LinkSignals(const AnalysisRun& run, const relation::Relationship& link,
                 std::vector<relation::EvidenceItem>& facts);

/**
 * @brief Construct bounded, non-greedy transaction paths.
 * @param[in,out] findings Grouped and scored associations.
 */
void BuildTransactions(relation::Findings& findings);

/**
 * @brief Rank non-redundant, registered follow-ups.
 * @param[in,out] run Indexed observations and lineage history.
 */
void PlanRelations(AnalysisRun& run);

/**
 * @brief Identify an operation independently of local ranks.
 * @param run Originating analysis.
 * @param action One proposed operation in that run.
 * @return Repetition key within the analysis lineage.
 */
std::string ActionKey(const AnalysisRun& run, const NextAction& action);

/**
 * @brief Rank and deduplicate operations grounded in indexed measurements.
 * @param[in,out] run Analysis with populated explanations.
 */
void PlanActions(AnalysisRun& run);

/**
 * @brief Bind a frozen selector to its actual framing.
 * @param rule Frozen expression.
 * @param scope Logical interpretation.
 * @param group Enclosing boundary.
 * @return Stable cross-run expression key.
 */
std::string RuleIdentity(const type::TypeRule& rule, const ScopeInfo& scope, const boundary::FramingHypothesis& group);
} // namespace protolens::analysis::message

/// Inline message-run errors shared by the application and analysis modules.
export namespace protolens
{
/// Store the specific reason without borrowing a diagnostic string.
template <> struct ErrorTraits<analysis::message::RunFailure>
{
    static constexpr ErrorId Id{ErrorDomain::MessageRun, 1}; ///< Run domain identity.

    /**
     * @brief Pack an analysis failure.
     * @param failure Reason from the run layer.
     * @return Inline, non-owning error payload.
     */
    static constexpr Error::Context Encode(analysis::message::RunFailure failure) noexcept
    {
        return {std::to_underlying(failure), 0, 0};
    }

    /**
     * @brief Decode a matching run error.
     * @param words Valid payload returned by Encode.
     * @return Domain failure.
     */
    static constexpr analysis::message::RunFailure Decode(const Error::Context& words) noexcept
    {
        return static_cast<analysis::message::RunFailure>(words[0]);
    }
};
} // namespace protolens
