// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Format message evidence for CLI destinations.
 */
export module protolens.cli.commands.message.reports;

import std;
import protolens.cli.commands.message.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.run;
import protolens.core.result;
import protolens.analysis.message.validation;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation.report;

namespace protolens::cli::signals
{
using evidence::Json;
using namespace analysis::message;
using checksum::ChecksumHypothesis;
using periodic::PeriodicHypothesis;

std::string_view Strength(Support support);
void Calibration(Json& object, const std::vector<CaptureCheck>& external, const type::PermutationTest& test);
void Schedule(Json& object, const PeriodicHypothesis& h);
void Constraint(Json& object, const ChecksumHypothesis& h);
void Preview(std::ostream& out, const PeriodicHypothesis& h);
void Preview(std::ostream& out, const ChecksumHypothesis& h);
void Checks(std::ostream& out, const std::vector<CaptureCheck>& external, const type::PermutationTest& test);
} // namespace protolens::cli::signals

export namespace protolens::cli
{
/// Content selection independent of the output encoding.
enum class RunView
{
    Full,           ///< Every saved measurement.
    Summary,        ///< Bounded overview.
    Detail,         ///< One object's profile.
    Evidence,       ///< A rule's evidence.
    Counterexamples ///< Failure examples.
};

/// Output-only request. These values never change an inference result.
struct RunQuery
{
    RunView view = RunView::Full; ///< Requested projection.
    /// Empty for a complete or summary report.
    std::string target;
    /// Bounded agent representation.
    bool compact = false;
    bool json = false; ///< Machine-readable output.
    /// Only reading an existing run.
    bool offline = false;
    /// Explicitly supplied archive path for executable suggestions.
    std::string snapshot;
    /// Primary operand supplied by the current caller.
    std::string input;
};

/// Resolve identifiers before opening an output file.
class RunReportWriter final
{
public:
    /**
     * @brief Validate the object reference for the requested content.
     * @param run Immutable, indexed analysis.
     * @param query Bound report projection.
     * @return Success or a precise missing-object error.
     */
    [[nodiscard]] static Result<void> Check(const analysis::message::AnalysisRun& run, const RunQuery& query);

    /**
     * @brief Render the bound projection without opening input files.
     * @param out Output stream owned by the caller.
     * @param run Completed or restored result.
     * @param query Query already accepted by Check.
     */
    static void Write(std::ostream& out, const analysis::message::AnalysisRun& run, const RunQuery& query);
};
/// Render independent schedule and identifier evidence.
class PeriodicReportWriter final
{
public:
    /**
     * @brief Write a bounded text preview or complete structured report.
     * @param out Destination checked by the shared publisher.
     * @param report Periodic findings and explanations.
     * @param json Select structured output.
     */
    static void Write(std::ostream& out, const analysis::message::periodic::PeriodicReport& report, bool json);
};

/// Render the verified checksum constraints.
class ChecksumReportWriter final
{
public:
    /**
     * @brief Write a bounded text preview or complete structured report.
     * @param out Destination checked by the shared publisher.
     * @param report Checksum findings and alternatives.
     * @param json Select structured output.
     */
    static void Write(std::ostream& out, const analysis::message::checksum::ChecksumReport& report, bool json);
};

/// Render an owned type report without starting analysis.
class TypeReportWriter final
{
public:
    /**
     * @brief Write a bounded text preview or structured observations.
     * @param out Destination checked by MessageOutput after rendering.
     * @param report Complete observations for the command.
     * @param json True for the structured format.
     */
    static void Write(std::ostream& out, const analysis::message::type::TypeReport& report, bool json);
};

/// Relation report view with optional page bounds.
struct AssociationQuery
{
    /// Projection name.
    std::string view = "FULL";
    /// Relation or object ID.
    std::string target;
    /// Comparison reference.
    std::string rival;
    /// Selected ordinal.
    std::uint64_t record = 0;
    /// Selected record scope.
    std::size_t scope = 0;
    /// One-based capture index.
    std::size_t file = 0;
    /// First result.
    std::size_t offset = 0;
    /// Page size, zero for all saved.
    std::size_t limit = 0;
    /// Agent summary.
    bool compact = false;
    /// Structured output.
    bool json = false;
    /// One JSON event per line.
    bool lines = false;
    /// Saved measurements only.
    bool offline = false;
    /// Replayed a record page.
    std::uint64_t replayed = 0; ///< Materialized rows.
    bool materialized = false;
    /// Supplied archive operand.
    std::string snapshot;
    /// Supplied primary operand.
    std::string input;
    /// Explicitly applied operation.
    std::string action;
};

/// Render an owned relation report without starting analysis.
class RelationReportWriter final
{
public:
    /**
     * @brief Check the requested object before creating either output.
     * @param run Indexed relation snapshot.
     * @param query One view and optional page.
     * @return Success or missing input or object.
     */
    [[nodiscard]] static Result<void> Check(const analysis::message::AnalysisRun& run, const AssociationQuery& query);
    /**
     * @brief Write a complete, compact or focused association report.
     * @param out Destination owned by the caller.
     * @param run Complete indexed result.
     * @param query Projection accepted by Check.
     */
    static void Write(std::ostream& out, const analysis::message::AnalysisRun& run, const AssociationQuery& query);
    /**
     * @brief Write a bounded text preview or structured observations.
     * @param out Destination checked by MessageOutput after rendering.
     * @param report Complete observations for the command.
     * @param json True for the structured format.
     */
    static void Write(std::ostream& out, const analysis::message::relation::RelationReport& report, bool json);
};
} // namespace protolens::cli

/// Internal bridges for the shared full-report and compact writers.
namespace protolens::cli::agent
{
/**
 * @brief Emit shared machine measurements once.
 * @param object Open top-level object.
 * @param run Existing indexed run.
 */
void Full(evidence::Json& object, const analysis::message::AnalysisRun& run);

/**
 * @brief Emit the ordinary type profile for a specific partition.
 * @param object Destination object.
 * @param run Owner of the hypothesis.
 * @param index One-based hypothesis ID.
 */
void Detail(evidence::Json& object, const analysis::message::AnalysisRun& run, std::size_t index);

/**
 * @brief Print the original class profile for a single partition.
 * @param out Human-readable report stream.
 * @param group Selected type hypothesis.
 */
void DescribeGroup(std::ostream& out, const analysis::message::type::TypeHypothesis& group);

/**
 * @brief Attach a hypothesis identity and representative evidence.
 * @param object Open partition object.
 * @param run Indexed type run.
 * @param index One-based hypothesis ID.
 */
void References(evidence::Json& object, const analysis::message::AnalysisRun& run, std::size_t index);
/**
 * @brief Append common inputs and ordinary relationship measurements.
 * @param root Full JSON destination.
 * @param run Current association snapshot.
 */
void RelationContext(evidence::Json& root, const analysis::message::AnalysisRun& run);

/**
 * @brief Embed an explicitly requested upstream object.
 * @param root Destination object.
 * @param run Snapshot containing the frozen type model.
 * @param query Checked type detail view.
 */
void Upstream(evidence::Json& root, const analysis::message::AnalysisRun& run, const RunQuery& query);

/**
 * @brief Write the existing human-readable relationship table.
 * @param out Console stream.
 * @param run Current association snapshot.
 */
void RelationTable(std::ostream& out, const analysis::message::AnalysisRun& run);

/**
 * @brief Add one complete link including the original numeric references.
 * @param root JSON record.
 * @param run Complete run.
 * @param link One published relationship.
 */
void LinkDetail(evidence::Json& root, const analysis::message::AnalysisRun& run,
                const analysis::message::relation::Relationship& link);

/**
 * @brief Append isolated finding statistics.
 * @param root JSON record.
 * @param counts Complete observation counters.
 */
void LinkStats(evidence::Json& root, const analysis::message::relation::RelationEvidence& counts);

/**
 * @brief Write one original event.
 * @param root JSON record.
 * @param event Match, conflict or absence.
 */
void LinkExample(evidence::Json& root, const analysis::message::relation::RelationExample& event);

/**
 * @brief Attach the decision, contrasts, related objects and external files.
 * @param root JSON record.
 * @param run Association snapshot.
 * @param link One published relationship.
 */
void LinkAudit(evidence::Json& root, const analysis::message::AnalysisRun& run,
               const analysis::message::relation::Relationship& link);
} // namespace protolens::cli::agent
