// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the message relation operation to the shared CLI contract.
 */
export module protolens.cli.commands.message.relation;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.parameters;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;

import protolens.analysis.message.run;
import protolens.cli.commands.message.reports;

export namespace protolens::cli
{
/// Bind one immutable relation workflow and a report projection.
struct RelationOptions : InferenceOptions
{
    std::filesystem::path from;        ///< Optional parent.
    std::filesystem::path save;        ///< New snapshot.
    std::string hypothesis;            ///< Type partition or rule.
    std::string parentType;            ///< Enclosing vocabulary.
    std::string kind;                  ///< Association family.
    std::string source;                ///< Origin category.
    std::string target;                ///< Destination category.
    std::string sourceKey;             ///< Origin tuple.
    std::string targetKey;             ///< Destination tuple.
    std::string comparison;            ///< Key transformation.
    std::optional<std::int64_t> delta; ///< Target minus origin.
    std::string sequence;              ///< Ordered class IDs.
    std::string repeat;                ///< Content identity mode.
    std::string counter;               ///< Excluded scalar.
    std::string sourceGuard;           ///< Origin predicate.
    std::string targetGuard;           ///< Destination predicate.
    std::string sourceDirection;       ///< Origin label.
    std::string targetDirection;       ///< Destination label.
    std::string scope;                 ///< Original scope.
    std::string verify;                ///< Frozen relationship.
    std::string action;                ///< Registered operation.
    std::string detail;                ///< Object lookup.
    std::string evidence;              ///< Measured facts.
    std::string counterexamples;       ///< Negative examples.
    std::string matches;               ///< Positive examples.
    std::string conflicts;             ///< Competing instances.
    std::string compare;               ///< Two relationship IDs.
    std::string trace;                 ///< Trace relationship.
    std::string capture;               ///< File ID for paging.
    std::string record;                ///< File, scope and ordinal.
    std::string graphKind;             ///< Graph projection.
    bool summary = false;              ///< Compact view.
    bool graph = false;                ///< Graph query.
    bool customWindow = false;         ///< Supplied explicitly.
    bool customLimit = false;          ///< Page size supplied.
    int window = 8;                    ///< Record horizon.
    int limit = 256;                   ///< Page size.
    int offset = 0;                    ///< Skip event count.
    /// Parsed invocation independent of open files.
    analysis::message::RunRequest operation;
    /// Selected projection and requested coordinates.
    AssociationQuery query;
    /**
     * @brief Register bounded tests, offline views and explicit snapshots.
     * @tparam TFields Command parameter schema.
     * @param fields Binder for the current command.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &RelationOptions::input, false);
        fields.Output(&RelationOptions::output);
        fields.Integer(Option("max-period"), &RelationOptions::maxPeriod, {.minimum = 2, .maximum = 65536},
                       &RelationOptions::explicitPeriod);
        fields.Files(Option("validate"), &RelationOptions::validate);
        fields.File(Option("context"), &RelationOptions::context);
        fields.File(Option("from-run"), &RelationOptions::from);
        fields.File(Option("save-run"), &RelationOptions::save);
        fields.Integer(Option("window"), &RelationOptions::window, {.minimum = 1, .maximum = 32},
                       &RelationOptions::customWindow);
        fields.Integer(Option("limit"), &RelationOptions::limit, {.minimum = 1, .maximum = 4096},
                       &RelationOptions::customLimit);
        fields.Integer(Option("offset"), &RelationOptions::offset, {.minimum = 0, .maximum = 2147483647});
        fields.template Choice<MessageFormat>(Option("format"), &RelationOptions::format,
                                              {{"auto", MessageFormat::Automatic},
                                               {"text", MessageFormat::Text},
                                               {"json", MessageFormat::Json},
                                               {"agent", MessageFormat::Agent},
                                               {"jsonl", MessageFormat::Lines}});
        fields.Flag(Option("summary"), &RelationOptions::summary);
        fields.Flag(Option("graph"), &RelationOptions::graph);
        fields.Text(Option("type-hypothesis"), &RelationOptions::hypothesis, false);
        fields.Text(Option("parent-type-hypothesis"), &RelationOptions::parentType, false);
        fields.Text(Option("kind"), &RelationOptions::kind, false);
        fields.Text(Option("source-class"), &RelationOptions::source, false);
        fields.Text(Option("target-class"), &RelationOptions::target, false);
        fields.Text(Option("source-key"), &RelationOptions::sourceKey, false);
        fields.Text(Option("target-key"), &RelationOptions::targetKey, false);
        fields.Text(Option("comparison"), &RelationOptions::comparison, false);
        fields.Signed(Option("delta"), &RelationOptions::delta);
        fields.Text(Option("sequence"), &RelationOptions::sequence, false);
        fields.Text(Option("repeat"), &RelationOptions::repeat, false);
        fields.Text(Option("exclude-counter"), &RelationOptions::counter, false);
        fields.Text(Option("source-condition"), &RelationOptions::sourceGuard, false);
        fields.Text(Option("target-condition"), &RelationOptions::targetGuard, false);
        fields.Text(Option("source-direction"), &RelationOptions::sourceDirection, false);
        fields.Text(Option("target-direction"), &RelationOptions::targetDirection, false);
        fields.Text(Option("scope"), &RelationOptions::scope, false);
        fields.Text(Option("verify"), &RelationOptions::verify, false);
        fields.Text(Option("apply-action"), &RelationOptions::action, false);
        fields.Text(Option("detail"), &RelationOptions::detail, false);
        fields.Text(Option("evidence"), &RelationOptions::evidence, false);
        fields.Text(Option("counterexamples"), &RelationOptions::counterexamples, false);
        fields.Text(Option("matches"), &RelationOptions::matches, false);
        fields.Text(Option("conflicts"), &RelationOptions::conflicts, false);
        fields.Text(Option("compare"), &RelationOptions::compare, false);
        fields.Text(Option("trace"), &RelationOptions::trace, false);
        fields.Text(Option("file"), &RelationOptions::capture, false);
        fields.Text(Option("record"), &RelationOptions::record, false);
        fields.Text(Option("graph-kind"), &RelationOptions::graphKind, false);
    }

    /**
     * @brief Normalize options and reject operations with conflicting inputs.
     * @validation Validate syntax before opening inputs or report paths.
     * @return True for a complete, well-formed operation.
     */
    [[nodiscard]] bool IsValid();
};

/// Infer relationships between messages and message types.
class RelationCommand final : public TypedCommand<RelationOptions>
{
public:
    /// Register the complete path and local help.
    RelationCommand();

private:
    /**
     * @brief Execute once after all options have been validated.
     * @param options Bound input, search limit and report destination.
     * @param context Borrowed streams and lazy shared engine.
     * @return Completion or the first execution or publication error.
     */
    Result<void> Execute(const RelationOptions& options, const CommandContext& context) const override;
};
} // namespace protolens::cli
