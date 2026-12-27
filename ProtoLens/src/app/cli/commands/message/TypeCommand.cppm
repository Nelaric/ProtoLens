// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the message type operation to the shared CLI contract.
 */
export module protolens.cli.commands.message.type;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.parameters;
import protolens.analysis.message.run;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;

export namespace protolens::cli
{
/// Infer message types and their distinguishing fields.
struct TypeOptions : InferenceOptions
{
    std::filesystem::path from; ///< Read-only parent run.
    std::filesystem::path save; ///< New analysis snapshot.
    /// Requested scalar or composite.
    std::string selector;
    /// Included logical interval.
    std::string region;
    std::vector<std::string> exclude; ///< Omitted intervals.
    std::string scope;                ///< Original S identifier.
    std::string verify;               ///< Frozen T or R reference.
    /// Registered follow-up action.
    std::string action;
    bool summary = false;        ///< Global overview only.
    std::string detail;          ///< One object.
    std::string evidence;        ///< One rule or partition.
    std::string counterexamples; ///< Selected failures.
    /// Parsed plan, without borrowed input.
    analysis::message::RunRequest operation;

    /**
     * @brief Bind type-only operations and mutually exclusive query views.
     * @tparam TFields Checked parameter declaration.
     * @param fields Schema receiving default and type-specific parameters.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &TypeOptions::input, false);
        fields.Output(&TypeOptions::output);
        fields.Integer(Option("max-period"), &TypeOptions::maxPeriod, {.minimum = 2, .maximum = 65536},
                       &TypeOptions::explicitPeriod);
        fields.Files(Option("validate"), &TypeOptions::validate);
        fields.File(Option("context"), &TypeOptions::context);
        fields.template Choice<MessageFormat>(Option("format"), &TypeOptions::format,
                                              {{"auto", MessageFormat::Automatic},
                                               {"text", MessageFormat::Text},
                                               {"json", MessageFormat::Json},
                                               {"agent", MessageFormat::Agent}});
        fields.File(Option("from-run"), &TypeOptions::from);
        fields.File(Option("save-run"), &TypeOptions::save);
        fields.Text(Option("selector"), &TypeOptions::selector, false);
        fields.Text(Option("region"), &TypeOptions::region, false);
        fields.List(Option("exclude-region"), &TypeOptions::exclude);
        fields.Text(Option("scope"), &TypeOptions::scope, false);
        fields.Text(Option("verify"), &TypeOptions::verify, false);
        fields.Text(Option("apply-action"), &TypeOptions::action, false);
        fields.Flag(Option("summary"), &TypeOptions::summary);
        fields.Text(Option("detail"), &TypeOptions::detail, false);
        fields.Text(Option("evidence"), &TypeOptions::evidence, false);
        fields.Text(Option("counterexamples"), &TypeOptions::counterexamples, false);
    }

    /**
     * @brief Prepare typed references without reading files.
     * @validation Require a parent for lookups, a primary for inference and
     * valid selectors and regions.
     * @return False on conflicting operations or invalid syntax, discarding the
     * invocation.
     */
    [[nodiscard]] bool IsValid();
};

/// Discover, replay and inspect immutable message type hypotheses.
class TypeCommand final : public TypedCommand<TypeOptions>
{
public:
    /// Register the complete path and local help.
    TypeCommand();

private:
    /**
     * @brief Execute once after all options have been validated.
     * @param options Bound input, search limit and report destination.
     * @param context Borrowed streams and lazy shared engine.
     * @return Completion or the first execution or publication error.
     */
    Result<void> Execute(const TypeOptions& options, const CommandContext& context) const override;
};
} // namespace protolens::cli
