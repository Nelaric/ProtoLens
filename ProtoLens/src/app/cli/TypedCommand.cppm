// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind and validate typed command fields before execution.
 * @details A command owns its checked schema and help. Only the per-call
 * values can be changed while handling a request.
 */
export module protolens.cli.typed_command;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.parameters;
import protolens.cli.binding;
import protolens.cli.commands.builtins;

export namespace protolens::cli
{
/**
 * @brief Base for application commands with a fixed binding protocol.
 * @tparam TOptions Default-constructible, independently copyable settings
 * declaring fields through static Describe and optionally IsValid.
 * @invariant Neither field definitions nor help text refer to a prior
 * call. Derived classes implement only the operation on validated
 * arguments.
 */
template <class TOptions> class TypedCommand : public Command
{
protected:
    /**
     * @brief Adopt the route and prepare a schema and help page.
     * @param spec Validated command path, optional selector and priority.
     * @param helpText Complete constant page for this command.
     * @pre The help literal has static storage duration.
     * @validation ParameterSchema checks declarations. HelpCommand checks that
     * its page is present. No derived virtual method is invoked.
     * @throws std::invalid_argument If a declaration or help page is invalid.
     */
    explicit TypedCommand(CommandSpec spec, std::string_view helpText) : Command(std::move(spec)), help_(helpText)
    {
    }

    /**
     * @brief Perform the concrete command's business operation.
     * @param options Validated values, borrowed until return.
     * @param context Accepted flags and caller-owned streams.
     * @pre The command owns this request and help has been ruled out.
     * @assumes The binder and optional IsValid have checked the fields.
     * @return Completion or an owned error for the application to report.
     * @failure Do not retain borrowed objects or retry another command.
     * @sideeffects May write results, emit diagnostics and use resources.
     */
    [[nodiscard]] virtual Result<void> Execute(const TOptions& options, const CommandContext& context) const = 0;

private:
    /**
     * @brief Apply the ordinary command's path and selector.
     * @param request Tokens following global options.
     * @param context Current invocation, unused for path matching.
     * @validation Delegates to CommandSpec::MatchPath.
     * @return Remaining arguments or no match.
     */
    [[nodiscard]] std::optional<Tokens> Match(Tokens request,
                                              [[maybe_unused]] const CommandContext& context) const final
    {
        return Spec().MatchPath(request);
    }

    /**
     * @brief Bind fresh settings and select help or a single execution.
     * @param suffix Tokens following the complete path.
     * @param context Prefix settings and output streams.
     * @validation ArgumentBinder checks supplied fields. Help skips missing
     * operands and the optional cross-field check.
     * @return Discarded on invalid input. Otherwise the terminal result.
     * @failure Temporary state is destroyed on every exit, including
     * exceptions.
     */
    [[nodiscard]] TerminalResult HandleMatched(Tokens suffix, const CommandContext& context) const final
    {
        // No user arguments remain for an exact "help path" request.
        if (context.Options().Help() && suffix.empty())
        {
            return help_.Show(context);
        }

        // Every attempt begins with the validated defaults.
        TOptions values = schema_.Defaults();
        // Suffix flags extend only this request's accepted prefix.
        GlobalOptions flags = context.Options();
        if (!ArgumentBinder(suffix).Bind(schema_, values, flags))
        {
            return Discarded{};
        }
        // Publish the combined flags only after binding succeeds.
        const CommandContext bound = context.WithOptions(flags);
        if (flags.Help())
        {
            return help_.Show(bound);
        }
        if constexpr (requires { values.IsValid(); })
        {
            if (!values.IsValid())
            {
                return Discarded{};
            }
        }
        return Handled{Execute(values, bound)};
    }

    /// Rules and defaults validated once when constructing this command.
    const ParameterSchema<TOptions> schema_{};
    /// Same literal for explicit help and command-local help options.
    const HelpCommand help_;
};
} // namespace protolens::cli
