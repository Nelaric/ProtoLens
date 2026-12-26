// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Built-in nodes for constant help pages and version queries.
 * @details Each scope owns a HelpCommand. The page has static storage,
 * so display needs neither a registry pointer nor an action callback.
 */
export module protolens.cli.commands.builtins;

import std;
import protolens.cli.command;

export namespace protolens::cli
{
/**
 * @brief Display one scope's complete, immutable console help page.
 * @invariant Text outlives the node. Streams are borrowed only while
 * writing.
 */
class HelpCommand final : public Command
{
public:
    /// Root page for the production registry.
    static constexpr std::string_view RootText = R"(ProtoLens

Usage
  ProtoLens [global options] <command> [subcommand ...] [options and operands ...] [-- literal operands ...]
  ProtoLens [global options] help [command ...]
  ProtoLens version

Commands
  help       Show program or command help
  version    Show the program version
  message    Analyze binary protocol messages

Global options
  -h, --help  Show help without running the command
  -V, --version  Show the program version
  -v, --verbose  Increase diagnostic detail (repeatable)
  -q, --quiet  Suppress optional diagnostics
  -j, --threads <count>  Worker threads (default 90% of logical processors, rounded down, minimum 1)
)";

    /**
     * @brief Associate a command scope with its own page.
     * @param text Complete help page including the final newline.
     * @pre Text refers to a string literal with static storage duration.
     * @validation Reject an empty page before publishing the node.
     * @throws std::invalid_argument If the page is empty.
     */
    explicit HelpCommand(std::string_view text);

    /**
     * @brief Display the same page for explicit and local help requests.
     * @param context Result channel of the current invocation.
     * @pre The caller has accepted the request and checked supplied options.
     * @return Handled without running an application action.
     * @failure A failed write returns OutputFailed. Exceptions propagate.
     */
    [[nodiscard]] Handled Show(const CommandContext& context) const;

private:
    /**
     * @brief Accept empty requests and root help aliases.
     * @param request Tokens following the leading global flags.
     * @param context Invocation state, unused until the handler runs.
     * @validation Recognize root aliases and the help option suffix.
     * @return An engaged span for root help. Named paths pass to the chain.
     */
    [[nodiscard]] std::optional<Tokens> Match(Tokens request, const CommandContext& context) const override;

    /**
     * @brief Distinguish an empty invocation from flags missing a target.
     * @param suffix Matched root request.
     * @param context Prefix flags and caller's streams.
     * @validation Bind trailing global options through ArgumentBinder.
     * A thread count or diagnostics alone still require a command.
     * @return Discarded for incomplete input, otherwise the result of Show.
     */
    [[nodiscard]] TerminalResult HandleMatched(Tokens suffix, const CommandContext& context) const override;

    /// Borrowed literal containing the entire page for this scope.
    const std::string_view text_;
};

/// Root-only version request. No argument or stream survives dispatch.
class VersionCommand final : public Command
{
private:
    /**
     * @brief Match the version command, its help target or a version flag.
     * @param request Unconsumed path, possibly empty.
     * @param context Prefix flags checked by ArgumentBinder.
     * @return The path for a version request, otherwise no match.
     */
    [[nodiscard]] std::optional<Tokens> Match(Tokens request, const CommandContext& context) const override;

    /**
     * @brief Report the development version or show command help.
     * @param suffix Matched request following the global prefix.
     * @param context Borrowed output channel.
     * @validation Bind global options after the command word and reject
     * extra operands or a second version request.
     * @return Discarded on invalid input, otherwise the write outcome.
     */
    [[nodiscard]] TerminalResult HandleMatched(Tokens suffix, const CommandContext& context) const override;
};
} // namespace protolens::cli
