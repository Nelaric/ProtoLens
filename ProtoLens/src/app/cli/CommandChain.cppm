// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Own the registered command nodes and dispatch one immutable
 * input.
 * @details Only Pass advances to another candidate. The application maps
 * the final result to the process exit status.
 */
export module protolens.cli.command_chain;

import std;
import protolens.cli.argument_parser;
import protolens.cli.command;
import protolens.cli.commands.builtins;

export namespace protolens::cli
{
/**
 * @brief Exclusively own a fixed, priority-ordered set of application
 * nodes.
 * @invariant Built-ins take precedence. Higher priorities run first and
 * preserve registration order on ties. No mutable invocation state is
 * kept.
 */
class CommandChain final
{
public:
    /**
     * @brief Take ownership of the nodes and check their identities once.
     * @param commands Ordinary nodes in tie-breaking order.
     * @param rootHelp Complete root help literal for this command set.
     * @pre The help text has static storage duration.
     * @validation Rejects null or pathless nodes and duplicate pairs of
     * complete path and selector name. HelpCommand checks the page.
     * @throws std::invalid_argument On invalid registration. The chain
     * releases all acquired nodes and no partial registry is published.
     */
    explicit CommandChain(std::vector<std::unique_ptr<Command>> commands = {},
                          std::string_view rootHelp = HelpCommand::RootText);

    /// A chain exclusively owns its registered nodes.
    CommandChain(const CommandChain&) = delete;
    /**
     * @brief Preserve the registration set for the lifetime of the chain.
     * @return Unavailable because assignment is deleted.
     */
    CommandChain& operator=(const CommandChain&) = delete;

    /**
     * @brief Route a single request, borrowing the instruction and streams.
     * @param instruction Complete lexical result including the global prefix.
     * @param context Initial invocation state with caller-owned streams.
     * @pre Keep input text and stream objects alive until return.
     * @validation ArgumentBinder checks the prefix. Built-ins check root
     * requests. Ordinary nodes check the path, selector and remaining fields.
     * @return Handled or Discarded, never Pass.
     * @failure No fallback is attempted after a node accepts the request.
     * @sideeffects At most one action runs. Output may already have been
     * written when an action reports a failure or throws.
     */
    [[nodiscard]] CommandResult Dispatch(const ParsedInstruction& instruction, const CommandContext& context) const;

private:
    /// Sole owner of registered commands, stored in dispatch order.
    std::vector<std::unique_ptr<Command>> commands_;
    /// Registry-specific root page, independent of command invocation data.
    HelpCommand rootHelp_;
};
} // namespace protolens::cli
