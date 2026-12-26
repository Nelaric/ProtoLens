// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check registration identity and preserve the chain's stop rules.
 */
module protolens.cli.command_chain;

import std;
import protolens.cli.argument_parser;
import protolens.cli.parameters;
import protolens.cli.binding;
import protolens.cli.command;
import protolens.cli.commands.builtins;

namespace protolens::cli
{
CommandChain::CommandChain(std::vector<std::unique_ptr<Command>> commands, std::string_view rootHelp)
    : commands_(std::move(commands)), rootHelp_(rootHelp)
{
    // Views remain stable because sorting moves only the owning pointers.
    std::set<std::pair<std::string_view, std::string_view>> identities;
    for (const std::unique_ptr<Command>& node : commands_)
    {
        if (!node || node->Spec().Depth() == 0)
        {
            throw std::invalid_argument("Expected an application command with a path");
        }
        const CommandSpec& spec = node->Spec();
        if (!identities.emplace(spec.Name(), spec.Selector()).second)
        {
            throw std::invalid_argument("Duplicate command " + std::string(spec.Name()));
        }
    }
    std::ranges::stable_sort(commands_, std::greater<>{},
                             [](const std::unique_ptr<Command>& node) { return node->Spec().Priority(); });
}

CommandResult CommandChain::Dispatch(const ParsedInstruction& instruction, const CommandContext& context) const
{
    GlobalOptions flags = context.Options();
    const std::optional<Tokens> suffix = ArgumentBinder(instruction.Tokens()).ReadGlobals(flags);
    if (!suffix)
    {
        return Discarded{};
    }

    Tokens request = *suffix;
    const CommandContext prefix = context.WithOptions(flags);
    CommandResult result = VersionCommand{}.TryHandle(request, prefix);
    if (!std::holds_alternative<Pass>(result))
    {
        return result;
    }
    result = rootHelp_.TryHandle(request, prefix);
    if (!std::holds_alternative<Pass>(result))
    {
        return result;
    }

    // Explicit help consumes the entire target path. Never interpret stray words
    // as operands of a shorter command or send help back through the chain.
    const bool exactHelp = !request.empty() && request.front().kind == TokenKind::Word && request.front().raw == "help";
    if (exactHelp)
    {
        request = request.subspan(1);
        if (!flags.Apply('h', false))
        {
            return Discarded{};
        }
    }
    const CommandContext invocation = context.WithOptions(flags);
    for (const std::unique_ptr<Command>& node : commands_)
    {
        if (exactHelp && node->Spec().Depth() != request.size())
        {
            continue;
        }
        result = node->TryHandle(request, invocation);
        if (!std::holds_alternative<Pass>(result))
        {
            return result;
        }
    }
    return Discarded{};
}
} // namespace protolens::cli
