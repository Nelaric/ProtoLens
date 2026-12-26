// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Route root requests and print literal pages without invoking
 * commands.
 */
module protolens.cli.commands.builtins;

import std;
import protolens.cli.command;
import protolens.cli.argument_parser;
import protolens.cli.parameters;

namespace protolens::cli
{
HelpCommand::HelpCommand(std::string_view text) : text_(text)
{
    if (text.empty())
    {
        throw std::invalid_argument("Empty help page");
    }
}

Handled HelpCommand::Show(const CommandContext& context) const
{
    context.Output() << text_;
    return {};
}

std::optional<Tokens> HelpCommand::Match(Tokens request, const CommandContext&) const
{
    if (request.empty())
    {
        return request;
    }
    if (request.front().kind != TokenKind::Word || request.front().raw != "help")
    {
        return std::nullopt;
    }
    // Leave named paths to the registered nodes. Only these exact aliases select root help.
    if (request.size() == 1 ||
        (request.size() == 2 && (request[1].raw == "-h" || request[1].raw == "--help" || request[1].raw == "help")))
    {
        return request;
    }
    return std::nullopt;
}

TerminalResult HelpCommand::HandleMatched(Tokens suffix, const CommandContext& context) const
{
    const GlobalOptions& options = context.Options();
    if (suffix.empty() && !options.Help() && (options.Verbosity() || options.Quiet()))
    {
        return Discarded{};
    }
    return Show(context);
}

std::optional<Tokens> VersionCommand::Match(Tokens request, const CommandContext& context) const
{
    if (!context.Options().Version())
    {
        return std::nullopt;
    }
    return request;
}

TerminalResult VersionCommand::HandleMatched(Tokens suffix, const CommandContext& context) const
{
    if (!suffix.empty())
    {
        return Discarded{};
    }
    context.Output() << "ProtoLens (unreleased)\n";
    return Handled{};
}
} // namespace protolens::cli
