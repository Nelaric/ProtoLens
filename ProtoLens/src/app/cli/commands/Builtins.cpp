// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Route root requests and print literal pages without invoking
 * commands.
 */
module protolens.cli.commands.builtins;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.argument_parser;
import protolens.cli.binding;
import protolens.cli.parameters;

namespace protolens::cli
{
namespace
{
/// Check the result stream immediately after each built-in page write.
Handled WritePage(const CommandContext& context, std::string_view page)
{
    if (!(context.Output() << page))
    {
        return Handled{std::unexpected(Error::From(OutputFailed{}))};
    }
    return {};
}
} // namespace

HelpCommand::HelpCommand(std::string_view text) : text_(text)
{
    if (text.empty())
    {
        throw std::invalid_argument("Empty help page");
    }
}

Handled HelpCommand::Show(const CommandContext& context) const
{
    return WritePage(context, text_);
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
    // Leave named paths to registered nodes. Root help binds its own suffix.
    if (request.size() == 1 || request[1].kind == TokenKind::LongOption || request[1].kind == TokenKind::ShortOptions ||
        (request.size() == 2 && request[1].raw == "help"))
    {
        return request;
    }
    return std::nullopt;
}

TerminalResult HelpCommand::HandleMatched(Tokens suffix, const CommandContext& context) const
{
    GlobalOptions options = context.Options();
    if (suffix.empty() && !options.Help() && (options.Verbosity() || options.Quiet() || options.ThreadCount()))
    {
        return Discarded{};
    }
    if (suffix.size() > 1 && suffix[1].raw != "help")
    {
        // Include the prefix in duplicate checks for "help --threads N".
        if (!options.Apply('h', false))
        {
            return Discarded{};
        }
        const std::optional<Tokens> remaining = ArgumentBinder(suffix.subspan(1)).ReadGlobals(options);
        if (!remaining || !remaining->empty())
        {
            return Discarded{};
        }
    }
    return Show(context);
}

std::optional<Tokens> VersionCommand::Match(Tokens request, const CommandContext& context) const
{
    if (context.Options().Version())
    {
        return request;
    }
    if (!request.empty() && request.front().kind == TokenKind::Word && request.front().raw == "version")
    {
        return request;
    }
    if (request.size() == 2 && request.front().raw == "help" && request.back().raw == "version")
    {
        return request;
    }
    return std::nullopt;
}

TerminalResult VersionCommand::HandleMatched(Tokens suffix, const CommandContext& context) const
{
    GlobalOptions flags = context.Options();
    const bool namedHelp =
        !flags.Version() && suffix.size() == 2 && suffix.front().raw == "help" && suffix.back().raw == "version";
    if (flags.Version() && !suffix.empty())
    {
        return Discarded{};
    }
    if (!flags.Version() && !namedHelp)
    {
        const std::optional<Tokens> rest = ArgumentBinder(suffix.subspan(1)).ReadGlobals(flags);
        if (!rest || !rest->empty() || flags.Version())
        {
            return Discarded{};
        }
    }
    if (namedHelp || flags.Help())
    {
        return HelpCommand("Show the program version.\n\nUsage\n  ProtoLens version\n").Show(context);
    }
    return WritePage(context, "ProtoLens v0.1.2\n");
}
} // namespace protolens::cli
