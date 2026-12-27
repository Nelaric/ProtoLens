// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Show the message operations on a bare group invocation.
 */
module protolens.cli.commands.message;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.builtins;

namespace protolens::cli
{
namespace
{
constexpr std::string_view Help = R"(Analyze binary protocol messages.

Usage
  ProtoLens [global options] message <command> [arguments]

Commands
  boundary    Infer message boundaries in a raw binary stream
  periodic    Detect periodic markers, identifier cycles and time schedules
  checksum    Detect stored checksums and test their coverage
  type        Infer message types and their distinguishing fields
  relation    Infer relationships between messages and message types
)";
}

MessageCommand::MessageCommand() : TypedCommand(CommandSpec({"message"}, "Analyze binary protocol messages"), Help)
{
}

Result<void> MessageCommand::Execute(const MessageOptions&, const CommandContext& context) const
{
    return HelpCommand(Help).Show(context).result;
}
} // namespace protolens::cli
