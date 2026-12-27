// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream and publish its type report.
 */
module protolens.cli.commands.message.type;

import std;
import protolens.core.result;
import protolens.analysis.message;
import protolens.analysis.message.type.report;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.reports;

namespace protolens::cli
{
namespace
{
constexpr std::string_view Help = R"(Infer message types and their distinguishing fields.

Usage
  ProtoLens [global options] message type <input> [options]

Arguments
  <input>                    Raw binary stream file

Options
  --max-period <bytes>       Maximum fixed-length period (2..65536, default 4096)
  --validate <file>          Test frozen type rules on another file (repeatable)
  --context <file>           UTF-8 JSON Lines with file ranges and capture labels
  --format <auto|text|json>  Report format (default auto)
  -o, --output <path>        Write a new file or use - for stdout

Examples
  ProtoLens message type stream.bin
  ProtoLens -j8 message type stream.bin --format=json
  ProtoLens message type stream.bin --validate second.bin --context capture.jsonl
  ProtoLens message type stream.bin -o types.json

Automatic output uses text on stdout and JSON in a file.
Automatically infers message boundaries before comparing records.
Reports candidate fields, structural groups and supporting evidence.
Type identifiers are local to the reported hypothesis.
All file offsets are zero-based byte positions.
)";
}

TypeCommand::TypeCommand()
    : TypedCommand(CommandSpec({"message", "type"}, "Infer message types and their distinguishing fields"), Help)
{
}

Result<void> TypeCommand::Execute(const InferenceOptions& options, const CommandContext& context) const
{
    const analysis::message::MessageAnalysis analysisRun(context.Engine());
    context.Log("Inferring message types", 1);
    const Result<analysis::message::type::TypeReport> report = analysisRun.AnalyzeType(options.Request());
    if (!report)
        return std::unexpected(MessageOutput::Context(MessageOperation::Type, report.error()));
    return MessageOutput::Publish(context.Output(), options.Destination(),
                                  [&](std::ostream& out) { TypeReportWriter::Write(out, *report, options.Json()); });
}
} // namespace protolens::cli
