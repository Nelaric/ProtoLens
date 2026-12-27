// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream and publish its relation report.
 */
module protolens.cli.commands.message.relation;

import std;
import protolens.core.result;
import protolens.analysis.message;
import protolens.analysis.message.relation.report;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.reports;

namespace protolens::cli
{
namespace
{
constexpr std::string_view Help = R"(Infer relationships between messages and message types.

Usage
  ProtoLens [global options] message relation <input> [options]

Arguments
  <input>                    Raw binary stream file

Options
  --max-period <bytes>       Maximum fixed-length period (2..65536, default 4096)
  --validate <file>          Test frozen type rules on another file (repeatable)
  --context <file>           UTF-8 JSON Lines with file ranges and capture labels
  --format <auto|text|json>  Report format (default auto)
  -o, --output <path>        Write a new file or use - for stdout

Examples
  ProtoLens message relation stream.bin
  ProtoLens -j8 message relation stream.bin --format=json
  ProtoLens message relation stream.bin --validate second.bin --context capture.jsonl
  ProtoLens message relation stream.bin -o relations.json

Automatic output uses text on stdout and JSON in a file.
Automatically infers message boundaries and candidate message types.
Tests ordering, shared fields, matching records and nested relationships.
Record order follows the input stream.
Relationships do not establish communication direction, timing or causality.
)";
}

RelationCommand::RelationCommand()
    : TypedCommand(CommandSpec({"message", "relation"}, "Infer relationships between messages and message types"), Help)
{
}

Result<void> RelationCommand::Execute(const InferenceOptions& options, const CommandContext& context) const
{
    const analysis::message::MessageAnalysis analysisRun(context.Engine());
    context.Log("Inferring message relationships", 1);
    const Result<analysis::message::relation::RelationReport> report = analysisRun.AnalyzeRelation(options.Request());
    if (!report)
        return std::unexpected(MessageOutput::Context(MessageOperation::Relation, report.error()));
    return MessageOutput::Publish(context.Output(), options.Destination(), [&](std::ostream& out)
                                  { RelationReportWriter::Write(out, *report, options.Json()); });
}
} // namespace protolens::cli
