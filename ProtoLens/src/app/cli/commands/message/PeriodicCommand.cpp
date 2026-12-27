// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream and publish its periodic report.
 */
module protolens.cli.commands.message.periodic;

import std;
import protolens.core.result;
import protolens.analysis.message;
import protolens.analysis.message.periodic.report;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.reports;

namespace protolens::cli
{
namespace
{
constexpr std::string_view Help = R"(Detect periodic markers, identifier cycles and time schedules.

Usage
  ProtoLens [global options] message periodic <input> [options]

Arguments
  <input>                    Raw binary stream file

Options
  --max-period <bytes>       Maximum fixed-length period (2..65536, default 4096)
  --validate <file>          Test frozen rules on another file (repeatable)
  --context <file>           UTF-8 JSON Lines with file ranges and capture labels
  --format <auto|text|json>  Report format (default auto)
  -o, --output <path>        Write a new file or use - for stdout

Examples
  ProtoLens message periodic stream.bin
  ProtoLens -j8 message periodic stream.bin --format=json
  ProtoLens message periodic stream.bin --validate second.bin --context capture.jsonl
  ProtoLens message periodic stream.bin -o periodic.json

Automatic output uses text on stdout and JSON in a file.
The byte limit affects physical periods and boundary inference only.
Record lags use continuous sequences. Time schedules require timestamps
from --context in Unix nanoseconds. Periodicity and identifier evidence
are reported separately. Byte markers do not imply frame alignment.
All file offsets are zero-based byte positions.
)";
}

PeriodicCommand::PeriodicCommand()
    : TypedCommand(
          CommandSpec({"message", "periodic"}, "Detect periodic markers, identifier cycles and time schedules"), Help)
{
}

Result<void> PeriodicCommand::Execute(const InferenceOptions& options, const CommandContext& context) const
{
    const analysis::message::MessageAnalysis analysisRun(context.Engine());
    context.Log("Detecting periodic identifiers", 1);
    const Result<analysis::message::periodic::PeriodicReport> report = analysisRun.AnalyzePeriodic(options.Request());
    if (!report)
        return std::unexpected(MessageOutput::Context(MessageOperation::Periodic, report.error()));
    return MessageOutput::Publish(context.Output(), options.Destination(), [&](std::ostream& out)
                                  { PeriodicReportWriter::Write(out, *report, options.Json()); });
}
} // namespace protolens::cli
