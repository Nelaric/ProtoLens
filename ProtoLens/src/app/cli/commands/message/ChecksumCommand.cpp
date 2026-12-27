// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream and publish its checksum report.
 */
module protolens.cli.commands.message.checksum;

import std;
import protolens.core.result;
import protolens.analysis.message;
import protolens.analysis.message.checksum.report;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.reports;

namespace protolens::cli
{
namespace
{
constexpr std::string_view Help = R"(Detect stored checksums and test their coverage.

Usage
  ProtoLens [global options] message checksum <input> [options]

Arguments
  <input>                    Raw binary stream file

Options
  --max-period <bytes>       Maximum fixed-length period (2..65536, default 4096)
  --validate <file>          Test frozen rules on another file (repeatable)
  --context <file>           UTF-8 JSON Lines with file ranges and capture labels
  --format <auto|text|json>  Report format (default auto)
  -o, --output <path>        Write a new file or use - for stdout

Examples
  ProtoLens message checksum stream.bin
  ProtoLens -j8 message checksum stream.bin --format=json
  ProtoLens message checksum stream.bin --validate second.bin --context capture.jsonl
  ProtoLens message checksum stream.bin -o checksum.json

Automatic output uses text on stdout and JSON in a file.
Tests named error-detection profiles on complete records. Reports
constraint, location, coverage and algorithm evidence separately.
A valid constraint can leave the storage position unresolved.
All file offsets are zero-based byte positions.
)";
}

ChecksumCommand::ChecksumCommand()
    : TypedCommand(CommandSpec({"message", "checksum"}, "Detect stored checksums and test their coverage"), Help)
{
}

Result<void> ChecksumCommand::Execute(const InferenceOptions& options, const CommandContext& context) const
{
    const analysis::message::MessageAnalysis analysisRun(context.Engine());
    context.Log("Detecting checksums", 1);
    const Result<analysis::message::checksum::ChecksumReport> report = analysisRun.AnalyzeChecksum(options.Request());
    if (!report)
        return std::unexpected(MessageOutput::Context(MessageOperation::Checksum, report.error()));
    return MessageOutput::Publish(context.Output(), options.Destination(), [&](std::ostream& out)
                                  { ChecksumReportWriter::Write(out, *report, options.Json()); });
}
} // namespace protolens::cli
