// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind a boundary search to its report destination.
 */
module protolens.cli.commands.message.boundary;

import std;
import protolens.core.result;
import protolens.analysis.engine;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.writer;

namespace protolens::cli
{
namespace
{
constexpr std::string_view Help = R"(Infer message boundaries in a raw binary stream.

Usage
  ProtoLens [global options] message boundary <input> [options]

Arguments
  <input>                    Raw binary stream file

Options
  --max-period <bytes>       Maximum fixed-length period (2..65536, default 4096)
  --format <auto|text|json>  Report format (default auto)
  -o, --output <path>        Write a new file or use - for stdout

Examples
  ProtoLens message boundary stream.bin
  ProtoLens -j8 message boundary stream.bin --format=json
  ProtoLens message boundary stream.bin -o report.json

Automatic output uses text on stdout and JSON in a file.
Tests fixed strides, integer and ULEB128 lengths, delimiters,
markers and payload escaping. Nested messages use raw file offsets.
Reported boundaries and framing rules are hypotheses.
All offsets are zero-based byte positions.
)";
}

BoundaryCommand::BoundaryCommand()
    : TypedCommand(CommandSpec({"message", "boundary"}, "Infer message boundaries in a raw binary stream"), Help)
{
}

Result<void> BoundaryCommand::Execute(const BoundaryOptions& options, const CommandContext& context) const
{
    using namespace analysis::message::boundary;
    const BoundaryDetector detector(context.Engine());
    context.Log("Inferring message boundaries", 1);
    const Result<BoundaryReport> report = detector.Run({options.input, static_cast<std::uint32_t>(options.maxPeriod)});
    if (!report)
    {
        return std::unexpected(report.error());
    }
    const bool file = !options.output.empty() && options.output != "-";
    const bool json = options.format == ReportFormat::Json || (file && options.format == ReportFormat::Automatic);
    return BoundaryReportWriter::Write(*report, context.Output(), file ? options.output : std::filesystem::path{},
                                       json);
}
} // namespace protolens::cli
