// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream and publish its type report.
 */
module protolens.cli.commands.message.type;

import std;
import protolens.core.result;
import protolens.analysis.message;
import protolens.analysis.message.run;
import protolens.analysis.message.type.selector;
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
  ProtoLens [global options] message type --from-run <file> [view] [options]

Arguments
  <input>                    Raw binary stream file

Options
  --max-period <bytes>       Maximum fixed-length period (2..65536, default 4096)
  --validate <file>          Test frozen rules on another file (repeatable)
  --context <file>           UTF-8 JSON Lines with file ranges and capture labels
  --selector <expression>    Verify a scalar or ordered pair (28:u16be, 5:u8&0xF0)
  --region <start:end>       Include logical message bytes, e.g. 28:end
  --exclude-region <a:b>     Omit a half-open logical range (repeatable)
  --scope <S-id>             Restrict analysis to one original scope
  --save-run <file>          Save a new immutable analysis snapshot
  --from-run <file>          Restore a saved analysis and its frozen models
  --verify <T-id|R-id>       Test a saved partition or individual rule
  --apply-action <A-id>      Execute one registered suggestion from that run
  --format <format>          auto, text, json or agent (compact JSON, default summary)

Views
  --summary                  Show the global overview
  --detail <id>              Inspect T, R, S, D, P, K, E, X or A
  --evidence <T-id|R-id>     Trace the decision and supporting observations
  --counterexamples <id>     List failures of a saved partition or rule
  -o, --output <path>        Write a new file or use - for stdout

Examples
  ProtoLens message type stream.bin
  ProtoLens -j8 message type stream.bin --format=json
  ProtoLens message type stream.bin --validate second.bin --context capture.jsonl
  ProtoLens message type stream.bin -o types.json
  ProtoLens message type stream.bin --save-run initial.plrun --format=agent
  ProtoLens message type --from-run initial.plrun --evidence T001 --format=agent
  ProtoLens message type stream.bin --from-run initial.plrun --verify T001 --validate other.bin
  ProtoLens message type stream.bin --selector "10:u8,15:u8" --region "8:end"

Scalar encodings are u8, u16be, u16le, u32be, u32le and uleb128.
Anchors include start+N, end-N, payload+N and field_end+N.
All regions keep the original zero-based logical offsets. Endpoints are exclusive.
Saved IDs belong to their own run. Offline views never open the stream.

Automatic output uses text on stdout and JSON in a file.
Automatically infers message boundaries before comparing records.
Reports candidate fields, structural groups and supporting evidence.
Checks competing periods and protects confirmed checksum fields.
Type identifiers are local to the reported hypothesis.
All file offsets are zero-based byte positions.
)";
}

TypeCommand::TypeCommand()
    : TypedCommand(CommandSpec({"message", "type"}, "Infer message types and their distinguishing fields"), Help)
{
}

bool TypeOptions::IsValid()
{
    using namespace analysis::message;
    const int views = summary + !detail.empty() + !evidence.empty() + !counterexamples.empty();
    if (views > 1 || (!detail.empty() && !ObjectNumber(detail, "TRSDPKEAX")) ||
        (!evidence.empty() && !ObjectNumber(evidence, "TR")) ||
        (!counterexamples.empty() && !ObjectNumber(counterexamples, "TR")))
        return false;
    const bool lookup = !detail.empty() || !evidence.empty() || !counterexamples.empty();
    const bool replay = !verify.empty() || !action.empty();
    const bool filtered = !region.empty() || !exclude.empty();
    if ((!selector.empty() + !verify.empty() + !action.empty()) > 1 || ((lookup || replay) && from.empty()) ||
        (replay && filtered) || (!action.empty() && !scope.empty()) || save == "-" || from == "-" ||
        (!save.empty() && (save == Destination() || save == from || save == input)))
        return false;
    if (input.empty())
        return !from.empty() && save.empty() && !filtered && selector.empty() && scope.empty() && !replay &&
               validate.empty() && context.empty() && !explicitPeriod;
    if (lookup || (!verify.empty() && !ObjectNumber(verify, "TR")))
        return false;
    operation.scope = ObjectNumber(scope, "S");
    operation.action = ObjectNumber(action, "A");
    operation.verify = verify;
    operation.overridePeriod = explicitPeriod;
    if ((!scope.empty() && !operation.scope) || (!action.empty() && !operation.action))
        return false;
    if (!selector.empty())
    {
        operation.selector = type::ParseSelector(selector);
        if (!operation.selector)
            return false;
    }
    auto ranges = type::Regions(region, exclude);
    if (!ranges || !type::ProjectFields(*ranges, operation.selector ? &*operation.selector : nullptr))
        return false;
    operation.regions = std::move(*ranges);
    return true;
}

Result<void> TypeCommand::Execute(const TypeOptions& options, const CommandContext& context) const
{
    using namespace analysis::message;
    std::optional<AnalysisRun> parent;
    if (!options.from.empty())
    {
        auto restored = ReadRun(options.from);
        if (!restored)
            return std::unexpected(restored.error());
        if (restored->relations)
            return std::unexpected(Error::From(RunFailure::Kind));
        parent.emplace(std::move(*restored));
    }
    RunQuery query;
    query.offline = options.input.empty();
    query.input = MessageOutput::FileName(options.input);
    query.compact = options.format == MessageFormat::Agent;
    query.json = query.compact || options.Json();
    query.view = options.summary || query.compact ? RunView::Summary : RunView::Full;
    if (!options.detail.empty())
    {
        query.view = RunView::Detail;
        query.target = options.detail;
    }
    if (!options.evidence.empty())
    {
        query.view = RunView::Evidence;
        query.target = options.evidence;
    }
    if (!options.counterexamples.empty())
    {
        query.view = RunView::Counterexamples;
        query.target = options.counterexamples;
    }
    RunRequest operation = options.operation;
    operation.parent = parent ? &*parent : nullptr;
    if (parent && operation.action && operation.action <= parent->actions.size())
    {
        const auto& action = parent->actions[operation.action - 1];
        if (action.kind == "INSPECT_COUNTEREXAMPLES")
        {
            if (!options.save.empty() || !options.validate.empty() || !options.context.empty() || options.summary)
                return std::unexpected(Error::From(RunFailure::Action));
            query.offline = true;
            query.view = RunView::Counterexamples;
            query.target = ObjectId('R', action.target);
        }
    }
    query.snapshot = MessageOutput::FileName(query.offline ? options.from : options.save);
    std::optional<AnalysisRun> result;
    if (!query.offline)
    {
        context.Log("Inferring message types", 1);
        const MessageAnalysis analysisRun(context.Engine());
        auto analysis = analysisRun.AnalyzeRun(options.Request(), std::move(operation));
        if (!analysis)
            return std::unexpected(MessageOutput::Context(MessageOperation::Type, analysis.error()));
        result.emplace(std::move(*analysis));
    }
    const AnalysisRun& run = query.offline ? *parent : *result;
    const auto checked = RunReportWriter::Check(run, query);
    if (!checked)
        return checked;
    if (!options.save.empty())
    {
        // Reject an existing report destination before publishing either file.
        // The exclusive publisher still owns the final race-free check.
        if (!options.Destination().empty())
        {
            std::error_code error;
            if (std::filesystem::exists(options.Destination(), error) || error)
                return std::unexpected(Error::From(OutputFailed{}));
        }
        const auto written =
            MessageOutput::Publish(context.Output(), options.save, [&](std::ostream& out) { WriteRun(out, run); });
        if (!written)
            return written;
    }
    return MessageOutput::Publish(context.Output(), options.Destination(),
                                  [&](std::ostream& out) { RunReportWriter::Write(out, run, query); });
}
} // namespace protolens::cli
