// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Present inspection results and publish new report files.
 */
module protolens.cli.commands.inspect;

import std;
import protolens.core.result;
import protolens.analysis.engine;
import protolens.analysis.inspect;
import protolens.analysis.inspect.report;
import protolens.cli.command;
import protolens.cli.typed_command;

namespace protolens::cli
{
namespace
{
using namespace analysis::inspect;

constexpr std::string_view Help = R"(Look for fixed-length records in a raw binary stream.

Usage
  ProtoLens inspect <input> [options]

Options
  --max-period <bytes>       Search up to this period (2..65536, default 4096)
  --format <auto|text|json>  Default to text on stdout and JSON in a file
  -o, --output <path>        Write a new file or use - for stdout
  -j, --threads <count>      Shared worker thread count

Periods and alignments are hypotheses. All offsets are zero-based bytes.
)";

std::string_view StatusName(InspectionStatus status)
{
    constexpr std::array names{"INSUFFICIENT_DATA", "NO_SIGNAL", "NO_CANDIDATE", "LOCAL_ONLY", "CANDIDATES"};
    return names[std::to_underlying(status)];
}

std::string_view EvidenceName(PeriodEvidence evidence)
{
    constexpr std::array names{"DISTRIBUTED", "SHORT_SAMPLE", "LOCAL", "REJECTED"};
    return names[std::to_underlying(evidence)];
}

std::string_view BasisName(LayoutBasis basis)
{
    return basis == LayoutBasis::FixedPrefix ? "FIXED_PREFIX" : "FIXED_SUFFIX";
}

std::string FileName(const std::filesystem::path& path)
{
    const std::u8string bytes = path.u8string();
    return std::string(bytes.begin(), bytes.end());
}

std::string EscapeName(std::string_view name)
{
    std::string result;
    for (const unsigned char ch : name)
    {
        if (ch == '"' || ch == '\\')
        {
            result.push_back('\\');
        }
        if (ch < 32)
        {
            result += std::format("\\u{:04x}", ch);
        }
        else
        {
            result.push_back(static_cast<char>(ch));
        }
    }
    return result;
}

void WriteScore(std::ostream& out, const RegionScore& score)
{
    std::print(out, R"("matches":{},"comparisons":{},"equality_rate":{},"baseline":{},"gain":{},"supported":{})",
               score.matches, score.comparisons, score.equalityRate, score.backgroundRate, score.gain, score.supported);
}

void WriteRegion(std::ostream& out, const RegionLayouts& region)
{
    std::print(out, R"({{"range":[{},{}],"start_status":"UNRESOLVED","fixed_runs":[)", region.range.begin,
               region.range.end);
    for (const FixedRun& run : region.fixedRuns)
    {
        if (&run != &region.fixedRuns.front())
        {
            out << ',';
        }
        std::print(out, R"({{"phase":{},"length":{},"hex":"{}","count":{},"offsets":{}}})", run.phase, run.length,
                   run.hex, run.count, run.offsets);
    }
    out << R"(],"layouts":[)";
    for (const RecordLayout& layout : region.layouts)
    {
        if (&layout != &region.layouts.front())
        {
            out << ',';
        }
        std::print(out, R"({{"basis":"{}","start":{},"count":{},"prefix":[{},{}],"suffix":[{},{}],"preview":{}}})",
                   BasisName(layout.basis), layout.start, layout.recordCount, layout.prefix.begin, layout.prefix.end,
                   layout.suffix.begin, layout.suffix.end, layout.preview);
    }
    out << "]}";
}

void WritePeriod(std::ostream& out, const PeriodResult& period)
{
    std::print(out, R"({{"period_bytes":{},"votes":{{"1":{},"2":{},"4":{}}},"evidence":"{}","multiple_of":)",
               period.period, period.votes[0], period.votes[1], period.votes[2], EvidenceName(period.evidence));
    out << (period.multipleOf ? std::to_string(*period.multipleOf) : "null") << ',';
    WriteScore(out, period.global);
    const auto rate = [](std::optional<double> value) { return value ? std::format("{}", *value) : "null"; };
    std::print(out, R"(,"neighbor_rates":[{},{}],"segments":[)", rate(period.neighborRates[0]),
               rate(period.neighborRates[1]));
    for (const RegionScore& score : period.segments)
    {
        if (&score != &period.segments.front())
        {
            out << ',';
        }
        std::print(out, R"({{"range":[{},{}],)", score.range.begin, score.range.end);
        WriteScore(out, score);
        out << '}';
    }
    out << R"(],"regions":[)";
    for (const RegionLayouts& region : period.regions)
    {
        if (&region != &period.regions.front())
        {
            out << ',';
        }
        WriteRegion(out, region);
    }
    out << "]}";
}

void WriteJson(std::ostream& out, const InspectionReport& report)
{
    std::print(out, R"({{"algorithm":"inspect-fixed-v0","input":{{"name":"{}","size_bytes":{}}},)",
               EscapeName(FileName(report.name)), report.sizeBytes);
    std::print(out, R"("search":{{"max_period":{},"effective_max":{},"exhaustive":{},"truncated":{}}},)",
               report.maxPeriod, report.effectiveMax, report.exhaustive, report.truncated);
    std::print(out, R"("status":"{}","periods":[)", StatusName(report.status));
    for (const PeriodResult& period : report.periods)
    {
        if (&period != &report.periods.front())
        {
            out << ',';
        }
        WritePeriod(out, period);
    }
    out << "]}\n";
}

void Preview(std::ostream& out, const RegionLayouts& region, std::uint32_t period)
{
    std::println(out, "\nPeriod {} in [{}, {})  Start unresolved", period, region.range.begin, region.range.end);
    for (const FixedRun& run : region.fixedRuns | std::views::take(3))
    {
        std::println(out, "  Fixed {}{} at {} ({} occurrences)", run.hex.substr(0, 95), run.length > 32 ? " ..." : "",
                     run.offsets, run.count);
    }
    for (const RecordLayout& layout : region.layouts)
    {
        std::println(out, "  {}  start {}  records {}  prefix {} B  suffix {} B", BasisName(layout.basis), layout.start,
                     layout.recordCount, layout.prefix.Size(), layout.suffix.Size());
        std::uint64_t start = layout.start;
        for (const std::string& hex : layout.preview)
        {
            std::println(out, "    [{}, {})  {}{}", start, start + period, hex, period > 32 ? " ..." : "");
            start += period;
        }
    }
}

void WriteText(std::ostream& out, const InspectionReport& report)
{
    std::println(out, "{}  {} bytes  {}", FileName(report.name), report.sizeBytes, StatusName(report.status));
    if (report.status == InspectionStatus::InsufficientData)
    {
        std::println(out, "At least 6 bytes are needed for three periods.");
        return;
    }
    if (report.status == InspectionStatus::NoSignal)
    {
        std::println(out, "All bytes are identical. No period can be distinguished.");
        return;
    }
    std::println(out, "Search 2..{} bytes, {} lengths checked", report.effectiveMax, report.periods.size());
    if (report.status == InspectionStatus::NoCandidate)
    {
        std::println(out, "No supported period found.");
        return;
    }
    std::println(out, "Period  Equal pairs       Rate     Gain      Evidence");
    for (const PeriodResult& p : report.periods | std::views::take(5))
    {
        if (p.evidence == PeriodEvidence::Rejected)
        {
            break;
        }
        std::println(out, "{:6}  {:16}  {:5.2f}%  {:+6.2f} pp  {}{}", p.period,
                     std::format("{}/{}", p.global.matches, p.global.comparisons), 100 * p.global.equalityRate,
                     100 * p.global.gain, EvidenceName(p.evidence),
                     p.multipleOf ? std::format(" (multiple of {})", *p.multipleOf) : "");
    }
    const PeriodResult& first = report.periods.front();
    for (const RegionLayouts& region : first.regions)
    {
        Preview(out, region, first.period);
    }
}

// Create the temporary file exclusively. A same-directory hard link
// publishes the complete bytes only if the destination is still free.
Result<void> WriteFile(const std::filesystem::path& path, const InspectionReport& report, bool json)
{
    std::filesystem::path temporary = path;
    temporary += std::format(".{}.tmp", std::random_device{}());
    std::ofstream file(temporary, std::ios::binary | std::ios::noreplace);
    if (!file)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    struct Cleanup
    {
        const std::filesystem::path& path;
        std::ofstream& file;

        ~Cleanup()
        {
            if (file.is_open())
            {
                file.close();
            }
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    } cleanup{temporary, file};
    (json ? WriteJson : WriteText)(file, report);
    file.close();
    if (!file)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    std::error_code error;
    std::filesystem::create_hard_link(temporary, path, error);
    if (error)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    return {};
}
} // namespace

InspectCommand::InspectCommand() : TypedCommand(CommandSpec({"inspect"}, "Inspect a raw byte stream"), Help)
{
}

Result<void> InspectCommand::Execute(const InspectOptions& options, const CommandContext& context) const
{
    const Inspector inspector(context.Engine());
    const Result<InspectionReport> report =
        inspector.Run({options.input, static_cast<std::uint32_t>(options.maxPeriod)});
    if (!report)
    {
        return std::unexpected(report.error());
    }
    const bool file = !options.output.empty() && options.output != "-";
    const bool json = options.format == InspectFormat::Json || (file && options.format == InspectFormat::Automatic);
    if (file)
    {
        return WriteFile(options.output, *report, json);
    }
    (json ? WriteJson : WriteText)(context.Output(), *report);
    if (!context.Output())
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    return {};
}
} // namespace protolens::cli
