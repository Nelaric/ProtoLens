// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Present evidence and publish new files without overwriting.
 */
module protolens.cli.commands.message.writer;

import std;
import protolens.core.result;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.cli.command;
import protolens.analysis.message.boundary.length.discovery;

namespace protolens::cli
{
namespace
{
using namespace analysis::message::boundary;

std::string_view StatusName(BoundaryStatus status)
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

std::string_view Strength(Support support)
{
    constexpr std::array names{"STRONG", "SUPPORTED", "WEAK"};
    return names[std::to_underlying(support)];
}

std::string_view Encoding(IntegerEncoding encoding)
{
    constexpr std::array names{"UINT8", "UINT16_LE", "UINT16_BE", "UINT32_LE", "UINT32_BE"};
    return names[std::to_underlying(encoding)];
}

std::string_view StopName(RecordStatus stop)
{
    constexpr std::array names{"COMPLETE",       "NEED_MORE_DATA", "TRUNCATED",
                               "INVALID_LENGTH", "OVERFLOW",       "LIMIT_EXCEEDED"};
    return names[std::to_underlying(stop)];
}

template <class T, class TWrite> void Array(std::ostream& out, const std::vector<T>& values, TWrite write)
{
    out << '[';
    for (const T& value : values)
    {
        if (&value != &values.front())
        {
            out << ',';
        }
        write(out, value);
    }
    out << ']';
}

double Ratio(std::uint64_t count, std::uint64_t total)
{
    return static_cast<double>(count) / static_cast<double>(total);
}

void Field(std::ostream& out, const LengthFieldRule& rule)
{
    std::print(out, R"("offset":{},"encoding":"{}","unit":{},"bias":{})", rule.offset, Encoding(rule.encoding),
               rule.unit, rule.bias);
}

void WriteRule(std::ostream& out, const RuleObservation& observation)
{
    std::print(out, R"({{"evidence":"{}",)", Strength(observation.support));
    if (const FixedLengthRule* fixed = std::get_if<FixedLengthRule>(&observation.rule))
    {
        std::print(out, R"("kind":"FIXED_LENGTH","length":{},"basis":"{}"}})", fixed->length,
                   BasisName(std::get<LayoutBasis>(observation.detail)));
        return;
    }
    out << R"("kind":"LENGTH_FIELD",)";
    Field(out, std::get<LengthFieldRule>(observation.rule));
    const LengthEvidence& e = std::get<LengthEvidence>(observation.detail);
    std::print(out, R"(,"marker_votes":{},"stop":"{}","stop_offset":{},"validation_records":{},"size_changes":{})",
               e.votes, StopName(e.stop), e.stopOffset, e.validation, e.validationChanges);
    std::print(out, R"(,"matches":{},"trials":{},"control_matches":{},"control_trials":{},"feature":)", e.matches,
               e.trials, e.controls, e.controlTrials);
    if (e.markerOffset)
    {
        std::print(out, R"({{"offset":{},"byte":{}}})", *e.markerOffset, *e.markerByte);
    }
    else
    {
        out << "null";
    }
    std::print(out, R"(,"validation_start":{},"columns":)", e.validationStart);
    Array(out, e.columns,
          [](std::ostream& stream, const ColumnEvidence& c)
          {
              std::print(
                  stream,
                  R"({{"offset":{},"observations":{},"distinct":{},"entropy":{},"equality_rate":{},"baseline":{}}})",
                  c.offset, c.observations, c.distinct, c.entropy, c.equalityRate, c.backgroundRate);
          });
    out << '}';
}

void WriteGroup(std::ostream& out, const FramingHypothesis& hypothesis, std::size_t id, std::uint64_t size)
{
    const FramingRegion& region = hypothesis.region;
    const LengthStatistics& lengths = region.lengths;
    std::print(out, R"({{"id":{},"evidence":"{}","region":{{"range":[{},{}],"prefix":[{},{}],"suffix":[{},{}],)", id,
               Strength(hypothesis.rules.front().support), region.range.begin, region.range.end, region.prefix.begin,
               region.prefix.end, region.suffix.begin, region.suffix.end);
    std::print(out, R"("start":{},"record_count":{},"covered_bytes":{},"coverage":{},"region_coverage":{}}},)",
               region.prefix.end, lengths.count, lengths.total, Ratio(lengths.total, size),
               Ratio(lengths.total, region.range.Size()));
    std::print(out, R"("lengths":{{"minimum":{},"maximum":{},"mean":{},"distinct":{},"distinct_capped":{}}},"rules":)",
               lengths.minimum, lengths.maximum, Ratio(lengths.total, lengths.count), lengths.distinct, lengths.capped);
    Array(out, hypothesis.rules, WriteRule);
    out << R"(,"preview":)";
    Array(out, region.records,
          [](std::ostream& stream, const RecordObservation& record) {
              std::print(stream, R"({{"range":[{},{}],"hex":"{}"}})", record.range.begin, record.range.end,
                         record.preview);
          });
    out << R"(,"ambiguities":[)";
    if (hypothesis.ambiguousOffset)
    {
        std::set<std::uint32_t> widths;
        for (const RuleObservation& observation : hypothesis.rules)
        {
            const LengthFieldRule* field = std::get_if<LengthFieldRule>(&observation.rule);
            if (field && field->offset == *hypothesis.ambiguousOffset)
            {
                widths.insert(Width(field->encoding));
            }
        }
        std::print(out, R"({{"kind":"FIELD_WIDTH","offset":{},"possible_widths":{}}})", *hypothesis.ambiguousOffset,
                   std::vector<std::uint32_t>(widths.begin(), widths.end()));
    }
    out << R"(],"suggestions":[)";
    if (hypothesis.probeValue)
    {
        std::print(out, R"({{"kind":"DISTINGUISH_FIELD_WIDTH","field_value":{}}})", *hypothesis.probeValue);
    }
    out << "]}";
}

void WriteJson(std::ostream& out, const BoundaryReport& report)
{
    const FixedDiscovery& fixed = report.fixed;
    const LengthDiscovery& length = report.length;
    std::print(out, R"({{"algorithm":"message-boundary-v1","input":{{"name":"{}","size_bytes":{}}},"status":"{}",)",
               EscapeName(FileName(report.name)), report.sizeBytes, StatusName(report.status));
    std::print(out, R"("search":{{"fixed":{{"max_period":{},"effective_max":{},"exhaustive":{},"truncated":{}}},)",
               fixed.maxPeriod, fixed.effectiveMax, fixed.exhaustive, fixed.truncated);
    std::print(out,
               R"("length_field":{{"max_start":{},"max_offset":{},"units":{},"direct_bias_range":[0,{}],"encodings":[)",
               StartCount - 1, MaxOffset, LengthUnits, MaxBias);
    for (const IntegerEncoding encoding : Encodings)
    {
        std::print(out, R"({}"{}")", encoding == Encodings.front() ? "" : ",", Encoding(encoding));
    }
    std::print(out, R"(],"sample_bytes":{},"verification_limit":{},"truncated":{},"limits":{}}}}},)",
               length.sampleBytes, VerificationLimit, length.truncated, length.limits);
    std::print(out, R"("discovery":{{"fixed":{{"status":"{}","periods":)", StatusName(fixed.status));
    Array(out, fixed.periods, WritePeriod);
    std::print(out, R"(}},"length_field":{{"status":"{}","tested":{},"markers":{},"anchored":{},"shortlisted":{},)",
               StatusName(length.status), length.tested, length.markerCount, length.anchored, length.shortlisted);
    out << R"("marker_samples":)";
    Array(out, length.markers,
          [](std::ostream& stream, const MarkerObservation& marker) {
              std::print(stream, R"({{"hex":"{}","count":{},"offsets":{}}})", marker.hex, marker.count, marker.offsets);
          });
    std::print(out, R"(,"sampled":{},"verified":{},"rejected":{},"counterexamples":)", length.sampled, length.verified,
               length.rejected);
    Array(out, length.counterexamples,
          [](std::ostream& stream, const Counterexample& item)
          {
              std::print(stream, R"({{"start":{},"failure_offset":{},"reason":"{}","rule":{{)", item.start, item.offset,
                         StopName(item.reason));
              Field(stream, item.rule);
              stream << "}}";
          });
    out << R"(,"divergences":)";
    Array(out, length.divergences,
          [](std::ostream& stream, const Divergence& d)
          {
              std::print(stream, R"({{"start":{},"next":[{},{}],"first":{{)", d.start, d.left, d.right);
              Field(stream, d.first);
              stream << R"(},"second":{)";
              Field(stream, d.second);
              stream << "}}";
          });
    out << R"(}},"hypotheses":)";
    std::size_t id = 0;
    Array(out, report.hypotheses, [&](std::ostream& stream, const FramingHypothesis& group)
          { WriteGroup(stream, group, ++id, report.sizeBytes); });
    out << "}\n";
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

void WriteText(std::ostream& out, const BoundaryReport& report)
{
    const FixedDiscovery& fixed = report.fixed;
    const LengthDiscovery& length = report.length;
    std::println(out, "{}  {} bytes  {}", FileName(report.name), report.sizeBytes, StatusName(report.status));
    if (report.status == BoundaryStatus::InsufficientData || report.status == BoundaryStatus::NoSignal)
    {
        std::println(out, "{}",
                     report.status == BoundaryStatus::NoSignal ? "All bytes are identical."
                                                               : "Sample too short for three complete records.");
        return;
    }
    std::println(out, "Fixed periods  {} tested, upper bound {}{}", fixed.periods.size(), fixed.effectiveMax,
                 fixed.truncated ? " (limited)" : "");
    std::println(out, "Length fields  {} direct, {} anchored, {} verified{}", length.tested, length.anchored,
                 length.verified, length.truncated ? " (limited)" : "");
    if (length.truncated)
    {
        std::println(out, "  Limits reached  {}", length.limits);
    }
    if (fixed.status == BoundaryStatus::Candidates || fixed.status == BoundaryStatus::LocalOnly)
    {
        std::println(out, "\nPeriod  Equal pairs       Rate     Gain      Evidence");
        for (const PeriodResult& p : fixed.periods | std::views::take(5))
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
        const PeriodResult& first = fixed.periods.front();
        for (const RegionLayouts& region : first.regions)
        {
            Preview(out, region, first.period);
        }
    }
    if (report.hypotheses.empty())
    {
        std::println(out, "No supported alignment found.");
    }
    else
    {
        if (report.hypotheses.front().rules.front().support == Support::Weak)
        {
            std::println(out, "\nOnly weak hypotheses. Coverage alone cannot confirm message boundaries.");
        }
        std::println(out, "\nBoundary hypotheses\n #  Method          Records   Coverage       Length   Evidence");
    }
    std::size_t id = 0;
    for (const FramingHypothesis& group : report.hypotheses | std::views::take(8))
    {
        const LengthStatistics& l = group.region.lengths;
        const RuleObservation& best = group.rules.front();
        std::println(out, "{:2}  {:14}  {:7}  {:8.2f}%  {:11}   {}", ++id,
                     std::holds_alternative<FixedLengthRule>(best.rule) ? "FIXED_LENGTH" : "LENGTH_FIELD", l.count,
                     100 * Ratio(l.total, report.sizeBytes), std::format("{}..{}", l.minimum, l.maximum),
                     Strength(best.support));
    }
    id = 0;
    for (const FramingHypothesis& group : report.hypotheses | std::views::take(3))
    {
        const FramingRegion& r = group.region;
        std::println(out, "\nHypothesis {}  [{}, {})  start {}  prefix {} B  suffix {} B  mean {:.2f} B", ++id,
                     r.range.begin, r.range.end, r.prefix.end, r.prefix.Size(), r.suffix.Size(),
                     Ratio(r.lengths.total, r.lengths.count));
        std::println(out, "  {} covered bytes, {}{} distinct lengths", r.lengths.total, r.lengths.distinct,
                     r.lengths.capped ? "+" : "");
        std::println(out, "  {}", group.rules.size() > 1 ? "Equivalent rules" : "Rule");
        for (const RuleObservation& observation : group.rules)
        {
            if (const FixedLengthRule* fixedRule = std::get_if<FixedLengthRule>(&observation.rule))
            {
                std::println(out, "    {} bytes  {}", fixedRule->length,
                             BasisName(std::get<LayoutBasis>(observation.detail)));
                continue;
            }
            const LengthFieldRule& field = std::get<LengthFieldRule>(observation.rule);
            const LengthEvidence& e = std::get<LengthEvidence>(observation.detail);
            std::println(out, "    {}  offset {}  x {} {:+}  {}  {} votes", Encoding(field.encoding), field.offset,
                         field.unit, field.bias, Strength(observation.support), e.votes);
            if (e.trials)
            {
                std::println(out, "      Held-out matches {}/{}  shifted controls {}/{}", e.matches, e.trials,
                             e.controls, e.controlTrials);
            }
            else
            {
                std::println(out, "      No independent marker validation");
            }
            if (e.stop != RecordStatus::Complete)
            {
                std::println(out, "      {} at offset {}", StopName(e.stop), e.stopOffset);
            }
        }
        for (const RecordObservation& record : r.records)
        {
            std::println(out, "    [{}, {})  {}{}", record.range.begin, record.range.end, record.preview,
                         record.range.Size() > 32 ? " ..." : "");
        }
        if (group.probeValue)
        {
            std::println(out,
                         "  Field width unresolved at offset {}. Test a known record with a length field value of {}.",
                         *group.ambiguousOffset, *group.probeValue);
        }
    }
    if (!length.counterexamples.empty())
    {
        const Counterexample& failure = length.counterexamples.front();
        std::println(out, "\nRejected {} at offset {}: {}", Encoding(failure.rule.encoding), failure.offset,
                     StopName(failure.reason));
    }
    if (!length.divergences.empty())
    {
        const Divergence& first = length.divergences.front();
        std::println(out, "\nFirst divergence for competing rules at {}: {} predicts {}, {} predicts {}", first.start,
                     Encoding(first.first.encoding), first.left, Encoding(first.second.encoding), first.right);
    }
}

// Create the temporary file exclusively. A same-directory hard link
// publishes the complete bytes only if the destination is still free.
Result<void> WriteFile(const std::filesystem::path& path, const BoundaryReport& report, bool json)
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

Result<void> WriteBoundaryReport(const BoundaryReport& report, std::ostream& out, const std::filesystem::path& path,
                                 bool json)
{
    if (!path.empty())
    {
        return WriteFile(path, report, json);
    }
    (json ? WriteJson : WriteText)(out, report);
    if (!out)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    return {};
}
} // namespace protolens::cli
