// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Present evidence and publish new files without overwriting.
 */
module protolens.cli.commands.message.writer;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.fixed.period;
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

class ReportFormat
{
protected:
    static std::string_view StatusName(BoundaryStatus status)
    {
        constexpr std::array names{"INSUFFICIENT_DATA", "NO_SIGNAL", "NO_CANDIDATE", "LOCAL_ONLY", "CANDIDATES"};
        return names[std::to_underlying(status)];
    }

    static std::string_view EvidenceName(PeriodEvidence evidence)
    {
        constexpr std::array names{"DISTRIBUTED", "SHORT_SAMPLE", "LOCAL", "REJECTED"};
        return names[std::to_underlying(evidence)];
    }

    static std::string_view BasisName(LayoutBasis basis)
    {
        return basis == LayoutBasis::FixedPrefix ? "FIXED_PREFIX" : "FIXED_SUFFIX";
    }

    static std::string FileName(const std::filesystem::path& path)
    {
        const std::u8string bytes = path.u8string();
        return std::string(bytes.begin(), bytes.end());
    }

    static std::string EscapeName(std::string_view name)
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

    static std::string_view Strength(Support support)
    {
        constexpr std::array names{"STRONG", "SUPPORTED", "WEAK"};
        return names[std::to_underlying(support)];
    }

    static std::string_view Encoding(IntegerEncoding encoding)
    {
        constexpr std::array names{"UINT8", "UINT16_LE", "UINT16_BE", "UINT32_LE", "UINT32_BE"};
        return names[std::to_underlying(encoding)];
    }

    static std::string_view StopName(RecordStatus stop)
    {
        constexpr std::array names{"COMPLETE",         "NEED_MORE_DATA", "TRUNCATED",
                                   "INVALID_ENCODING", "INVALID_ESCAPE", "MARKER_MISMATCH",
                                   "INVALID_LENGTH",   "OVERFLOW",       "LIMIT_EXCEEDED"};
        return names[std::to_underlying(stop)];
    }

    template <class T, class TWrite> static void Array(std::ostream& out, const std::vector<T>& values, TWrite write)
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

    static double Ratio(std::uint64_t count, std::uint64_t total)
    {
        return total ? static_cast<double>(count) / static_cast<double>(total) : 0.0;
    }

    static std::string_view Kind(const FramingRule& rule)
    {
        if (std::holds_alternative<FixedLengthRule>(rule))
            return "FIXED_LENGTH";
        if (std::holds_alternative<LengthFieldRule>(rule))
            return "LENGTH_FIELD";
        if (std::holds_alternative<VarIntRule>(rule))
            return "VARINT";
        if (std::holds_alternative<DelimiterRule>(rule))
            return "DELIMITER";
        if (std::holds_alternative<MarkerRule>(rule))
            return "MARKER";
        return "ESCAPED_LENGTH";
    }

    static std::string_view Mode(const MarkerRule& marker)
    {
        return marker.Prefix() ? (marker.Suffix() ? "PAIRED" : "PREFIX") : "SUFFIX";
    }

    static std::string_view EscapeName(EscapeMode mode)
    {
        constexpr std::array names{"PREFIX", "DOUBLED", "SUBSTITUTION"};
        return names[std::to_underlying(mode)];
    }

    static std::string_view Origin(const LengthFormula& formula)
    {
        return formula.origin == LengthOrigin::RecordStart ? "RECORD_START" : "FIELD_END";
    }

    static std::string_view Question(AmbiguityKind kind)
    {
        constexpr std::array names{"FIELD_WIDTH",       "INTEGER_ENCODING", "LENGTH_ORIGIN",   "DELIMITER_WIDTH",
                                   "MARKER_ROLE",       "MARKER_COLLISION", "ESCAPE_OVERHEAD", "ESCAPE_MAPPING",
                                   "FIXED_OR_VARIABLE", "PAYLOAD_LAYOUT",   "NESTED_STRUCTURE"};
        return names[std::to_underlying(kind)];
    }

    static std::string Suggestion(const Ambiguity& item)
    {
        if (item.probe)
        {
            return std::format("Test a known record with a length field value of {}.", *item.probe);
        }
        switch (item.kind)
        {
        case AmbiguityKind::LengthOrigin:
            return "Change the encoded width while keeping the header layout.";
        case AmbiguityKind::DelimiterWidth:
            return "Capture the shorter terminator without the longer sequence.";
        case AmbiguityKind::MarkerRole:
            return "Compare a record with independently known start and end.";
        case AmbiguityKind::MarkerCollision:
            return "Capture a payload containing the candidate marker.";
        case AmbiguityKind::EscapeOverhead:
            return "Keep the logical size and change the number of stuffed bytes.";
        case AmbiguityKind::EscapeMapping:
            return "Compare against known unescaped content.";
        case AmbiguityKind::FixedOrVariable:
            return "Change the payload length.";
        case AmbiguityKind::PayloadLayout:
            return "Vary the optional header or trailer.";
        case AmbiguityKind::NestedStructure:
            return "Vary the number of children per parent.";
        default:
            return "Capture a wider integer.";
        }
    }

    static std::string_view SuggestionKind(AmbiguityKind kind)
    {
        return kind == AmbiguityKind::FieldWidth ? "DISTINGUISH_FIELD_WIDTH" : Question(kind);
    }

    struct Family
    {
        std::string_view name;
        const SearchSummary& summary;
        std::size_t limit;
    };

    static std::array<Family, 6> Families(const BoundaryReport& report)
    {
        return {Family{"length_field", report.length, AnalysisBudget::Fields},
                Family{"varint", report.varint, AnalysisBudget::VarInts},
                Family{"delimiter", report.delimiter, AnalysisBudget::Delimiters},
                Family{"marker", report.marker, AnalysisBudget::Markers},
                Family{"escaped_length", report.escaped, AnalysisBudget::Escapes},
                Family{"nested", report.nested, AnalysisBudget::Parents}};
    }
};
class JsonReportWriter final : private ReportFormat
{
public:
    static void Write(std::ostream& out, const BoundaryReport& report)
    {
        const FixedDiscovery& fixed = report.fixed;
        std::print(out, R"({{"input":{{"name":"{}","size_bytes":{}}},"status":"{}",)",
                   EscapeName(FileName(report.name)), report.sizeBytes, StatusName(report.status));
        std::print(out, R"("search":{{"fixed":{{"max_period":{},"effective_max":{},"exhaustive":{},"truncated":{}}})",
                   fixed.maxPeriod, fixed.effectiveMax, fixed.exhaustive, fixed.truncated);
        for (const Family& family : Families(report))
        {
            std::print(out, R"(,"{}":{{"{}":{},"truncated":{},"limits":{})", family.name,
                       family.name == "nested" ? "parent_group_limit" : "verification_limit", family.limit,
                       !family.summary.limits.empty(), family.summary.limits);
            if (family.name == "length_field" || family.name == "varint")
            {
                std::print(out,
                           R"(,"max_start":{},"max_offset":{},"units":{},"direct_bias_range":[0,{}],"encodings":[)",
                           StartCount - 1, MaxOffset, LengthUnits, MaxBias);
                if (family.name == "length_field")
                {
                    for (const IntegerEncoding encoding : Encodings)
                    {
                        std::print(out, R"({}"{}")", encoding == Encodings.front() ? "" : ",", Encoding(encoding));
                    }
                }
                else
                {
                    out << R"("ULEB128")";
                }
                out << ']';
            }
            if (family.name == "nested")
            {
                std::print(out, R"(,"max_depth":{},"sample_limit":{},"byte_limit":{})", AnalysisBudget::Depth,
                           AnalysisBudget::Samples, AnalysisBudget::PayloadBytes);
            }
            out << '}';
        }
        std::print(out,
                   R"(,"sample_bytes":{},"max_pattern_width":{}}},"discovery":{{"fixed":{{"status":"{}","periods":)",
                   report.sampleBytes, MaxPatternWidth, StatusName(fixed.status));
        Array(out, fixed.periods, WritePeriod);
        std::print(out, R"(}},"patterns":{{"repeated_unit_bytes":{},"count":{},"truncated":{},"samples":)",
                   report.repeatedUnit ? std::to_string(*report.repeatedUnit) : "null", report.patternCount,
                   report.patternsLimited);
        Array(out, report.patterns,
              [](std::ostream& stream, const PatternObservation& pattern) {
                  std::print(stream, R"({{"hex":"{}","count":{},"offsets":{}}})", pattern.hex, pattern.count,
                             pattern.offsets);
              });
        out << '}';
        for (const Family& family : Families(report))
        {
            const SearchSummary& s = family.summary;
            std::print(
                out,
                R"(,"{}":{{"status":"{}","tested":{},"anchored":{},"shortlisted":{},"sampled":{},"verified":{},"rejected":{})",
                family.name, StatusName(s.status), s.tested, s.anchored, s.shortlisted, s.sampled, s.verified,
                s.rejected);
            if (family.name == "nested")
            {
                std::print(out, R"(,"sampled_bytes":{})", report.nestedBytes);
            }
            out << '}';
        }
        out << R"(},"counterexamples":)";
        Array(out, report.counterexamples,
              [](std::ostream& stream, const Counterexample& item)
              {
                  std::print(stream, R"({{"start":{},"failure_offset":{},"reason":"{}","rule":{{)", item.start,
                             item.offset, StopName(item.reason));
                  Parameters(stream, item.rule);
                  stream << "}}";
              });
        std::print(out, R"(,"divergences_limited":{},"divergences":)", report.divergencesLimited);
        Array(out, report.divergences,
              [](std::ostream& stream, const Divergence& d)
              {
                  std::print(stream, R"({{"start":{},"next":[{},{}],"first":{{)", d.start, d.left, d.right);
                  Parameters(stream, d.first);
                  stream << R"(},"second":{)";
                  Parameters(stream, d.second);
                  stream << "}}";
              });
        out << R"(,"hypotheses":)";
        std::size_t id = 0;
        Array(out, report.hypotheses, [&](std::ostream& stream, const FramingHypothesis& group)
              { WriteGroup(stream, group, ++id, report.sizeBytes); });
        out << "}\n";
    }

private:
    static void WriteScore(std::ostream& out, const RegionScore& score)
    {
        std::print(out, R"("matches":{},"comparisons":{},"equality_rate":{},"baseline":{},"gain":{},"supported":{})",
                   score.matches, score.comparisons, score.equalityRate, score.backgroundRate, score.gain,
                   score.supported);
    }

    static void WriteRegion(std::ostream& out, const RegionLayouts& region)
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
                       BasisName(layout.basis), layout.start, layout.recordCount, layout.prefix.begin,
                       layout.prefix.end, layout.suffix.begin, layout.suffix.end, layout.preview);
        }
        out << "]}";
    }

    static void WritePeriod(std::ostream& out, const PeriodResult& period)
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

    static void Parameters(std::ostream& out, const FramingRule& rule)
    {
        std::print(out, R"("kind":"{}")", Kind(rule));
        if (const FixedLengthRule* fixed = std::get_if<FixedLengthRule>(&rule))
        {
            std::print(out, R"(,"length":{})", fixed->length);
        }
        else if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
        {
            std::print(out, R"(,"delimiter":"{}","width":{})", WireBytes::Hex(delimiter->delimiter.Bytes()),
                       delimiter->delimiter.Size());
        }
        else if (const MarkerRule* marker = std::get_if<MarkerRule>(&rule))
        {
            std::print(out, R"(,"mode":"{}")", Mode(*marker));
            if (marker->Prefix())
                std::print(out, R"(,"prefix":"{}")", WireBytes::Hex(marker->Prefix()->Bytes()));
            if (marker->Suffix())
                std::print(out, R"(,"suffix":"{}")", WireBytes::Hex(marker->Suffix()->Bytes()));
        }
        else if (const EscapedLengthRule* escaped = std::get_if<EscapedLengthRule>(&rule))
        {
            out << R"(,"base":{)";
            std::visit([&](const auto& base) { Parameters(out, base); }, escaped->base);
            const EscapeRule& escape = escaped->escape;
            std::print(out, R"(}},"escape":{{"mode":"{}","prefix":"{:02X}","codes":"{}","scope":"PAYLOAD"}})",
                       EscapeName(escape.mode), std::to_integer<unsigned>(escape.prefix), WireBytes::Hex(escape.codes));
            std::print(out, R"(,"layout":{{"header_extra":{},"trailer":"{}"}})", escaped->headerExtra,
                       escaped->trailer ? WireBytes::Hex(escaped->trailer->Bytes()) : "");
        }
        else
        {
            const LengthFieldRule* fixedField = std::get_if<LengthFieldRule>(&rule);
            const LengthFormula& formula = fixedField ? fixedField->formula : std::get<VarIntRule>(rule).formula;
            std::print(out, R"(,"offset":{},"encoding":"{}","origin":"{}","unit":{},"bias":{})",
                       fixedField ? fixedField->field.offset : std::get<VarIntRule>(rule).field.offset,
                       fixedField ? Encoding(fixedField->field.encoding) : "ULEB128", Origin(formula), formula.unit,
                       formula.bias);
        }
    }

    static void WriteRule(std::ostream& out, const RuleObservation& observation, std::size_t id)
    {
        std::print(out, R"({{"id":{},"evidence":"{}",)", id, Strength(observation.support));
        Parameters(out, observation.Rule());
        if (const FixedObservation* fixed = std::get_if<FixedObservation>(&observation.detail))
        {
            std::print(out, R"(,"basis":"{}"}})", BasisName(fixed->basis));
            return;
        }
        if (const DelimiterObservation* delimiter = std::get_if<DelimiterObservation>(&observation.detail))
        {
            std::print(out, R"(,"empty_payloads":{})", delimiter->empty);
        }
        if (const MarkerObservation* marker = std::get_if<MarkerObservation>(&observation.detail))
        {
            std::print(out, R"(,"conflicts":{},"unmatched":{})", marker->conflicts, marker->unmatched);
        }
        if (const VarIntObservation* variable = std::get_if<VarIntObservation>(&observation.detail))
        {
            std::print(out, R"(,"width_counts":{})", variable->widths);
        }
        if (const EscapedLengthObservation* stuffed = std::get_if<EscapedLengthObservation>(&observation.detail))
        {
            const EscapeStatistics& s = stuffed->escapes;
            std::print(
                out,
                R"(,"width_counts":{},"statistics":{{"escape_count":{},"extra_bytes":{},"changed_records":{},"unchanged_records":{},)",
                stuffed->widths, s.overhead, s.overhead, s.changed, s.unchanged);
            std::print(
                out,
                R"("raw_matches":{},"corrected_matches":{},"improvements":{},"cost_changes":{},"logical_preview_lengths":{}}})",
                s.rawMatches, s.corrected, s.improvements, s.variations, s.logicalLengths);
        }
        const ValidationEvidence& e = *observation.Validation();
        std::print(out, R"(,"wide_validation":{})", e.wideValidation);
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
        Array(
            out, e.columns,
            [](std::ostream& stream, const ColumnEvidence& c)
            {
                std::print(
                    stream,
                    R"({{"offset":{},"observations":{},"distinct":{},"entropy":{},"equality_rate":{},"baseline":{}}})",
                    c.offset, c.observations, c.distinct, c.entropy, c.equalityRate, c.backgroundRate);
            });
        out << '}';
    }

    static void WriteRange(std::ostream& out, const ByteRange& range)
    {
        std::print(out, "[{},{}]", range.begin, range.end);
    }

    static void WriteNested(std::ostream& out, const NestedStructure& item)
    {
        std::print(
            out,
            R"({{"parent_rule_id":{},"level":{},"evidence":"{}","layout":{{"after_field":{},"header":{},"trailer":{}}},"rule":{{)",
            item.parentRule, item.level, Strength(item.support), item.layout.afterField, item.layout.header,
            item.layout.trailer);
        Parameters(out, item.rule);
        out << R"(},"equivalent_rules":)";
        Array(out, item.alternatives,
              [](std::ostream& stream, const FramingRule& other)
              {
                  stream << '{';
                  Parameters(stream, other);
                  stream << '}';
              });
        std::print(out, R"(,"control_matches":{},"minimum":{},"maximum":{},"distinct":{},"distinct_capped":{})",
                   item.controls, item.lengths.minimum, item.lengths.maximum, item.lengths.distinct,
                   item.lengths.capped);
        std::print(
            out,
            R"(,"parents":{},"matched":{},"validation":{},"confirmed":{},"payload_bytes":{},"record_count":{},"covered_bytes":{},"coverage":{})",
            item.parents, item.matched, item.validation, item.confirmed, item.payloadBytes, item.lengths.count,
            item.lengths.total, Ratio(item.lengths.total, item.payloadBytes));
        out << R"(,"counts":{)";
        bool comma = false;
        for (const auto& [children, parents] : item.counts)
        {
            std::print(out, R"({}"{}":{})", comma ? "," : "", children, parents);
            comma = true;
        }
        out << R"(},"unexplained":)";
        Array(out, item.failures, WriteRange);
        out << R"(,"examples":)";
        Array(out, item.examples,
              [](std::ostream& stream, const NestedExample& example)
              {
                  stream << R"({"parent":)";
                  WriteRange(stream, example.parent);
                  stream << R"(,"payload":)";
                  WriteRange(stream, example.payload);
                  stream << R"(,"records":)";
                  Array(stream, example.records, WriteRange);
                  stream << '}';
              });
        out << R"(,"nested_structures":)";
        Array(out, item.children, WriteNested);
        out << '}';
    }

    static void WriteGroup(std::ostream& out, const FramingHypothesis& hypothesis, std::size_t id, std::uint64_t size)
    {
        const FramingRegion& region = hypothesis.region;
        const LengthStatistics& lengths = region.lengths;
        std::print(out, R"({{"id":{},"evidence":"{}","region":{{"range":[{},{}],"prefix":[{},{}],"suffix":[{},{}],)",
                   id, Strength(hypothesis.rules.front().support), region.range.begin, region.range.end,
                   region.prefix.begin, region.prefix.end, region.suffix.begin, region.suffix.end);
        std::print(out, R"("start":{},"record_count":{},"covered_bytes":{},"coverage":{},"region_coverage":{}}},)",
                   region.prefix.end, lengths.count, lengths.total, Ratio(lengths.total, size),
                   Ratio(lengths.total, region.range.Size()));
        std::print(
            out, R"("lengths":{{"minimum":{},"maximum":{},"mean":{},"distinct":{},"distinct_capped":{}}},"rules":)",
            lengths.minimum, lengths.maximum, Ratio(lengths.total, lengths.count), lengths.distinct, lengths.capped);
        std::size_t ruleId = 0;
        Array(out, hypothesis.rules,
              [&](std::ostream& stream, const RuleObservation& item) { WriteRule(stream, item, ++ruleId); });
        out << R"(,"preview":)";
        Array(out, region.records,
              [](std::ostream& stream, const RecordObservation& record) {
                  std::print(stream, R"({{"range":[{},{}],"hex":"{}"}})", record.range.begin, record.range.end,
                             record.preview);
              });

        out << R"(,"ambiguities":)";
        Array(out, hypothesis.ambiguities,
              [](std::ostream& stream, const Ambiguity& item)
              {
                  std::print(stream, R"({{"kind":"{}","rule_id":{})", Question(item.kind), item.first);
                  if (item.second)
                      std::print(stream, R"(,"other_rule_id":{})", *item.second);
                  if (item.offset)
                      std::print(stream, R"(,"offset":{})", *item.offset);
                  if (!item.widths.empty())
                      std::print(stream, R"(,"possible_widths":{})", item.widths);
                  stream << '}';
              });
        out << R"(,"suggestions":)";
        Array(out, hypothesis.ambiguities,
              [](std::ostream& stream, const Ambiguity& item)
              {
                  std::print(stream, R"({{"kind":"{}","rule_id":{},"text":"{}")", SuggestionKind(item.kind), item.first,
                             Suggestion(item));
                  if (item.probe)
                      std::print(stream, R"(,"field_value":{})", *item.probe);
                  stream << '}';
              });
        out << R"(,"nested_structures":)";
        Array(out, hypothesis.nested, WriteNested);
        out << '}';
    }
};

class TextReportWriter final : private ReportFormat
{
public:
    static void Write(std::ostream& out, const BoundaryReport& report)
    {
        const FixedDiscovery& fixed = report.fixed;

        std::println(out, "{}  {} bytes  {}", FileName(report.name), report.sizeBytes, StatusName(report.status));
        if (report.status == BoundaryStatus::InsufficientData || report.status == BoundaryStatus::NoSignal)
        {
            std::println(out, "{}",
                         report.status == BoundaryStatus::NoSignal ? "All bytes are identical."
                                                                   : "Sample too short for three complete records.");
            return;
        }
        if (report.repeatedUnit)
        {
            std::println(out, "Exact {}-byte cycle. Repeated features do not independently confirm variable framing.",
                         *report.repeatedUnit);
        }
        std::println(out, "Fixed periods  {} tested, upper bound {}{}", fixed.periods.size(), fixed.effectiveMax,
                     fixed.truncated ? " (limited)" : "");

        for (const Family& family : Families(report))
        {
            const SearchSummary& s = family.summary;
            std::println(out, "  {:16} {} direct, {} anchored, {} verified, {} rejected", family.name, s.tested,
                         s.anchored, s.verified, s.rejected);
            if (!s.limits.empty())
                std::println(out, "    Limits reached  {}", s.limits);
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
            std::println(out, "{:2}  {:14}  {:7}  {:8.2f}%  {:11}   {}", ++id, Kind(best.Rule()), l.count,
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

                Parameters(out, observation.Rule(), "    ");
                if (const FixedObservation* fixedRule = std::get_if<FixedObservation>(&observation.detail))
                {
                    std::println(out, "      {}", BasisName(fixedRule->basis));
                    continue;
                }
                const ValidationEvidence& e = *observation.Validation();
                std::println(out, "      {}  {} votes", Strength(observation.support), e.votes);
                if (const VarIntObservation* varint = std::get_if<VarIntObservation>(&observation.detail))
                {
                    std::println(out, "      Width counts  {}", varint->widths);
                }
                if (const EscapedLengthObservation* escaped =
                        std::get_if<EscapedLengthObservation>(&observation.detail))
                {
                    const EscapeStatistics& s = escaped->escapes;
                    std::println(out, "      Escape overhead {} B in {} records, held-out matches {} -> {}", s.overhead,
                                 s.changed, s.rawMatches, s.corrected);
                }
                if (const MarkerObservation* marker = std::get_if<MarkerObservation>(&observation.detail))
                {
                    std::println(out, "      Internal heads {}  unmatched {}", marker->conflicts, marker->unmatched);
                }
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

            for (const Ambiguity& item : group.ambiguities | std::views::take(6))
            {
                std::println(out, "  {}  {}", Question(item.kind), Suggestion(item));
            }
            for (const NestedStructure& nested : group.nested)
            {
                Nested(out, nested);
            }
        }
        if (!report.counterexamples.empty())
        {
            const Counterexample& failure = report.counterexamples.front();
            std::println(out, "\nRejected {} at offset {}  {}", Kind(failure.rule), failure.offset,
                         StopName(failure.reason));
        }
        if (!report.divergences.empty())
        {
            const Divergence& first = report.divergences.front();
            std::println(out, "\nFirst divergence at {}  {} predicts {}, {} predicts {}", first.start,
                         Kind(first.first), first.left, Kind(first.second), first.right);
        }
    }

private:
    static void Preview(std::ostream& out, const RegionLayouts& region, std::uint32_t period)
    {
        std::println(out, "\nPeriod {} in [{}, {})  Start unresolved", period, region.range.begin, region.range.end);
        for (const FixedRun& run : region.fixedRuns | std::views::take(3))
        {
            std::println(out, "  Fixed {}{} at {} ({} occurrences)", run.hex.substr(0, 95),
                         run.length > 32 ? " ..." : "", run.offsets, run.count);
        }
        for (const RecordLayout& layout : region.layouts)
        {
            std::println(out, "  {}  start {}  records {}  prefix {} B  suffix {} B", BasisName(layout.basis),
                         layout.start, layout.recordCount, layout.prefix.Size(), layout.suffix.Size());
            std::uint64_t start = layout.start;
            for (const std::string& hex : layout.preview)
            {
                std::println(out, "    [{}, {})  {}{}", start, start + period, hex, period > 32 ? " ..." : "");
                start += period;
            }
        }
    }

    static void Parameters(std::ostream& out, const FramingRule& rule, std::string_view indent)
    {
        std::print(out, "{}{}  ", indent, Kind(rule));
        if (const FixedLengthRule* fixed = std::get_if<FixedLengthRule>(&rule))
        {
            std::println(out, "{} bytes", fixed->length);
        }
        else if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
        {
            std::println(out, "{}", WireBytes::Hex(delimiter->delimiter.Bytes()));
        }
        else if (const MarkerRule* marker = std::get_if<MarkerRule>(&rule))
        {
            std::println(out, "{}  {} ... {}", Mode(*marker),
                         marker->Prefix() ? WireBytes::Hex(marker->Prefix()->Bytes()) : "",
                         marker->Suffix() ? WireBytes::Hex(marker->Suffix()->Bytes()) : "");
        }
        else if (const EscapedLengthRule* escaped = std::get_if<EscapedLengthRule>(&rule))
        {
            std::println(out, "{} {:02X} {}  trailer {}", EscapeName(escaped->escape.mode),
                         std::to_integer<unsigned>(escaped->escape.prefix), WireBytes::Hex(escaped->escape.codes),
                         escaped->trailer ? WireBytes::Hex(escaped->trailer->Bytes()) : "-");
            std::visit([&](const auto& base) { Parameters(out, base, "      "); }, escaped->base);
        }
        else
        {
            const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule);
            const LengthFormula& formula = field ? field->formula : std::get<VarIntRule>(rule).formula;
            std::println(out, "{}  offset {}  {}  x {} {:+}", field ? Encoding(field->field.encoding) : "ULEB128",
                         field ? field->field.offset : std::get<VarIntRule>(rule).field.offset, Origin(formula),
                         formula.unit, formula.bias);
        }
    }

    static void Nested(std::ostream& out, const NestedStructure& item)
    {
        std::println(out, "  Nested level {}  parent rule {}  {} of {} parents  {} children  {}", item.level,
                     item.parentRule, item.matched, item.parents, item.lengths.count, Strength(item.support));
        Parameters(out, item.rule, "      ");
        for (const NestedExample& example : item.examples | std::views::take(3))
        {
            std::print(out, "      [{}, {})", example.parent.begin, example.parent.end);
            for (ByteRange child : example.records)
            {
                std::print(out, "  [{}, {})", child.begin, child.end);
            }
            out << '\n';
        }
        for (const NestedStructure& child : item.children)
        {
            Nested(out, child);
        }
    }
};
} // namespace

// Create the temporary file exclusively. A same-directory hard link
// publishes the complete bytes only if the destination is still free.
Result<void> BoundaryReportWriter::WriteFile(const std::filesystem::path& path, const BoundaryReport& report, bool json)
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
    (json ? JsonReportWriter::Write : TextReportWriter::Write)(file, report);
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

Result<void> BoundaryReportWriter::Write(const BoundaryReport& report, std::ostream& out,
                                         const std::filesystem::path& path, bool json)
{
    if (!path.empty())
    {
        return WriteFile(path, report, json);
    }
    (json ? JsonReportWriter::Write : TextReportWriter::Write)(out, report);
    if (!out)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    return {};
}
} // namespace protolens::cli
