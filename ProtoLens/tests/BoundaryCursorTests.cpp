// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise parser seams, physical coordinates and precise cuts.
 */
import std;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.pattern;
import protolens.analysis.message.boundary.matcher;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.scope;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.verification;

namespace
{
using namespace protolens::analysis::message::boundary;
using Bytes = std::vector<unsigned char>;

class CursorSuite final
{
public:
    static void Run()
    {
        Fields();
        Patterns();
        Stuffing();
        Coordinates();
        Seams();
        Comparisons();
    }

private:
    static void Check(bool valid, std::source_location where = std::source_location::current())
    {
        if (!valid)
        {
            throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
        }
    }

    static std::span<const std::byte> View(const Bytes& bytes)
    {
        return std::as_bytes(std::span(bytes));
    }

    static BytePattern Key(const Bytes& bytes)
    {
        return BytePattern(View(bytes));
    }

    static void Fields()
    {
        const std::array<std::pair<Bytes, std::uint32_t>, 10> values{{{{0}, 0},
                                                                      {{1}, 1},
                                                                      {{127}, 127},
                                                                      {{128, 1}, 128},
                                                                      {{255, 1}, 255},
                                                                      {{172, 2}, 300},
                                                                      {{255, 127}, 16383},
                                                                      {{128, 128, 1}, 16384},
                                                                      {{128, 128, 128, 1}, 2097152},
                                                                      {{255, 255, 255, 255, 15}, 4294967295u}}};
        const VarIntField field{0};
        for (const auto& [bytes, value] : values)
        {
            const DecodedField decoded = field.Decode(View(bytes), bytes.size());
            Check(decoded.status == RecordStatus::Complete && decoded.value == value && decoded.width == bytes.size());
            for (std::size_t i = 0; i < bytes.size(); ++i)
            {
                Check(field.Decode(View(bytes).first(i), bytes.size()).status == RecordStatus::NeedMoreData);
                Check(field.Decode(View(bytes).first(i), i).status == RecordStatus::Truncated);
            }
            const VarIntRule payload{field, {1, 0, LengthOrigin::FieldEnd}};
            Check(payload.Measure(View(bytes), 1ull << 34).length == bytes.size() + value);
        }
        Check(field.Decode(View({128, 0}), 2).status == RecordStatus::InvalidEncoding);
        Check(field.Decode(View({255, 255, 255, 255, 16}), 5).status == RecordStatus::Overflow);
        Check(field.Decode(View({128, 128, 128, 128, 128, 1}), 6).status == RecordStatus::InvalidEncoding);
        const VarIntRule total{field, {1, 0}};
        Check(total.Measure(View({0}), 1).status == RecordStatus::InvalidLength);
        Check(total.Measure(View({128, 1}), 128).length == 128);
        Check(total.Measure(View({128, 1}), 127).status == RecordStatus::Truncated);
        Check(!FixedLengthRule{12}.PredictEnd(std::numeric_limits<std::uint64_t>::max() - 3));
        Bytes maximum(31, 0);
        maximum.insert(maximum.end(), {255, 255, 255, 255, 15});
        Check(VarIntField{31}.Decode(View(maximum), 36).value == 4294967295u);
    }

    static void Patterns()
    {
        const Bytes bytes{1, 1, 1, 1, 2, 1, 1, 1, 2};
        const BytePattern pair = Key({1, 1});
        Check(pair.Contains(Key({1})) && !pair.Matches(View({1})));
        bool invalid = false;
        try
        {
            static_cast<void>(Key({}));
        }
        catch (const std::invalid_argument&)
        {
            invalid = true;
        }
        Check(invalid);
        PatternIndex index;
        Check(index.Build(View(bytes), true).has_value());
        const PatternStatistics* item = index.Find(pair);
        Check(item && item->count == 5 && item->positions == std::vector<std::uint32_t>({0, 1, 2, 5, 6}));
        PatternMatcher matcher;
        matcher.Add(pair);
        matcher.Add(pair);
        Check(matcher.Match(View(bytes), 20));
        Check(matcher.For(pair).Next(20) == 20 && matcher.For(pair).Next(21) == 21 && !matcher.For(pair).Next(27));
        const BlockView block{View(bytes), 20, 29, 29, &matcher};
        RecordCursor parser(DelimiterRule{pair});
        Check(std::get<CompletedRecord>(parser.Advance(block, 20)).range.end == 22);
        Check(std::get<CompletedRecord>(parser.Advance(block, 22)).range.end == 24);
        Check(std::get<CompletedRecord>(parser.Advance(block, 24)).range.end == 27);
        Check(std::holds_alternative<TruncatedRecord>(parser.Advance(block, 27)));
        std::stop_source stop;
        stop.request_stop();
        Check(!matcher.Match(View(bytes), 0, stop.get_token()));
        Check(!index.Build(View(bytes), true, stop.get_token()));
    }

    static void Stuffing()
    {
        const EscapeRule prefix{EscapeMode::Prefix, std::byte{0x7d}, {}};
        const EscapeRule doubled{EscapeMode::Doubled, std::byte{0x10}, {}};
        const EscapeRule substitute{EscapeMode::Substitution, std::byte{0xdb}, {std::byte{0xdc}, std::byte{0xdd}}};
        Check(!prefix.DecodePair(View({125, 94})).decoded);
        Check(doubled.DecodePair(View({16, 16})).decoded == std::byte{16});
        Check(doubled.DecodePair(View({16, 9})).status == RecordStatus::InvalidEscape);
        Check(substitute.DecodePair(View({219, 221})).status == RecordStatus::Complete);
        Check(substitute.DecodePair(View({219, 3})).status == RecordStatus::InvalidEscape);
        EscapeCursor cursor;
        Check(cursor.Consume(prefix, View({2, 125}), 3) == RecordStatus::NeedMoreData);
        Check(cursor.RawConsumed() == 2);
        Check(cursor.Consume(prefix, View({94, 125}), 3) == RecordStatus::NeedMoreData);
        Check(cursor.Consume(prefix, View({94, 0, 1}), 3) == RecordStatus::Complete && cursor.RawConsumed() == 5);

        const LengthFieldRule base{{1, IntegerEncoding::UInt8}, {1, 3}};
        RecordCursor escaped(EscapedLengthRule{base, prefix, 0, Key({125})});
        const Bytes bytes{125, 2, 125, 94, 3, 125};
        const CompletedRecord record = std::get<CompletedRecord>(escaped.Advance({View(bytes), 0, 6, 6}, 0));
        Check(record.range.end == 6 && record.overhead == 1);
        RecordCursor partial(EscapedLengthRule{LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 1}}, prefix, 0, {}});
        Check(std::holds_alternative<TruncatedRecord>(partial.Advance({View({1, 125}), 0, 2, 2}, 0)));
        RecordCursor bad(EscapedLengthRule{LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 1}}, doubled, 0, {}});
        Check(RecordCursor::Status(bad.Advance({View({1, 16, 0}), 0, 3, 3}, 0)) == RecordStatus::InvalidEscape);
    }

    static void Coordinates()
    {
        const Bytes bytes{2, 65, 125, 94, 2, 66, 67};
        const PayloadView parent(std::vector<std::byte>(View(bytes).begin(), View(bytes).end()), 100);
        const EscapeRule policy{EscapeMode::Prefix, std::byte{125}, {}};
        const PayloadView payload = parent.Slice({0, 7}, &policy).value();
        Check(payload.Bytes().size() == 6 && !payload.Known({2, 3}) && payload.Known({3, 6}));
        Check(payload.ToRawRange({2, 3}).Size() == 2);
        std::vector<CompletedRecord> records;
        const LengthFieldRule child{{0, IntegerEncoding::UInt8}, {1, 1}};
        Check(payload.Partition(child, records) == RecordStatus::Complete && records.size() == 2);
        Check(payload.ToRawRange(records[0].range).end == 104);
        Check(payload.ToRawRange(records[1].range).begin == 104);
        const PayloadView sub = payload.Slice({1, 4}, nullptr).value();
        Check(sub.ToRawRange({1, 2}).begin == 102 && sub.ToRawRange({1, 2}).end == 104 && !sub.Known({1, 2}));
        Check(payload.Slice({2, 6}, nullptr)->Partition(child, records) == RecordStatus::InvalidEncoding);
        Check(payload.Slice({0, 5}, nullptr)->Partition(child, records) == RecordStatus::Truncated);
        Check(!PayloadLayout{true, 0, 1}.Resolve({3, 6}, 2));
        const Bytes heads{170, 85, 10, 13, 170, 85, 1, 2, 3};
        const PayloadView bounded(std::vector<std::byte>(View(heads).begin(), View(heads).end()), 40);
        Check(bounded.Partition(MarkerRule{PrefixMarker{Key({170, 85})}}, records) == RecordStatus::Complete);
        Check(records.size() == 2 && records.back().range.end == 9);
        AnalysisScope scope{1, {}};
        Check(!scope.Add({104, 107}, payload, false));
        Check(scope.Add({100, 107}, payload, false));
        AnalysisBudget budget;
        Check(budget.TryConsumeNestedBytes(AnalysisBudget::PayloadBytes));
        Check(!budget.TryConsumeNestedBytes(1) && budget.Used() == AnalysisBudget::PayloadBytes);
    }

    struct TempFile
    {
        std::filesystem::path path =
            std::filesystem::temp_directory_path() / std::format("wire-test-{}.bin", std::random_device{}());
        ~TempFile()
        {
            std::error_code ec;
            std::filesystem::remove(path, ec);
        }
    };

    static void Seams()
    {
        const TempFile file;
        const Bytes end{255, 0, 3, 170, 13, 12, 13, 10};
        Bytes bytes;
        for (const unsigned n : {4u, 128u, 5u, 62u, 9u})
        {
            bytes.insert(bytes.end(), {170, 85});
            if (n >= 128)
                bytes.insert(bytes.end(), {128, 1});
            else
                bytes.push_back(static_cast<unsigned char>(n));
            bytes.insert(bytes.end(), n - 1, 67);
            bytes.insert(bytes.end(), {125, 94});
            bytes.insert(bytes.end(), end.begin(), end.end());
        }
        {
            std::ofstream out(file.path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        }
        const InputFile input = InputFile::Open(file.path).value();
        const EscapedLengthRule rule{
            VarIntRule{{2}, {1, 8, LengthOrigin::FieldEnd}}, {EscapeMode::Prefix, std::byte{125}, {}}, 0, Key(end)};
        const std::array candidates{FrozenCandidate{0, rule, 0, Feature{0, std::byte{170}}},
                                    FrozenCandidate{0, DelimiterRule{Key(end)}, 0, {}},
                                    FrozenCandidate{0, MarkerRule{PairedMarker{Key({170, 85}), Key(end)}}, 0, {}},
                                    FrozenCandidate{0, MarkerRule{PrefixMarker{Key({170, 85})}}, 0, {}}};
        const protolens::analysis::AnalysisEngine engine(3);
        for (const std::uint32_t size :
             {1u, 2u, 3u, 4u, 5u, 7u, 8u, 16u, 19u, 31u, 32u, 35u, 36u, 64u, 255u, 256u, 257u, 4096u, 262144u})
        {
            BoundaryReport report{};
            report.sizeBytes = bytes.size();
            PeriodResult& period = report.fixed.periods.emplace_back();
            period.period = 16;
            RegionLayouts& range = period.regions.emplace_back();
            range.range = {0, bytes.size()};
            range.layouts.push_back(
                {LayoutBasis::FixedPrefix, 0, bytes.size() / 16, {0, 0}, {bytes.size() / 16 * 16, bytes.size()}, {}});
            Check(BoundaryVerifier(engine, input).Verify(candidates, report, size).has_value());
            Check(std::ranges::any_of(report.divergences,
                                      [](const Divergence& d) {
                                          return d.start == 16 && d.left == 32 && d.right == 157 &&
                                                 std::holds_alternative<FixedLengthRule>(d.first);
                                      }));
            Check(report.hypotheses.size() == 2 && report.hypotheses[0].rules.size() == 3);
            const FramingHypothesis& full = report.hypotheses[0];
            Check(full.region.lengths.total == bytes.size() && full.region.lengths.count == 5);
            Check(full.region.records[0].range.end == 16 && full.region.records[1].range.end == 157);
            const EscapedLengthObservation& e = std::get<EscapedLengthObservation>(full.rules[0].detail);
            Check(e.escapes.overhead == 5 && e.widths[0] == 4 && e.widths[1] == 1 && e.validation.matches == 4);
            Check(report.hypotheses[1].region.lengths.count == 4 && report.hypotheses[1].region.suffix.Size() == 21);
        }
    }

    static void Comparisons()
    {
        const std::array candidates{FrozenCandidate{0, FixedLengthRule{5}, 0, {}},
                                    FrozenCandidate{0, FixedLengthRule{7}, 0, {}}};
        BoundaryComparison comparison(candidates);
        std::array<CutBatch, 2> batch;
        for (CutBatch& cuts : batch)
        {
            cuts.Reset({0, 64}, 0);
            cuts.Add(19);
        }
        batch[0].Add(22);
        comparison.Compare(batch);
        for (CutBatch& cuts : batch)
            cuts.Reset({64, 256}, 19);
        comparison.Compare(batch);
        for (CutBatch& cuts : batch)
            cuts.Reset({256, 512}, 19);
        batch[1].Add(278);
        comparison.Compare(batch);
        BoundaryReport report{};
        comparison.Finish(report);
        Check(report.divergences.size() == 1);
        const Divergence& d = report.divergences.front();
        Check(d.start == 19 && d.left == 22 && d.right == 278);
    }
};
} // namespace

/// Run parser and stream geometry tests.
int main()
try
{
    CursorSuite::Run();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
