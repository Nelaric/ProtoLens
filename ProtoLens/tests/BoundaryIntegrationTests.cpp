// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check discovery, cross-family groups and nested wire offsets.
 */
import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.engine;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.candidate;
import protolens.process;

namespace
{
using namespace protolens::analysis::message::boundary;
using Bytes = std::vector<unsigned char>;

class BoundaryIntegrationSuite final
{
public:
    ~BoundaryIntegrationSuite()
    {
        std::error_code ignored;
        std::filesystem::remove(path_, ignored);
    }

    void Run()
    {
        Delimiters();
        Markers();
        VariableFields();
        StuffedFields();
        Combination();
        Nested();
        Noise();
    }

private:
    static void Check(bool condition, std::source_location where = std::source_location::current())
    {
        if (!condition)
        {
            throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
        }
    }

    static BytePattern Key(const Bytes& bytes)
    {
        return BytePattern(std::as_bytes(std::span(bytes)));
    }

    static void Encode(Bytes& data, unsigned value)
    {
        while (value >= 128)
        {
            data.push_back(static_cast<unsigned char>((value & 127) | 128));
            value >>= 7;
        }
        data.push_back(static_cast<unsigned char>(value));
    }

    void Payload(Bytes& data, unsigned size)
    {
        for (unsigned i = 0; i < size; ++i)
        {
            data.push_back(static_cast<unsigned char>(32 + rng_() % 80));
        }
    }

    BoundaryReport Inspect(const Bytes& data, std::uint32_t period = 2) const
    {
        std::ofstream out(path_, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()), data.size());
        out.close();
        Check(out.good());
        BoundaryReport report = BoundaryDetector(engine_).Run({path_, period}).value();
        Check(report.sizeBytes == data.size());
        Check(report.length.verified <= AnalysisBudget::Fields && report.marker.verified <= AnalysisBudget::Markers);
        Check(report.delimiter.verified <= AnalysisBudget::Delimiters &&
              report.varint.verified <= AnalysisBudget::VarInts);
        Check(report.escaped.verified <= AnalysisBudget::Escapes && report.nestedBytes <= AnalysisBudget::PayloadBytes);
        for (const FramingHypothesis& group : report.hypotheses)
        {
            const FramingRegion& r = group.region;
            Check(!group.rules.empty() && r.lengths.count && r.lengths.total == r.suffix.begin - r.prefix.end);
            Check(r.records.size() <= 3 && r.samples.size() <= AnalysisBudget::Samples);
        }
        return report;
    }

    static const FramingHypothesis& Find(const BoundaryReport& report, const FramingRule& rule, std::uint64_t count,
                                         std::source_location where = std::source_location::current())
    {
        for (const FramingHypothesis& group : report.hypotheses)
        {
            if (group.region.prefix.end == 0 && group.region.lengths.count == count &&
                std::ranges::any_of(group.rules, [&](const RuleObservation& item) { return item.Rule() == rule; }))
            {
                return group;
            }
        }
        throw std::runtime_error(
            std::format("Missing expected partition at line {} with {} records", where.line(), count));
    }

    void Delimiters()
    {
        for (const Bytes& end :
             std::array{Bytes{0}, Bytes{255}, Bytes{10}, Bytes{13, 10}, Bytes{255, 0, 3, 170, 13, 12, 13, 10}})
        {
            Bytes data;
            for (unsigned i = 0; i < 64; ++i)
            {
                Payload(data, 8 + i % 19);
                data.append_range(end);
            }
            const BoundaryReport report = Inspect(data);
            const FramingHypothesis& group = Find(report, DelimiterRule{Key(end)}, 64);
            Check(group.region.suffix.Size() == 0);
            Check(group.BestRule().support == Support::Weak);
            if (end.size() == 2)
            {
                Check(&Find(report, DelimiterRule{Key({10})}, 64) == &group);
                Check(&Find(report, MarkerRule{SuffixMarker{Key(end)}}, 64) == &group);
                Check(std::ranges::any_of(group.ambiguities,
                                          [](const Ambiguity& x) { return x.kind == AmbiguityKind::DelimiterWidth; }));
                for (const FramingHypothesis& h : report.hypotheses)
                {
                    Check(h.BestRule().support != Support::Strong);
                }
            }
        }
        const BoundaryReport empty = Inspect({1, 0, 0, 2, 3, 0, 0, 4, 0, 55});
        const FramingHypothesis& group = Find(empty, DelimiterRule{Key({0})}, 5);
        Check(group.region.suffix.Size() == 1);
        Check(std::ranges::any_of(group.rules,
                                  [](const RuleObservation& item)
                                  {
                                      const DelimiterObservation* x = std::get_if<DelimiterObservation>(&item.detail);
                                      return x && x->empty == 2;
                                  }));
    }

    void Markers()
    {
        Bytes data;
        for (unsigned i = 0; i < 64; ++i)
        {
            data.insert(data.end(), {170, 250});
            Payload(data, 7 + i % 31);
        }
        const BoundaryReport heads = Inspect(data);
        const FramingHypothesis& prefix = Find(heads, MarkerRule{PrefixMarker{Key({170, 250})}}, 63);
        Check(prefix.region.suffix.Size() == 10);

        data.clear();
        for (unsigned i = 0; i < 64; ++i)
        {
            data.insert(data.end(), {170, 250});
            Payload(data, 7 + i % 31);
            if (i % 7 == 0)
                data.insert(data.end(), {170, 250});
            data.insert(data.end(), {13, 10});
        }
        const BoundaryReport paired = Inspect(data);
        const FramingHypothesis& group = Find(paired, MarkerRule{PairedMarker{Key({170, 250}), Key({13, 10})}}, 64);
        Check(group.region.lengths.total == data.size());
        Check(std::ranges::any_of(group.rules,
                                  [](const RuleObservation& item)
                                  {
                                      const MarkerObservation* x = std::get_if<MarkerObservation>(&item.detail);
                                      return x && x->conflicts == 10;
                                  }));
    }

    void VariableFields()
    {
        for (LengthOrigin origin : {LengthOrigin::FieldEnd, LengthOrigin::RecordStart})
        {
            Bytes data;
            for (unsigned i = 0; i < 96; ++i)
            {
                data.insert(data.end(), {170, 250});
                const unsigned n = i % 3 == 0 ? 134 + i : 13 + i % 19;
                Encode(data, origin == LengthOrigin::RecordStart ? n + 2 + (n >= 128 ? 2 : 1) : n);
                Payload(data, n);
            }
            const BoundaryReport report = Inspect(data);
            const FramingHypothesis& group = Find(report, VarIntRule{{2}, {1, 0, origin}}, 96);
            Check(group.BestRule().support == Support::Strong);
            Check(group.region.lengths.total == data.size());
        }
        Bytes late;
        for (unsigned i = 0; i <= 120; ++i)
        {
            late.insert(late.end(), {170, 85});
            const unsigned n = i == 120 ? 130 : i % 11 + 15;
            Encode(late, n);
            Payload(late, n);
        }
        const BoundaryReport report = Inspect(late);
        const FramingHypothesis& group = Find(report, VarIntRule{{2}, {1, 0, LengthOrigin::FieldEnd}}, 121);
        Check(group.region.lengths.total == late.size());
    }

    void StuffedFields()
    {
        for (EscapeMode mode : {EscapeMode::Prefix, EscapeMode::Doubled, EscapeMode::Substitution})
        {
            Bytes data;
            for (unsigned i = 0; i < 96; ++i)
            {
                const unsigned count = i % 3;
                const unsigned size = 12 + (19 * i) % 70;
                data.insert(data.end(), {18, static_cast<unsigned char>(size)});
                Payload(data, size - count);
                for (unsigned k = 0; k < count; ++k)
                {
                    if (mode == EscapeMode::Prefix)
                        data.insert(data.end(), {125, static_cast<unsigned char>(i + k)});
                    if (mode == EscapeMode::Doubled)
                        data.insert(data.end(), {16, 16});
                    if (mode == EscapeMode::Substitution)
                        data.insert(data.end(), {219, static_cast<unsigned char>(220 + k)});
                }
            }
            const BoundaryReport report = Inspect(data);
            EscapeRule escape{mode, std::byte{125}, {}};
            if (mode == EscapeMode::Doubled)
                escape.prefix = std::byte{16};
            if (mode == EscapeMode::Substitution)
                escape = {mode, std::byte{219}, {std::byte{220}, std::byte{221}}};
            const EscapedLengthRule rule{LengthFieldRule{{1, IntegerEncoding::UInt8}, {1, 2}}, escape, 0, {}};
            const FramingHypothesis& group = Find(report, rule, 96);
            Check(group.region.lengths.total == data.size());
            Check(std::ranges::any_of(group.rules,
                                      [&](const RuleObservation& item)
                                      {
                                          const EscapedLengthObservation* x =
                                              std::get_if<EscapedLengthObservation>(&item.detail);
                                          return x && x->rule == rule && x->escapes.overhead == 96 &&
                                                 x->escapes.improvements > 0 &&
                                                 x->escapes.corrected > x->escapes.rawMatches &&
                                                 item.support == Support::Strong;
                                      }));
        }
    }
    void Combination()
    {
        Bytes data{170, 85, 6,  2,  65, 125, 94,  2,  66,  67, 13, 10, 170, 85, 5,  1,
                   68,  2,  69, 70, 13, 10,  170, 85, 128, 1,  2,  65, 125, 94, 124};
        data.insert(data.end(), 124, 72);
        data.insert(data.end(), {13, 10});
        const BoundaryReport report = Inspect(data);
        const EscapedLengthRule rule{VarIntRule{{2}, {1, 2, LengthOrigin::FieldEnd}},
                                     {EscapeMode::Substitution, std::byte{125}, {std::byte{94}}},
                                     0,
                                     Key({13, 10})};
        const FramingHypothesis& group = Find(report, rule, 3);
        Check(group.region.lengths.total == 157 && group.BestRule().support == Support::Weak);
        const std::array<std::uint64_t, 6> begins{3, 7, 15, 17, 26, 30};
        const std::array<std::uint64_t, 6> ends{7, 10, 17, 20, 30, 155};
        bool found = false;
        for (const NestedStructure& nested : group.nested)
        {
            if (group.rules.at(nested.parentRule - 1).Rule() != FramingRule{rule})
                continue;
            Check(nested.examples.size() == 3 && nested.lengths.count == 6 && nested.lengths.total == 141);
            std::size_t i = 0;
            for (const NestedExample& example : nested.examples)
            {
                for (const ByteRange range : example.records)
                {
                    Check(range.begin == begins.at(i) && range.end == ends.at(i));
                    ++i;
                }
            }
            Check(i == 6);
            found = true;
        }
        Check(found);
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable != nullptr);
        const protolens::tests::ProcessRunner runner(executable);
        const std::string path = path_.string();
        std::string json;
        for (const char* jobs : {"-j1", "-j4", "-j8"})
        {
            const protolens::tests::ProcessResult result =
                runner.Run(std::array{jobs, "message", "boundary", path.c_str(), "--format=json"});
            Check(result.code == 0 && result.err.empty());
            if (json.empty())
                json = result.out;
            Check(result.out == json);
        }
        Check(json.starts_with(R"({"input":)") && json.contains(R"("kind":"ESCAPED_LENGTH")") &&
              json.contains(R"("records":[[26,30],[30,155]])") && json.contains("ULEB128"));
        const protolens::tests::ProcessResult text = runner.Run(std::array{"-j1", "message", "boundary", path.c_str()});
        Check(text.code == 0 && text.err.empty() && text.out.contains("Nested level 1") &&
              text.out.contains("[30, 155)"));

        data.clear();
        for (unsigned i = 0; i < 96; ++i)
        {
            // The child length is data inside the stuffed payload. Keep it away from the reserved prefix.
            const unsigned n = i % 2 == 0 ? 136 + i : 34 + i % 11;
            data.insert(data.end(), {170, 85});
            Encode(data, n);
            data.push_back(static_cast<unsigned char>(n - 5));
            Payload(data, n - 5 - i % 3);
            for (unsigned k = 0; k < i % 3; ++k)
                data.insert(data.end(), {125, 94});
            data.insert(data.end(), {3, 65, 66, 67, 13, 10});
        }
        const BoundaryReport large = Inspect(data);
        const FramingHypothesis& winner = Find(large, rule, 96);
        Check(winner.BestRule().support == Support::Strong && !winner.nested.empty());
        Check(std::ranges::any_of(
            winner.nested, [](const NestedStructure& nested)
            { return nested.lengths.count == 192 && nested.validation > 0 && nested.validation == nested.confirmed; }));
    }

    void Nested()
    {
        Bytes data;
        for (unsigned i = 0; i < 64; ++i)
        {
            const unsigned size = 4 + i % 13;
            data.insert(data.end(), {170, 85, static_cast<unsigned char>(size + 13), 8, 3});
            Payload(data, 3);
            data.push_back(3);
            Payload(data, 3);
            data.insert(data.end(), {static_cast<unsigned char>(size + 3), static_cast<unsigned char>(size)});
            Payload(data, size);
            data.insert(data.end(), {1, 72});
        }
        const BoundaryReport tree = Inspect(data);
        const FramingHypothesis& group = Find(tree, LengthFieldRule{{2, IntegerEncoding::UInt8}, {1, 3}}, 64);
        Check(std::ranges::any_of(group.nested,
                                  [](const NestedStructure& child)
                                  {
                                      if (child.lengths.count != 128 || child.children.empty())
                                          return false;
                                      const NestedStructure& inner = child.children.front();
                                      return inner.level == 2 && inner.lengths.count == 256 && inner.children.empty() &&
                                             inner.examples.front().records.front().begin == 4;
                                  }));

        Bytes fixed;
        Bytes variable;
        for (unsigned i = 0; i < 64; ++i)
        {
            fixed.insert(fixed.end(), {170, 85, static_cast<unsigned char>(1 + i % 10)});
            Payload(fixed, 1 + i % 10);
            fixed.push_back(static_cast<unsigned char>(16 - i % 10));
            Payload(fixed, 16 - i % 10);
            const unsigned count = 3 + i % 5;
            variable.insert(variable.end(), {170, 85, static_cast<unsigned char>(5 * count)});
            for (unsigned j = 0; j < count; ++j)
            {
                variable.push_back(142);
                Payload(variable, 4);
            }
        }
        const BoundaryReport outer = Inspect(fixed, 64);
        const FramingHypothesis& fixedGroup = Find(outer, FixedLengthRule{21}, 64);
        Check(std::ranges::any_of(
            fixedGroup.nested, [](const NestedStructure& child)
            { return std::holds_alternative<LengthFieldRule>(child.rule) && child.lengths.count == 128; }));
        const BoundaryReport inner = Inspect(variable, 64);
        const FramingHypothesis& mixedGroup = Find(inner, LengthFieldRule{{2, IntegerEncoding::UInt8}, {1, 3}}, 64);
        Check(std::ranges::any_of(mixedGroup.nested,
                                  [](const NestedStructure& child)
                                  {
                                      const FixedLengthRule* fixedRule = std::get_if<FixedLengthRule>(&child.rule);
                                      return fixedRule && fixedRule->length == 5 && child.counts.size() == 5;
                                  }));
    }

    void Noise()
    {
        Bytes repeated;
        for (unsigned i = 0; i < 512; ++i)
            repeated.insert(repeated.end(), {1, 0, 2, 0});
        const BoundaryReport uniform = Inspect(repeated);
        Check(uniform.repeatedUnit == 4);
        for (const FramingHypothesis& group : uniform.hypotheses)
        {
            for (const RuleObservation& rule : group.rules)
            {
                Check(!rule.Validation() || rule.support == Support::Weak);
            }
        }
        repeated.back() = 5;
        Check(!Inspect(repeated).repeatedUnit);
        Bytes noise(2048);
        for (std::size_t i = 0; i < noise.size(); ++i)
            noise[i] = i % 4 == 0 ? 125 : static_cast<unsigned char>(rng_());
        const BoundaryReport report = Inspect(noise);
        for (const FramingHypothesis& group : report.hypotheses)
        {
            Check(group.BestRule().support != Support::Strong);
            for (const NestedStructure& nested : group.nested)
            {
                Check(nested.support != Support::Strong);
            }
        }
    }

    std::filesystem::path path_ =
        std::filesystem::temp_directory_path() / std::format("framing suite {}.bin", std::random_device{}());
    protolens::analysis::AnalysisEngine engine_{4};
    std::mt19937 rng_{735};
};
} // namespace

/// Verify detection through the public entry point and the real command.
int main()
try
{
    BoundaryIntegrationSuite{}.Run();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
