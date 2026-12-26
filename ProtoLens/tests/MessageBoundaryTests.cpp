// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check the inspection graphs against known byte alignments and
 * run the production command through its actual binary.
 */
import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.fixed.period;
import protolens.core.result;
import protolens.analysis.engine;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed.layout;
import protolens.analysis.message.boundary.fixed.statistics;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.fixed.discovery;
import protolens.analysis.message.boundary.fixed.compare;
import protolens.analysis.message.boundary.fixed.verification;
import protolens.process;

namespace
{
using namespace protolens::analysis::message::boundary;
using protolens::analysis::AnalysisEngine;
using protolens::tests::ProcessResult;
using protolens::tests::ProcessRunner;

constexpr std::array<unsigned char, 26> Sample{0x7C, 0x91, 0xAA, 1, 0,    0x10, 0xAA, 1, 1,    0x11, 0xAA, 1, 2,
                                               0x12, 0xAA, 1,    3, 0x13, 0xAA, 1,    4, 0x14, 0xAA, 1,    5, 0x15};

class MessageBoundarySuite final
{
private:
    static void Check(bool valid, std::source_location where = std::source_location::current())
    {
        if (!valid)
        {
            throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
        }
    }

    struct Fixture
    {
        std::filesystem::path directory =
            std::filesystem::temp_directory_path() / std::format("protolens-boundary-{}", std::random_device{}());
        std::filesystem::path path = directory / "sample stream.bin";
        std::filesystem::path output = directory / "report.json";

        Fixture()
        {
            Check(std::filesystem::create_directory(directory));
        }

        ~Fixture()
        {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
            std::filesystem::remove(output, ignored);
            std::filesystem::remove(directory, ignored);
        }

        void Write(std::span<const unsigned char> bytes) const
        {
            std::ofstream stream(path, std::ios::binary);
            stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            stream.close();
            Check(stream.good());
        }
    };

    static void CheckWindows(const Fixture& fixture, const AnalysisEngine& engine, std::uint32_t blockSize)
    {
        const InputFile input = InputFile::Open(fixture.path).value();
        const FixedLayout layout(input.Size(), 8, blockSize);
        DiscoveryWorkspace slots(3);
        // A non-power-of-two reduction, reused buffers and a session break.
        const std::array windows{ByteRange{0, 2}, ByteRange{2, layout.BlockCount()}};
        for (const ByteRange blocks : windows)
        {
            Check(engine.Submit(FixedDiscoveryPlan::Build(input, layout, blocks, slots)).Get().has_value());
        }
        const DiscoverySlot& first = slots.front();
        Check(first.gaps[0].votes[4] == 9 && first.gaps[1].votes[4] == 5 && first.gaps[2].votes[4] == 0);
        Check(std::abs(first.frequencies.Background(layout.intervals, layout.stream) - 98.0 / 676) < 1e-12);

        const VerificationPlan batches = FixedVerificationPlan::Batches(layout, std::array{4u, 8u});
        VerificationWorkspace verifying;
        verifying.slots.resize(3);
        verifying.periods.resize(2);
        for (const ByteRange blocks : windows)
        {
            Check(
                engine
                    .Submit(FixedVerificationPlan::Build(input, layout, blocks, batches, first.frequencies, verifying))
                    .Get()
                    .has_value());
        }
        const PeriodResult& four = verifying.periods[0];
        Check(four.global.matches == 10 && four.global.comparisons == 22);
        Check(four.regions.at(0).fixedRuns.at(0).phase == 2);
        Check(four.regions.at(0).fixedRuns.at(0).length == 2);
        Check(verifying.periods[1].global.matches == 8 && verifying.periods[1].global.comparisons == 18);
    }

    static void CheckWidePeriod(const Fixture& fixture, const AnalysisEngine& engine)
    {
        // The fixed run straddles two mask words. Blocks are shorter than
        // the period and neither the record nor the segments align with them.
        std::vector<unsigned char> data(79 * 24 + 11);
        for (std::size_t i = 0; i < data.size(); ++i)
        {
            const std::size_t phase = i % 79;
            data[i] = phase >= 62 && phase <= 66 ? static_cast<unsigned char>(phase)
                                                 : static_cast<unsigned char>(128 + (i + i / 79) % 128);
        }
        fixture.Write(data);
        const InputFile input = InputFile::Open(fixture.path).value();
        const FixedLayout layout(input.Size(), 80, 53);
        const ByteRange blocks{0, layout.BlockCount()};
        DiscoveryWorkspace discovery(3);
        Check(engine.Submit(FixedDiscoveryPlan::Build(input, layout, blocks, discovery)).Get().has_value());
        Check(discovery.front().gaps[2].votes[79] == 46);
        const VerificationPlan batches = FixedVerificationPlan::Batches(layout, std::array{79u});
        VerificationWorkspace verification;
        verification.slots.resize(3);
        verification.periods.resize(1);
        Check(engine
                  .Submit(FixedVerificationPlan::Build(input, layout, blocks, batches, discovery.front().frequencies,
                                                       verification))
                  .Get()
                  .has_value());
        const PeriodResult& result = verification.periods.front();
        Check(result.evidence == PeriodEvidence::Distributed);
        Check(result.global.matches == 23 * 5 && result.global.comparisons == data.size() - 79);
        Check(result.regions.size() == 5);
        for (const RegionLayouts& region : result.regions)
        {
            Check(region.fixedRuns.size() == 1);
            Check(region.fixedRuns.front().phase == 62 && region.fixedRuns.front().length == 5);
        }
    }

    static void CheckReports(const Fixture& fixture, const BoundaryDetector& inspector)
    {
        fixture.Write(Sample);
        const BoundaryRequest request{fixture.path};
        const BoundaryReport sample = inspector.Run(request).value();
        Check(sample.status == BoundaryStatus::Candidates && sample.fixed.exhaustive &&
              sample.fixed.periods.size() == 7);
        const PeriodResult& first = sample.fixed.periods.at(0);
        Check(first.period == 4 && first.evidence == PeriodEvidence::ShortSample);
        Check(sample.fixed.periods.at(1).period == 8 && sample.fixed.periods[1].multipleOf == 4);
        const RegionLayouts& region = first.regions.at(0);
        Check(region.fixedRuns.at(0).hex == "AA 01" && region.fixedRuns[0].count == 6);
        Check(std::ranges::any_of(
            sample.hypotheses,
            [](const FramingHypothesis& h)
            {
                return h.region.lengths.minimum == 4 && h.region.lengths.count == 6 &&
                       std::ranges::any_of(h.rules, [](const RuleObservation& r)
                                           { return std::holds_alternative<FixedObservation>(r.detail); }) &&
                       std::ranges::any_of(h.rules, [](const RuleObservation& r)
                                           { return std::holds_alternative<LengthObservation>(r.detail); });
            }));
        Check(region.layouts.at(0).start == 2 && region.layouts[0].recordCount == 6);
        Check(region.layouts.at(1).start == 0 && region.layouts[1].suffix.Size() == 2);

        fixture.Write(std::span(Sample).subspan(3));
        const BoundaryReport clipped = inspector.Run(request).value();
        const FixedRun& wrap = clipped.fixed.periods.at(0).regions.at(0).fixedRuns.at(0);
        Check(wrap.phase == 3 && wrap.hex == "AA 01" && wrap.count == 5);

        std::vector<unsigned char> mixed(192);
        for (std::size_t i = 0; i < 96; ++i)
        {
            mixed[i] = static_cast<unsigned char>(i % 4);
            mixed[96 + i] = static_cast<unsigned char>(64 + i);
        }
        fixture.Write(mixed);
        const BoundaryReport local = inspector.Run(request).value();
        const std::vector<PeriodResult>::const_iterator four =
            std::ranges::find(local.fixed.periods, 4u, &PeriodResult::period);
        Check(four != local.fixed.periods.end() && four->evidence == PeriodEvidence::Local);
        Check(four->segments.size() == 8 && four->regions.size() == 4);
        Check(four->regions.back().range.end == 96 && four->regions.front().layouts.empty());
        Check(four->global.comparisons == 188 && four->segments.front().comparisons == 20);

        fixture.Write(std::array<unsigned char, 6>{});
        Check(inspector.Run(request).value().status == BoundaryStatus::NoSignal);
        fixture.Write({});
        Check(inspector.Run(request).value().status == BoundaryStatus::InsufficientData);
        Check(!inspector.Run({fixture.path, 1}));
    }

    static void CheckCommand(const Fixture& fixture)
    {
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable != nullptr);
        const ProcessRunner runner(executable);
        const std::string path = fixture.path.string();
        const std::string output = fixture.output.string();
        const ProcessResult text = runner.Run(std::array{"-j1", "message", "boundary", path.c_str()});
        Check(text.code == 0 && text.err.empty() && text.out.contains("FIXED_PREFIX") && text.out.contains("10/22"));
        const ProcessResult json =
            runner.Run(std::array{"--threads=3", "message", "boundary", path.c_str(), "--format=json"});
        Check(json.code == 0 && json.err.empty() && json.out.contains(R"("period_bytes":4)"));
        const ProcessResult again =
            runner.Run(std::array{"message", "boundary", path.c_str(), "-j1", "--format", "json", "-o", "-"});
        Check(again.code == 0 && again.out == json.out && again.err.empty());
        const ProcessResult help = runner.Run(std::array{"message", "boundary", "--help", "-o", output.c_str()});
        Check(help.code == 0 && help.out.contains("--max-period") && !std::filesystem::exists(fixture.output));
        const ProcessResult misplaced =
            runner.Run(std::array{"message", "-j2", "boundary", path.c_str(), "-o", output.c_str()});
        Check(misplaced.code == 2 && misplaced.out.empty() && misplaced.err.empty());
        Check(!std::filesystem::exists(fixture.output));
        const std::array save{"-j2", "message", "boundary", path.c_str(), "-o", output.c_str()};
        const ProcessResult saved = runner.Run(save);
        Check(saved.code == 0 && saved.err.empty() && saved.out.empty());
        const ProcessResult duplicate =
            runner.Run(std::array{"-j1", "message", "boundary", path.c_str(), "--format=text", "-o", output.c_str()});
        Check(duplicate.code == 1 && duplicate.out.empty() && duplicate.err.contains("cli.output_failed"));
        const std::string absent = path + ".absent";
        const ProcessResult missing = runner.Run(std::array{"-j1", "-q", "message", "boundary", absent.c_str()});
        Check(missing.code == 1 && missing.out.empty() && missing.err.contains("Cannot open input file"));
        std::ifstream file(fixture.output);
        std::string line;
        std::getline(file, line);
        Check(!line.empty() && json.out.starts_with(line));
        const ProcessResult invalid = runner.Run(std::array{"message", "boundary", path.c_str(), "--max-period=1"});
        Check(invalid.code == 2 && invalid.err.empty() && invalid.out.empty());

        fixture.Write(std::array<unsigned char, 19>{1, 3, 0, 65, 66, 67, 1, 5, 0, 72, 69, 76, 76, 79, 2, 2, 0, 255, 0});
        const ProcessResult narrow =
            runner.Run(std::array{"message", "boundary", path.c_str(), "-j1", "--max-period=2", "--format=json"});
        const ProcessResult wide =
            runner.Run(std::array{"-j4", "message", "boundary", "--max-period", "2", "--format=json", path.c_str()});
        Check(narrow.code == 0 && wide.code == 0 && narrow.err.empty() && wide.err.empty() && narrow.out == wide.out);
        Check(narrow.out.contains(R"("hypotheses":)") && narrow.out.contains("UINT16_LE") &&
              narrow.out.contains(R"("possible_widths":[1, 2])") && narrow.out.contains(R"("field_value":256)"));
        const ProcessResult explanation = runner.Run(std::array{"message", "boundary", "-j1", path.c_str()});
        Check(explanation.code == 0 && explanation.out.contains("Equivalent rules") &&
              explanation.out.contains("[14, 19)") && explanation.out.contains("256"));
    }

public:
    static int Run()
    try
    {
        const Fixture fixture;
        fixture.Write(Sample);
        const AnalysisEngine engine(4);
        CheckWindows(fixture, engine, 1);
        CheckWindows(fixture, engine, 3);
        CheckCommand(fixture);
        CheckReports(fixture, BoundaryDetector(engine));
        CheckWidePeriod(fixture, engine);
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << '\n';
        return 1;
    }
};
} // namespace

/// Run the boundary suite in its own process.
int main()
{
    return MessageBoundarySuite::Run();
}
