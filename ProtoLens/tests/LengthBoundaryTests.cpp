// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise size arithmetic, ambiguous cuts and streamed validation.
 */
import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.engine;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.length.discovery;
import protolens.analysis.message.boundary.verification;

namespace
{
using namespace protolens::analysis::message::boundary;
using protolens::analysis::AnalysisEngine;
using Bytes = std::vector<unsigned char>;

class LengthBoundarySuite final
{
private:
    static void Check(bool valid, std::source_location where = std::source_location::current())
    {
        if (!valid)
        {
            throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
        }
    }

    struct File
    {
        std::filesystem::path path =
            std::filesystem::temp_directory_path() / std::format("boundary-length-{}.bin", std::random_device{}());

        ~File()
        {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }

        void Write(const Bytes& bytes) const
        {
            std::ofstream out(path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            out.close();
            Check(out.good());
        }
    };

    static void Arithmetic()
    {
        const std::array<unsigned char, 5> data{0, 0x01, 0x02, 0x03, 0x04};
        const std::span<const std::byte> bytes = std::as_bytes(std::span(data));
        const std::uint64_t remaining = std::numeric_limits<std::uint64_t>::max();
        Check(LengthFieldRule{{1, IntegerEncoding::UInt8}, {4, 2}}.Measure(bytes, remaining).length == 6);
        Check(LengthFieldRule{{1, IntegerEncoding::UInt16LE}, {1, 0}}.Measure(bytes, remaining).length == 0x0201);
        Check(LengthFieldRule{{1, IntegerEncoding::UInt16BE}, {2, -1}}.Measure(bytes, remaining).length == 0x0203);
        Check(LengthFieldRule{{1, IntegerEncoding::UInt32LE}, {1, 0}}.Measure(bytes, remaining).length == 0x04030201);
        const LengthFieldRule big{{1, IntegerEncoding::UInt32BE}, {1, 0}};
        Check(big.Measure(bytes, remaining).length == 0x01020304);
        Check(big.Measure(bytes.first(3), remaining).status == RecordStatus::NeedMoreData);
        Check(big.Measure(bytes.first(3), 3).status == RecordStatus::Truncated);
        Check(big.Measure(bytes, 20).status == RecordStatus::Truncated);
        Check(big.Measure(bytes, remaining, 1024).status == RecordStatus::LimitExceeded);
        Check(LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 0}}.Measure(bytes, 5).status ==
              RecordStatus::InvalidLength);
        Check(LengthFieldRule{{1, IntegerEncoding::UInt8}, {1, 0}}.Measure(bytes, 5).status ==
              RecordStatus::InvalidLength);
        Check(LengthFieldRule{{1, IntegerEncoding::UInt8}, {0, 3}}.Measure(bytes, 5).status ==
              RecordStatus::InvalidLength);
        Check(LengthFieldRule{{1, IntegerEncoding::UInt8}, {1, std::numeric_limits<std::int64_t>::min()}}
                  .Measure(bytes, 5)
                  .status == RecordStatus::InvalidLength);
        const std::array<unsigned char, 4> largest{255, 255, 255, 255};
        const std::span<const std::byte> maxBytes = std::as_bytes(std::span(largest));
        Check(LengthFieldRule{0, IntegerEncoding::UInt32LE, std::numeric_limits<std::uint32_t>::max(),
                              std::numeric_limits<std::int64_t>::max()}
                  .Measure(maxBytes, remaining)
                  .status == RecordStatus::Overflow);
        Check(LengthFieldRule{{0, IntegerEncoding::UInt32BE}, {4, 0}}.Measure(maxBytes, 4).status ==
              RecordStatus::Truncated);
    }

    static const FramingHypothesis& Find(const BoundaryReport& report, std::uint64_t start, LengthFieldRule rule)
    {
        for (const FramingHypothesis& group : report.hypotheses)
        {
            if (group.region.prefix.end != start)
            {
                continue;
            }
            for (const RuleObservation& observed : group.rules)
            {
                const LengthObservation* field = std::get_if<LengthObservation>(&observed.detail);
                if (field && field->rule == rule)
                {
                    return group;
                }
            }
        }
        throw std::runtime_error(std::format("Missing rule at {}: offset {} encoding {} unit {} bias {}", start,
                                             rule.field.offset, std::to_underlying(rule.field.encoding),
                                             rule.formula.unit, rule.formula.bias));
    }

    static Bytes Records(const LengthFieldRule& rule, std::size_t count, std::size_t prefix = 0,
                         std::uint32_t extra = 0)
    {
        std::mt19937 rng(85234);
        Bytes data(prefix);
        std::ranges::generate(data, [&] { return static_cast<unsigned char>(rng()); });
        for (std::size_t i = 0; i < count; ++i)
        {
            const std::size_t start = data.size();
            const std::uint32_t value = extra + 10 + rng() % 27;
            const std::int64_t length = static_cast<std::int64_t>(value) * rule.formula.unit + rule.formula.bias;
            if (rule.field.offset)
            {
                data.insert(data.end(), {0xAA, 0x55});
            }
            const bool big =
                rule.field.encoding == IntegerEncoding::UInt16BE || rule.field.encoding == IntegerEncoding::UInt32BE;
            const std::uint32_t width = FixedIntegerField::Width(rule.field.encoding);
            for (std::uint32_t j = 0; j < width; ++j)
            {
                data.push_back(static_cast<unsigned char>(value >> (8 * (big ? width - 1 - j : j))));
            }
            while (data.size() < start + static_cast<std::size_t>(length))
            {
                data.push_back(static_cast<unsigned char>(rng()));
            }
        }
        return data;
    }

    static void Ambiguous(const File& file, const AnalysisEngine& engine)
    {
        Bytes sample{1, 3, 0, 65, 66, 67, 1, 5, 0, 72, 69, 76, 76, 79, 2, 2, 0, 255, 0};
        file.Write(sample);
        const BoundaryDetector detector(engine);
        const BoundaryReport report = detector.Run({file.path, 2}).value();
        Check(report.status == BoundaryStatus::Candidates && report.fixed.status == BoundaryStatus::NoCandidate);
        const LengthFieldRule narrow{{1, IntegerEncoding::UInt8}, {1, 3}};
        const LengthFieldRule wide{{1, IntegerEncoding::UInt16LE}, {1, 3}};
        const FramingHypothesis& group = Find(report, 0, narrow);
        Check(&group == &Find(report, 0, wide) && &group == &report.hypotheses.front());
        Check(group.rules.size() == 2 && group.rules[0].support == Support::Weak);
        Check(std::ranges::any_of(
            group.ambiguities, [](const Ambiguity& item)
            { return item.kind == AmbiguityKind::FieldWidth && item.probe == 256u && item.offset == 1u; }));
        Check(group.region.lengths.count == 3 && group.region.lengths.total == 19);
        Check(group.region.records.at(2).range.begin == 14);
        Check(Find(report, 6, {{1, IntegerEncoding::UInt8}, {1, 2}}).region.lengths.total == 13);

        // Equal coverage and end, but the narrow decoder inserts a cut at 22.
        sample.insert(sample.end(), {1, 0, 1, 0xAA, 0xFD});
        sample.resize(278, 0x7E);
        file.Write(sample);
        const BoundaryReport extended = detector.Run({file.path, 2}).value();
        Check(Find(extended, 0, wide).region.lengths.count == 4);
        Check(Find(extended, 0, narrow).region.lengths.count == 5);
        const InputFile input = InputFile::Open(file.path).value();
        const std::array candidates{FrozenCandidate{0, narrow, 0, {}}, FrozenCandidate{0, wide, 0, {}}};
        for (const std::uint32_t block : {1u, 7u, 19u, 32u, 400u})
        {
            BoundaryReport verified{};
            verified.sizeBytes = input.Size();
            Check(BoundaryVerifier(engine, input).Verify(candidates, verified, block).has_value());
            Check(verified.hypotheses.size() == 2 && verified.divergences.size() == 1);
            const Divergence& divergence = verified.divergences.front();
            Check(divergence.start == 19 && divergence.left == 22 && divergence.right == 278);
        }
    }

    static void Generated(const File& file, const AnalysisEngine& engine)
    {
        const BoundaryDetector detector(engine);
        for (const IntegerEncoding encoding : Encodings)
        {
            const LengthFieldRule rule{{2, encoding}, {1, 2 + FixedIntegerField::Width(encoding)}};
            file.Write(Records(rule, 96));
            const BoundaryReport result = detector.Run({file.path, 2}).value();
            const FramingHypothesis& group = Find(result, 0, rule);
            Check(group.region.lengths.count == 96 && group.region.lengths.total == result.sizeBytes);
            Check(group.rules.front().support == Support::Strong);
            Check(result.length.verified <= VerificationLimit && result.length.sampled <= 64 &&
                  result.length.shortlisted <= 256);
        }
        for (const LengthFieldRule rule : std::array{LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 1}},
                                                     LengthFieldRule{{0, IntegerEncoding::UInt16LE}, {1, 2}},
                                                     LengthFieldRule{{2, IntegerEncoding::UInt8}, {1, 0}},
                                                     LengthFieldRule{{2, IntegerEncoding::UInt8}, {2, 3}},
                                                     LengthFieldRule{{2, IntegerEncoding::UInt8}, {4, 3}}})
        {
            file.Write(Records(rule, 32));
            const BoundaryReport result = detector.Run({file.path, 2}).value();
            Check(Find(result, 0, rule).region.lengths.count == 32);
        }
        const LengthFieldRule bare{{0, IntegerEncoding::UInt8}, {1, 1}};
        Bytes partial = Records(bare, 4);
        partial.resize(partial.size() - 2);
        file.Write(partial);
        const BoundaryReport clippedBare = detector.Run({file.path, 2}).value();
        Check(Find(clippedBare, 0, bare).region.lengths.count == 3);

        // Bytes equal to the repeated header may occur inside the payload.
        const LengthFieldRule embedding{{2, IntegerEncoding::UInt16BE}, {1, 4}};
        Bytes embedded = Records(embedding, 32, 0, 280);
        for (std::size_t start = 0; start < embedded.size();)
        {
            embedded[start + 7] = 0xAA;
            embedded[start + 8] = 0x55;
            start += 4 + 256u * embedded[start + 2] + embedded[start + 3];
        }
        file.Write(embedded);
        const BoundaryReport collisions = detector.Run({file.path, 2}).value();
        Check(Find(collisions, 0, embedding).region.lengths.count == 32);

        const LengthFieldRule negative{{2, IntegerEncoding::UInt8}, {1, -2}};
        Bytes clipped = Records(negative, 64, 127);
        clipped.resize(clipped.size() - 3);
        file.Write(clipped);
        const BoundaryReport marked = detector.Run({file.path, 2}).value();
        const FramingHypothesis& group = Find(marked, 127, negative);
        Check(group.region.lengths.count == 63 && group.region.suffix.Size() > 0 && marked.length.anchored > 0);
        const LengthFieldRule large{{2, IntegerEncoding::UInt32LE}, {1, 6}};
        file.Write(Records(large, 3, 0, 1200000));
        const BoundaryReport huge = detector.Run({file.path, 2}).value();
        Check(Find(huge, 0, large).region.lengths.total == huge.sizeBytes);
    }

    static void Controls(const File& file, const AnalysisEngine& engine)
    {
        const BoundaryDetector detector(engine);
        std::mt19937 rng(294);
        Bytes data(8192);
        for (const unsigned mask : {255u, 15u})
        {
            std::ranges::generate(data, [&] { return static_cast<unsigned char>(rng() & mask); });
            file.Write(data);
            const BoundaryReport report = detector.Run({file.path, 2}).value();
            for (const FramingHypothesis& group : report.hypotheses)
            {
                Check(group.rules.front().support != Support::Strong);
            }
        }
        // A changing length alone must not promote a chance alignment.
        for (std::size_t i = 0; i < data.size(); ++i)
        {
            data[i] = static_cast<unsigned char>(i % 256);
        }
        file.Write(data);
        const BoundaryReport ramp = detector.Run({file.path, 2}).value();
        for (const FramingHypothesis& group : ramp.hypotheses)
        {
            Check(group.rules.front().support != Support::Strong);
        }

        file.Write({2, 4, 2, 1, 2, 9, 0, 3, 8, 1});
        const InputFile input = InputFile::Open(file.path).value();
        const std::array rules{FrozenCandidate{0, LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 0}}, 0, {}}};
        BoundaryReport report{};
        report.sizeBytes = input.Size();
        Check(BoundaryVerifier(engine, input).Verify(rules, report, 2).has_value());
        Check(report.hypotheses.empty() && report.length.rejected == 1);
        Check(report.counterexamples.at(0).offset == 6);
        Check(report.counterexamples.front().reason == RecordStatus::InvalidLength);
        file.Write({1, 2, 3});
        Check(!input.Unchanged());
        Check(!input.ReadAt(0, std::as_writable_bytes(std::span(data)).first(10)));

        // Every invocation owns its rule state, even on a shared pool.
        const File other;
        const LengthFieldRule rule{{2, IntegerEncoding::UInt8}, {2, 3}};
        other.Write(Records(rule, 36));
        std::future<BoundaryReport> pending =
            std::async(std::launch::async, [&] { return detector.Run({other.path, 2}).value(); });
        file.Write({1, 2, 10, 1});
        const BoundaryReport tiny = detector.Run({file.path, 3}).value();
        Check(tiny.fixed.status == BoundaryStatus::InsufficientData);
        Check(Find(tiny, 0, {{0, IntegerEncoding::UInt8}, {1, 0}}).region.lengths.count == 3);
        Check(Find(pending.get(), 0, rule).region.lengths.count == 36);
    }

public:
    static int Run()
    try
    {
        const File file;
        const AnalysisEngine engine(4);
        Arithmetic();
        Ambiguous(file, engine);
        Generated(file, engine);
        Controls(file, engine);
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
    return LengthBoundarySuite::Run();
}
