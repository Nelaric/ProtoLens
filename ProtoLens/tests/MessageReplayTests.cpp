// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify full replay, hold-outs and original field coordinates.
 */
import std;
import protolens.analysis.engine;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.relation.repeats;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::boundary;
using Bytes = std::vector<unsigned char>;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed on line {}", where.function_name(), where.line()));
}

class ReplaySuite final
{
public:
    ~ReplaySuite()
    {
        std::error_code ignored;
        std::filesystem::remove(path_, ignored);
    }

    void Run()
    {
        Raw();
        Large();
        ScopeSelection();
        ScalarTypes();
        Nested();
    }

private:
    void Write(const Bytes& bytes) const
    {
        std::ofstream file(path_, std::ios::binary);
        file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        file.close();
        Check(file.good());
    }

    static BytePattern Pattern(const Bytes& bytes)
    {
        return BytePattern(std::as_bytes(std::span(bytes)));
    }

    void Raw()
    {
        struct Example
        {
            Bytes bytes;
            FramingRule rule;
            std::vector<std::uint64_t> ends;
        };
        const std::vector<Example> examples{
            {{1, 2, 3, 4, 5, 6, 7}, FixedLengthRule{2}, {2, 4, 6}},
            {{1, 10, 2, 11, 12, 1, 13, 2}, LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 1}}, {2, 5, 7}},
            {{1, 10, 2, 11, 12, 1, 13, 2}, VarIntRule{{0}, {1, 0, LengthOrigin::FieldEnd}}, {2, 5, 7}},
            {{1, 13, 10, 13, 10, 2, 3, 13, 10, 44}, DelimiterRule{Pattern({13, 10})}, {3, 5, 9}},
            {{170, 85, 1, 170, 85, 2, 170, 85}, MarkerRule{PrefixMarker{Pattern({170, 85})}}, {3, 6}},
            {{170, 85, 1, 13, 10, 170, 85, 2, 13, 10},
             MarkerRule{PairedMarker{Pattern({170, 85}), Pattern({13, 10})}},
             {5, 10}},
            {{2, 125, 94, 33, 1, 42},
             EscapedLengthRule{LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 1}},
                               {EscapeMode::Substitution, std::byte{125}, {std::byte{94}}},
                               0,
                               {}},
             {4, 6}}};
        for (const Example& item : examples)
        {
            Write(item.bytes);
            const InputFile input = InputFile::Open(path_).value();
            FramingHypothesis group{};
            group.region.range = {0, input.Size()};
            group.region.suffix = {item.ends.back(), input.Size()};
            group.region.lengths.total = item.ends.back();
            group.region.lengths.count = item.ends.size();
            ReplayPlan plan{};
            plan.group = &group;
            plan.rules = {item.rule};
            plan.info.validationStart = 3;
            const RecordReplay replay(input, plan);
            for (unsigned width : {1, 2, 3, 7, 32})
            {
                std::size_t count = 0;
                const auto accept = [&](const MessageRecord& row, const MessageRecord* parent)
                {
                    Check(!parent && row.ordinal == count + 1);
                    Check(row.raw.end == item.ends.at(count++));
                    Check(row.validation == (row.raw.begin >= 3));
                    if (std::holds_alternative<EscapedLengthRule>(item.rule) && row.ordinal == 1)
                    {
                        Check(row.length == 3 && row.overhead == 1 && row.opaque);
                        Check(row.Read({Anchor::RecordStart, 0}).state == FieldState::Structural);
                        Check(row.Read({Anchor::PayloadStart, 0}).state == FieldState::Unknown);
                        const Reading value = row.Read({Anchor::FieldEnd, 1});
                        Check(value && value.value == 33 && value.raw.begin == 3 && value.raw.end == 4);
                    }
                    return true;
                };
                Check(replay.Visit(accept, {}, width).value() == item.ends.size());
                Check(count == item.ends.size());
            }
            std::stop_source cancelled;
            cancelled.request_stop();
            const auto accept = [](const MessageRecord&, const MessageRecord*) { return true; };
            Check(!replay.Visit(accept, cancelled.get_token()));
            ++group.region.lengths.count;
            Check(replay.Visit(accept, {}).error().As<BoundaryFailure>() == BoundaryFailure::Replay);
        }
    }

    void Large()
    {
        // A doubled prefix straddles a 64 KiB refill and the last pair
        // belongs to the logical tail of a record larger than one MiB.
        constexpr unsigned length = 1024 * 1024 + 50;
        Bytes escaped{static_cast<unsigned char>(length & 255), 0, 16, 0};
        for (unsigned i = 0; i < length; ++i)
        {
            if (i == 65535 || i == length - 3)
                escaped.insert(escaped.end(), {125, 125});
            else
                escaped.push_back(65);
        }
        escaped.insert(escaped.end(), {13, 10});
        Write(escaped);
        const InputFile input = InputFile::Open(path_).value();
        FramingHypothesis group{};
        group.region.range = {0, input.Size()};
        group.region.suffix = {input.Size(), input.Size()};
        group.region.lengths.total = input.Size();
        group.region.lengths.count = 1;
        ReplayPlan plan{};
        plan.group = &group;
        plan.rules = {EscapedLengthRule{LengthFieldRule{{0, IntegerEncoding::UInt32LE}, {1, 6}},
                                        {EscapeMode::Doubled, std::byte{125}, {}},
                                        0,
                                        Pattern({13, 10})}};
        const auto ranges = type::Regions("65538:65543", {}).value();
        const auto field = type::ParseSelector("payload+65535:u16be").value();
        plan.window = std::make_shared<const FieldWindow>(type::ProjectFields(ranges, &field).value());
        const auto tail = [&](const MessageRecord& row, const MessageRecord*)
        {
            Check(row.length == length + 6 && !row.opaque && row.overhead == 2);
            const auto requested = type::Select(field, row);
            Check(requested.state == type::Assignment::Assigned && requested.value == 0x7d41);
            Check(requested.spans[0].begin == 65539 && requested.spans[0].end == 65542);
            const auto direct = row.Read({Anchor::RecordStart, 65539, Encoding::UInt16BE});
            Check(direct && direct.value == requested.value && type::Inputs(row, direct) == requested.inputs);
            MessageRecord filtered = row;
            filtered.restricted = true;
            Check(filtered.Read({Anchor::RecordEnd, -5}).state == FieldState::Excluded);
            Check(type::Select(field, filtered).value == 0x7d41);
            Check(filtered.Read({Anchor::RecordStart, 65542, Encoding::UInt16BE}).state == FieldState::Excluded);
            const Reading pair = row.Read({Anchor::RecordEnd, -5});
            Check(pair && pair.value == 125 && pair.raw.Size() == 2 && pair.raw.end == input.Size() - 4);
            Check(row.Read({Anchor::RecordEnd, -1}).state == FieldState::Structural);
            return true;
        };
        Check(RecordReplay(input, plan).Visit(tail, {}, 65536).value() == 1);

        constexpr unsigned width = 4099;
        Bytes repeated(width * 4, 65);
        repeated[width + 2500] = 66;
        Write(repeated);
        const InputFile file = InputFile::Open(path_).value();
        group.region.range = {0, file.Size()};
        group.region.suffix = {file.Size(), file.Size()};
        group.region.lengths.total = file.Size();
        group.region.lengths.count = 4;
        plan.rules = {FixedLengthRule{width}};
        plan.window = std::make_shared<const FieldWindow>(
            type::ProjectFields(type::Regions("2498:2504", {}).value(), nullptr).value());
        plan.info.validationStart = 3 * width;
        relation::RepeatIndex index(file, {});
        std::vector<std::uint64_t> ids;
        const auto identify = [&](const MessageRecord& row, const MessageRecord*)
        {
            MessageRecord copy = row;
            Check(index.Identify(copy).has_value() && copy.wire.size() == 32);
            const auto inside = row.Read({Anchor::RecordStart, 2500});
            Check(inside && inside.value == (row.ordinal == 2 ? 66u : 65u));
            Check(inside.raw.begin == row.raw.begin + 2500);
            ids.push_back(copy.bodyId);
            return true;
        };
        Check(RecordReplay(file, plan).Visit(identify, {}, 1024).value() == 4);
        Check(ids == std::vector<std::uint64_t>({1, 2, 1, 4}));
    }

    static void ScopeSelection()
    {
        BoundaryReport report{};
        report.sizeBytes = 256;
        for (std::uint64_t i = 0; i < 4; ++i)
        {
            FramingHypothesis group{};
            group.region.range = {0, 256};
            group.region.prefix = {0, i + 1};
            group.region.suffix = {256, 256};
            group.region.lengths.count = 16;
            group.region.lengths.total = 255 - i;
            group.rules.push_back({Support::Strong, DelimiterObservation{DelimiterRule{Pattern({0})}, {}, 0}});
            report.hypotheses.push_back(std::move(group));
        }
        FramingHypothesis full{};
        full.region.range = {0, 256};
        full.region.suffix = {256, 256};
        full.region.lengths = {8, 8, 256, 32};
        full.rules.push_back({Support::Supported, FixedObservation{{8}, LayoutBasis::FixedPrefix}});
        report.hypotheses.push_back(std::move(full));
        SearchSummary search{};
        const std::vector<ReplayPlan> plans = ReplayPlan::Select(report, search);
        Check(plans.size() == MessageBudget::Groups && plans[0].info.boundaryId == 1);
        Check(std::ranges::any_of(plans, [](const ReplayPlan& p) { return p.info.boundaryId == 5; }));
        Check(std::ranges::contains(search.limits, std::string{"BOUNDARY_GROUPS"}));
    }

    void ScalarTypes()
    {
        Bytes data;
        for (unsigned g = 0; g < 128; ++g)
        {
            for (unsigned i = 0; i < 4; ++i)
            {
                data.insert(data.end(), {170, 85, static_cast<unsigned char>(3 + i % 2),
                                         static_cast<unsigned char>(i < 2 ? 16 : 144),
                                         static_cast<unsigned char>(2 * g + (i == 1 || i == 2)),
                                         static_cast<unsigned char>((i < 2 ? 240 : 0) | ((g + i) % 16))});
                if (i % 2)
                    data.push_back(static_cast<unsigned char>(g + i));
            }
        }
        Write(data);
        const FramedInput framed = BoundaryDetector(engine_).Inspect({path_, 2}).value();
        SearchSummary summary{};
        const std::vector<ReplayPlan> plans = ReplayPlan::Select(framed.report, summary);
        const std::vector<ReplayPlan>::const_iterator found = std::ranges::find_if(
            plans, [](const ReplayPlan& plan) { return plan.path.empty() && plan.group->region.lengths.count == 512; });
        Check(found != plans.end());
        std::vector<MessageRecord> rows;
        const auto collect = [&](const MessageRecord& row, const MessageRecord*)
        {
            rows.push_back(row);
            return true;
        };
        Check(RecordReplay(framed.input, *found).Visit(collect, {}, 31).value() == 512);
        Check(rows[2].Read({Anchor::RecordStart, 4}).raw.begin == 17);
        Check(std::ranges::count(rows, true, &MessageRecord::validation) == 128);
        const std::vector<type::TypeModel> models = type::Discover(*found, std::span(rows).first(384), summary, {});
        type::TypeVerifier verifier(*found, models);
        for (const MessageRecord& row : rows)
            verifier.Observe(row);
        const std::vector<type::TypeHypothesis> types = std::move(verifier).Finish(summary);
        Check(!types.empty());
        const type::TypeHypothesis& group = types.front();
        Check(group.types.size() == 2 && group.types.front().count == 256);
        Check(group.assignments[0] == 512 && group.validation.classified == 128);
        Check(group.validation.predictions.matched == 128 && group.validation.predictions.background == 64);
        Check(group.partitionSupport == Support::Supported && group.rules.size() >= 2);
        Check(group.validation.independentTargets == 1 && group.validation.independentRows == 128);
        Check(group.validation.permutation.adjustedP.value_or(1) <= 0.05);
        Check(std::ranges::any_of(group.rules,
                                  [](const type::RuleEvidence& rule)
                                  {
                                      const Field* field = std::get_if<Field>(&rule.rule);
                                      return field && *field == Field{Anchor::RecordStart, 3};
                                  }));
    }

    void Nested()
    {
        Bytes data{170, 85, 6,  2,  65, 125, 94,  2,  66,  67, 13, 10, 170, 85, 5,  1,
                   68,  2,  69, 70, 13, 10,  170, 85, 128, 1,  2,  65, 125, 94, 124};
        data.insert(data.end(), 124, 72);
        data.insert(data.end(), {13, 10});
        Write(data);
        const FramedInput framed = BoundaryDetector(engine_).Inspect({path_, 2}).value();
        SearchSummary summary{};
        bool verified = false;
        for (const ReplayPlan& plan : ReplayPlan::Select(framed.report, summary))
        {
            if (plan.path.size() != 1 || plan.path.front()->lengths.count != 6)
                continue;
            std::vector<ByteRange> ranges;
            const auto collect = [&](const MessageRecord& row, const MessageRecord* parent)
            {
                Check(parent && row.raw.begin >= parent->raw.begin && row.raw.end <= parent->raw.end);
                ranges.push_back(row.raw);
                return true;
            };
            Check(RecordReplay(framed.input, plan).Visit(collect, {}).value() == 6);
            verified |= ranges[0].begin == 3 && ranges[0].end == 7 && ranges[4].begin == 26 && ranges[5].end == 155;
        }
        Check(verified);
    }

    std::filesystem::path path_ =
        std::filesystem::temp_directory_path() / std::format("replay {}.bin", std::random_device{}());
    protolens::analysis::AnalysisEngine engine_{2};
};
} // namespace

/// Run replay in a process with private fixtures.
int main()
try
{
    ReplaySuite{}.Run();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
