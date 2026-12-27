// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Validate targeted rule grammar and independent verification
 * controls.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.type;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.run;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::type;

void Check(bool condition, std::source_location location = std::source_location::current())
{
    if (!condition)
        throw std::runtime_error(std::format("{} failed at line {}", location.function_name(), location.line()));
}

void Grammar()
{
    for (const std::string_view text : {"28:u16be", "end-2:u16le", "field_end+2:u32be", "payload+7:u32le", "0:uleb128",
                                        "15:u8&0x81", "20:u8&0xF0", "0:u8", "end-1:u8"})
    {
        const auto parsed = ParseSelector(text);
        Check(parsed && std::holds_alternative<Field>(*parsed));
        Check(Expression(std::get<Field>(*parsed)) == text);
    }
    const auto combined = ParseSelector("start+10:u8,15:u8");
    Check(combined && Operands(*combined) == std::vector<Field>{{Anchor::RecordStart, 10}, {Anchor::RecordStart, 15}});
    for (const std::string_view text :
         {"", ":", "end-0:u8", "end-1:u16be", "0:u8,", "0:u8,1:u8,2:u8", "0:u8,0:u8", "0:u16le,1:u8", "-1:u8", "3:u64",
          "4:UINT8", "3:u8&0x00", "3:u16le&0xFF", "2147483647:u8", "10:u8&0x100", "3:u8;exit", "payload-1:u8",
          "missing+0:u8", "1:u8&01"})
        Check(!ParseSelector(text));
    Check(ObjectNumber("R003", "TR") == 3 && ObjectNumber("T21340", "T") == 21340);
    for (std::string_view id : {"", "T", "0", "R001", "T000", "T-1", "T1x", "T18446744073709551616"})
        Check(!ObjectNumber(id, "T"));
}

void Windows()
{
    const auto selected = Regions("4:60", std::array<std::string, 4>{"18:20", "12:16", "8:14", "20:28"});
    Check(selected && selected->size() == 3);
    Check(selected->at(0).begin == 4 && selected->at(0).end == 8);
    Check(selected->at(1).begin == 16 && selected->at(1).end == 18);
    Check(selected->at(2).begin == 28 && selected->at(2).end == 60);
    for (const std::string_view invalid : {"1:1", "8:0", "0:-2", "5:", "1:2:3", "end:end", "-1:8", "1:end1"})
        Check(!Regions(invalid, {}));
    Check(!Regions("2:3", std::array<std::string, 1>{"0:end"}));
    const TypeRule crossing = ParseSelector("7:u16le").value();
    Check(!ProjectFields(*selected, &crossing));
    auto window = std::make_shared<FieldWindow>(ProjectFields(*selected, nullptr).value());
    Check(window->Contains(4) && window->Contains(7) && !window->Contains(8) && !window->Contains(60));
    MessageRecord row;
    row.rules = 1;
    row.window = window;
    row.length = 64;
    row.restricted = true;
    for (std::size_t i = 0; i < 64; ++i)
        row.symbols[i] = {900 + i, 1, 1, static_cast<std::byte>(i), true};
    Check(row.Read({Anchor::RecordStart, 7, Encoding::UInt16BE}).state == FieldState::Excluded);
    Check(row.Read({Anchor::RecordEnd, -1}).state == FieldState::Excluded);
    Check(row.Read({Anchor::RecordStart, 28, Encoding::UInt16BE}).value == 0x1c1d);
    Check(!Measure(row, {Dimension::Length}));
    Check(!Measure(row, {Dimension::Payload, {Anchor::RecordStart, 6}, 4}));
    Check(!Measure(row, {Dimension::Optional, {Anchor::RecordStart, 8}}));
    Check(Select(ConditionalField{{Anchor::RecordStart, 8}, 8, {Anchor::RecordStart, 28}}, row).state !=
          Assignment::Assigned);
    Check(Select(crossing, row).state != Assignment::Assigned);
    Check(row.Preview().empty());
    row.restricted = false;
    Check(row.Read({Anchor::RecordStart, 8}).value == 8);
}

void Specified()
{
    std::vector<MessageRecord> records;
    std::mt19937 rng{23};
    for (std::size_t i = 0; i < 160; ++i)
    {
        auto& row = records.emplace_back();
        row.ordinal = i + 1;
        row.validation = i >= 112;
        row.rules = 1;
        row.length = 32;
        row.raw = {i * 32, i * 32 + 32};
        const auto number = static_cast<std::uint16_t>(i + 100);
        const auto derived = static_cast<std::uint16_t>(number + 13470);
        for (std::size_t j = 0; j < row.length; ++j)
            row.symbols[j] = {row.raw.begin + j, 1, 1, static_cast<std::byte>(rng()), true};
        row.symbols[4].value = static_cast<std::byte>(derived >> 8);
        row.symbols[5].value = static_cast<std::byte>(derived);
        row.symbols[28].value = static_cast<std::byte>(number >> 8);
        row.symbols[29].value = static_cast<std::byte>(number);
        row.symbols[10].value = static_cast<std::byte>(rng() % 3);
        row.symbols[15].value = static_cast<std::byte>(rng() % 2);
        row.symbols[18].value =
            static_cast<std::byte>(std::array{22, 64, 99}[std::to_integer<int>(row.symbols[10].value)]);
        row.symbols[21].value = static_cast<std::byte>(row.symbols[15].value == std::byte{} ? 90 : 44);
        row.checksums[0] = {row.raw.begin + 30, row.raw.end};
    }
    ReplayPlan plan{};
    plan.info.id = 1;
    plan.info.ruleIds = {1};
    plan.strengths = {Support::Supported};
    const auto training = std::span(records).first(112);
    Diagnostics evidence;
    boundary::SearchSummary search;
    const auto fields = std::make_shared<FieldAnalysis>(training, evidence, search, std::stop_token{});
    Check(std::ranges::any_of(
        evidence.dependencies, [](const auto& edge)
        { return edge.output.offset == 4 && edge.input && edge.input->offset == 28 && edge.constant == 13470; }));
    for (std::string_view selector : {"5:u8&0xF0", "29:u8&0xF0", "end-2:u16be", "52:u8", "payload+0:u8"})
    {
        std::vector<RuleAudit> rejected;
        const auto models = Specify(plan, training, *ParseSelector(selector), search, evidence, rejected, fields, {});
        Check(models.empty() && rejected.size() == 1 && rejected.front().disposition == "REJECTED");
        const auto& reasons = rejected.front().rule.reasons;
        Check(!reasons.empty());
        if (selector == "5:u8&0xF0")
            Check(std::ranges::any_of(rejected.front().excluded,
                                      [](const auto& target)
                                      {
                                          return target.target.field.offset == 29 && target.target.field.mask == 240 &&
                                                 target.reason == "DERIVED_FROM_SELECTOR" && !target.path.empty();
                                      }));
        if (selector == "end-2:u16be")
            Check(reasons.front() == "CHECKSUM_CONFIRMED");
        if (selector == "52:u8")
            Check(reasons.front() == "FIELD_MISSING");
        if (selector == "payload+0:u8")
            Check(reasons.front() == "ANCHOR_UNAVAILABLE");
    }
    boundary::SearchSummary targeted;
    std::vector<RuleAudit> audits;
    const auto models = Specify(plan, training, *ParseSelector("10:u8,15:u8"), targeted, evidence, audits, fields, {});
    Check(targeted.tested == 3 && models.size() == 3 && audits.empty());
    TypeVerifier verifier(plan, models, &evidence);
    for (const auto& row : records)
        verifier.Observe(row);
    auto partitions = std::move(verifier).Finish(targeted, &audits);
    Check(audits.size() == 3 && partitions.size() <= 1);
    Check(audits[0].purpose == "REQUESTED" && audits[1].purpose == "CONTROL_A" && audits[2].purpose == "CONTROL_B");
    Check(audits[0].rule.ablation && audits[0].rule.ablation->components.size() == 2);
    Check(audits[0].rule.ablation->eligible == audits[0].validation.independentRows);
    Check(!audits[0].excluded.empty());
    Check(audits[0].branches.size() == 3);
    std::uint64_t eligible = 0;
    for (const auto& [major, branch] : audits[0].branches)
    {
        Check(major < 3 && branch.support.size() == 2);
        eligible += branch.records;
    }
    Check(eligible == audits[0].validation.independentRows);
    for (const auto& audit : audits)
        Check(audit.validation.records == 48);
}
} // namespace

/// Test expressions and controls without relying on automatic search rank.
int main()
try
{
    Grammar();
    Windows();
    Specified();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
