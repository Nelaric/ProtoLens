// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise checksum confirmation, ambiguity and falsification.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.validation;
import protolens.analysis.message.checksum;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::checksum;
using Rows = std::vector<MessageRecord>;

void Check(bool ok, std::source_location where = std::source_location::current())
{
    if (!ok)
        throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
}

Rows Make(std::string_view name, bool condition = false, bool duplicates = false)
{
    const Profile& profile = *std::ranges::find(Profiles(), name, &Profile::name);
    Rows rows;
    std::mt19937 random{13470};
    for (unsigned i = 0; i < 384; ++i)
    {
        MessageRecord& row = rows.emplace_back();
        row.ordinal = i + 1;
        row.rules = 1;
        row.validation = i >= 256;
        row.wire = {std::byte{0xa5}, static_cast<std::byte>(i % 2)};
        for (unsigned k = 0; k < 5 + i % 3; ++k)
            row.wire.push_back(static_cast<std::byte>(random() & 255));
        Accumulator sum(profile);
        sum.Update(row.wire);
        const unsigned code = sum.Finish();
        if (!condition || i % 2)
            for (unsigned j = 0; j < profile.width; ++j)
                row.wire.push_back(static_cast<std::byte>((code >> (j * 8)) & 255));
        if (duplicates && i >= 32)
            row.wire = rows[i % 32].wire;
        row.length = row.wire.size();
        row.raw = {i * 32ull, i * 32ull + row.length};
        for (std::size_t k = 0; k < row.length; ++k)
            row.symbols[k] = {row.raw.begin + k, 1, 1, row.wire[k], true};
    }
    return rows;
}

std::vector<ChecksumHypothesis> Analyze(const Rows& rows, bool external = false)
{
    ReplayPlan plan{};
    plan.info.support = Support::Strong;
    plan.info.id = 1;
    plan.info.ruleIds = {1};
    SignalScope report;
    ChecksumDetector detector(plan, nullptr, report);
    const DiscoverySplit split(std::span<const MessageRecord>(rows.data(), 256));
    Check(split.fit.size() == 192 && split.confirm.data() == &rows[192] && split.confirm.size() == 64);
    detector.Discover(std::span(rows).first(256)).value();
    for (const MessageRecord& row : rows)
        detector.Observe(row).value();
    if (external)
    {
        Rows other = rows;
        for (MessageRecord& row : other)
            row.wire.back() ^= std::byte{1};
        detector.Validate("wrong.bin", nullptr, other, "UNAVAILABLE", 0).value();
    }
    return std::move(detector).Finish();
}

void Locate()
{
    Rows rows = Make("CRC-16/MODBUS");
    std::vector<ChecksumHypothesis> result = Analyze(rows);
    Check(!result.empty());
    const ChecksumHypothesis& h = result.front();
    Check(Profiles()[h.rule.profile].name == "CRC-16/MODBUS");
    Check(h.rule.storage == Storage::Little && h.rule.location.offset == -2);
    Check(h.constraint == Support::Strong && h.confirmed && !h.locationAmbiguous);
    Check(h.validation.novel == 128 && h.validation.matched == 128 && h.confirmation.novel == 64);
    Check(h.permutation.trials == 999 && h.permutation.adjustedP.value_or(1) <= 0.01);
    Check(h.conclusion == "IDENTIFIED" && h.match == "EXACT_MATCH");
    rows.back().wire.back() ^= std::byte{1};
    result = Analyze(rows);
    Check(result.front().match == "PARTIAL_MATCH" && result.front().confirmed);
    Check(result.front().validation.matched == 127 && result.front().constraint == Support::Supported);
    Check(result.front().failures.size() == 1 && result.front().failures.front().validation);
    Check(result.front().failures.front().storage.end == rows.back().raw.end);
    result = Analyze(rows, true);
    Check(result.front().external.front().status == "FAILED" && result.front().constraint == Support::Weak);
}

void ProfilesAndNesting()
{
    for (const Profile& profile : Profiles())
    {
        const std::vector<ChecksumHypothesis> results = Analyze(Make(profile.name));
        const auto correct = [&](const ChecksumRule& rule) { return Profiles()[rule.profile].name == profile.name; };
        if (!std::ranges::any_of(results,
                                 [&](const ChecksumHypothesis& h)
                                 {
                                     return h.validation.matched == 128 &&
                                            (correct(h.rule) ||
                                             std::ranges::any_of(h.alternatives, [&](const Alternative& a)
                                                                 { return !a.failures && correct(a.rule); }));
                                 }))
            throw std::runtime_error(std::format("Undetected profile {}", profile.name));
    }
    Rows rows = Make("CRC-16/MODBUS");
    const Profile& profile = *std::ranges::find(Profiles(), "CRC-32/ISO-HDLC", &Profile::name);
    for (MessageRecord& row : rows)
    {
        Accumulator sum(profile);
        sum.Update(row.wire);
        for (unsigned j = 0; j < 4; ++j)
        {
            const std::byte value = static_cast<std::byte>((sum.Finish() >> (8 * j)) & 255);
            row.symbols[row.length++] = {row.raw.end++, 1, 1, value, true};
            row.wire.push_back(value);
        }
    }
    const std::vector<ChecksumHypothesis> results = Analyze(rows);
    const auto outer = std::ranges::find_if(results, [&](const ChecksumHypothesis& h)
                                            { return Profiles()[h.rule.profile].name == profile.name; });
    Check(outer != results.end() && outer->confirmed && outer->coveredChecks.size() == 1);
    const ChecksumHypothesis& inner = results.at(outer->coveredChecks.front() - 1);
    Check(Profiles()[inner.rule.profile].name == "CRC-16/MODBUS" && inner.confirmed && inner.coveredChecks.empty());
}

void SimpleDerivation()
{
    Rows rows = Make("SUM8");
    std::mt19937 rng{237};
    for (MessageRecord& row : rows)
    {
        const unsigned x = rng() & 255;
        const unsigned counter = static_cast<unsigned>(row.ordinal) & 255;
        row.wire = {std::byte{5}, static_cast<std::byte>(x), static_cast<std::byte>(255 - x),
                    static_cast<std::byte>(counter), static_cast<std::byte>((counter + 4) & 255)};
        row.length = row.wire.size();
        row.raw.end = row.raw.begin + row.length;
        for (std::size_t j = 0; j < row.length; ++j)
            row.symbols[j] = {row.raw.begin + j, 1, 1, row.wire[j], true};
    }
    const std::vector<ChecksumHypothesis> results = Analyze(rows);
    Check(!results.empty());
    const ChecksumHypothesis& h = results.front();
    Check(h.validation.matched == 128 && !h.confirmed && h.storage == Support::Weak);
    Check(!h.controls.empty() && h.independentGain.value_or(1) <= 0);
    Check(std::ranges::contains(h.reasons, "SIMPLER_DERIVATION"));
}

void Copies()
{
    Rows rows = Make("CRC-16/MODBUS");
    for (MessageRecord& row : rows)
    {
        const std::size_t length = row.wire.size();
        const std::array copy{row.wire[length - 2], row.wire[length - 1]};
        row.wire.append_range(copy);
        row.length += 2;
        row.raw.end += 2;
        for (std::size_t i = length; i < row.length; ++i)
            row.symbols[i] = {row.raw.begin + i, 1, 1, row.wire[i], true};
    }
    const std::vector<ChecksumHypothesis> results = Analyze(rows);
    Check(std::ranges::any_of(results,
                              [](const ChecksumHypothesis& h)
                              {
                                  return Profiles()[h.rule.profile].name == "CRC-16/MODBUS" && h.locationAmbiguous &&
                                         !h.confirmed && std::ranges::contains(h.reasons, "DUPLICATED_STORAGE") &&
                                         std::ranges::contains(h.copyDisplacements, 2);
                              }));
    Check(std::ranges::none_of(results, &ChecksumHypothesis::confirmed));
}

void Uncertainty()
{
    for (std::string_view name : {"XOR8", "NEGATIVE_SUM8"})
    {
        const std::vector<ChecksumHypothesis> result = Analyze(Make(name));
        Check(!result.empty());
        const ChecksumHypothesis& h = result.front();
        Check(h.locationAmbiguous && !h.confirmed && h.storage == Support::Weak);
        Check(h.constraint != Support::Weak && h.conclusion == "CONSTRAINT_IDENTIFIED");
        Check(!h.alternatives.empty());
        Check(std::ranges::none_of(result, &ChecksumHypothesis::confirmed));
    }
    const std::vector<ChecksumHypothesis> repeated = Analyze(Make("SUM8", false, true));
    Check(!repeated.empty());
    Check(repeated.front().validation.novel == 0 && !repeated.front().confirmed);
    Check(!repeated.front().permutation.adjustedP && repeated.front().constraint == Support::Weak);
    const std::vector<ChecksumHypothesis> conditional = Analyze(Make("SUM8", true));
    Check(!conditional.empty());
    Check(conditional.front().rule.condition.test != Test::Always);
    Check(conditional.front().validation.notApplicable == 64 && conditional.front().validation.matched == 64);
    Check(conditional.front().validation.missing == 0 && conditional.front().confirmed);
}
} // namespace

/// Run deterministic end-to-end field verification on synthetic rows.
int main()
try
{
    Locate();
    Copies();
    SimpleDerivation();
    ProfilesAndNesting();
    Uncertainty();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
