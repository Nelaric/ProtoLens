// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render validation controls shared by the two signal reports.
 */
module protolens.cli.commands.message.reports;

import std;
import protolens.cli.commands.message.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.type.evidence;

namespace protolens::cli::signals
{
using evidence::Json;
using namespace analysis::message;
std::string_view Strength(Support support)
{
    constexpr std::array levels{"STRONG", "SUPPORTED", "WEAK"};
    return levels[std::to_underlying(support)];
}

void Calibration(Json& object, const std::vector<CaptureCheck>& external, const type::PermutationTest& test)
{
    evidence::Permutations(object, test);
    object.List("external", external,
                [](Json& item, const CaptureCheck& capture)
                {
                    item.Put("file", capture.file);
                    item.Put("rule_id", capture.ruleId);
                    item.Put("status", capture.status);
                    item.Put("records", capture.records);
                    item.Put("comparable", capture.comparable);
                    item.Put("matched", capture.matched);
                    item.Put("novel", capture.novel);
                    item.Put("missing", capture.missing);
                    item.Put("not_applicable", capture.notApplicable);
                });
}

void Checks(std::ostream& out, const std::vector<CaptureCheck>& external, const type::PermutationTest& test)
{
    const auto number = [](const std::optional<double> value) { return value ? std::format("{:.4f}", *value) : "n/a"; };
    std::println(out, "  Permutation trials {}  mean {}  percentile {}  adjusted gain {}  adjusted p {}  {}",
                 test.trials, number(test.mean), number(test.percentile), number(test.adjustedGain),
                 number(test.adjustedP), test.significance);
    for (const CaptureCheck& check : external)
        std::println(out, "  Cross-file  {}  {}  {}/{}", check.file, check.status, check.matched, check.comparable);
}
} // namespace protolens::cli::signals
