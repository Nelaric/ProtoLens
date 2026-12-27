// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Falsify checksum identity with simple field derivations.
 */
module protolens.analysis.message.checksum.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.coverage;
import protolens.analysis.message.checksum.report;

namespace protolens::analysis::message::checksum
{
namespace
{
std::optional<std::uint32_t> Operand(const Rival& control, const MessageRecord& row, std::span<const std::byte> input)
{
    if (control.basis == "LOGICAL_LENGTH")
        return static_cast<std::uint32_t>(row.length);
    if (control.basis == "WIRE_LENGTH")
        return static_cast<std::uint32_t>(row.raw.Size());
    if (control.basis == "RECORD_ORDINAL")
        return static_cast<std::uint32_t>(row.ordinal);
    const std::int64_t index =
        control.offset >= 0 ? control.offset : static_cast<std::int64_t>(input.size()) + control.offset;
    if (index < 0 || static_cast<std::uint64_t>(index) >= input.size())
        return {};
    return std::to_integer<unsigned>(input[index]);
}

std::uint32_t Transform(std::string_view operation, std::uint32_t operand, std::uint32_t constant)
{
    if (operation == "XOR")
        return operand ^ constant;
    if (operation == "NEGATE_ADD")
        return constant - operand;
    return operand + constant;
}
} // namespace

void CheckTrial::Controls(const MessageRecord& row, const Comparison& value, std::span<const std::byte> input, bool fit,
                          bool validation)
{
    if (!value.Comparable())
        return;
    const std::uint32_t mask = Profiles()[finding.rule.profile].Mask();
    std::vector<Rival>& alternatives = finding.controls;
    if (fit && !finding.discovery.comparable)
    {
        const auto propose = [&](std::string_view basis, int offset)
        {
            Rival control{std::string(basis), offset};
            const std::optional<std::uint32_t> x = Operand(control, row, input);
            if (!x)
                return;
            for (std::string_view op : {"ADD", "NEGATE_ADD", "XOR"})
            {
                control.operation = op;
                control.constant = (op == "XOR"   ? value.stored ^ *x
                                    : op == "ADD" ? value.stored - *x
                                                  : value.stored + *x) &
                                   mask;
                alternatives.push_back(control);
            }
        };
        propose("LOGICAL_LENGTH", 0);
        propose("WIRE_LENGTH", 0);
        propose("RECORD_ORDINAL", 0);
        for (int k = 0; k < 32 && static_cast<std::size_t>(k) < input.size(); ++k)
            propose("COVERED_INPUT", k);
        for (int k = 1; k <= 8 && static_cast<std::size_t>(k) <= input.size(); ++k)
            propose("COVERED_INPUT", -k);
    }
    // Remove rival equations at their first discovery contradiction.
    // Only survivors can receive confirmation and hold-out counts.
    const auto matches = [&](const Rival& control)
    {
        const std::optional<std::uint32_t> x = Operand(control, row, input);
        return x && (Transform(control.operation, *x, control.constant) & mask) == value.stored;
    };
    if (!validation)
        std::erase_if(alternatives, [&](const Rival& control) { return !matches(control); });
    if (fit)
        return;
    for (Rival& control : alternatives)
    {
        if (validation)
        {
            ++control.compared;
            control.matched += matches(control);
        }
        else
            ++control.confirmed;
    }
}
} // namespace protolens::analysis::message::checksum
