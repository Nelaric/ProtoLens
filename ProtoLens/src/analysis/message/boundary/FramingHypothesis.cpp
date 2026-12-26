// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Access type-safe observations and account for search limits.
 */
module protolens.analysis.message.boundary.hypothesis;

import std;
import protolens.analysis.message.boundary.rule;
namespace protolens::analysis::message::boundary
{
std::optional<ByteRange> PayloadLayout::Resolve(ByteRange record, std::uint64_t fieldEnd) const noexcept
{
    const std::uint64_t base = afterField ? fieldEnd : 0;
    if (record.begin >= record.end || base >= record.Size() || header >= record.Size() - base ||
        trailer >= record.Size() - base - header)
    {
        return {};
    }
    return ByteRange{record.begin + base + header, record.end - trailer};
}

FramingRule RuleObservation::Rule() const
{
    return std::visit([](const auto& observation) -> FramingRule { return observation.rule; }, detail);
}

const ValidationEvidence* RuleObservation::Validation() const noexcept
{
    return std::visit(
        [](const auto& observation) -> const ValidationEvidence*
        {
            if constexpr (requires { observation.validation; })
            {
                return &observation.validation;
            }
            return nullptr;
        },
        detail);
}

void SearchSummary::Limit(std::string_view name)
{
    if (!std::ranges::contains(limits, name))
    {
        limits.emplace_back(name);
    }
}
} // namespace protolens::analysis::message::boundary
