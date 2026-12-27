// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep wire coordinates and missing-value semantics in selectors.
 */
module protolens.analysis.message.type.report;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::type
{
bool Selection::Uses(const Reading& reading) const noexcept
{
    for (const ByteRange& range : spans)
    {
        if (range.begin < reading.raw.end && reading.raw.begin < range.end)
            return true;
    }
    return false;
}

namespace
{
Assignment Failure(FieldState state)
{
    if (state == FieldState::Missing)
        return Assignment::MissingField;
    if (state == FieldState::Unknown)
        return Assignment::UnknownValue;
    return Assignment::Unclassified;
}
} // namespace

Selection Select(const TypeRule& rule, const MessageRecord& row)
{
    Selection result{Assignment::Assigned, 0, row.rules};
    if (const Field* field = std::get_if<Field>(&rule))
    {
        const Reading reading = row.Read(*field);
        if (!reading)
            return {Failure(reading.state)};
        return {Assignment::Assigned, reading.value, reading.rules, {reading.raw}, reading.width};
    }
    if (const CompositeRule* composite = std::get_if<CompositeRule>(&rule))
    {
        const Reading major = row.Read(composite->major);
        const Reading minor = row.Read(composite->minor);
        if (!major || !minor)
            return {Failure(!major ? major.state : minor.state)};
        if (major.Overlaps(minor) || !(major.rules & minor.rules))
            return {};
        return {Assignment::Assigned,
                (std::uint64_t{major.value} << 32) | minor.value,
                major.rules & minor.rules,
                {major.raw, minor.raw},
                major.width};
    }
    if (const StructuralRule* shape = std::get_if<StructuralRule>(&rule))
    {
        if (shape->terms.empty() || shape->terms.size() > result.spans.size())
            return {};
        for (std::size_t i = 0; i < shape->terms.size(); ++i)
        {
            const ShapeTerm& term = shape->terms[i];
            const Reading field = row.Read(term.field);
            if (!field)
            {
                if (!term.expected && field.state == FieldState::Missing)
                    continue;
                return {Failure(field.state)};
            }
            if (result.Uses(field))
                return {};
            result.spans[i] = field.raw;
            result.rules &= field.rules;
            if (!term.expected || field.value == *term.expected)
                result.value |= 1ull << i;
        }
        return result.rules ? result : Selection{};
    }
    result.value = row.length;
    return result;
}
} // namespace protolens::analysis::message::type
