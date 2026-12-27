// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Evaluate frozen selectors with exact logical and wire inputs.
 */
module protolens.analysis.message.type.report;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::type
{
std::string_view RoleCode(Role role) noexcept
{
    constexpr std::array codes{"COUNTER",
                               "SEQUENCE",
                               "TIMESTAMP",
                               "LENGTH",
                               "CHECKSUM",
                               "SESSION_ID",
                               "ENDPOINT_ID",
                               "HIGH_ENTROPY",
                               "DERIVED_FIELD",
                               "COUNTER_PROJECTION",
                               "ORDER_CORRELATED",
                               "CHECKSUM_SUSPECTED",
                               "CHECKSUM_CONSTRAINT",
                               "CHECKSUM_CONFIRMED",
                               "PERIODIC_IDENTIFIER",
                               "PERIODIC_PROJECTION",
                               "SLOT_ID",
                               "INTERLEAVED_IDENTIFIER",
                               "FRAMING_PHASE"};
    return codes[std::to_underlying(role)];
}

CandidateDecision& Diagnostics::Record(std::string_view stage, std::string_view disposition, std::string_view reason,
                                       const TypeRule& rule, std::span<const std::size_t> edges)
{
    const std::vector<CandidateDecision>::iterator found =
        std::ranges::find_if(decisions, [&](const CandidateDecision& d)
                             { return d.stage == stage && d.disposition == disposition && d.reason == reason; });
    CandidateDecision& d = found != decisions.end() ? *found : decisions.emplace_back();
    if (!d.count++)
    {
        d.stage = stage;
        d.disposition = disposition;
        d.reason = reason;
    }
    if (d.reason == "COUNTER_PROJECTION")
    {
        // Preserve distinct positions before spending all examples on
        // the many masks and integer encodings of the first counter.
        if (const Field* field = std::get_if<Field>(&rule))
        {
            const auto same = std::ranges::find_if(d.examples,
                                                   [&](const TypeRule& example)
                                                   {
                                                       const Field* prior = std::get_if<Field>(&example);
                                                       return prior && field->anchor == prior->anchor &&
                                                              field->offset == prior->offset;
                                                   });
            if (same != d.examples.end())
            {
                if (field->mask == 240)
                    *same = rule;
                return d;
            }
        }
        else if (d.examples.size() >= 2)
            return d;
    }
    if (d.examples.size() < MessageBudget::Failures)
    {
        d.examples.push_back(rule);
        for (std::size_t id : edges)
            if (!std::ranges::contains(d.dependencies, id))
                d.dependencies.push_back(id);
    }
    return d;
}

bool Selection::Uses(const Reading& reading) const noexcept
{
    for (const ByteRange& range : spans)
    {
        if (range.begin < reading.raw.end && reading.raw.begin < range.end)
            return true;
    }
    return false;
}

bool Selection::Uses(const Measurement& observation) const noexcept
{
    if ((inputs & observation.inputs).any())
        return true;
    Reading position{};
    position.raw = observation.raw;
    return Uses(position);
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

bool Append(Selection& result, const MessageRecord& row, Field field, std::size_t index)
{
    result.operands[index] = field;
    const Reading reading = row.Read(field);
    if (!reading)
    {
        result.failure = reading.state;
        result.state = Failure(reading.state);
        return false;
    }
    if (result.Uses(reading) || !(result.rules &= reading.rules))
    {
        result.state = Assignment::Unclassified;
        return false;
    }
    if (field.anchor == Anchor::RecordEnd)
        result.inputs.set(SizeSource);
    result.spans[index] = reading.raw;
    result.parts[index] = reading.value;
    result.inputs |= Inputs(row, reading);
    if (!index)
        result.width = reading.width;
    return true;
}

Selection Bytes(const MessageRecord& row, Field start, std::size_t width)
{
    if (!width || width > 32 || start.encoding != Encoding::UInt8)
        return {};
    Selection result{Assignment::Assigned, 0, row.rules};
    if (start.anchor == Anchor::RecordEnd)
        result.inputs.set(SizeSource);
    for (std::size_t i = 0; i < width; ++i, ++start.offset)
    {
        const Reading reading = row.Read(start);
        if (!reading)
            return {Failure(reading.state)};
        if (!(result.rules &= reading.rules))
            return {};
        if (!i)
            result.spans[0].begin = reading.raw.begin;
        result.spans[0].end = reading.raw.end;
        result.inputs |= Inputs(row, reading);
        result.value = (result.value << 8) | reading.value;
    }
    result.operands[0] = Field{start.anchor, start.offset - static_cast<int>(width)};
    result.width = static_cast<std::uint32_t>(width);
    return result;
}

Selection SkipPrefix(const VariableOffset& rule, const MessageRecord& row)
{
    Field start = rule.prefix;
    Selection result{Assignment::Assigned, 0, row.rules};
    std::uint64_t distance = 0;
    if (rule.skip == Skip::Token)
    {
        const std::optional<std::string> token = Token(row, start);
        if (!token)
            return {Failure(row.Read(start).state)};
        result = Bytes(row, start, token->size());
        distance = token->size() + 1;
        Field delimiter = start;
        delimiter.offset += static_cast<int>(token->size());
        const Reading end = row.Read(delimiter);
        if (!end)
            return {Failure(end.state)};
        result.inputs |= Inputs(row, end);
        result.spans[0].end = end.raw.end;
        result.rules &= end.rules;
    }
    else
    {
        if (rule.skip == Skip::Varint)
            start.encoding = Encoding::Uleb128;
        if (!Append(result, row, start, 0))
            return result;
        distance = result.width;
        if (rule.skip == Skip::Length)
            distance += result.parts[0];
    }
    const std::int64_t index = static_cast<std::int64_t>(distance) + start.offset + rule.extra;
    if (!std::in_range<int>(index))
        return {Assignment::MissingField};
    const Field code{start.anchor, static_cast<int>(index)};
    if (result.state == Assignment::Assigned && Append(result, row, code, 1))
        result.value = result.parts[1];
    return result;
}

Selection Shape(const StructuralRule& shape, const MessageRecord& row)
{
    Selection result{Assignment::Assigned, 0, row.rules};
    if (shape.terms.empty() || shape.terms.size() > result.spans.size())
        return {};
    for (std::size_t i = 0; i < shape.terms.size(); ++i)
    {
        const ShapeTerm& term = shape.terms[i];
        if (!term.expected)
            result.inputs.set(SizeSource);
        if (!Append(result, row, term.field, i))
        {
            if (!term.expected && result.state == Assignment::MissingField)
            {
                result.state = Assignment::Assigned;
                continue;
            }
            return result;
        }
        if (!term.expected || result.parts[i] == *term.expected)
            result.value |= 1ull << i;
    }
    return result;
}

Selection Cluster(const Clusters& rule, const MessageRecord& row)
{
    Selection result{Assignment::Assigned, 0, row.rules};
    std::vector<std::uint64_t> values;
    values.reserve(rule.features.size());
    std::size_t span = 0;
    for (const Target& feature : rule.features)
    {
        const std::optional<Measurement> observed = Measure(row, feature);
        if (!observed)
            return {Assignment::UnknownValue};
        result.rules &= observed->rules;
        result.inputs |= observed->inputs;
        if (observed->raw.Size() && span < result.spans.size())
            result.spans[span++] = observed->raw;
        values.push_back(observed->value);
    }
    if (!result.rules || values.empty())
        return {};
    double best = 2;
    for (std::size_t i = 0; i < rule.medoids.size(); ++i)
    {
        if (rule.medoids[i].size() != values.size())
            return {};
        const double distance = Distance(rule.features, values, rule.medoids[i]);
        if (distance < best)
        {
            best = distance;
            result.state = Assignment::Assigned;
            result.value = i + 1;
        }
        else if (distance == best)
            result.state = Assignment::Ambiguous;
    }
    if (best > rule.radius)
        result.state = Assignment::UnseenValue;
    return result;
}
} // namespace

Selection Select(const TypeRule& rule, const MessageRecord& row)
{
    Selection result{Assignment::Assigned, 0, row.rules};
    if (const Field* field = std::get_if<Field>(&rule))
    {
        if (Append(result, row, *field, 0))
            result.value = result.parts[0];
        return result;
    }
    if (const CompositeRule* composite = std::get_if<CompositeRule>(&rule))
    {
        if (Append(result, row, composite->major, 0) && Append(result, row, composite->minor, 1))
            result.value = (std::uint64_t{result.parts[0]} << 32) | result.parts[1];
        return result;
    }
    if (const StructuralRule* shape = std::get_if<StructuralRule>(&rule))
        return Shape(*shape, row);
    if (const ByteSequence* code = std::get_if<ByteSequence>(&rule))
        return code->width >= 2 && code->width <= 8 ? Bytes(row, code->start, code->width) : Selection{};
    if (const StringToken* word = std::get_if<StringToken>(&rule))
    {
        const std::optional<std::string> token = Token(row, word->start);
        if (!token)
            return {Failure(row.Read(word->start).state)};
        result = Bytes(row, word->start, token->size());
        if (result.state != Assignment::Assigned)
            return result;
        Field delimiter = word->start;
        delimiter.offset += static_cast<int>(token->size());
        const Reading end = row.Read(delimiter);
        if (end)
        {
            result.inputs |= Inputs(row, end);
            result.rules &= end.rules;
            result.spans[1] = end.raw;
            result.operands[1] = delimiter;
        }
        else
            result.inputs.set(SizeSource);
        const std::vector<std::string>::const_iterator found = std::ranges::find(word->tokens, *token);
        if (found == word->tokens.end())
            result.state = Assignment::UnseenValue;
        result.value = found - word->tokens.begin() + 1;
        return result;
    }
    if (const EnumRange* bins = std::get_if<EnumRange>(&rule))
    {
        if (Append(result, row, bins->field, 0))
            result.value = std::ranges::lower_bound(bins->upper, result.parts[0]) - bins->upper.begin();
        return result;
    }
    if (const ConditionalField* gate = std::get_if<ConditionalField>(&rule))
    {
        if (!Append(result, row, gate->guard, 0))
            return result;
        const bool active = result.parts[0] == gate->expected;
        if (!active && !gate->alternate)
        {
            result.state = Assignment::NotApplicable;
            return result;
        }
        if (Append(result, row, active ? gate->present : *gate->alternate, 1))
            result.value = result.parts[1];
        return result;
    }
    if (const VariableOffset* indirect = std::get_if<VariableOffset>(&rule))
        return SkipPrefix(*indirect, row);
    if (const Hierarchy* hierarchy = std::get_if<Hierarchy>(&rule))
    {
        if (!Append(result, row, hierarchy->major, 0))
            return result;
        const std::map<std::uint32_t, Field>::const_iterator branch = hierarchy->branches.find(result.parts[0]);
        const Field minor = branch == hierarchy->branches.end() ? hierarchy->minor : branch->second;
        if (!Append(result, row, minor, 1))
            return result;
        result.value = (std::uint64_t{result.parts[0]} << 32) | result.parts[1];
        if (hierarchy->leaf)
        {
            if (!Append(result, row, *hierarchy->leaf, 2))
                return result;
            if (result.parts[0] > 65535 || result.parts[1] > 65535)
                return {};
            result.value =
                (std::uint64_t{result.parts[0]} << 48) | (std::uint64_t{result.parts[1]} << 32) | result.parts[2];
        }
        return result;
    }
    if (const Clusters* clusters = std::get_if<Clusters>(&rule))
        return Cluster(*clusters, row);
    result.value = row.length;
    result.inputs.set(SizeSource);
    return result;
}
} // namespace protolens::analysis::message::type
