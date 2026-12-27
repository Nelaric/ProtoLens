// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Transfer only discovery-time signal roles into field analysis.
 */
module protolens.analysis.message.type.fields;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.validation;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.checksum;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.periodic.report;

namespace protolens::analysis::message::type
{
namespace
{
using Rows = std::span<const MessageRecord>;

Field Location(const checksum::ChecksumHypothesis& h)
{
    using namespace checksum;
    const ChecksumRule& rule = h.rule;
    const unsigned width = Profiles()[rule.profile].width;
    const Encoding encoding = rule.storage == Storage::AsciiHex || width == 1 ? Encoding::UInt8
                              : width == 2
                                  ? (rule.storage == Storage::Little ? Encoding::UInt16LE : Encoding::UInt16BE)
                                  : (rule.storage == Storage::Little ? Encoding::UInt32LE : Encoding::UInt32BE);
    if (rule.location.base == Base::FieldEnd)
        return {Anchor::FieldEnd, rule.location.offset, encoding};
    if (rule.location.base == Base::PayloadStart)
        return {Anchor::PayloadStart, rule.location.offset, encoding};
    if (rule.location.base == Base::RecordStart)
        return {Anchor::RecordStart, rule.location.offset, encoding};
    if (rule.location.base == Base::TrailerStart && !h.examples.empty())
    {
        const ChecksumExample& example = h.examples.front();
        return {Anchor::RecordEnd, -static_cast<int>(example.record.end - example.storage.begin), encoding};
    }
    return {Anchor::RecordEnd, rule.location.offset, encoding};
}

Sources Footprint(const MessageRecord& row, ByteRange span)
{
    Sources sources;
    for (std::size_t k = 0; k < row.symbols.size(); ++k)
    {
        const Symbol& symbol = row.symbols[k];
        if (symbol.width && symbol.begin < span.end && symbol.begin + symbol.width > span.begin)
            sources.set(k);
    }
    for (std::size_t k = 0; k < row.interior.size(); ++k)
    {
        const Symbol& symbol = row.interior[k];
        if (symbol.width && symbol.begin < span.end && symbol.begin + symbol.width > span.begin)
        {
            Reading reading;
            reading.index = MessageBudget::Prefix + k;
            reading.width = 1;
            sources |= Inputs(row, reading);
        }
    }
    for (const auto& part : row.projected)
    {
        if (part.symbol.width && part.symbol.begin < span.end && part.symbol.begin + part.symbol.width > span.begin)
        {
            Reading reading;
            reading.index = part.index;
            reading.width = 1;
            sources |= Inputs(row, reading);
        }
    }
    return sources;
}
} // namespace

void FieldAnalysis::Checks(Rows rows, Diagnostics& report, const checksum::ChecksumDetector* checks,
                           std::stop_token stop)
{
    // Direct field-analysis callers may supply projected rows without a
    // file. Use the same detector, with only locally readable positions.
    ReplayPlan view{};
    SignalScope scope;
    std::optional<checksum::ChecksumDetector> local;
    if (!checks)
    {
        if (rows.size() < 8 || stop.stop_requested())
            return;
        local.emplace(view, nullptr, scope, stop);
        if (!local->Discover(rows))
            return;
        checks = &*local;
    }
    std::size_t checkIndex = 0;
    for (const checksum::ChecksumHypothesis& h : checks->Frozen())
    {
        const Field field = Location(h);
        const Role role = h.confirmed           ? Role::ChecksumConfirmed
                          : h.locationAmbiguous ? Role::ChecksumConstraint
                                                : Role::ChecksumSuspected;
        const std::string basis(checksum::Profiles()[h.rule.profile].name);
        report.roles.push_back(
            {field, role, h.confirmed, h.discovery.comparable, h.discovery.matched, 0, 0, basis, h.rule.Width()});
        if (h.confirmed)
        {
            report.roles.push_back({field, Role::Checksum, true, h.discovery.comparable, h.discovery.matched, 0, 0,
                                    basis, h.rule.Width()});
            report.Record("FIELD_ROLE", "REJECTED", "CHECKSUM_CONFIRMED", field);
        }
        if (h.locationAmbiguous)
            continue;
        Sources direct;
        Sources covered;
        for (const checksum::ChecksumExample& example : h.examples)
        {
            const auto row = std::ranges::find_if(rows, [&](const MessageRecord& item)
                                                  { return item.raw.begin == example.record.begin; });
            if (row == rows.end())
                continue;
            direct |= Footprint(*row, example.storage);
            for (const ByteRange part : example.coverage)
                covered |= Footprint(*row, part);
        }
        if (h.confirmed)
        {
            // A later training row can move the tail even if the three
            // illustrative samples happened to have identical lengths.
            if (!local)
                for (const MessageRecord& row : rows)
                {
                    const ByteRange span = row.checksums[checkIndex];
                    if (span.Size())
                        direct |= Footprint(row, span);
                }
            ++checkIndex;
        }
        // Per-record protection handles moving and conditional outputs.
        // A union of these positions could suppress unrelated payload.
        if (direct.none() || direct.count() != h.rule.Width() || h.rule.condition.test != checksum::Test::Always)
            continue;
        graph_.marks.push_back({direct, role, 255, h.confirmed});
        if (!h.confirmed)
            continue;
        for (std::size_t i = 0; i < graph_.parents.size(); ++i)
            if (direct[i])
                graph_.parents[i] |= covered & ~direct;
        graph_.active |= direct;
    }
}

void FieldAnalysis::Periods(Rows rows, std::span<const periodic::PeriodicHypothesis> periods, Diagnostics& report)
{
    std::set<Field> applied;
    for (const periodic::PeriodicHypothesis& h : periods)
    {
        const Field* field = std::get_if<Field>(&h.rule.selector);
        if (!h.confirmed || !field || h.rule.identifier || h.role == "LENGTH" || h.role == "SESSION_ID" ||
            h.role == "ENDPOINT_ID" || h.role == "DERIVED_FIELD" || !applied.insert(*field).second)
            continue;
        const Role role = h.role == "CYCLIC_COUNTER" || h.role == "PERIODIC_PROJECTION" ? Role::PeriodicProjection
                          : h.role == "SLOT_ID"                                         ? Role::SlotId
                          : h.role == "FRAMING_PHASE"                                   ? Role::FramingPhase
                          : h.role == "INTERLEAVED_IDENTIFIER"                          ? Role::InterleavedId
                                                                                        : Role::PeriodicIdentifier;
        Sources inputs;
        std::uint32_t width = 0;
        for (const MessageRecord& row : rows)
            if (const Reading value = row.Read(*field))
            {
                inputs |= Inputs(row, value);
                width = std::max(width, value.width);
            }
        if (inputs.none())
            continue;
        // A word can advance in an interleaved lane even when its high
        // byte is a real type. Transfer the risk only to that footprint.
        const std::uint8_t reserved = role == Role::PeriodicProjection ? CounterBits(inputs) : 0;
        const std::uint8_t mask = reserved ? static_cast<std::uint8_t>(field->mask & reserved) : field->mask;
        graph_.marks.push_back({inputs, role, mask, false, inputs.count() > 1});
        report.roles.push_back({*field, role, false, h.discovery.comparable, h.discovery.matched,
                                static_cast<std::int64_t>(h.rule.period), 0, "RECORD_ORDINAL", width});
    }
}
} // namespace protolens::analysis::message::type
