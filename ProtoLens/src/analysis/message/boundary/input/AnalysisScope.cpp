// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Translate nested logical edges while keeping unknown bytes opaque.
 */
module protolens.analysis.message.boundary.scope;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.candidate;

namespace protolens::analysis::message::boundary
{
void OffsetMap::Append(std::uint32_t logicalEnd, std::uint64_t rawEnd)
{
    const std::uint32_t extra = static_cast<std::uint32_t>(rawEnd - base_ - logicalEnd);
    if (extra != (changes_.empty() ? 0 : changes_.back().extra))
    {
        changes_.push_back({logicalEnd, extra});
    }
}

std::uint64_t OffsetMap::ToRawOffset(std::uint64_t position) const
{
    const std::vector<Change>::const_iterator next = std::ranges::upper_bound(changes_, position, {}, &Change::edge);
    return base_ + position + (next == changes_.begin() ? 0 : (next - 1)->extra);
}

bool PayloadView::Known(ByteRange range) const
{
    if (range.end > bytes_.size() || range.begin > range.end)
    {
        return false;
    }
    const std::vector<std::uint32_t>::const_iterator first = std::ranges::lower_bound(unknown_, range.begin);
    return first == unknown_.end() || *first >= range.end;
}

ByteRange PayloadView::ToRawRange(ByteRange range) const
{
    return {mapping_.ToRawOffset(range.begin), mapping_.ToRawOffset(range.end)};
}

std::optional<PayloadView> PayloadView::Slice(ByteRange range, const EscapeRule* escape) const
{
    if (range.begin >= range.end || range.end > bytes_.size())
    {
        return {};
    }
    const std::span<const std::byte> bytes = Bytes().subspan(range.begin, range.Size());
    const std::uint64_t base = mapping_.ToRawOffset(range.begin);
    if (!escape && mapping_.Linear() && unknown_.empty())
    {
        return PayloadView({bytes.begin(), bytes.end()}, base);
    }
    PayloadView child({}, base);
    child.bytes_.reserve(bytes.size());
    for (std::size_t i = 0; i < bytes.size();)
    {
        const std::uint64_t start = range.begin + i;
        const bool known = Known({start, start + 1});
        if (!known && escape)
        {
            return {};
        }
        const EscapeStep step =
            escape ? escape->DecodePair(bytes.subspan(i)) : EscapeStep{RecordStatus::Complete, 1, bytes[i]};
        if (step.status != RecordStatus::Complete || (step.rawWidth == 2 && !Known({start, start + 2})))
        {
            return {};
        }
        if (!known || !step.decoded)
        {
            child.unknown_.push_back(static_cast<std::uint32_t>(child.bytes_.size()));
        }
        child.bytes_.push_back(step.decoded.value_or(std::byte{}));
        i += step.rawWidth;
        child.mapping_.Append(static_cast<std::uint32_t>(child.bytes_.size()), mapping_.ToRawOffset(range.begin + i));
    }
    return child;
}

bool PayloadView::CanInterpret(const FramingRule& rule, const CompletedRecord& record) const
{
    if (unknown_.empty() || std::holds_alternative<FixedLengthRule>(rule))
    {
        return true;
    }
    if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule))
    {
        const std::uint64_t begin = record.range.begin + field->field.offset;
        return Known({begin, begin + record.width});
    }
    if (const VarIntRule* field = std::get_if<VarIntRule>(&rule))
    {
        const std::uint64_t begin = record.range.begin + field->field.offset;
        return Known({begin, begin + record.width});
    }
    // An unknown octet could itself be a terminator or an escape leader.
    return Known(record.range);
}

RecordStatus PayloadView::Partition(const FramingRule& rule, std::vector<CompletedRecord>& records,
                                    std::uint64_t start) const
{
    records.clear();
    const BlockView block{bytes_, 0, bytes_.size(), bytes_.size()};
    RecordCursor cursor(rule);
    while (start < block.end)
    {
        if (records.size() >= 4096)
        {
            return RecordStatus::LimitExceeded;
        }
        RecordStep step = cursor.Advance(block, start);
        // Only an independently bounded parent can supply the missing
        // final edge for repeated heads. A clipped top-level file cannot.
        if (std::holds_alternative<TruncatedRecord>(step) && !records.empty())
        {
            const MarkerRule* marker = std::get_if<MarkerRule>(&rule);
            if (marker && !marker->Suffix() && marker->Prefix()->Matches(block.At(start)))
            {
                step = CompletedRecord{{start, block.end}};
            }
        }
        const CompletedRecord* record = std::get_if<CompletedRecord>(&step);
        if (!record)
        {
            return RecordCursor::Status(step);
        }
        if (!CanInterpret(rule, *record))
        {
            return RecordStatus::InvalidEncoding;
        }
        records.push_back(*record);
        start = record->range.end;
    }
    return records.size() >= 2 ? RecordStatus::Complete : RecordStatus::InvalidLength;
}

std::optional<PayloadView> PayloadView::Interior(const PayloadView& source, ByteRange record, const FramingRule& rule,
                                                 PayloadLayout layout)
{
    const EscapedLengthRule* stuffed = std::get_if<EscapedLengthRule>(&rule);
    std::uint64_t fieldEnd = 0;
    if (layout.afterField)
    {
        const std::span<const std::byte> bytes = source.Bytes().subspan(record.begin, record.Size());
        if (stuffed)
        {
            const RecordMeasure measured = stuffed->MeasureLogical(bytes, record.Size());
            if (measured.status != RecordStatus::Complete)
                return {};
            fieldEnd = stuffed->Offset() + measured.width;
        }
        else if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule))
        {
            fieldEnd = field->field.offset + FixedIntegerField::Width(field->field.encoding);
        }
        else
        {
            const VarIntField& variable = std::get<VarIntRule>(rule).field;
            const DecodedField decoded = variable.Decode(bytes, record.Size());
            if (decoded.status != RecordStatus::Complete)
                return {};
            fieldEnd = variable.offset + decoded.width;
        }
    }
    const std::optional<ByteRange> range = layout.Resolve(record, fieldEnd);
    if (!range || range->Size() < 2)
    {
        return {};
    }
    return source.Slice(*range, stuffed ? &stuffed->escape : nullptr);
}

std::vector<ByteRange> AnalysisScope::ParentSpans(const FramingRegion& region, std::uint64_t validationStart)
{
    if (!region.samples.empty() || region.lengths.minimum != region.lengths.maximum)
    {
        return region.samples;
    }
    const std::uint64_t stride = region.lengths.minimum;
    std::vector<ByteRange> spans;
    std::size_t training = 0;
    for (std::uint64_t i = 0; i < region.lengths.count && spans.size() < AnalysisBudget::Samples; ++i)
    {
        const std::uint64_t begin = region.prefix.end + i * stride;
        if (begin < validationStart)
        {
            if (training == AnalysisBudget::Samples / 2)
            {
                i = (validationStart - region.prefix.end - 1) / stride;
                continue;
            }
            ++training;
        }
        spans.push_back({begin, begin + stride});
    }
    return spans;
}

bool AnalysisScope::Add(ByteRange parent, PayloadView view, bool validation)
{
    const ByteRange payload = view.ToRawRange({0, view.Bytes().size()});
    if (!payload.Size() || payload.begin < parent.begin || payload.end > parent.end ||
        samples.size() >= AnalysisBudget::Samples)
    {
        return false;
    }
    bytes += payload.Size();
    samples.push_back({parent, std::move(view), validation});
    return true;
}
} // namespace protolens::analysis::message::boundary
