// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reconstruct root and nested rows with bounded retained bytes.
 */
module protolens.analysis.message.replay;

import std;
import protolens.core.task;
import protolens.analysis.message.record;
import protolens.analysis.message.capture;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.scope;
import protolens.analysis.message.boundary.layout;

namespace protolens::analysis::message
{
namespace
{
using namespace boundary;

/// The layout of the current row, including a variable field's actual end.
struct Roles
{
    std::uint32_t prefix = 0;
    std::uint32_t suffix = 0;
    std::uint32_t begin = 0;
    std::uint32_t end = 0;
    std::optional<std::uint32_t> payload;

    void Length(const LengthFieldRule& rule, std::span<const std::byte>)
    {
        begin = rule.field.offset;
        end = begin + FixedIntegerField::Width(rule.field.encoding);
    }

    void Length(const VarIntRule& rule, std::span<const std::byte> bytes)
    {
        begin = rule.field.offset;
        end = begin + rule.field.Decode(bytes, bytes.size()).width;
    }

    Roles(const FramingRule& rule, std::span<const std::byte> bytes)
    {
        if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule))
            Length(*field, bytes);
        else if (const VarIntRule* variable = std::get_if<VarIntRule>(&rule))
            Length(*variable, bytes);
        else if (const EscapedLengthRule* escaped = std::get_if<EscapedLengthRule>(&rule))
        {
            std::visit([&](const auto& base) { Length(base, bytes); }, escaped->base);
            payload = end + escaped->headerExtra;
            suffix = escaped->trailer ? escaped->trailer->Size() : 0;
        }
        else if (const MarkerRule* marker = std::get_if<MarkerRule>(&rule))
        {
            prefix = marker->Prefix() ? marker->Prefix()->Size() : 0;
            suffix = marker->Suffix() ? marker->Suffix()->Size() : 0;
            payload = prefix;
        }
        else if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
        {
            suffix = delimiter->delimiter.Size();
            payload = 0;
        }
    }
};

/// Top-level wire bytes or one slice of the containing logical payload.
struct Source
{
    std::span<const std::byte> bytes;
    std::span<const std::byte> wire;
    ByteRange raw;
    const PayloadView* outer = nullptr;
    std::uint64_t base = 0;
    std::span<const std::byte> tail{};

    ByteRange Map(ByteRange local) const
    {
        if (outer)
            return outer->ToRawRange({base + local.begin, base + local.end});
        return {raw.begin + local.begin, raw.begin + local.end};
    }
};

/// Exclude only the bytes defining a particular rule, even on equal cuts.
void ApplyRoles(MessageRecord& row, std::span<const FramingRule> rules, std::span<const std::byte> bytes)
{
    for (std::size_t i = 0; i < rules.size(); ++i)
    {
        const Roles role(rules[i], bytes);
        const std::uint64_t bit = 1ull << i;
        if (role.end && (!row.fieldEnd || row.fieldEnd == role.end))
        {
            row.fieldEnd = role.end;
            row.fieldWidth = role.end - role.begin;
            row.fieldRules |= bit;
        }
        if (role.payload && (!row.payloadStart || row.payloadStart == role.payload))
        {
            row.payloadStart = role.payload;
            row.payloadRules |= bit;
        }
        const auto exclude = [&](std::uint64_t pos)
        {
            if (pos >= row.length)
                return;
            if (pos < MessageBudget::Prefix)
                row.symbols[pos].rules &= ~bit;
            else if (row.length - pos <= MessageBudget::Tail)
                row.symbols[row.symbols.size() - (row.length - pos)].rules &= ~bit;
        };
        for (std::uint32_t n = 0; n < role.prefix; ++n)
            exclude(n);
        for (std::uint32_t n = 0; n < role.suffix && n < row.length; ++n)
            exclude(row.length - 1 - n);
        for (std::uint32_t n = role.begin; n < role.end; ++n)
            exclude(n);
    }
}

// Preserve role analysis on the original record. Only the selector/target pass
// applies the region filter, including dynamic offsets and all guard bytes.
void ProjectWindow(MessageRecord& row, const Source& source, std::span<const FramingRule> rules,
                   const std::shared_ptr<const FieldWindow>& window)
{
    if (!window)
        return;
    row.window = window;
    for (std::size_t i = 0; i < window->extra.size(); ++i)
    {
        const Field field = window->extra[i];
        if ((field.anchor == Anchor::FieldEnd && !row.fieldEnd) ||
            (field.anchor == Anchor::PayloadStart && !row.payloadStart))
            continue;
        const std::uint64_t base = field.anchor == Anchor::RecordEnd      ? row.length
                                   : field.anchor == Anchor::FieldEnd     ? row.fieldEnd
                                   : field.anchor == Anchor::PayloadStart ? *row.payloadStart
                                                                          : 0;
        if (field.offset < 0 && static_cast<std::uint64_t>(-static_cast<std::int64_t>(field.offset)) > base)
            continue;
        const std::uint64_t pos = base + field.offset;
        if (pos >= row.length || pos < MessageBudget::Prefix + row.interior.size() ||
            row.length - pos <= MessageBudget::Tail)
            continue;
        row.projected.push_back({pos, i, {0, row.rules}});
    }
    if (row.projected.empty())
        return;
    std::ranges::stable_sort(row.projected, {}, &ProjectedSymbol::index);
    const auto duplicates = std::ranges::unique(row.projected, {}, &ProjectedSymbol::index);
    row.projected.erase(duplicates.begin(), duplicates.end());
    for (std::size_t i = 0; i < rules.size(); ++i)
    {
        const Roles role(rules[i], source.bytes);
        for (ProjectedSymbol& part : row.projected)
            if ((part.index >= role.begin && part.index < role.end) || part.index < role.prefix ||
                row.length - part.index <= role.suffix)
                part.symbol.rules &= ~(1ull << i);
    }
    const EscapedLengthRule* escaped = std::get_if<EscapedLengthRule>(&rules.front());
    std::uint64_t cursor = row.payloadStart.value_or(0);
    std::uint64_t decoded = cursor;
    for (ProjectedSymbol& part : row.projected)
    {
        std::uint64_t index = part.index;
        if (escaped && index >= decoded)
        {
            while (decoded < index && cursor < source.bytes.size())
            {
                const EscapeStep step = escaped->escape.DecodePair(source.bytes.subspan(cursor));
                if (step.status != RecordStatus::Complete)
                    return;
                cursor += step.rawWidth;
                ++decoded;
            }
            index = cursor;
        }
        if (index >= source.bytes.size())
            break;
        const auto bytes = source.bytes.subspan(index);
        const EscapeStep step = escaped && index >= row.payloadStart.value_or(0)
                                    ? escaped->escape.DecodePair(bytes)
                                    : EscapeStep{RecordStatus::Complete, 1, bytes.front()};
        if (step.status != RecordStatus::Complete)
            return;
        const ByteRange raw = source.Map({index, index + step.rawWidth});
        const bool known =
            step.decoded &&
            (!source.outer || source.outer->Known({source.base + index, source.base + index + step.rawWidth}));
        part.symbol = {raw.begin, part.symbol.rules, static_cast<std::uint32_t>(raw.Size()),
                       step.decoded.value_or(std::byte{}), known};
    }
}

MessageRecord Project(const Source& source, const CompletedRecord& record, std::span<const FramingRule> rules,
                      std::uint64_t ordinal, bool validation, ByteRange parent = {})
{
    MessageRecord row{};
    row.ordinal = ordinal;
    row.validation = validation;
    row.raw = source.raw;
    row.parent = parent;
    row.length = record.range.Size() - record.overhead;
    row.overhead = source.raw.Size() - row.length;
    row.opaque = source.outer && !source.outer->Known(record.range);
    if (source.outer && (source.raw.Size() != source.bytes.size() || row.opaque))
    {
        std::shared_ptr<LayerImage> layer = std::make_shared<LayerImage>();
        layer->bytes.assign(source.bytes.begin(), source.bytes.end());
        layer->cuts.reserve(source.bytes.size() + 1);
        layer->cuts.push_back(0);
        for (std::size_t i = 0; i < source.bytes.size(); ++i)
        {
            if (!source.outer->Known({source.base + i, source.base + i + 1}))
                layer->unknown.push_back(static_cast<std::uint32_t>(i));
            layer->cuts.push_back(static_cast<std::uint32_t>(source.Map({i, i + 1}).end - source.raw.begin));
        }
        row.layer = std::move(layer);
    }
    row.rules = rules.size() == 64 ? ~0ull : (1ull << rules.size()) - 1;
    const std::size_t keep = source.raw.Size() <= MessageBudget::RepeatBytes
                                 ? source.wire.size()
                                 : std::min<std::size_t>(32, source.wire.size());
    row.wire.assign(source.wire.begin(), source.wire.begin() + keep);
    if (source.raw.Size() > MessageBudget::RepeatBytes)
    {
        const std::span<const std::byte> end = source.tail.empty() ? source.wire : source.tail;
        std::ranges::copy(end.last(row.wireTail.size()), row.wireTail.begin());
    }
    const EscapedLengthRule* stuffed = std::get_if<EscapedLengthRule>(&rules.front());
    const Roles first(rules.front(), source.bytes);
    // A stuffed payload may start beyond the ordinary header window.
    // Include the final candidate position and four bytes of lookahead.
    if (first.payload)
    {
        const std::uint64_t end = std::min<std::uint64_t>(row.length, *first.payload + 16 + MaxFieldWidth - 1);
        if (end > MessageBudget::Prefix)
            row.interior.resize(end - MessageBudget::Prefix);
    }
    const bool retain = row.length <= MessageBudget::RepeatBytes;
    if (retain)
        row.logical.reserve(row.length);
    std::uint64_t cursor = 0;
    for (std::uint64_t pos = 0; pos < row.length; ++pos)
    {
        if (!retain && !stuffed && pos == MessageBudget::Prefix)
        {
            pos = row.length - MessageBudget::Tail;
            cursor = pos;
        }
        const bool inTail = cursor >= source.bytes.size();
        const std::size_t remaining = row.length - pos;
        if (inTail && (stuffed || remaining > source.tail.size()))
        {
            row.opaque = true;
            break;
        }
        const std::span<const std::byte> available =
            inTail ? source.tail.last(remaining) : source.bytes.subspan(cursor);
        EscapeStep step{RecordStatus::Complete, 1, available.front()};
        if (stuffed && pos >= *first.payload && remaining > first.suffix)
            step = stuffed->escape.DecodePair(available);
        if (step.status != RecordStatus::Complete)
        {
            row.opaque = true;
            break;
        }
        const ByteRange part{cursor, cursor + step.rawWidth};
        const bool known =
            step.decoded && (!source.outer || source.outer->Known({source.base + part.begin, source.base + part.end}));
        row.opaque |= !known;
        const std::byte value = step.decoded.value_or(std::byte{});
        if (retain)
            row.logical.push_back(value);
        if (pos < MessageBudget::Prefix + row.interior.size() || remaining <= MessageBudget::Tail)
        {
            const ByteRange coordinates = source.Map(part);
            const Symbol projected{coordinates.begin, row.rules, static_cast<std::uint32_t>(coordinates.Size()), value,
                                   known};
            if (pos < MessageBudget::Prefix)
                row.symbols[pos] = projected;
            else if (remaining <= MessageBudget::Tail)
                row.symbols[row.symbols.size() - remaining] = projected;
            else
                row.interior[pos - MessageBudget::Prefix] = projected;
        }
        cursor += step.rawWidth;
    }
    ApplyRoles(row, rules, source.bytes);
    return row;
}

/**
 * @brief Measure children in both passes with one frozen
 * layout. A failed partition is unavailable, never an observed zero.
 */
void MeasureNested(MessageRecord& row, const ReplayPlan& plan, const PayloadView& view, ByteRange range)
{
    const std::vector<NestedStructure>& children = plan.path.empty() ? plan.group->nested : plan.path.back()->children;
    for (const NestedStructure& child : children)
    {
        const auto found = std::ranges::find(plan.info.ruleIds, child.parentRule);
        if (found == plan.info.ruleIds.end())
            continue;
        const std::size_t index = found - plan.info.ruleIds.begin();
        const std::optional<PayloadView> payload =
            PayloadView::Interior(view, range, plan.rules.at(index), child.layout);
        if (!payload)
            return;
        std::vector<CompletedRecord> records;
        if (payload->Partition(child.rule, records) == RecordStatus::Complete)
        {
            row.nested = NestedObservation{payload->ToRawRange({0, payload->Bytes().size()}),
                                           static_cast<std::uint32_t>(records.size()), 1ull << index};
            std::uint64_t layout = 0;
            for (const CompletedRecord& record : records | std::views::take(4))
            {
                const std::uint64_t size = record.range.Size() - record.overhead;
                if (size > 65535)
                    return;
                layout = (layout << 16) | size;
            }
            row.nested->layout = layout;
        }
        return;
    }
}

/// Recover a crossing record only after its final core has confirmed it.
class RootReplay final
{
public:
    RootReplay(const InputFile& input, const ReplayPlan& plan, const RecordVisitor& visitor)
        : input_(input), plan_(plan), visitor_(visitor)
    {
    }

    Result<std::uint64_t> Run(std::stop_token stop, std::uint32_t blockSize)
    {
        const FramingRegion& region = plan_.group->region;
        std::uint64_t next = plan_.file ? 0 : region.prefix.end;
        const std::uint64_t limit = plan_.file ? input_.Size() : region.range.end;
        const std::uint64_t end = plan_.file ? limit : region.suffix.begin;
        const ScanLayout layout(limit - next, blockSize, 0, FieldLookahead + 1);
        const std::uint64_t origin = next;
        RecordCursor cursor(plan_.rules.front());
        std::optional<CompletedRecord> pending;
        std::vector<std::byte> bytes;
        std::uint64_t count = 0;
        for (std::uint64_t i = 0; i < layout.BlockCount() && next < end; ++i)
        {
            if (stop.stop_requested())
                return std::unexpected(Error::From(TaskCancelled{}));
            const BlockSpec spec = layout.Block(i);
            bytes.resize(spec.read.Size());
            const Result<void> read = input_.ReadAt(origin + spec.read.begin, bytes);
            if (!read)
                return std::unexpected(read.error());
            const BlockView block{bytes, origin + spec.read.begin, origin + spec.core.end, limit};
            while (next < block.end && next < end)
            {
                if ((count & 1023) == 0 && stop.stop_requested())
                    return std::unexpected(Error::From(TaskCancelled{}));
                if (!pending)
                {
                    const RecordStep step = cursor.Advance(block, next);
                    if (std::holds_alternative<NeedMoreData>(step))
                        break;
                    const CompletedRecord* complete = std::get_if<CompletedRecord>(&step);
                    if (!complete || complete->range.begin != next || complete->range.end <= next ||
                        complete->range.end > end)
                        return Failure();
                    pending = *complete;
                }
                if (pending->range.end > block.end)
                    break;
                const Result<bool> accepted = Emit(block, *pending, ++count, stop);
                if (!accepted)
                    return std::unexpected(accepted.error());
                if (!*accepted)
                    return count;
                next = pending->range.end;
                pending.reset();
            }
        }
        if (next != end || (!plan_.file && (count != region.lengths.count || next - origin != region.lengths.total)))
            return Failure();
        return count;
    }

private:
    std::unexpected<Error> Failure() const
    {
        return std::unexpected(Error::From(input_.Unchanged() ? BoundaryFailure::Replay : BoundaryFailure::Changed));
    }

    // Recover the last logical symbols of a large stuffed message without
    // allocating its body or guessing the phase of a run of escape bytes.
    Result<void> StuffedTail(MessageRecord& row, const EscapedLengthRule& rule, std::stop_token stop)
    {
        const std::uint64_t header = *row.payloadStart;
        const std::uint64_t trailer = rule.trailer ? rule.trailer->Size() : 0;
        const std::uint64_t first = row.length - MessageBudget::Tail;
        const std::uint64_t base = row.raw.begin + header;
        const std::uint64_t payload = row.raw.end - trailer - base;
        EscapeCursor cursor;
        RecordStatus status = RecordStatus::NeedMoreData;
        while (status == RecordStatus::NeedMoreData && cursor.RawConsumed() < payload)
        {
            if (stop.stop_requested())
                return std::unexpected(Error::From(TaskCancelled{}));
            crossing_.resize(std::min<std::uint64_t>(65536, payload - cursor.RawConsumed()));
            const Result<void> read = input_.ReadAt(base + cursor.RawConsumed(), crossing_);
            if (!read)
                return read;
            status = cursor.Consume(rule.escape, crossing_, first - header);
        }
        const std::uint64_t start = base + cursor.RawConsumed();
        if (status != RecordStatus::Complete || row.raw.end - start > 2 * MessageBudget::Tail)
            return Failure();
        crossing_.resize(row.raw.end - start);
        const Result<void> read = input_.ReadAt(start, crossing_);
        if (!read)
            return read;
        row.opaque = row.overhead && rule.escape.mode != EscapeMode::Doubled;
        std::size_t offset = 0;
        for (std::size_t i = 0; i < MessageBudget::Tail; ++i)
        {
            if (offset >= crossing_.size())
                return Failure();
            const bool structural = i + trailer >= MessageBudget::Tail;
            const EscapeStep step = structural ? EscapeStep{RecordStatus::Complete, 1, crossing_[offset]}
                                               : rule.escape.DecodePair(std::span(crossing_).subspan(offset));
            if (step.status != RecordStatus::Complete)
                return Failure();
            row.symbols[MessageBudget::Prefix + i] = {start + offset, structural ? 0ull : row.rules, step.rawWidth,
                                                      step.decoded.value_or(std::byte{}), step.decoded.has_value()};
            offset += step.rawWidth;
        }
        if (offset != crossing_.size())
            return Failure();
        return {};
    }

    Result<bool> Emit(const BlockView& block, const CompletedRecord& complete, std::uint64_t ordinal,
                      std::stop_token stop)
    {
        const ByteRange range = complete.range;
        std::span<const std::byte> bytes = block.At(range.begin);
        std::span<const std::byte> tail;
        if (bytes.size() >= range.Size())
            bytes = bytes.first(range.Size());
        else
        {
            const std::size_t length = range.Size() > 1024 * 1024 ? 256 : range.Size();
            crossing_.resize(length);
            const Result<void> read = input_.ReadAt(range.begin, crossing_);
            if (!read)
                return std::unexpected(read.error());
            bytes = crossing_;
            if (range.Size() != length)
            {
                const Result<void> end = input_.ReadAt(range.end - tail_.size(), tail_);
                if (!end)
                    return std::unexpected(end.error());
                tail = tail_;
            }
        }
        const Source source{bytes, bytes, range, nullptr, 0, tail};
        MessageRecord row = Project(source, complete, plan_.rules, ordinal, range.begin >= plan_.info.validationStart);
        ProjectWindow(row, source, plan_.rules, plan_.window);
        if (!tail.empty())
        {
            if (const EscapedLengthRule* rule = std::get_if<EscapedLengthRule>(&plan_.rules.front()))
            {
                const Result<void> result = StuffedTail(row, *rule, stop);
                if (!result)
                    return std::unexpected(result.error());
            }
            // A crossing record keeps only the head and tail. Read the sparse
            // absolute positions in small chunks even on multi-megabyte messages.
            std::uint64_t raw = row.payloadStart.value_or(0);
            std::uint64_t logical = raw;
            const auto* escaped = std::get_if<EscapedLengthRule>(&plan_.rules.front());
            std::vector<std::byte> chunk;
            std::uint64_t start = 0;
            for (ProjectedSymbol& part : row.projected)
            {
                if (part.symbol.width)
                    continue;
                if (!escaped)
                    raw = logical = part.index;
                while (logical <= part.index)
                {
                    if (raw >= range.Size())
                        return Failure();
                    if (raw < start || raw + 2 > start + chunk.size())
                    {
                        if (stop.stop_requested())
                            return std::unexpected(Error::From(TaskCancelled{}));
                        start = raw;
                        chunk.resize(std::min<std::uint64_t>(65536, range.Size() - raw));
                        const Result<void> read = input_.ReadAt(range.begin + raw, chunk);
                        if (!read)
                            return std::unexpected(read.error());
                    }
                    const auto bytes = std::span(chunk).subspan(raw - start);
                    const EscapeStep step = escaped ? escaped->escape.DecodePair(bytes)
                                                    : EscapeStep{RecordStatus::Complete, 1, bytes.front()};
                    if (step.status != RecordStatus::Complete)
                        return Failure();
                    if (logical == part.index)
                        part.symbol = {range.begin + raw, part.symbol.rules, step.rawWidth,
                                       step.decoded.value_or(std::byte{}), step.decoded.has_value()};
                    raw += step.rawWidth;
                    ++logical;
                }
            }
        }
        if (!plan_.group->nested.empty() && range.Size() <= 1024 * 1024 && nested_.TryConsumeNestedBytes(range.Size()))
        {
            const PayloadView view(std::vector<std::byte>(bytes.begin(), bytes.end()), range.begin);
            MeasureNested(row, plan_, view, {0, range.Size()});
        }
        return visitor_(row, nullptr);
    }

    const InputFile& input_;
    const ReplayPlan& plan_;
    const RecordVisitor& visitor_;
    AnalysisBudget nested_;
    std::vector<std::byte> crossing_;
    std::array<std::byte, MessageBudget::Tail> tail_{};
};

bool Included(const ReplayPlan& plan, const RecordContext& context);

/// Every parent starts a fresh child cursor and a new ordered sequence.
class ChildReplay final
{
public:
    ChildReplay(const InputFile& input, const ReplayPlan& plan, const RecordVisitor& visitor, std::stop_token stop)
        : input_(input), plan_(plan), visitor_(visitor), stop_(stop)
    {
    }

    Result<std::uint64_t> Run()
    {
        const NestedStructure& child = *plan_.path.front();
        const FramingRule parentRule = plan_.group->rules.at(child.parentRule - 1).Rule();
        std::map<std::uint64_t, std::uint64_t> ordinals;
        const auto& region = plan_.group->region;
        // A sampled parent index is not an original ordinal. Reconstruct
        // nonuniform cut numbers only when the relationship view needs them.
        if (plan_.parentGap && !plan_.file && plan_.parents.size() < region.lengths.count &&
            region.lengths.minimum != region.lengths.maximum)
        {
            ReplayPlan outer = plan_;
            outer.path.clear();
            outer.rules = {parentRule};
            outer.info.ruleIds = {child.parentRule};
            std::size_t pos = 0;
            const RecordVisitor number = [&](const MessageRecord& row, const MessageRecord*)
            {
                if (pos < plan_.parents.size() && plan_.parents[pos].begin == row.raw.begin)
                {
                    ordinals.emplace(row.raw.begin, row.ordinal);
                    ++pos;
                }
                return pos < plan_.parents.size();
            };
            auto counted = RootReplay(input_, outer, number).Run(stop_, 1024 * 1024);
            if (!counted)
                return std::unexpected(counted.error());
        }
        std::uint64_t number = 0;
        parentNumbers_.resize(plan_.path.size());
        for (const ByteRange parent : plan_.parents)
        {
            if (stop_.stop_requested())
                return std::unexpected(Error::From(TaskCancelled{}));
            wire_.resize(parent.Size());
            origin_ = parent.begin;
            const Result<void> read = input_.ReadAt(parent.begin, wire_);
            if (!read)
                return std::unexpected(read.error());
            const PayloadView whole(wire_, origin_);
            const ByteRange local{0, parent.Size()};
            std::optional<PayloadView> payload = PayloadView::Interior(whole, local, parentRule, child.layout);
            std::uint64_t ordinal = ++number;
            if (!plan_.file && region.lengths.minimum && region.lengths.minimum == region.lengths.maximum)
                ordinal = 1 + (parent.begin - region.prefix.end) / region.lengths.minimum;
            else if (const auto found = ordinals.find(parent.begin); found != ordinals.end())
                ordinal = found->second;
            std::uint64_t overhead = 0;
            if (const EscapedLengthRule* escaped = std::get_if<EscapedLengthRule>(&parentRule))
            {
                const RecordMeasure measured = escaped->MeasureLogical(wire_, wire_.size());
                if (measured.status != RecordStatus::Complete)
                    continue;
                overhead = wire_.size() - measured.length;
            }
            MessageRecord ancestor = Project({wire_, wire_, parent}, {local, 0, overhead}, std::span(&parentRule, 1),
                                             ordinal, parent.begin >= plan_.info.validationStart);
            Annotate(ancestor);
            if (!payload)
            {
                Gap(ancestor, 0, "LAYOUT_NOT_APPLICABLE");
                continue;
            }
            if (!Descend(*payload, ancestor, 0))
                break;
        }
        if (stop_.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        return count_;
    }

private:
    void Annotate(MessageRecord& parent) const
    {
        if (plan_.capture && plan_.file < plan_.capture->intervals.size())
        {
            parent.context = plan_.capture->Find(plan_.file, parent.raw);
            if (plan_.file)
                parent.context.file += plan_.priorFiles;
        }
    }
    void Gap(const MessageRecord& parent, std::size_t level, std::string_view reason) const
    {
        if (plan_.parentGap && level + 1 == plan_.path.size() && Included(plan_, parent.context))
            plan_.parentGap(parent, reason);
    }
    bool Descend(const PayloadView& payload, const MessageRecord& parent, std::size_t level)
    {
        const NestedStructure& child = *plan_.path[level];
        std::vector<CompletedRecord> records;
        if (payload.Bytes().empty())
        {
            Gap(parent, level, "EMPTY_PAYLOAD");
            return true;
        }
        if (payload.Partition(child.rule, records) != RecordStatus::Complete || records.empty())
        {
            Gap(parent, level, "CHILD_FRAMING_UNAVAILABLE");
            return true;
        }
        const bool terminal = level + 1 == plan_.path.size();
        const std::span<const FramingRule> rules =
            terminal ? std::span<const FramingRule>(plan_.rules) : std::span<const FramingRule>(&child.rule, 1);
        std::uint32_t sibling = 0;
        for (const CompletedRecord& record : records)
        {
            if (stop_.stop_requested())
                return false;
            const ByteRange raw = payload.ToRawRange(record.range);
            const Source source{payload.Bytes().subspan(record.range.begin, record.range.Size()),
                                std::span(wire_).subspan(raw.begin - origin_, raw.Size()), raw, &payload,
                                record.range.begin};
            MessageRecord row = Project(source, record, rules, terminal ? ++count_ : ++parentNumbers_[level],
                                        parent.validation, parent.raw);
            if (!terminal)
                Annotate(row);
            if (terminal)
                ProjectWindow(row, source, rules, plan_.window);
            row.sibling = ++sibling;
            if (terminal)
            {
                if (!child.children.empty())
                    MeasureNested(row, plan_, payload, record.range);
                if (!visitor_(row, &parent))
                    return false;
                continue;
            }
            const NestedStructure& next = *plan_.path[level + 1];
            const std::optional<PayloadView> inner =
                PayloadView::Interior(payload, record.range, child.rule, next.layout);
            if (!inner)
                Gap(row, level + 1, "LAYOUT_NOT_APPLICABLE");
            if (inner && !Descend(*inner, row, level + 1))
                return false;
        }
        return true;
    }

    const InputFile& input_;
    const ReplayPlan& plan_;
    const RecordVisitor& visitor_;
    std::stop_token stop_;
    std::uint64_t origin_ = 0;
    std::uint64_t count_ = 0;
    std::vector<std::uint64_t> parentNumbers_;
    std::vector<std::byte> wire_;
};
bool Included(const ReplayPlan& plan, const RecordContext& context)
{
    const std::string& dimension = plan.info.dimension;
    if (dimension.empty())
        return true;
    const std::uint32_t key = dimension == "SESSION"     ? context.session
                              : dimension == "SOURCE"    ? context.source
                              : dimension == "DIRECTION" ? context.direction
                              : dimension == "PROTOCOL"  ? context.protocol
                                                         : context.region;
    return key && plan.capture->labels.at(key) == plan.info.category;
}

void MapRule(MessageRecord& row, std::size_t bit)
{
    row.rules <<= bit;
    row.fieldRules <<= bit;
    row.payloadRules <<= bit;
    if (row.nested)
        row.nested->rules <<= bit;
    for (Symbol& symbol : row.symbols)
        symbol.rules <<= bit;
    for (ProjectedSymbol& part : row.projected)
        part.symbol.rules <<= bit;
    for (Symbol& symbol : row.interior)
        symbol.rules <<= bit;
}

/**
 * @brief Reconstruct independent parent ranges on another capture. Neither
 * sample offsets nor expected record totals transfer across files.
 */
Result<std::uint64_t> ExternalChildren(const InputFile& input, const ReplayPlan& plan, const RecordVisitor& visitor,
                                       std::stop_token stop, std::uint32_t blockSize)
{
    ReplayPlan outer = plan;
    const std::size_t parentId = plan.path.front()->parentRule;
    outer.path.clear();
    outer.info.ruleIds = {parentId};
    outer.rules = {outer.group->rules.at(parentId - 1).Rule()};
    ReplayPlan child = plan;
    child.parents.clear();
    AnalysisBudget budget;
    const RecordVisitor collect = [&](const MessageRecord& row, const MessageRecord*)
    {
        if (child.parents.size() < AnalysisBudget::Samples && row.raw.Size() <= 1024 * 1024 &&
            budget.TryConsumeNestedBytes(row.raw.Size()))
            child.parents.push_back(row.raw);
        return true;
    };
    const Result<std::uint64_t> count = RootReplay(input, outer, collect).Run(stop, blockSize);
    if (!count)
        return count;
    return ChildReplay(input, child, visitor, stop).Run();
}
} // namespace

Result<std::uint64_t> RecordReplay::Visit(const RecordVisitor& visitor, std::stop_token stop,
                                          std::uint32_t blockSize) const
{
    std::uint64_t selected = 0;
    std::optional<SequenceKey> previous;
    std::uint64_t origin = 0;
    const RecordVisitor annotated = [&](const MessageRecord& source, const MessageRecord* parent)
    {
        const RecordContext context = plan_.capture->Find(plan_.file, source.raw);
        if (!Included(plan_, context))
            return true;
        ++selected;
        MessageRecord row = source;
        row.context = context;
        if (plan_.file)
            row.context.file += plan_.priorFiles;
        if (plan_.phaseControl)
        {
            if (previous != row.Sequence())
            {
                origin = row.ordinal;
                previous = row.Sequence();
            }
            row.phase = (row.ordinal - origin) % plan_.phaseControl;
        }
        if (plan_.file)
            MapRule(row, plan_.ruleBit);
        return visitor(row, parent);
    };
    const bool decorate =
        plan_.capture && (plan_.phaseControl || plan_.file || !plan_.capture->intervals.front().empty());
    const RecordVisitor& visit = decorate ? annotated : visitor;
    Result<std::uint64_t> count;
    if (plan_.path.empty())
        count = RootReplay(input_, plan_, visit).Run(stop, blockSize);
    else if (plan_.file)
        count = ExternalChildren(input_, plan_, visit, stop, blockSize);
    else
        count = ChildReplay(input_, plan_, visit, stop).Run();
    if (count && decorate)
        return selected;
    return count;
}
} // namespace protolens::analysis::message
