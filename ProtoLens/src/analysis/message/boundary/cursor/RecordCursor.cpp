// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Carry only unfinished wire state between adjacent cores.
 */
module protolens.analysis.message.boundary.cursor;

import std;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.matcher;

namespace protolens::analysis::message::boundary
{
namespace
{
class RecordStop final
{
public:
    static RecordStep From(RecordStatus status)
    {
        switch (status)
        {
        case RecordStatus::NeedMoreData:
            return NeedMoreData{};
        case RecordStatus::Truncated:
            return TruncatedRecord{};
        case RecordStatus::LimitExceeded:
            return LimitReached{};
        default:
            return InvalidRecord{status};
        }
    }

    static RecordStep Incomplete(const BlockView& block)
    {
        return block.end == block.limit ? RecordStep{TruncatedRecord{}} : RecordStep{NeedMoreData{}};
    }
};
} // namespace

std::span<const std::byte> BlockView::At(std::uint64_t position) const noexcept
{
    if (position < begin || position - begin >= bytes.size())
    {
        return {};
    }
    return bytes.subspan(position - begin);
}

std::optional<std::uint64_t> BlockView::Next(const BytePattern& key, std::uint64_t position) const
{
    if (matches)
    {
        return matches->For(key).Next(position);
    }
    const std::span<const std::byte> data = At(position);
    const std::ranges::subrange found = std::ranges::search(data, key.Bytes());
    if (found.empty())
    {
        return {};
    }
    return position + (found.begin() - data.begin());
}

RecordStep FixedLengthCursor::Advance(const BlockView& block, std::uint64_t start) const
{
    const std::optional<std::uint64_t> end = rule.PredictEnd(start);
    if (!end)
    {
        return InvalidRecord{RecordStatus::InvalidLength};
    }
    if (*end > block.limit)
    {
        return TruncatedRecord{};
    }
    return CompletedRecord{{start, *end}};
}

RecordStep LengthCursor::Advance(const BlockView& block, std::uint64_t start) const
{
    const RecordMeasure result =
        std::visit([&](const auto& length) { return length.Measure(block.At(start), block.limit - start); }, rule);
    if (result.status != RecordStatus::Complete)
    {
        return RecordStop::From(result.status);
    }
    return CompletedRecord{{start, start + result.length}, result.width};
}

RecordStep DelimiterCursor::Advance(const BlockView& block, std::uint64_t start)
{
    const std::optional<std::uint64_t> hit = block.Next(rule.delimiter, std::max(start, scan));
    if (!hit)
    {
        scan = block.end;
        return RecordStop::Incomplete(block);
    }
    scan = *hit + rule.delimiter.Size();
    return CompletedRecord{{start, scan}};
}

RecordStep MarkerCursor::Advance(const BlockView& block, std::uint64_t start)
{
    const BytePattern* head = rule.Prefix();
    const BytePattern* tail = rule.Suffix();
    if (scan <= start)
    {
        scan = start;
        if (head)
        {
            if (head->Size() > block.limit - start)
            {
                return TruncatedRecord{};
            }
            if (block.At(start).size() < head->Size())
            {
                return NeedMoreData{};
            }
            if (!head->Matches(block.At(start)))
            {
                return InvalidRecord{RecordStatus::MarkerMismatch};
            }
            scan += head->Size();
        }
    }
    const std::optional<std::uint64_t> hit = block.Next(tail ? *tail : *head, scan);
    if (head && tail)
    {
        // Never invent a new pairing after an unexpected head. Account
        // for each collision once, including matches in the lookahead.
        const std::uint64_t bound = hit.value_or(block.end);
        for (std::optional<std::uint64_t> inner = block.Next(*head, scan); inner && *inner < bound;
             inner = block.Next(*head, *inner + 1))
        {
            ++conflicts;
        }
    }
    if (!hit)
    {
        scan = std::max(scan, block.end);
        return RecordStop::Incomplete(block);
    }
    scan = *hit + (tail ? tail->Size() : 0);
    return CompletedRecord{{start, scan}};
}

RecordStatus EscapeCursor::Consume(const EscapeRule& rule, std::span<const std::byte> bytes, std::uint64_t target)
{
    if (pending_ && !bytes.empty())
    {
        const std::array pair{rule.prefix, bytes.front()};
        const EscapeStep step = rule.DecodePair(pair);
        if (step.status != RecordStatus::Complete)
        {
            return step.status;
        }
        ++raw_;
        ++logical_;
        pending_ = false;
        bytes = bytes.subspan(1);
    }
    while (logical_ < target && !bytes.empty())
    {
        // Skip literal runs in bulk. A header or trailer is never
        // interpreted as stuffed data, even when it contains the prefix.
        const std::size_t n = std::min<std::uint64_t>(target - logical_, bytes.size());
        const void* prefix = std::memchr(bytes.data(), std::to_integer<int>(rule.prefix), n);
        const std::size_t literals = prefix ? static_cast<const std::byte*>(prefix) - bytes.data() : n;
        raw_ += literals;
        logical_ += literals;
        if (!prefix)
        {
            break;
        }
        bytes = bytes.subspan(literals);
        const EscapeStep step = rule.DecodePair(bytes);
        if (step.status == RecordStatus::NeedMoreData)
        {
            pending_ = true;
            ++raw_;
            return step.status;
        }
        if (step.status != RecordStatus::Complete)
        {
            return step.status;
        }
        raw_ += step.rawWidth;
        ++logical_;
        bytes = bytes.subspan(step.rawWidth);
    }
    return logical_ == target ? RecordStatus::Complete : RecordStatus::NeedMoreData;
}

RecordStep EscapedLengthCursor::Advance(const BlockView& block, std::uint64_t start)
{
    if (!measure)
    {
        const RecordMeasure decoded = rule.MeasureLogical(block.At(start), block.limit - start);
        if (decoded.status != RecordStatus::Complete)
        {
            return RecordStop::From(decoded.status);
        }
        measure = decoded;
        payload = {};
    }
    const std::uint64_t header = static_cast<std::uint64_t>(rule.Offset()) + measure->width + rule.headerExtra;
    const std::uint32_t tail = rule.trailer ? rule.trailer->Size() : 0;
    const std::uint64_t target = measure->length - header - tail;
    const std::uint64_t pos = start + header + payload.RawConsumed();
    if (pos > block.end)
    {
        return RecordStop::Incomplete(block);
    }
    const RecordStatus status = payload.Consume(rule.escape, block.At(pos).first(block.end - pos), target);
    if (status == RecordStatus::NeedMoreData)
    {
        return RecordStop::Incomplete(block);
    }
    if (status != RecordStatus::Complete)
    {
        return RecordStop::From(status);
    }
    const std::uint64_t end = start + header + payload.RawConsumed();
    if (tail > block.limit - end)
    {
        return TruncatedRecord{};
    }
    if (rule.trailer && !rule.trailer->Matches(block.At(end)))
    {
        if (block.At(end).size() < tail)
        {
            return RecordStop::Incomplete(block);
        }
        return InvalidRecord{RecordStatus::MarkerMismatch};
    }
    const CompletedRecord result{{start, end + tail}, measure->width, payload.RawConsumed() - target};
    measure.reset();
    return result;
}

RecordCursor::RecordCursor(const FramingRule& rule)
    : parser_(std::visit(
          [](const auto& value) -> Parser
          {
              using Rule = std::remove_cvref_t<decltype(value)>;
              if constexpr (std::same_as<Rule, FixedLengthRule>)
              {
                  return FixedLengthCursor{value};
              }
              else if constexpr (std::same_as<Rule, DelimiterRule>)
              {
                  return DelimiterCursor{value};
              }
              else if constexpr (std::same_as<Rule, MarkerRule>)
              {
                  return MarkerCursor{value};
              }
              else if constexpr (std::same_as<Rule, EscapedLengthRule>)
              {
                  return EscapedLengthCursor{value, {}, {}};
              }
              else
              {
                  return LengthCursor{value};
              }
          },
          rule))
{
}

RecordStep RecordCursor::Advance(const BlockView& block, std::uint64_t start)
{
    if (start == block.limit)
    {
        return EndOfScope{};
    }
    if (start >= block.end)
    {
        return NeedMoreData{};
    }
    return std::visit([&](auto& parser) { return parser.Advance(block, start); }, parser_);
}

RecordStatus RecordCursor::Status(const RecordStep& step)
{
    if (const InvalidRecord* error = std::get_if<InvalidRecord>(&step))
    {
        return error->reason;
    }
    if (std::holds_alternative<TruncatedRecord>(step))
    {
        return RecordStatus::Truncated;
    }
    if (std::holds_alternative<NeedMoreData>(step))
    {
        return RecordStatus::NeedMoreData;
    }
    return std::holds_alternative<LimitReached>(step) ? RecordStatus::LimitExceeded : RecordStatus::Complete;
}
} // namespace protolens::analysis::message::boundary
