// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Read wire, parent-decoded and logical bytes without imputations.
 */
module protolens.analysis.message.checksum.coverage;

import std;
import protolens.core.task;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.record;
import protolens.analysis.message.checksum.report;

namespace protolens::analysis::message::checksum
{
namespace
{
using namespace boundary;
constexpr std::size_t Cache = 1024 * 1024;

unsigned Trailer(const FramingRule& framing)
{
    if (const MarkerRule* marker = std::get_if<MarkerRule>(&framing))
        return marker->Suffix() ? marker->Suffix()->Size() : 0;
    if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&framing))
        return delimiter->delimiter.Size();
    if (const EscapedLengthRule* stuffed = std::get_if<EscapedLengthRule>(&framing))
        return stuffed->trailer ? stuffed->trailer->Size() : 0;
    return 0;
}

std::uint64_t Translate(std::span<const std::uint32_t> cuts, std::uint64_t index)
{
    return cuts.empty() ? index : cuts[index];
}

bool Known(std::span<const std::uint32_t> unknown, ByteRange range)
{
    const auto found = std::ranges::lower_bound(unknown, range.begin);
    return found == unknown.end() || *found >= range.end;
}
} // namespace

CoverageReader::CoverageReader(const MessageRecord& row, std::span<const FramingRule> rules, const InputFile* input,
                               std::stop_token stop)
    : row_(row), rules_(rules), input_(input), stop_(stop)
{
}

std::uint64_t CoverageReader::Size(Domain domain) const noexcept
{
    if (domain == Domain::Logical)
        return row_.length;
    if (domain == Domain::LayerWire && row_.layer)
        return row_.layer->bytes.size();
    return row_.raw.Size();
}

std::optional<std::uint64_t> CoverageReader::Resolve(const ChecksumRule& rule, Position pos, ByteRange storage) const
{
    const std::uint64_t size = Size(rule.domain);
    const std::uint64_t bit = 1ull << rule.bit;
    const FramingRule* framing = rule.bit < rules_.size() ? &rules_[rule.bit] : nullptr;
    const unsigned trailer = framing ? Trailer(*framing) : 0;
    std::uint64_t origin = 0;
    switch (pos.base)
    {
    case Base::RecordStart:
        break;
    case Base::RecordEnd:
        origin = size;
        break;
    case Base::FieldStart:
    case Base::FieldEnd:
        if (!row_.fieldEnd || !(row_.fieldRules & bit))
            return {};
        origin = row_.fieldEnd - (pos.base == Base::FieldStart ? row_.fieldWidth : 0);
        if (rule.domain == Domain::Wire && row_.layer && origin < row_.layer->cuts.size())
            origin = row_.layer->cuts[origin];
        break;
    case Base::PayloadStart:
        if (row_.payloadStart && (row_.payloadRules & bit))
            origin = *row_.payloadStart;
        else if (row_.fieldEnd && (row_.fieldRules & bit))
            origin = row_.fieldEnd;
        else
            return {};
        if (rule.domain == Domain::Wire && row_.layer && origin < row_.layer->cuts.size())
            origin = row_.layer->cuts[origin];
        break;
    case Base::PayloadEnd:
    case Base::TrailerStart:
        if (trailer > size || (!trailer && pos.base == Base::TrailerStart))
            return {};
        origin = size - trailer;
        if (rule.domain == Domain::Wire && row_.layer && trailer <= row_.layer->bytes.size())
            origin = row_.layer->cuts[row_.layer->bytes.size() - trailer];
        break;
    case Base::ChecksumStart:
        origin = storage.begin;
        break;
    case Base::ChecksumEnd:
        origin = storage.end;
        break;
    }
    if (origin > size)
        return {};
    if (pos.offset < 0)
    {
        const std::uint64_t delta = -static_cast<std::int64_t>(pos.offset);
        if (delta > origin)
            return {};
        return origin - delta;
    }
    if (static_cast<unsigned>(pos.offset) > size - origin)
        return {};
    return origin + pos.offset;
}

std::optional<ByteRange> CoverageReader::Location(const ChecksumRule& rule) const
{
    if (rule.bit >= 64 || !(row_.rules & (1ull << rule.bit)) || rule.location.base >= Base::ChecksumStart)
        return {};
    const std::optional<std::uint64_t> index = Resolve(rule, rule.location, {});
    if (!index || rule.Width() > Size(rule.domain) - *index)
        return {};
    return ByteRange{*index, *index + rule.Width()};
}

Result<void> CoverageReader::Prepare(Domain domain)
{
    if (row_.raw.Size() > Cache)
        return {};
    if (row_.wire.size() != row_.raw.Size() && wire_.empty() && input_)
    {
        wire_.resize(row_.raw.Size());
        for (std::size_t k = 0; k < wire_.size(); k += Budget::Chunk)
        {
            if (stop_.stop_requested())
                return std::unexpected(Error::From(TaskCancelled{}));
            const Result<void> read = input_->ReadAt(
                row_.raw.begin + k, std::span(wire_).subspan(k, std::min(Budget::Chunk, wire_.size() - k)));
            if (!read)
                return read;
        }
    }
    if (domain != Domain::Logical || logical_ || (!row_.overhead && !row_.opaque))
        return {};
    const std::span<const std::byte> source = row_.layer      ? std::span(row_.layer->bytes)
                                              : wire_.empty() ? std::span(row_.wire)
                                                              : std::span<const std::byte>(wire_);
    const EscapedLengthRule* escaped = rules_.empty() ? nullptr : std::get_if<EscapedLengthRule>(&rules_.front());
    Image& image = logical_.emplace();
    image.bytes.reserve(row_.length);
    image.cuts.reserve(row_.length + 1);
    image.cuts.push_back(0);
    const std::uint64_t trailer = escaped && escaped->trailer ? escaped->trailer->Size() : 0;
    for (std::size_t k = 0; k < source.size() && image.bytes.size() < row_.length;)
    {
        const std::uint64_t index = image.bytes.size();
        EscapeStep step{RecordStatus::Complete, 1, source[k]};
        if (escaped && row_.payloadStart && index >= *row_.payloadStart && row_.length - index > trailer)
            step = escaped->escape.DecodePair(source.subspan(k));
        else if (!escaped && !row_.layer && (row_.opaque || row_.overhead))
        {
            const Symbol* symbol = row_.At(index);
            if (!symbol || !symbol->width || symbol->width > source.size() - k)
                break;
            step = {RecordStatus::Complete, symbol->width, symbol->known ? std::optional{symbol->value} : std::nullopt};
        }
        if (step.status != RecordStatus::Complete)
            break;
        if (!step.decoded || (row_.layer && !Known(row_.layer->unknown, {k, k + step.rawWidth})))
            image.unknown.push_back(static_cast<std::uint32_t>(index));
        image.bytes.push_back(step.decoded.value_or(std::byte{}));
        k += step.rawWidth;
        image.cuts.push_back(row_.layer ? row_.layer->cuts[k] : static_cast<std::uint32_t>(k));
    }
    return {};
}

Result<bool> CoverageReader::Visit(Domain domain, ByteRange range, ByteRange& raw,
                                   const std::function<void(std::span<const std::byte>)>& consume)
{
    if (range.begin >= range.end || range.end > Size(domain))
        return false;
    if (row_.raw.Size() > Cache)
        return Stream(domain, range, raw, consume);
    std::span<const std::byte> source = wire_.empty() ? std::span<const std::byte>(row_.wire) : std::span(wire_);
    std::span<const std::uint32_t> cuts;
    std::span<const std::uint32_t> unknown;
    if (domain == Domain::Logical && logical_)
    {
        source = logical_->bytes;
        cuts = logical_->cuts;
        unknown = logical_->unknown;
    }
    else if (domain == Domain::LayerWire && row_.layer)
    {
        source = row_.layer->bytes;
        cuts = row_.layer->cuts;
        unknown = row_.layer->unknown;
    }
    else if (domain == Domain::Logical && row_.logical.size() == row_.length)
        source = row_.logical;
    if (range.end > source.size() || !Known(unknown, range))
        return false;
    raw = {row_.raw.begin + Translate(cuts, range.begin), row_.raw.begin + Translate(cuts, range.end)};
    consume(source.subspan(range.begin, range.Size()));
    return true;
}

// A root record may exceed the replay window. Decode from the real
// header so a split escape pair cannot change the phase of the stream.
Result<bool> CoverageReader::Stream(Domain domain, ByteRange range, ByteRange& raw,
                                    const std::function<void(std::span<const std::byte>)>& consume)
{
    if (!input_ || row_.layer)
        return false;
    const EscapedLengthRule* escaped = rules_.empty() ? nullptr : std::get_if<EscapedLengthRule>(&rules_.front());
    const bool decode = domain == Domain::Logical && row_.overhead;
    if (decode && (!escaped || !row_.payloadStart))
        return false;
    const std::uint64_t trailer = escaped && escaped->trailer ? escaped->trailer->Size() : 0;
    std::vector<std::byte> chunk(Budget::Chunk + 1);
    std::vector<std::byte> output;
    std::uint64_t cursor = decode ? 0 : range.begin;
    std::uint64_t index = cursor;
    raw = {row_.raw.begin + range.begin, row_.raw.begin + range.end};
    while (index < range.end && cursor < row_.raw.Size())
    {
        if (stop_.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        const std::size_t n = std::min<std::uint64_t>(chunk.size(), (decode ? row_.raw.Size() : range.end) - cursor);
        const Result<void> read = input_->ReadAt(row_.raw.begin + cursor, std::span(chunk).first(n));
        if (!read)
            return std::unexpected(read.error());
        if (!decode)
        {
            consume(std::span(chunk).first(n));
            cursor += n;
            index += n;
            continue;
        }
        output.clear();
        std::size_t k = 0;
        while (k < n && k < Budget::Chunk && index < range.end)
        {
            EscapeStep step{RecordStatus::Complete, 1, chunk[k]};
            if (index >= *row_.payloadStart && row_.length - index > trailer)
                step = escaped->escape.DecodePair(std::span(chunk).subspan(k, n - k));
            if (step.status != RecordStatus::Complete)
                return false;
            if (index == range.begin)
                raw.begin = row_.raw.begin + cursor + k;
            if (index >= range.begin)
            {
                if (!step.decoded)
                    return false;
                output.push_back(*step.decoded);
            }
            k += step.rawWidth;
            ++index;
        }
        cursor += k;
        raw.end = row_.raw.begin + cursor;
        consume(output);
    }
    return index == range.end;
}
} // namespace protolens::analysis::message::checksum
