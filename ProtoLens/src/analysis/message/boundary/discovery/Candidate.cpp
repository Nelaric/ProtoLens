// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Select diverse frozen parsers on the training prefix alone.
 */
module protolens.analysis.message.boundary.candidate;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message::boundary
{
std::uint64_t DiscoverySample::PrefixSize(std::uint64_t sizeBytes) noexcept
{
    return std::min<std::uint64_t>(1024 * 1024, sizeBytes < 512 ? sizeBytes : sizeBytes - sizeBytes / 4);
}

bool AnalysisBudget::TryConsumeNestedBytes(std::uint64_t bytes) noexcept
{
    if (bytes > PayloadBytes - used_)
    {
        return false;
    }
    used_ += bytes;
    return true;
}

CandidateSet::CandidateSet(std::size_t capacity, SearchSummary& summary) : capacity_(capacity), summary_(summary)
{
    if (!capacity || capacity > std::numeric_limits<std::size_t>::max() / 8)
    {
        throw std::invalid_argument("Invalid candidate capacity");
    }
    summary_.status = BoundaryStatus::NoCandidate;
}

bool CandidateSet::Better(const Entry& a, const Entry& b)
{
    if (a.score != b.score)
    {
        return a.score > b.score;
    }
    return std::tie(a.candidate.start, a.candidate.rule) < std::tie(b.candidate.start, b.candidate.rule);
}

void CandidateSet::Offer(FrozenCandidate candidate, std::int64_t score, std::span<const std::uint64_t> ends)
{
    Entry entry{std::move(candidate), score};
    std::ranges::copy(ends.first(std::min(ends.size(), entry.cuts.size())), entry.cuts.begin());
    if (entries_.size() == capacity_ * 8)
    {
        summary_.Limit("SHORTLIST");
        if (!Better(entry, entries_.front()))
        {
            return;
        }
    }
    const std::vector<Entry>::iterator existing = std::ranges::find_if(
        entries_, [&](const Entry& old)
        { return old.candidate.start == entry.candidate.start && old.candidate.rule == entry.candidate.rule; });
    if (existing != entries_.end())
    {
        if (Better(entry, *existing))
        {
            *existing = std::move(entry);
            std::ranges::make_heap(entries_, Better);
        }
        return;
    }
    if (entries_.size() == capacity_ * 8)
    {
        std::ranges::pop_heap(entries_, Better);
        entries_.pop_back();
    }
    entries_.push_back(std::move(entry));
    std::ranges::push_heap(entries_, Better);
}

std::vector<FrozenCandidate> CandidateSet::Freeze() &&
{
    std::ranges::sort(entries_, Better);
    summary_.shortlisted = entries_.size();
    summary_.sampled = entries_.size();
    if (entries_.size() > capacity_)
    {
        summary_.Limit("VERIFICATION");
    }
    std::vector<FrozenCandidate> result;
    std::vector<Entry*> deferred;
    std::map<std::pair<std::uint64_t, std::array<std::uint64_t, 8>>, std::size_t> groups;
    for (Entry& item : entries_)
    {
        if (result.size() == capacity_)
        {
            break;
        }
        if (++groups[{item.candidate.start, item.cuts}] <= 4)
        {
            result.push_back(std::move(item.candidate));
        }
        else
        {
            deferred.push_back(&item);
        }
    }
    for (Entry* item : deferred)
    {
        if (result.size() == capacity_)
        {
            break;
        }
        result.push_back(std::move(item->candidate));
    }
    return result;
}

bool SampleChain::Independent(const FramingRule& rule, const CompletedRecord& record, std::uint32_t column)
{
    const std::uint64_t length = record.range.Size();
    if (column >= length)
    {
        return false;
    }
    return std::visit(
        [&](const auto& value)
        {
            using T = std::remove_cvref_t<decltype(value)>;
            if constexpr (std::same_as<T, DelimiterRule>)
            {
                return length - column > value.delimiter.Size();
            }
            else if constexpr (std::same_as<T, MarkerRule>)
            {
                return (!value.Prefix() || column >= value.Prefix()->Size()) &&
                       (!value.Suffix() || length - column > value.Suffix()->Size());
            }
            else if constexpr (std::same_as<T, EscapedLengthRule>)
            {
                // After stuffing begins, raw columns may shift into pairs.
                return column < value.Offset();
            }
            else if constexpr (std::same_as<T, FixedLengthRule>)
            {
                return true;
            }
            else
            {
                return column < value.field.offset || column - value.field.offset >= record.width;
            }
        },
        rule);
}

SampleChain SampleChain::Probe(DiscoverySample sample, std::uint64_t start, const FramingRule& rule,
                               std::size_t scanLimit)
{
    SampleChain chain;
    const std::size_t end = std::min<std::size_t>(sample.bytes.size(), start + scanLimit);
    const BlockView block{sample.bytes.first(end), 0, end, sample.size};
    RecordCursor parser(rule);
    std::uint64_t position = start;
    std::uint64_t previousSize = 0;
    std::uint64_t previousCost = 0;
    unsigned stable = 255;
    while (position < end && chain.count < chain.ends.size())
    {
        const RecordStep step = parser.Advance(block, position);
        const CompletedRecord* record = std::get_if<CompletedRecord>(&step);
        if (!record || record->range.end > end)
        {
            chain.stop = record ? RecordStatus::NeedMoreData : RecordCursor::Status(step);
            break;
        }
        for (unsigned bits = stable; bits; bits &= bits - 1)
        {
            const unsigned column = std::countr_zero(bits);
            if (!Independent(rule, *record, column) || sample.bytes[position + column] != sample.bytes[start + column])
            {
                stable &= ~(1u << column);
            }
        }
        chain.widths |= 1u << record->width;
        chain.corrections += record->overhead > 0;
        chain.costChanges += chain.count && previousCost != record->overhead;
        chain.varied += chain.count && previousSize != record->range.Size();
        previousSize = record->range.Size();
        previousCost = record->overhead;
        position = record->range.end;
        chain.ends[chain.count++] = position;
    }
    if (chain.count && stable)
    {
        const unsigned col = std::countr_zero(stable);
        chain.feature = Feature{col, sample.bytes[start + col]};
    }
    return chain;
}
} // namespace protolens::analysis::message::boundary
