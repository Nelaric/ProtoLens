// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Index matches by the first byte and keep overlapping hits.
 */
module protolens.analysis.message.boundary.matcher;

import std;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::boundary
{
std::optional<std::uint64_t> PatternMatches::Next(std::uint64_t position) const noexcept
{
    const std::uint64_t index = std::max(position, begin_) - begin_;
    std::uint64_t mask = ~0ull << (index % 64);
    for (std::size_t word = index / 64; word < bits_.size(); ++word)
    {
        const std::uint64_t matches = bits_[word] & mask;
        if (matches)
        {
            return begin_ + word * 64 + std::countr_zero(matches);
        }
        mask = ~0ull;
    }
    return {};
}

void PatternMatcher::Add(const BytePattern& pattern)
{
    hits_.try_emplace(pattern);
}

bool PatternMatcher::Match(std::span<const std::byte> bytes, std::uint64_t begin, std::stop_token stop)
{
    if (hits_.empty())
    {
        return !stop.stop_requested();
    }
    using Entry = std::pair<const BytePattern, PatternMatches>;
    std::array<std::vector<Entry*>, 256> starts;
    for (Entry& item : hits_)
    {
        item.second.begin_ = begin;
        item.second.bits_.assign((bytes.size() + 63) / 64, 0);
        starts[std::to_integer<unsigned>(item.first.Bytes().front())].push_back(&item);
    }
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        if ((i & 16383) == 0 && stop.stop_requested())
        {
            return false;
        }
        for (Entry* item : starts[std::to_integer<unsigned>(bytes[i])])
        {
            if (item->first.Matches(bytes.subspan(i)))
            {
                item->second.bits_[i / 64] |= 1ull << (i % 64);
            }
        }
    }
    return true;
}

const PatternMatches& PatternMatcher::For(const BytePattern& key) const
{
    return hits_.at(key);
}
} // namespace protolens::analysis::message::boundary
