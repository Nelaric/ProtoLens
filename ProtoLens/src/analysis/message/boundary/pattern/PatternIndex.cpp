// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Count exact short keys and extend repeated context with limits.
 */
module protolens.analysis.message.boundary.pattern;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.core.task;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message::boundary
{
namespace
{
class PatternTraining final
{
public:
    static constexpr std::size_t PositionLimit = 32;
    static constexpr std::size_t PerWidth = 32;

    // Allocate positions only for the high-frequency short keys. Re-scan
    // after counting so even the last nominated key gets its first starts.
    struct Frequency
    {
        std::uint32_t count = 0;
        std::uint32_t first = 0;
        std::uint32_t last = 0;

        void Add(std::uint32_t position)
        {
            if (count++ == 0)
            {
                first = position;
            }
            last = position;
        }
    };

    static void Rank(PatternStatistics& item, std::span<const std::byte> sample, bool complete)
    {
        const std::uint32_t width = item.pattern.Size();
        item.atEnd = complete && item.pattern.Matches(sample.last(width));
        std::array<std::uint32_t, PositionLimit> gaps{};
        item.minimum = std::numeric_limits<std::uint32_t>::max();
        for (std::size_t i = 1; i < item.positions.size(); ++i)
        {
            const std::uint32_t gap = item.positions[i] - item.positions[i - 1];
            item.minimum = std::min(item.minimum, gap);
            item.maximum = std::max(item.maximum, gap);
            item.overlaps += gap < width;
            if (!std::ranges::contains(std::span(gaps).first(item.distinctGaps), gap))
            {
                gaps[item.distinctGaps++] = gap;
            }
        }
        // A sequence on the edge of a complete sample is useful even if
        // the payload is dominated by padding or a longer repeating motif.
        item.score = 6 * std::bit_width(item.count) + std::min(8u, item.distinctGaps) * 2 + width * 3;
        item.score += item.positions.front() == 0 ? 42 : (item.positions.front() < 8 ? 10 : 0);
        item.score += item.atEnd ? 46 : 0;
        if (item.overlaps || item.minimum == 1)
        {
            item.score -= 22;
        }
        if (item.maximum <= width)
        {
            item.score -= 55;
        }
    }

    static bool Better(const PatternStatistics& a, const PatternStatistics& b)
    {
        if (a.score != b.score)
        {
            return a.score > b.score;
        }
        if (a.count != b.count)
        {
            return a.count > b.count;
        }
        return std::tie(a.positions.front(), a.pattern) < std::tie(b.positions.front(), b.pattern);
    }

    static std::uint32_t Key(std::span<const std::byte> sample, std::uint32_t i, std::uint32_t width)
    {
        const std::uint32_t first = std::to_integer<unsigned>(sample[i]);
        return width == 1 ? first : (first << 8) | std::to_integer<unsigned>(sample[i + 1]);
    }

    // Extend up to eight bytes at selected two-byte occurrences. The table
    // contains only distinct exact keys. A second scan of their occurrences
    // counts overlapping matches and verifies the entire extended key.
    static void Extend(std::span<const std::byte> sample, const PatternStatistics& seed,
                       std::array<std::vector<PatternStatistics>, MaxPatternWidth>& buckets, std::uint64_t& repeated,
                       bool& limited)
    {
        std::map<BytePattern, std::vector<std::uint32_t>> groups;
        for (const std::uint32_t position : seed.positions)
        {
            for (std::uint32_t width = 3; width <= MaxPatternWidth && position + width <= sample.size(); ++width)
            {
                groups[BytePattern(sample.subspan(position, width))].push_back(position);
            }
        }
        for (auto& [pattern, positions] : groups)
        {
            if (positions.size() < 3)
            {
                continue;
            }
            const std::uint32_t width = pattern.Size();
            ++repeated;
            if (buckets[width - 1].size() >= 128)
            {
                limited = true;
                continue;
            }
            buckets[width - 1].push_back({pattern, 0, std::move(positions)});
        }
    }
};
} // namespace

Result<void> PatternIndex::Build(std::span<const std::byte> sample, bool complete, std::stop_token stop)
{
    *this = PatternIndex{};
    if (sample.size() < 3)
    {
        return {};
    }
    std::array<std::vector<PatternStatistics>, MaxPatternWidth> buckets;
    for (const std::uint32_t width : {1u, 2u})
    {
        std::vector<PatternTraining::Frequency> table(width == 1 ? 256 : 65536);
        for (std::uint32_t i = 0; i + width <= sample.size(); ++i)
        {
            if ((i & 16383) == 0 && stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            table[PatternTraining::Key(sample, i, width)].Add(i);
        }
        std::vector<std::size_t> keys;
        for (std::size_t i = 0; i < table.size(); ++i)
        {
            if (table[i].count >= 3)
            {
                keys.push_back(i);
            }
        }
        repeated_ += keys.size();
        const auto better = [&](std::size_t a, std::size_t b)
        {
            const PatternTraining::Frequency& x = table[a];
            const PatternTraining::Frequency& y = table[b];
            const bool edgeX = x.first < 8 || (complete && x.last + width + 8 >= sample.size());
            const bool edgeY = y.first < 8 || (complete && y.last + width + 8 >= sample.size());
            if (edgeX != edgeY)
            {
                return edgeX;
            }
            return x.count != y.count ? x.count > y.count : x.first < y.first;
        };
        const std::size_t count = std::min<std::size_t>(keys.size(), 256);
        std::partial_sort(keys.begin(), keys.begin() + count, keys.end(), better);
        limited_ |= count < keys.size();
        std::vector<int> slots(table.size(), -1);
        std::vector<PatternStatistics>& bucket = buckets[width - 1];
        for (std::size_t i = 0; i < count; ++i)
        {
            const PatternTraining::Frequency& frequency = table[keys[i]];
            slots[keys[i]] = static_cast<int>(i);
            bucket.push_back({BytePattern(sample.subspan(frequency.first, width)), frequency.count, {}});
            limited_ |= frequency.count > PatternTraining::PositionLimit;
        }
        for (std::uint32_t i = 0; i + width <= sample.size(); ++i)
        {
            if ((i & 16383) == 0 && stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            const int slot = slots[PatternTraining::Key(sample, i, width)];
            if (slot >= 0 && bucket[slot].positions.size() < PatternTraining::PositionLimit)
            {
                bucket[slot].positions.push_back(i);
            }
        }
        if (width == 2)
        {
            for (const PatternStatistics& seed : bucket)
            {
                if (stop.stop_requested())
                {
                    return std::unexpected(Error::From(TaskCancelled{}));
                }
                PatternTraining::Extend(sample, seed, buckets, repeated_, limited_);
            }
        }
    }

    std::vector<std::vector<PatternStatistics*>> extensions(65536);
    for (std::size_t i = 2; i < buckets.size(); ++i)
    {
        for (PatternStatistics& item : buckets[i])
        {
            extensions[PatternTraining::Key(item.pattern.Bytes(), 0, 2)].push_back(&item);
        }
    }
    for (std::uint32_t i = 0; i + 2 <= sample.size(); ++i)
    {
        if ((i & 16383) == 0 && stop.stop_requested())
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        for (PatternStatistics* item : extensions[PatternTraining::Key(sample, i, 2)])
        {
            if (item->pattern.Matches(sample.subspan(i)))
            {
                ++item->count;
            }
        }
    }
    for (std::vector<PatternStatistics>& bucket : buckets)
    {
        for (PatternStatistics& item : bucket)
        {
            PatternTraining::Rank(item, sample, complete);
        }
        std::ranges::sort(bucket, PatternTraining::Better);
        limited_ |= bucket.size() > PatternTraining::PerWidth;
        for (PatternStatistics& item : bucket | std::views::take(PatternTraining::PerWidth))
        {
            patterns_.push_back(std::move(item));
        }
    }
    std::ranges::sort(patterns_, PatternTraining::Better);
    return {};
}

const PatternStatistics* PatternIndex::Find(const BytePattern& key) const noexcept
{
    const std::span<const PatternStatistics> items(patterns_);
    const std::span<const PatternStatistics>::iterator it = std::ranges::find(items, key, &PatternStatistics::pattern);
    return it == items.end() ? nullptr : &*it;
}

void PatternIndex::Describe(BoundaryReport& report) const
{
    report.patternCount = repeated_;
    report.patternsLimited = limited_;
    for (const PatternStatistics& item : patterns_ | std::views::take(64))
    {
        const std::size_t kept = std::min<std::size_t>(8, item.positions.size());
        report.patterns.push_back({WireBytes::Hex(item.pattern.Bytes()),
                                   item.count,
                                   {item.positions.begin(), item.positions.begin() + kept}});
    }
}
} // namespace protolens::analysis::message::boundary
