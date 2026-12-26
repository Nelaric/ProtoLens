// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Search small chains in independent deterministic start shards.
 */
module protolens.analysis.message.boundary.length.discovery;

import std;
import protolens.core.task;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.length.decoder;

namespace protolens::analysis::message::boundary
{
namespace
{
constexpr std::size_t ShortLimit = 256;
constexpr std::size_t SampleLimit = 64;
constexpr std::size_t ShortRecords = 16;

struct Trial
{
    LengthCandidate candidate;
    std::array<std::uint64_t, ShortRecords> boundaries{};
    std::int64_t score = 0;
    std::uint64_t covered = 0;
};

bool Better(const Trial& a, const Trial& b)
{
    if (a.score != b.score)
    {
        return a.score > b.score;
    }
    if (a.covered != b.covered)
    {
        return a.covered > b.covered;
    }
    return std::tie(a.candidate.start, a.candidate.rule) < std::tie(b.candidate.start, b.candidate.rule);
}

// Each independent search shard retains only a bounded heap.
struct Shortlist
{
    std::vector<Trial> heap;
    std::uint64_t tested = 0;
    bool headerLimit = false;
    bool truncated = false;

    void Offer(Trial trial)
    {
        if (heap.size() == ShortLimit)
        {
            truncated = true;
            if (!Better(trial, heap.front()))
            {
                return;
            }
            std::ranges::pop_heap(heap, Better);
            heap.pop_back();
        }
        heap.push_back(std::move(trial));
        std::ranges::push_heap(heap, Better);
    }
};

struct Sample
{
    std::span<const std::byte> bytes;
    std::uint64_t size;
};

// If even the first three fields span more than the resident prefix,
// probe their small headers through a bounded cache owned by this shard.
struct HeaderCache
{
    const InputFile& input;
    std::map<std::uint64_t, std::vector<std::byte>> pages;
    std::optional<Error> failure;
    bool truncated = false;

    std::span<const std::byte> At(std::uint64_t position)
    {
        constexpr std::uint64_t Page = 4096;
        const std::uint64_t base = position - position % Page;
        if (!pages.contains(base))
        {
            if (pages.size() == 32 || failure)
            {
                truncated = true;
                return {};
            }
            std::vector<std::byte> data(std::min(Page + MaxOffset + 3, input.Size() - base));
            const Result<void> result = input.ReadAt(base, data);
            if (!result)
            {
                failure = result.error();
                return {};
            }
            pages.emplace(base, std::move(data));
        }
        return std::span(pages.at(base)).subspan(position - base);
    }
};

// Score a continuous chain. A sampling cutoff is never treated as EOF.
// Compare non-field bytes separately so the field cannot confirm itself.
bool Probe(const Sample& sample, Trial& trial, std::uint32_t budget, HeaderCache* cache = nullptr)
{
    LengthCandidate& candidate = trial.candidate;
    const LengthFieldRule& rule = candidate.rule;
    std::uint64_t position = candidate.start;
    std::uint32_t count = 0;
    std::uint64_t firstLength = 0;
    bool varied = false;
    std::uint32_t stable = 0;
    candidate.feature.reset();
    candidate.trainedThrough = 0;
    while (position < sample.size && count < budget)
    {
        std::span<const std::byte> bytes;
        if (position < sample.bytes.size() && (position + rule.offset + Width(rule.encoding) <= sample.bytes.size() ||
                                               sample.size == sample.bytes.size()))
        {
            bytes = sample.bytes.subspan(position);
        }
        else if (cache && count < 3 && sample.bytes.size() == 1024 * 1024)
        {
            bytes = cache->At(position);
            if (bytes.empty())
            {
                return false;
            }
            candidate.trainedThrough = position + std::min<std::uint64_t>(bytes.size(), MaxOffset + 4);
        }
        else
        {
            break;
        }
        const DecodedRecord record = DecodeRecord(bytes, sample.size - position, rule);
        if (record.status != RecordStatus::Complete)
        {
            if (record.status != RecordStatus::Truncated && record.status != RecordStatus::NeedMoreData)
            {
                return false;
            }
            break;
        }
        const std::uint32_t columns =
            static_cast<std::uint32_t>(std::min<std::uint64_t>({8, record.length, bytes.size()}));
        const std::uint32_t available = (1u << columns) - 1;
        if (!count)
        {
            firstLength = record.length;
            stable = available & ~(((1u << Width(rule.encoding)) - 1u) << rule.offset);
        }
        else
        {
            varied |= record.length != firstLength;
            stable &= available;
            for (std::uint32_t bits = stable; bits; bits &= bits - 1)
            {
                const unsigned col = std::countr_zero(bits);
                if (bytes[col] != sample.bytes[candidate.start + col])
                {
                    stable &= ~(1u << col);
                }
            }
        }
        position += record.length;
        if (count < ShortRecords)
        {
            trial.boundaries[count] = position;
        }
        ++count;
    }
    if ((count < 3 && !(count == 2 && position >= sample.bytes.size() && position < sample.size)) ||
        (!varied && candidate.votes == 0 && rule.bias != 0 && rule.bias != rule.offset + Width(rule.encoding)))
    {
        return false;
    }
    trial.covered = position - candidate.start;
    // A direct rule without a marker can also be nominated by a clean
    // end, plausible encoding, or a changing field near the stream start.
    const bool exact = position == sample.size && (sample.size == sample.bytes.size() || candidate.trainedThrough);
    const bool prefix = sample.size > sample.bytes.size() && (position >= sample.bytes.size() || count == budget);
    std::int64_t score = exact ? 160 : (prefix ? 10 : 0);
    score += std::min(count, 16u) * 6;
    if (candidate.trainedThrough && count >= 3)
    {
        score += 100;
    }
    score += std::min(candidate.votes, 12u) * 4;
    score += varied ? 45 : 0;
    score += candidate.start == 0 ? 28 : 0;
    score += rule.bias == 0 || rule.bias == rule.offset + Width(rule.encoding) ? 14 : 0;
    score += rule.unit == 1 ? 8 : 0;
    score += Width(rule.encoding) * 3;
    score += rule.offset == 0 ? 12 : 0;
    // Keep the ordinary headerless interpretation in contention even
    // when another rule happens to land exactly on a clipped file end.
    if (candidate.start == 0 && rule.offset == 0 && (rule.bias == 0 || rule.bias == Width(rule.encoding)) && varied)
    {
        score += 65;
    }
    if (std::abs(rule.bias) > 65536)
    {
        score -= 45;
    }
    score -= std::min<std::int64_t>(std::abs(rule.bias), 16);
    score -= std::min<std::uint32_t>(rule.offset, 16);
    if (stable)
    {
        const unsigned col = std::countr_zero(stable);
        candidate.feature = std::pair{col, sample.bytes[candidate.start + col]};
        score += (varied ? 50 : 15) + std::popcount(stable) * 6;
        score += col == 0 ? 15 : 0;
    }
    if (!exact && !prefix && count < budget)
    {
        score -= 80;
    }
    trial.score = score;
    return true;
}

class SearchTask final : public Task
{
public:
    SearchTask(Sample sample, ByteRange starts, Shortlist& output, const InputFile& input)
        : sample_(sample), starts_(starts), input_(input), output_(output)
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        HeaderCache cache{input_, {}, {}, false};
        for (std::uint64_t start = starts_.begin; start < starts_.end; ++start)
        {
            for (std::uint32_t offset = 0; offset <= MaxOffset; ++offset)
            {
                if (stop.stop_requested())
                {
                    return std::unexpected(Error::From(TaskCancelled{}));
                }
                for (const IntegerEncoding encoding : Encodings)
                {
                    const std::uint32_t required = offset + Width(encoding);
                    if (required > (sample_.size - start) / 3 || required > sample_.bytes.size() - start)
                    {
                        continue;
                    }
                    for (const std::uint32_t unit : LengthUnits)
                    {
                        Trial trial{{start, {offset, encoding, unit, 0}, 0, {}}};
                        for (std::int64_t bias = 0; bias <= MaxBias; ++bias)
                        {
                            trial.candidate.rule.bias = bias;
                            ++output_.tested;
                            if (Probe(sample_, trial, ShortRecords, &cache))
                            {
                                output_.Offer(trial);
                            }
                            trial.boundaries.fill(0);
                        }
                    }
                }
            }
        }
        output_.headerLimit = cache.truncated;
        if (cache.failure)
        {
            return std::unexpected(*cache.failure);
        }
        return {};
    }

    Sample sample_;
    ByteRange starts_;
    const InputFile& input_;
    Shortlist& output_;
};

struct Marker
{
    std::array<std::uint32_t, 32> positions{};
    std::uint32_t count = 0;
};

// Keep a fixed number of occurrences per exact one- or two-byte key.
// Nominate only repeated affine relations over distinct observed gaps.
class MarkerTask final : public Task
{
public:
    MarkerTask(Sample sample, Shortlist& output, LengthDiscovery& discovery)
        : sample_(sample), output_(output), discovery_(discovery)
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        std::vector<Marker> table(65536 + 256);
        const std::span<const std::byte> bytes = sample_.bytes;
        for (std::uint32_t i = 0; i < bytes.size(); ++i)
        {
            if ((i & 65535) == 0 && stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            const auto add = [&](std::uint32_t key)
            {
                Marker& m = table[key];
                if (m.count < m.positions.size())
                {
                    m.positions[m.count] = i;
                }
                ++m.count;
            };
            const std::uint32_t byte = std::to_integer<unsigned>(bytes[i]);
            add(65536 + byte);
            if (i + 1 < bytes.size())
            {
                add(byte * 256 + std::to_integer<unsigned>(bytes[i + 1]));
            }
        }
        bool markerLimit = false;
        std::vector<std::uint32_t> keys;
        for (std::uint32_t i = 0; i < table.size(); ++i)
        {
            if (table[i].count >= 3)
            {
                keys.push_back(i);
                markerLimit |= table[i].count > table[i].positions.size();
            }
        }
        discovery_.markerCount = keys.size();
        // Prefer frequent multi-byte anchors but reserve seats for a
        // one-byte header next to a changing length or message type.
        std::ranges::sort(keys,
                          [&](std::uint32_t a, std::uint32_t b)
                          {
                              return table[a].count != table[b].count
                                         ? table[a].count > table[b].count
                                         : table[a].positions[0] < table[b].positions[0] ||
                                               (table[a].positions[0] == table[b].positions[0] && a < b);
                          });
        std::array<unsigned, 2> used{};
        for (const std::uint32_t key : keys)
        {
            if (stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            if (++used[key >= 65536] > 32)
            {
                markerLimit = true;
                continue;
            }
            const Marker& marker = table[key];
            const std::size_t width = key >= 65536 ? 1 : 2;
            const std::size_t kept = std::min<std::size_t>(8, marker.count);
            discovery_.markers.push_back({Hex(bytes.subspan(marker.positions[0], width)),
                                          marker.count,
                                          {marker.positions.begin(), marker.positions.begin() + kept}});
            const std::size_t n = std::min<std::size_t>(marker.count, marker.positions.size());
            for (std::uint32_t shift = 0; shift <= 7 && shift <= marker.positions[0]; ++shift)
            {
                Nominate(std::span(marker.positions).first(n), shift);
            }
        }
        if (markerLimit)
        {
            discovery_.limits.emplace_back("MARKER_SAMPLE");
        }
        return {};
    }

    void Nominate(std::span<const std::uint32_t> positions, std::uint32_t shift) const
    {
        for (std::uint32_t offset = 0; offset <= MaxOffset; ++offset)
        {
            for (const IntegerEncoding encoding : Encodings)
            {
                const std::uint32_t required = offset + Width(encoding);
                std::array<std::uint32_t, 32> values{};
                bool varied = false;
                for (std::size_t i = 0; i + 1 < positions.size(); ++i)
                {
                    if (positions[i + 1] - positions[i] < required)
                    {
                        continue;
                    }
                    const std::uint32_t index = positions[i] - shift;
                    values[i] =
                        DecodeRecord(sample_.bytes.subspan(index), sample_.size - index, {offset, encoding, 1, 0})
                            .value;
                    varied |= values[i] != values[0];
                }
                if (!varied)
                {
                    continue;
                }
                for (const std::uint32_t unit : LengthUnits)
                {
                    for (std::size_t i = 0; i < std::min<std::size_t>(4, positions.size() - 2); ++i)
                    {
                        const std::uint32_t gap = positions[i + 1] - positions[i];
                        if (gap < required)
                        {
                            continue;
                        }
                        const std::int64_t bias = gap - static_cast<std::int64_t>(values[i]) * unit;
                        std::uint32_t votes = 1;
                        bool changed = false;
                        for (std::size_t j = i + 1; j + 1 < positions.size(); ++j)
                        {
                            const std::uint32_t distance = positions[j + 1] - positions[j];
                            if (distance >= required && static_cast<std::int64_t>(values[j]) * unit + bias == distance)
                            {
                                ++votes;
                                changed |= distance != gap;
                            }
                        }
                        if (changed)
                        {
                            ++output_.tested;
                            Trial trial{{positions[i] - shift, {offset, encoding, unit, bias}, votes, {}}};
                            if (Probe(sample_, trial, ShortRecords))
                            {
                                output_.Offer(std::move(trial));
                            }
                        }
                    }
                }
            }
        }
    }

    Sample sample_;
    Shortlist& output_;
    LengthDiscovery& discovery_;
};

// Avoid filling every slot with small variations on the same partition.
// Take a few explanations per group first and then fill unused capacity.
void Select(std::vector<Trial>& trials, std::size_t limit, bool& truncated)
{
    std::ranges::sort(trials, Better);
    std::set<std::pair<std::uint64_t, LengthFieldRule>> seen;
    std::map<std::pair<std::uint64_t, decltype(Trial::boundaries)>, std::size_t> groups;
    std::vector<Trial> selected;
    std::vector<Trial> deferred;
    for (const Trial& trial : trials)
    {
        if (!seen.emplace(trial.candidate.start, trial.candidate.rule).second)
        {
            continue;
        }
        if (selected.size() == limit)
        {
            truncated = true;
            break;
        }
        if (++groups[{trial.candidate.start, trial.boundaries}] <= 4)
        {
            selected.push_back(trial);
        }
        else
        {
            deferred.push_back(trial);
        }
    }
    for (const Trial& trial : deferred)
    {
        if (selected.size() == limit)
        {
            truncated = true;
            break;
        }
        selected.push_back(trial);
    }
    trials = std::move(selected);
}
} // namespace

Result<std::vector<LengthCandidate>> DiscoverLengths(const AnalysisEngine& engine, const InputFile& input,
                                                     LengthDiscovery& discovery)
{
    std::vector<LengthCandidate> result;
    if (input.Size() < 4)
    {
        return result;
    }
    discovery.status = BoundaryStatus::NoCandidate;
    discovery.sampleBytes =
        std::min<std::uint64_t>(1024 * 1024, input.Size() < 512 ? input.Size() : input.Size() - input.Size() / 4);
    std::vector<std::byte> bytes(discovery.sampleBytes);
    const Result<void> read = input.ReadAt(0, bytes);
    if (!read)
    {
        return std::unexpected(read.error());
    }
    if (input.Size() == bytes.size() && std::ranges::all_of(bytes, [&](std::byte b) { return b == bytes.front(); }))
    {
        discovery.status = BoundaryStatus::NoSignal;
        return result;
    }
    const Sample sample{bytes, input.Size()};
    std::array<Shortlist, 9> shards{};
    TaskPlan plan;
    const std::uint64_t starts = std::min<std::uint64_t>(bytes.size(), StartCount);
    for (std::uint64_t i = 0; i < starts; i += 8)
    {
        plan.EmplaceTask<SearchTask>({}, sample, ByteRange{i, std::min(starts, i + 8)}, shards[i / 8], input);
    }
    plan.EmplaceTask<MarkerTask>({}, sample, shards.back(), discovery);
    const Result<void> searched = engine.Submit(std::move(plan)).Get();
    if (!searched)
    {
        return std::unexpected(searched.error());
    }
    std::vector<Trial> trials;
    bool shortLimit = false;
    bool headerLimit = false;
    for (const Shortlist& shard : shards)
    {
        trials.insert(trials.end(), shard.heap.begin(), shard.heap.end());
        shortLimit |= shard.truncated;
        headerLimit |= shard.headerLimit;
        discovery.tested += shard.tested;
    }
    discovery.anchored = shards.back().tested;
    discovery.tested -= discovery.anchored;
    if (headerLimit)
    {
        discovery.limits.emplace_back("SPARSE_HEADERS");
    }
    Select(trials, ShortLimit, shortLimit);
    if (shortLimit)
    {
        discovery.limits.emplace_back("SHORTLIST");
    }
    discovery.shortlisted = trials.size();
    std::erase_if(trials, [&](Trial& trial) { return !trial.candidate.trainedThrough && !Probe(sample, trial, 256); });
    bool limited = false;
    Select(trials, SampleLimit, limited);
    if (limited)
    {
        discovery.limits.emplace_back("SAMPLE");
    }
    discovery.sampled = trials.size();
    limited = false;
    Select(trials, VerificationLimit, limited);
    if (limited)
    {
        discovery.limits.emplace_back("VERIFICATION");
    }
    discovery.truncated = !discovery.limits.empty();
    for (const Trial& trial : trials)
    {
        result.push_back(trial.candidate);
    }
    return result;
}
} // namespace protolens::analysis::message::boundary
