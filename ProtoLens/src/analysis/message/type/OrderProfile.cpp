// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Measure runs, returns and transitions without joining gaps.
 */
module protolens.analysis.message.type.order;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;

namespace protolens::analysis::message::type
{
namespace
{
constexpr std::size_t Lags = 16;

/// Bounded occupancy for a monotone timeline with an unknown endpoint.
struct Coverage
{
    std::array<std::uint64_t, 256> buckets{};
    std::uint64_t step = 1;

    void Observe(std::uint64_t position, std::uint32_t label)
    {
        while (position / step >= buckets.size())
        {
            for (std::size_t i = 0; i < buckets.size() / 2; ++i)
                buckets[i] = buckets[i * 2] | buckets[i * 2 + 1];
            std::fill(buckets.begin() + buckets.size() / 2, buckets.end(), 0);
            step *= 2;
        }
        buckets[position / step] |= 1ull << (label - 1);
    }

    std::array<std::uint64_t, 8> Bins(std::uint64_t last, std::size_t width) const
    {
        std::array<std::uint64_t, 8> result{};
        for (std::size_t i = 0; i <= last / step; ++i)
        {
            const double fraction = static_cast<double>(i * step) / (static_cast<double>(last) + 1);
            result[std::min(width - 1, static_cast<std::size_t>(fraction * width))] |= buckets[i];
        }
        return result;
    }
};

/// Class zero aggregates all classes. Position sums restart at every gap.
struct Accumulator
{
    Recurrence result;
    std::map<std::uint64_t, std::uint64_t> lengths;
    std::array<std::uint64_t, Lags> comparable{};
    std::array<std::uint64_t, Lags> matching{};
    std::uint64_t messages = 0;
    std::uint64_t local = 0;
    std::uint64_t classes = 0;
    std::uint64_t outgoing = 0;
    std::uint64_t changed = 0;
    std::uint64_t occupied = 0;
    std::uint64_t possible = 0;
    double positions = 0;
    double between = 0;
    double total = 0;

    void CloseRun(std::uint64_t length)
    {
        ++result.runs;
        ++lengths[length];
        result.maximumRunLength = std::max(result.maximumRunLength, length);
    }

    double Median() const
    {
        const std::uint64_t left = (result.runs + 1) / 2;
        const std::uint64_t right = result.runs / 2 + 1;
        std::uint64_t count = 0;
        double sum = 0;
        for (const auto& [length, occurrences] : lengths)
        {
            if (count < left && count + occurrences >= left)
                sum += static_cast<double>(length);
            if (count < right && count + occurrences >= right)
                return (sum + static_cast<double>(length)) / 2;
            count += occurrences;
        }
        return 0;
    }

    Recurrence Finish()
    {
        result.meanRunLength = Rate(messages, result.runs);
        result.medianRunLength = Median();
        result.reappearances = result.runs - classes;
        if (messages > classes)
            result.recurrence = Rate(result.reappearances, messages - classes);
        if (outgoing)
            result.transitionRate = Rate(changed, outgoing);
        if (total > 0)
            result.positionCorrelation = std::clamp(between / total, 0.0, 1.0);
        if (possible)
            result.temporalCoverage = Rate(occupied, possible);
        for (std::size_t i = 1; i < Lags; ++i)
        {
            if (comparable[i] < 2 * (i + 1))
                continue;
            const double rate = Rate(matching[i], comparable[i]);
            if (rate > result.periodicity)
            {
                result.periodicity = rate;
                result.period = static_cast<std::uint32_t>(i + 1);
            }
        }
        return result;
    }
};
} // namespace

struct OrderProfile::State
{
    std::vector<Accumulator> counts;
    std::map<std::pair<std::uint32_t, std::uint32_t>, std::uint64_t> transitions;
    std::array<std::uint32_t, Lags> history{};
    Coverage positions;
    Coverage times;
    bool timed = true;
    std::uint64_t origin = 0;
    std::uint64_t previous = 0;
    std::uint64_t length = 0;
    std::uint64_t run = 0;
    std::uint32_t last = 0;
    std::uint64_t ordinal = 0;
    SequenceKey sequence{};

    explicit State(std::size_t classes) : counts(classes + 1)
    {
    }

    void CloseRun()
    {
        if (!last)
            return;
        counts[0].CloseRun(run);
        counts[last].CloseRun(run);
        run = 0;
    }

    void CloseSegment()
    {
        if (!length)
            return;
        CloseRun();
        Accumulator& all = counts[0];
        ++all.result.segments;
        const double n = static_cast<double>(length);
        const double total = n * (n * n - 1) / 12;
        all.total += total;
        const bool useTime = timed && previous > origin;
        const std::size_t width = std::min<std::size_t>(8, length);
        const std::array<std::uint64_t, 8> bins =
            useTime ? times.Bins(previous - origin, width) : positions.Bins(length - 1, width);
        all.result.timedSegments += useTime;
        for (std::size_t label = 1; label < counts.size(); ++label)
        {
            Accumulator& category = counts[label];
            if (!category.local)
                continue;
            ++category.result.segments;
            category.result.timedSegments += useTime;
            ++category.classes;
            ++all.classes;
            const double size = static_cast<double>(category.local);
            const double deviation = category.positions / size - (n - 1) / 2;
            const double contribution = size * deviation * deviation;
            all.between += contribution;
            if (size < n)
                category.between += contribution * n / (n - size);
            category.total += total;
            for (std::uint64_t bin : bins)
            {
                if (bin & (1ull << (label - 1)))
                {
                    ++category.occupied;
                    ++all.occupied;
                }
            }
            category.possible += width;
            all.possible += width;
            category.local = 0;
            category.positions = 0;
        }
        positions = {};
        times = {};
        timed = true;
        origin = previous = 0;
        length = 0;
        last = 0;
    }

    void Observe(const MessageRecord& row, std::uint32_t label)
    {
        if (!label || row.ordinal != ordinal + 1 || row.Sequence() != sequence)
            CloseSegment();
        if (!label)
            return;
        sequence = row.Sequence();
        ordinal = row.ordinal;
        if (last)
        {
            ++transitions[{last, label}];
            ++counts[last].outgoing;
            ++counts[0].outgoing;
            if (last != label)
            {
                ++counts[last].changed;
                ++counts[0].changed;
                CloseRun();
            }
        }
        ++run;
        for (std::size_t lag = 1; lag <= Lags && lag <= length; ++lag)
        {
            const std::uint32_t before = history[(length - lag) % Lags];
            ++counts[before].comparable[lag - 1];
            ++counts[0].comparable[lag - 1];
            if (before == label)
            {
                ++counts[before].matching[lag - 1];
                ++counts[0].matching[lag - 1];
            }
        }
        positions.Observe(length, label);
        // A missing, constant or reversed capture clock falls back to
        // ordinal bins for the whole segment. Never reorder messages.
        if (!row.context.timestamp || *row.context.timestamp < previous)
            timed = false;
        if (timed)
        {
            previous = *row.context.timestamp;
            if (!length)
                origin = previous;
            times.Observe(previous - origin, label);
        }
        ++counts[0].messages;
        ++counts[label].messages;
        ++counts[label].local;
        counts[label].positions += static_cast<double>(length);
        history[length % Lags] = label;
        last = label;
        ++length;
    }
};

OrderProfile::OrderProfile(std::size_t classes) : state_(std::make_unique<State>(classes))
{
}

OrderProfile::~OrderProfile() = default;

void OrderProfile::Observe(const MessageRecord& row, std::uint32_t label)
{
    state_->Observe(row, label);
}

void OrderProfile::Finish(TypeHypothesis& result) &&
{
    state_->CloseSegment();
    result.order = state_->counts[0].Finish();
    for (std::size_t i = 0; i < result.types.size(); ++i)
        result.types[i].order = state_->counts[i + 1].Finish();
    for (const auto& [pair, count] : state_->transitions)
        result.transitions.push_back(
            {pair.first, pair.second, count, Rate(count, state_->counts[pair.first].outgoing)});
}
} // namespace protolens::analysis::message::type
