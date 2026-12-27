// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover fundamental periods from repeated values and run starts.
 */
module protolens.analysis.message.periodic.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.periodic.report;

namespace protolens::analysis::message::periodic
{
namespace
{
using Points = std::span<const Point>;
using Histogram = std::map<std::uint64_t, std::size_t>;

double Entropy(const Histogram& counts, std::size_t n)
{
    double entropy = 0;
    for (const auto& [value, count] : counts)
    {
        const double p = Rate(count, n);
        entropy -= p * std::log2(p);
    }
    return entropy;
}

double Chance(Points points, std::size_t& known, std::size_t& segments)
{
    Histogram counts;
    std::uint64_t sum = 0;
    std::uint64_t pairs = 0;
    std::size_t size = 0;
    std::uint64_t previous = 0;
    for (const Point& point : points)
    {
        if (!size || point.segment != previous)
        {
            counts.clear();
            size = 0;
            previous = point.segment;
            ++segments;
        }
        if (!point.value)
            continue;
        sum += counts[*point.value]++;
        pairs += size++;
        ++known;
    }
    return Rate(sum, pairs);
}

Lag Score(Points points, std::size_t lag, double chance, std::size_t segments)
{
    Lag result{lag};
    if (!lag || lag >= points.size())
        return result;
    for (std::size_t i = lag; i < points.size(); ++i)
    {
        const Point& a = points[i - lag];
        const Point& b = points[i];
        if (a.segment != b.segment || b.index - a.index != lag || !a.value || !b.value)
            continue;
        ++result.pairs;
        result.equal += *a.value == *b.value;
    }
    if (!result.pairs)
        return result;
    if (segments > 1)
    {
        double weighted = 0;
        for (const auto group :
             points | std::views::chunk_by([](const Point& a, const Point& b) { return a.segment == b.segment; }))
        {
            if (group.size() <= lag)
                continue;
            std::size_t known = 0;
            std::size_t count = 0;
            const double base = Chance(Points(group), known, count);
            std::size_t pairs = 0;
            for (std::size_t i = lag; i < group.size(); ++i)
                pairs += group[i].value.has_value() && group[i - lag].value.has_value() &&
                         group[i].index - group[i - lag].index == lag;
            weighted += base * pairs;
        }
        chance = weighted / result.pairs;
    }
    result.background = chance;
    result.gain = Rate(result.equal, result.pairs) - chance;
    if (chance < 1)
        result.normalized = result.gain / (1 - chance);
    return result;
}

// Retain both successive event gaps and start-to-start distances.
// Long runs of counter projections otherwise vote almost entirely for 1.
std::vector<std::size_t> Propose(Points points, SignalScope* scope)
{
    std::array<std::size_t, Budget::Period + 1> votes{};
    std::map<std::uint64_t, std::array<std::size_t, 4>> history;
    std::map<std::uint64_t, std::size_t> starts;
    std::size_t longest = 0;
    std::size_t run = 0;
    for (std::size_t i = 0; i < points.size(); ++i)
    {
        const Point& p = points[i];
        if (!i || p.segment != points[i - 1].segment)
        {
            history.clear();
            starts.clear();
            run = 0;
        }
        longest = std::max(longest, ++run);
        if (!p.value)
            continue;
        std::array<std::size_t, 4>& seen = history[*p.value];
        for (std::size_t k = seen.size(); k-- > 0;)
        {
            const std::size_t lag = i + 1 - seen[k];
            if (seen[k] && lag <= Budget::Period)
                ++votes[lag];
            seen[k] = k ? seen[k - 1] : i + 1;
        }
        if (run == 1 || points[i - 1].value != p.value)
        {
            std::size_t& last = starts[*p.value];
            const std::size_t gap = i + 1 - last;
            if (last && gap <= Budget::Period)
                votes[gap] += 8;
            last = i + 1;
        }
    }
    const std::size_t maximum = std::min(Budget::Period, longest / 4);
    std::vector<std::size_t> result;
    for (std::size_t lag = 2; lag <= maximum; ++lag)
        if (votes[lag] >= 2 || lag <= 8 || std::has_single_bit(lag))
            result.push_back(lag);
    std::ranges::stable_sort(result, {}, [&](std::size_t lag) { return std::tuple{lag > 4, ~votes[lag], lag}; });
    if (result.size() > Budget::Lags)
    {
        result.resize(Budget::Lags);
        if (scope)
            scope->search.Limit("PERIODIC_LAGS");
    }
    std::ranges::sort(result);
    return result;
}

void Modes(Points points, PeriodicHypothesis& finding)
{
    const std::size_t period = finding.rule.period;
    std::vector<Histogram> counts(period);
    Histogram marginal;
    std::size_t known = 0;
    for (const Point& p : points)
        if (p.value)
        {
            ++counts[p.index % period][*p.value];
            ++marginal[*p.value];
            ++known;
        }
    std::size_t hits = 0;
    double entropy = 0;
    for (const Histogram& values : counts)
    {
        Phase& phase = finding.rule.phases.emplace_back();
        for (const auto& [value, count] : values)
        {
            phase.known += count;
            if (count > phase.hits)
            {
                phase.hits = count;
                phase.value = value;
            }
        }
        hits += phase.hits;
        entropy += phase.known * Entropy(values, phase.known);
    }
    finding.purity = Rate(hits, known);
    finding.entropy = Entropy(marginal, known);
    finding.conditionalEntropy = known ? entropy / known : 0;
    if (finding.entropy > 0)
        finding.explained = std::clamp(1 - finding.conditionalEntropy / finding.entropy, 0.0, 1.0);
}
} // namespace

Lag Agreement(Points points, std::size_t period)
{
    std::size_t known = 0;
    std::size_t segments = 0;
    const double chance = Chance(points, known, segments);
    return Score(points, period, chance, segments);
}

bool FitCycle(Points points, PeriodicHypothesis& finding, SignalScope* scope)
{
    if (points.size() < 8)
        return false;
    std::size_t known = 0;
    std::size_t segments = 0;
    const double chance = Chance(points, known, segments);
    if (known < 8 || chance >= 1 || known * 3 < points.size())
        return false;
    Lag best;
    for (std::size_t p : Propose(points, scope))
    {
        const Lag lag = Score(points, p, chance, segments);
        if (lag.pairs < 6 || lag.pairs * 2 < known)
            continue;
        finding.alternatives.push_back(lag);
        if (Rate(lag.equal, lag.pairs) < 0.65 || lag.gain < 0.08)
            continue;
        if (!best.period || lag.gain > best.gain + 0.02)
            best = lag;
    }
    if (!best.period)
        return false;
    for (const Lag& lag : finding.alternatives)
        if (lag.period > best.period && lag.period % best.period == 0 && std::abs(lag.gain - best.gain) <= 0.02)
            finding.harmonics.push_back(lag.period);
    finding.rule.period = best.period;
    Modes(points, finding);
    if (finding.purity < 0.75 || finding.explained.value_or(0) < 0.25)
        return false;
    bool runs = false;
    for (std::size_t i = 1; i < finding.rule.phases.size(); ++i)
        runs |= finding.rule.phases[i].value == finding.rule.phases[i - 1].value;
    if (runs)
        finding.rule.kind = Kind::RepeatingBlock;
    return true;
}

bool FitOccurrence(Points points, PeriodicHypothesis& finding)
{
    if (!finding.rule.identifier)
        return false;
    std::map<std::size_t, std::size_t> gaps;
    const Point* previous = nullptr;
    std::size_t events = 0;
    std::size_t divisor = 0;
    for (const Point& point : points)
    {
        if (point.value != finding.rule.identifier)
            continue;
        if (previous && point.segment == previous->segment)
        {
            const std::size_t gap = point.index - previous->index;
            if (gap > 1)
            {
                ++gaps[gap];
                divisor = std::gcd(divisor, gap);
            }
        }
        previous = &point;
        ++events;
    }
    if (gaps.empty() || events < 4)
        return false;
    std::vector<std::pair<std::size_t, std::size_t>> ranked(gaps.begin(), gaps.end());
    std::ranges::stable_sort(ranked, std::greater{}, &std::pair<std::size_t, std::size_t>::second);
    std::set<std::size_t> choices{divisor};
    for (const auto& [gap, count] : ranked | std::views::take(4))
        for (std::size_t k = 1; k <= 4; ++k)
            if (gap % k == 0)
                choices.insert(gap / k);
    double best = 0;
    for (const std::size_t period : choices)
    {
        if (period < 2 || period > Budget::Period || period * 4 > points.size())
            continue;
        std::vector<std::size_t> hits(period);
        std::vector<std::size_t> slots(period);
        for (const Point& point : points)
        {
            if (!point.value)
                continue;
            ++slots[point.index % period];
            hits[point.index % period] += point.value == finding.rule.identifier;
        }
        const std::size_t phase = std::ranges::max_element(hits) - hits.begin();
        const double score = Rate(2 * hits[phase], slots[phase] + events);
        if (score < 0.75 || score <= best + 0.02)
            continue;
        best = score;
        finding.rule.period = period;
        finding.rule.phase = phase;
    }
    if (!best)
        return false;
    finding.rule.kind = Kind::IdentifierOccurrence;
    finding.purity = best;
    return true;
}
} // namespace protolens::analysis::message::periodic
