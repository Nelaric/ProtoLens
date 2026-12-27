// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Fit time intervals and assign events to unique predicted slots.
 */
module protolens.analysis.message.periodic.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.periodic.report;

namespace protolens::analysis::message::periodic
{
namespace
{
std::uint64_t Median(std::vector<std::uint64_t> values)
{
    if (values.empty())
        return 0;
    const std::size_t middle = (values.size() - 1) / 2;
    std::ranges::nth_element(values, values.begin() + middle);
    return values[middle];
}

struct Slot
{
    std::uint64_t index;
    std::uint64_t error;
    double signedError;
};

// Subtract first, in integer nanoseconds. Converting an absolute Unix
// timestamp to double can lose sub-microsecond jitter information.
Slot Nearest(std::uint64_t elapsed, std::uint64_t period)
{
    const std::uint64_t whole = elapsed / period;
    const std::uint64_t tail = elapsed % period;
    if (tail <= period - tail)
        return {whole, tail, static_cast<double>(tail)};
    return {whole + 1, period - tail, -static_cast<double>(period - tail)};
}

std::uint64_t Quantum(std::uint64_t value)
{
    std::uint64_t quantum = 1;
    while (quantum < 1000000000 && value % (quantum * 10) == 0)
        quantum *= 10;
    return quantum;
}

using Epochs = std::vector<std::vector<std::uint64_t>>;

struct Estimate
{
    std::uint64_t period = 0;
    std::uint64_t tolerance = 0;
    bool coarse = false;
    double f1 = 0;
};

Estimate EstimatePeriod(const Epochs& epochs, std::uint64_t period, std::uint64_t resolution)
{
    if (period < 2)
        return {};
    std::vector<std::uint64_t> estimates;
    for (const std::vector<std::uint64_t>& events : epochs)
    {
        if (events.size() < 3)
            continue;
        const std::uint64_t elapsed = events.back() - events.front();
        const Slot slot = Nearest(elapsed, period);
        if (slot.index >= 2 && slot.error <= period / 4)
            estimates.push_back(elapsed / slot.index + (elapsed % slot.index > slot.index / 2));
    }
    if (!estimates.empty())
        period = Median(estimates);
    std::vector<std::uint64_t> errors;
    for (const std::vector<std::uint64_t>& events : epochs)
        for (const std::uint64_t stamp : events | std::views::drop(1))
            errors.push_back(Nearest(stamp - events.front(), period).error);
    const std::uint64_t mad = Median(errors);
    const std::uint64_t tolerance = std::max(2 * resolution, mad > period / 3 ? period : 3 * mad);
    const std::uint64_t cap = period / 10;
    Estimate result{period, std::min(cap, tolerance), 2 * resolution > cap};
    double slots = 0;
    std::size_t hits = 0;
    for (const std::vector<std::uint64_t>& events : epochs)
    {
        std::uint64_t last = 0;
        for (const std::uint64_t stamp : events | std::views::drop(1))
        {
            const Slot slot = Nearest(stamp - events.front(), period);
            if (slot.index > last && slot.error <= result.tolerance)
            {
                ++hits;
                last = slot.index;
            }
        }
        slots += static_cast<double>(Nearest(events.back() - events.front(), period).index);
    }
    if (slots >= 4 && hits >= 4)
        result.f1 = 2.0 * hits / (slots + errors.size());
    return result;
}
} // namespace

bool FitClock(std::span<const Point> points, PeriodicHypothesis& finding)
{
    if (!finding.rule.identifier)
        return false;
    Epochs epochs;
    std::vector<std::uint64_t> gaps;
    std::optional<std::uint64_t> previous;
    std::uint64_t segment = 0;
    std::uint64_t resolution = 1000000000;
    std::size_t duplicate = 0;
    bool reset = true;
    for (const Point& point : points)
    {
        if (!point.time)
        {
            previous.reset();
            reset = true;
            continue;
        }
        reset |= !previous || segment != point.segment || *point.time < *previous;
        segment = point.segment;
        previous = point.time;
        resolution = std::min(resolution, Quantum(*point.time));
        if (point.value != finding.rule.identifier)
            continue;
        if (reset)
        {
            epochs.emplace_back();
            reset = false;
        }
        std::vector<std::uint64_t>& events = epochs.back();
        if (!events.empty())
        {
            const std::uint64_t delta = *point.time - events.back();
            if (!delta)
                ++duplicate;
            else
                gaps.push_back(delta);
        }
        events.push_back(*point.time);
    }
    if (gaps.size() < 4 || duplicate > gaps.size())
        return false;
    std::ranges::sort(gaps);
    std::set<std::uint64_t> proposals;
    for (std::size_t i : {gaps.size() / 2, gaps.size() / 4, gaps.size() * 3 / 4, gaps.size() / 8})
        for (unsigned k = 1; k <= 4; ++k)
            proposals.insert(gaps[i] / k);
    Estimate best;
    for (const std::uint64_t proposal : proposals | std::views::take(Budget::Time))
    {
        const Estimate candidate = EstimatePeriod(epochs, proposal, resolution);
        if (candidate.f1 > best.f1 + 0.01)
            best = candidate;
    }
    if (best.f1 < 0.7)
        return false;
    finding.rule.axis = Axis::Timestamp;
    finding.rule.kind = Kind::TimeSchedule;
    finding.rule.period = best.period;
    finding.rule.phase = epochs.front().front();
    finding.rule.tolerance = best.tolerance;
    finding.rule.resolution = resolution;
    finding.purity = best.f1;
    if (best.coarse)
        finding.reasons.push_back("LOW_TIME_RESOLUTION");
    if (duplicate)
        finding.reasons.push_back("BATCH_TIMESTAMPS");
    return true;
}

std::optional<bool> Meter::Clock(const Point& point, bool event)
{
    Events& e = stats_.events;
    const std::uint64_t stamp = *point.time;
    if (!origin_ || origin_->first != point.segment || stamp < origin_->second)
    {
        if (event)
        {
            origin_ = {point.segment, stamp};
            ++e.warmup;
        }
        return {};
    }
    const std::uint64_t elapsed = stamp - origin_->second;
    const std::uint64_t period = rule_.period;
    const std::uint64_t tolerance = rule_.tolerance;
    const Slot slot = Nearest(elapsed, period);
    const bool onTime = slot.error <= tolerance && slot.index != 0;
    if (!firstSlot_)
        firstSlot_ = std::max<std::uint64_t>(1, elapsed / period + (elapsed % period > tolerance));
    lastSlot_ = elapsed / period + (period - elapsed % period <= tolerance);
    if (!event)
        return onTime;
    ++e.observed;
    if (!onTime || matchedSlot_ == slot.index)
    {
        e.duplicates += (onTime && matchedSlot_ == slot.index) || elapsed == 0;
        return false;
    }
    ++e.matched;
    matchedSlot_ = slot.index;
    const double error = static_cast<double>(slot.error);
    if (residuals_.size() < MessageBudget::Samples)
        residuals_.push_back(error);
    e.maximum = std::max(e.maximum.value_or(0), error);
    if (firstError_)
    {
        drift_ += slot.signedError - *firstError_;
        duration_ += static_cast<double>(stamp - firstTime_);
    }
    firstTime_ = stamp;
    firstError_ = slot.signedError;
    return true;
}
} // namespace protolens::analysis::message::periodic
