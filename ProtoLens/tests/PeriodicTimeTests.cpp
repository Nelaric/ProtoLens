// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify timestamp-only proposals, session resets and jitter.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.periodic.evidence;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::periodic;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
}

std::vector<Point> EventsAt(std::uint64_t start, std::uint64_t segment, bool damage)
{
    std::vector<Point> points;
    for (unsigned i = 0; i < 100; ++i)
    {
        const std::uint64_t time = start + i * 10000000ull;
        if (!damage || i != 30)
            points.push_back({1, points.size(), segment, time + i % 3});
        if (damage && i == 50)
            points.push_back({1, points.size(), segment, time + i % 3});
        if (damage && i == 60)
            points.push_back({1, points.size(), segment, time + 2000000});
        for (unsigned j = 0; j < 1 + i % 4; ++j)
            points.push_back({2, points.size(), segment, time + 3000001 + j * 1000000});
    }
    return points;
}

void Clock()
{
    const std::uint64_t base = 1700000000000000001ull;
    const std::vector<Point> training = EventsAt(base, 1, false);
    PeriodicHypothesis h;
    h.rule.identifier = 1;
    Check(FitClock(training, h));
    Check(h.rule.period == 10000000 && h.rule.axis == Axis::Timestamp && h.rule.tolerance <= 10);
    Meter discovery(h.rule);
    for (const Point& point : training)
        discovery.Observe(point);
    ControlSample sample;
    Meter validation(h.rule, &sample, discovery.Origin());
    for (const Point& point : EventsAt(base + 1000000000, 1, true))
        validation.Observe(point);
    for (const Point& point : EventsAt(base + 513, 2, false))
        validation.Observe(point);
    const Metrics stats = std::move(validation).Finish();
    Check(stats.segments == 2 && stats.events.warmup == 1 && stats.events.matched == 198);
    Check(stats.events.missed == 1 && stats.events.extras == 2 && stats.events.duplicates == 1);
    Check(stats.events.maximum == 2 && stats.events.p95 == 2 && stats.events.f1 > 0.99);
    Check(std::abs(stats.events.drift.value()) < 0.01);
    Check(Calibrate(std::span(&sample, 1), {}).front().adjustedP.value_or(1) <= 0.01);
    std::vector<Point> absent = training;
    for (Point& p : absent)
        p.time.reset();
    Check(!FitClock(absent, h));
    for (Point& p : absent)
        p.time = base;
    Check(!FitClock(absent, h));
}

void Breaks()
{
    Cursor cursor;
    MessageRecord row;
    row.rules = 1;
    row.length = 1;
    row.symbols[0] = {0, 1, 1, std::byte{7}, true};
    PeriodicRule rule;
    rule.axis = Axis::Timestamp;
    row.ordinal = 1;
    row.context.timestamp = 4096;
    const Point first = *cursor.Next(row, rule);
    ++row.ordinal;
    row.context.timestamp = 1;
    const Point second = *cursor.Next(row, rule);
    Check(first.segment != second.segment && second.index == 0);
    row.ordinal += 2;
    Check(cursor.Next(row, rule)->index == 0);
    row.context.session = 2;
    ++row.ordinal;
    Check(cursor.Next(row, rule)->index == 0);
    ++row.ordinal;
    Check(cursor.Next(row, rule)->index == 1);
}
} // namespace

/// Keep time precision, duplicates and sequence segmentation observable.
int main()
try
{
    Clock();
    Breaks();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
