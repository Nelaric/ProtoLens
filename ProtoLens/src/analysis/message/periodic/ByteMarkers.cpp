// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Find physical marker schedules without assuming a record start.
 */
module protolens.analysis.message.periodic;

import std;
import protolens.core.task;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.capture;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.type.evidence;

namespace protolens::analysis::message::periodic
{
namespace
{
using Bytes = std::span<const std::byte>;
using namespace boundary;

std::vector<std::size_t> Periods(Bytes bytes, const BoundaryReport& report, SignalScope& scope)
{
    const std::size_t maximum = std::min<std::size_t>(report.fixed.maxPeriod, bytes.size() / 4);
    std::vector<std::size_t> votes(maximum + 1);
    std::array<std::size_t, 256> single{};
    std::vector<std::size_t> pairs(65536);
    std::unordered_map<std::uint32_t, std::size_t> words;
    std::uint32_t word = 0;
    const auto vote = [&](std::size_t& previous, std::size_t position, unsigned weight)
    {
        const std::size_t gap = position - previous;
        if (previous && gap >= 2 && gap <= maximum)
            votes[gap] += weight;
        previous = position;
    };
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        const unsigned value = std::to_integer<unsigned>(bytes[i]);
        word = (word << 8) | value;
        if (i >= 3 && (words.size() < 65536 || words.contains(word)))
            vote(words[word], i + 1, 8);
        vote(single[value], i + 1, 1);
        if (i)
            vote(pairs[(std::to_integer<unsigned>(bytes[i - 1]) << 8) | value], i + 1, 4);
    }
    std::vector<std::size_t> ranked;
    for (std::size_t i = 2; i <= maximum; ++i)
        if (votes[i] >= 2)
            ranked.push_back(i);
    std::ranges::stable_sort(ranked, {}, [&](std::size_t p) { return ~votes[p]; });
    // Keep nominations independent of the global fixed detector, which
    // has already seen the hold-out. Its runs are descriptive below.
    std::vector<std::size_t> periods;
    for (const std::size_t p : ranked | std::views::take(32))
        periods.push_back(p);
    if (ranked.size() > 32)
        scope.search.Limit("BYTE_PERIODS");
    if (words.size() == 65536)
        scope.search.Limit("BYTE_MARKER_KEYS");
    std::ranges::sort(periods);
    return periods;
}

struct Bin
{
    std::byte mode{};
    std::size_t balance = 0;
    std::size_t hits = 0;
    std::size_t count = 0;

    bool Fixed() const
    {
        return hits >= 4 && hits * 5 >= count * 4;
    }
};

void Propose(Bytes bytes, std::size_t period, std::vector<PeriodicHypothesis>& findings, SignalScope& scope)
{
    ++scope.search.tested;
    std::vector<Bin> bins(period);
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        Bin& b = bins[i % period];
        ++b.count;
        if (!b.balance)
            b.mode = bytes[i];
        if (b.mode == bytes[i])
            ++b.balance;
        else
            --b.balance;
    }
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bins[i % period].hits += bins[i % period].mode == bytes[i];
    const bool full = std::ranges::all_of(bins, &Bin::Fixed);
    for (std::size_t start = 0; start < period; ++start)
    {
        if (!bins[start].Fixed() || (full ? start > 0 : bins[(start + period - 1) % period].Fixed()))
            continue;
        ++scope.search.anchored;
        std::vector<std::byte> marker;
        for (std::size_t i = 0; i < std::min<std::size_t>(period, 8); ++i)
        {
            const Bin& bin = bins[(start + i) % period];
            if (!bin.Fixed())
                break;
            marker.push_back(bin.mode);
        }
        bool duplicate = false;
        for (PeriodicHypothesis& prior : findings)
        {
            const PeriodicRule& rule = prior.rule;
            if (period % rule.period || start % rule.period != rule.phase || marker != rule.marker)
                continue;
            if (period != rule.period && !std::ranges::contains(prior.harmonics, period))
                prior.harmonics.push_back(period);
            duplicate = true;
            break;
        }
        if (duplicate)
            continue;
        if (findings.size() == 128)
        {
            scope.search.Limit("BYTE_MARKERS");
            return;
        }
        PeriodicHypothesis& h = findings.emplace_back();
        h.rule.axis = Axis::ByteOffset;
        h.rule.kind = Kind::ByteMarker;
        h.rule.marker = std::move(marker);
        h.rule.period = period;
        h.rule.phase = start;
        h.role = "PERIODIC_MARKER";
        h.reasons.push_back("ALIGNMENT_UNRESOLVED");
        ++scope.search.shortlisted;
    }
}

// Every potential starting position is owned by exactly one block.
// Its lookahead may include up to seven bytes of the following block.
void Score(Bytes bytes, std::uint64_t offset, std::size_t core, const PeriodicRule& rule, Metrics& m,
           ControlSample* control, PeriodicHypothesis* examples)
{
    if (bytes.size() < rule.marker.size())
        return;
    const std::size_t positions = std::min(core, bytes.size() - rule.marker.size() + 1);
    m.records += positions;
    m.known += positions;
    m.comparable += positions;
    for (std::size_t i = 0; i < positions; ++i)
    {
        const std::uint64_t phase = (offset + i) % rule.period;
        const bool slot = phase == rule.phase;
        const bool match =
            bytes[i] == rule.marker.front() && std::ranges::equal(bytes.subspan(i, rule.marker.size()), rule.marker);
        if (control && control->pairs.size() < MessageBudget::ValidationRows &&
            (rule.period <= 32 || (phase + rule.period - rule.phase) % rule.period < 8))
            control->Add({slot, match, 0});
        m.matched += match == slot;
        m.events.observed += match;
        m.events.slots += slot;
        m.events.matched += slot && match;
        if (!examples || (!slot && !match))
            continue;
        PeriodicExample* sample = slot && match
                                      ? ExampleSlot(examples->examples, control != nullptr)
                                      : ExampleSlot(examples->failures, control != nullptr, MessageBudget::Failures);
        if (sample)
        {
            const ByteRange raw{offset + i, offset + i + rule.marker.size()};
            *sample = {raw,
                       raw,
                       0,
                       phase,
                       {},
                       slot,
                       match,
                       control != nullptr,
                       slot && match ? "MATCH"
                       : slot        ? "MISSING_MARKER"
                                     : "EXTRA_MARKER"};
        }
    }
}

void Complete(Metrics& m, std::uint64_t period)
{
    Events& e = m.events;
    e.missed = e.slots - e.matched;
    e.extras = e.observed - e.matched;
    e.precision = Rate(e.matched, e.observed);
    e.recall = Rate(e.matched, e.slots);
    e.f1 = Rate(2 * e.matched, e.observed + e.slots);
    m.cycles = m.records / period;
    m.phaseCoverage = Rate(std::min(m.records, period), period);
    m.stability = e.recall;
    m.segments = m.records != 0;
    m.gain = e.f1 - Rate(e.observed, m.records);
    m.independentGain = m.gain;
}

Result<void> Verify(const InputFile& input, std::uint64_t start, std::span<PeriodicHypothesis> rules,
                    std::span<ControlSample> controls, std::string_view name, std::stop_token stop)
{
    const bool external = controls.empty();
    std::vector<Metrics> measurements(rules.size());
    std::vector<std::byte> bytes;
    constexpr std::size_t blockSize = 1024 * 1024;
    for (std::uint64_t offset = start; offset < input.Size();)
    {
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        bytes.resize(std::min<std::uint64_t>(blockSize + 7, input.Size() - offset));
        const Result<void> read = input.ReadAt(offset, bytes);
        if (!read)
            return read;
        for (std::size_t k = 0; k < rules.size(); ++k)
            Score(bytes, offset, blockSize, rules[k].rule, measurements[k], external ? nullptr : &controls[k],
                  external ? nullptr : &rules[k]);
        offset += std::min(blockSize, bytes.size());
    }
    for (std::size_t k = 0; k < rules.size(); ++k)
    {
        Metrics& m = measurements[k];
        Complete(m, rules[k].rule.period);
        if (external)
            rules[k].external.push_back({std::string(name), 0,
                                         m.cycles < 3          ? "INSUFFICIENT_DATA"
                                         : m.events.f1 >= 0.85 ? "PASSED"
                                                               : "FAILED",
                                         m.records, m.events.slots, m.events.matched, m.cycles, m.events.missed});
        else
            rules[k].validation = m;
    }
    return {};
}
} // namespace

Result<std::vector<PeriodicHypothesis>> RawMarkers(const InputFile& input, const BoundaryReport& report,
                                                   const CaptureContext* capture, SignalScope& scope,
                                                   std::stop_token stop)
{
    std::vector<PeriodicHypothesis> result;
    const std::uint64_t size = std::min<std::uint64_t>(1024 * 1024, input.Size() - input.Size() / 4);
    const std::size_t fit = size - size / 4;
    scope.fit = fit;
    scope.confirmation = size - fit;
    scope.validation = input.Size() - size;
    scope.search.sampled = size;
    scope.conclusion = fit < 8 ? "INSUFFICIENT_DATA" : "NO_PERIODIC_EVIDENCE";
    if (fit < 8)
        return result;
    std::vector<std::byte> sample(size);
    const Result<void> read = input.ReadAt(0, sample);
    if (!read)
        return std::unexpected(read.error());
    const Bytes prefix = Bytes(sample).first(fit);
    if (std::ranges::all_of(prefix, [&](std::byte b) { return b == prefix.front(); }))
        return result;
    for (const std::size_t period : Periods(prefix, report, scope))
    {
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        Propose(prefix, period, result, scope);
    }
    for (PeriodicHypothesis& h : result)
    {
        Score(sample, 0, sample.size(), h.rule, h.discovery, nullptr, &h);
        Complete(h.discovery, h.rule.period);
        Score(Bytes(sample).subspan(fit), fit, sample.size() - fit, h.rule, h.confirmation, nullptr, nullptr);
        Complete(h.confirmation, h.rule.period);
        h.confirmed = h.confirmation.events.f1 >= 0.8 && h.confirmation.events.matched >= 2;
        h.purity = h.discovery.events.recall;
    }
    scope.search.rejected += std::erase_if(result, [](const PeriodicHypothesis& h)
                                           { return h.discovery.events.f1 < 0.6 || h.discovery.gain < 0.15; });
    if (result.empty())
        return result;
    std::ranges::stable_sort(
        result, {}, [](const PeriodicHypothesis& h)
        { return std::tuple{!h.confirmed, -h.discovery.events.f1, h.rule.period, ~h.rule.marker.size()}; });
    if (result.size() > Budget::Raw)
    {
        scope.search.Limit("BYTE_VERIFICATION");
        result.resize(Budget::Raw);
    }
    scope.search.verified = result.size();
    std::vector<ControlSample> controls(result.size());
    const Result<void> verified = Verify(input, size, result, controls, {}, stop);
    if (!verified)
        return std::unexpected(verified.error());
    if (capture)
        for (std::size_t i = 0; i < capture->validation.size(); ++i)
        {
            const Result<void> checked = Verify(capture->validation[i], 0, result, {}, capture->names[i + 1], stop);
            if (!checked)
                return std::unexpected(checked.error());
        }
    std::vector<type::PermutationTest> tests = Calibrate(controls, stop);
    for (std::size_t i = 0; i < result.size(); ++i)
    {
        PeriodicHypothesis& h = result[i];
        h.permutation = std::move(tests[i]);
        const auto period = std::ranges::find(report.fixed.periods, h.rule.period, &PeriodResult::period);
        if (period != report.fixed.periods.end())
            for (const RegionLayouts& region : period->regions)
                if (std::ranges::any_of(region.fixedRuns, [&](const FixedRun& run)
                                        { return run.phase == h.rule.phase && run.length >= h.rule.marker.size(); }))
                {
                    h.reasons.push_back("FRAMING_PHASE");
                    break;
                }
        Assess(h, Support::Strong);
        if (h.periodicity != Support::Weak)
            scope.conclusion = "PERIOD_IDENTIFIED";
        else if (scope.conclusion == "NO_PERIODIC_EVIDENCE" && h.conclusion == "CANDIDATES")
            scope.conclusion = h.conclusion;
    }
    return result;
}
} // namespace protolens::analysis::message::periodic
