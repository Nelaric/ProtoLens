// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Evaluate frozen phases without joining discontinuous sequences.
 */
module protolens.analysis.message.periodic.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.validation;
import protolens.analysis.message.periodic.report;

namespace protolens::analysis::message::periodic
{
std::optional<Point> Cursor::Next(const MessageRecord& row, const PeriodicRule& rule)
{
    const bool reversed =
        rule.axis == Axis::Timestamp && row.context.timestamp && lastTime_ && *row.context.timestamp < *lastTime_;
    if (key_ != row.Sequence() || row.ordinal != ordinal_ + 1 || reversed ||
        (rule.axis == Axis::Timestamp && (!row.context.timestamp || !lastTime_)))
    {
        ++segment_;
        index_ = 0;
    }
    key_ = row.Sequence();
    ordinal_ = row.ordinal;
    lastTime_ = row.context.timestamp;
    if ((rule.source && row.context.source != rule.source) ||
        (rule.direction && row.context.direction != rule.direction))
        return {};
    Point point{{},      index_++, segment_,   row.context.timestamp, row.ordinal,
                row.raw, {},       row.length, row.context.source,    row.context.direction};
    const type::Selection selected = type::Select(rule.selector, row);
    point.active = selected.state != type::Assignment::NotApplicable;
    if (selected.state == type::Assignment::Assigned && (selected.rules & (1ull << rule.bit)))
    {
        point.value = selected.value;
        point.inputs = selected.spans;
        const bool indirect = std::holds_alternative<type::VariableOffset>(rule.selector) ||
                              std::holds_alternative<type::ConditionalField>(rule.selector);
        point.field = selected.spans[indirect ? 1 : 0];
    }
    return point;
}

Meter::Meter(const PeriodicRule& rule, ControlSample* controls,
             std::optional<std::pair<std::uint64_t, std::uint64_t>> origin)
    : rule_(rule), controls_(controls), origin_(origin), phases_(rule.axis == Axis::RecordOrdinal ? rule.period : 0)
{
    if (controls_)
        controls_->blocked = true;
}

std::optional<std::pair<std::uint64_t, std::uint64_t>> Meter::Origin() const
{
    return origin_;
}

void Meter::Close()
{
    if (!run_)
        return;
    std::uint64_t modal = 0;
    double coincidence = 0;
    for (const auto& [value, count] : counts_)
    {
        modal = std::max(modal, count);
        if (valid_ > 1)
            coincidence += Rate(count, valid_) * Rate(count - 1, valid_ - 1);
    }
    modal_ += modal;
    background_ += pairs_ * coincidence;
    if (rule_.axis == Axis::Timestamp)
    {
        if (firstSlot_ && lastSlot_ && *lastSlot_ >= *firstSlot_)
        {
            const std::uint64_t span = *lastSlot_ - *firstSlot_ + 1;
            stats_.events.slots += span;
            stats_.cycles += span;
        }
        firstSlot_.reset();
        lastSlot_.reset();
        matchedSlot_.reset();
        firstError_.reset();
    }
    else
        stats_.cycles += run_ / rule_.period;
    pairs_ = valid_ = run_ = cycleHits_ = cycleKnown_ = 0;
    counts_.clear();
    recent_.clear();
}

void Meter::Record(const Point& point, std::uint64_t expected, std::uint64_t actual)
{
    ++stats_.comparable;
    stats_.matched += expected == actual;
    ++cycleKnown_;
    cycleHits_ += expected == actual;
    if (controls_)
        controls_->Add({expected, actual, point.segment});
}

void Meter::Observe(const Point& point, PeriodicHypothesis* finding, bool validation)
{
    if (segment_ != point.segment)
    {
        Close();
        stats_.resets += segment_.has_value();
        ++stats_.segments;
        segment_ = point.segment;
    }
    ++stats_.records;
    ++run_;
    const bool timed = rule_.axis == Axis::Timestamp;
    const bool event = rule_.identifier && point.value == rule_.identifier;
    std::optional<std::uint64_t> actual;
    std::optional<std::uint64_t> expected;
    const std::uint64_t phase = point.index % rule_.period;
    if (point.value && (!timed || point.time))
    {
        actual = rule_.identifier ? static_cast<std::uint64_t>(event) : *point.value;
        ++stats_.known;
        ++valid_;
        if (counts_.size() < MessageBudget::Samples || counts_.contains(*actual))
            ++counts_[*actual];
        if (!recent_.empty() && recent_.back())
        {
            ++stats_.consecutive;
            stats_.unchanged += *recent_.back() == *actual;
        }
        if (timed)
        {
            const std::optional<bool> predicted = Clock(point, event);
            if (predicted)
                expected = static_cast<std::uint64_t>(*predicted);
        }
        else
        {
            phases_[phase] = true;
            if (rule_.identifier)
            {
                expected = phase == rule_.phase;
                stats_.events.observed += event;
                stats_.events.slots += *expected;
                stats_.events.matched += event && *expected;
            }
            else if (rule_.phases[phase].known)
            {
                expected = rule_.phases[phase].value;
                if (rule_.stride > 1 && rule_.stride == rule_.period && rule_.modulus)
                {
                    const std::uint64_t advance = (point.index / rule_.stride % rule_.modulus) *
                                                  static_cast<std::uint64_t>(std::abs(rule_.step)) % rule_.modulus;
                    expected = (*expected + (rule_.step < 0 ? rule_.modulus - advance : advance)) % rule_.modulus;
                }
            }
            if (recent_.size() == rule_.period && recent_.front())
            {
                ++pairs_;
                ++stats_.lag.pairs;
                stats_.lag.equal += *recent_.front() == *actual;
            }
        }
        if (expected)
            Record(point, *expected, *actual);
    }
    else if (!point.active)
        ++stats_.inactive;
    else
        ++stats_.missing;
    recent_.push_back(actual);
    if (recent_.size() > (timed ? 1 : rule_.period))
        recent_.pop_front();
    if (!timed && run_ % rule_.period == 0)
    {
        stable_ += Rate(cycleKnown_, rule_.period) >= 0.8 && Rate(cycleHits_, cycleKnown_) >= 0.85;
        cycleKnown_ = cycleHits_ = 0;
    }
    if (!finding || !point.active || (!expected && actual) || (rule_.identifier && !event && expected == 0))
        return;
    const bool hit = actual && expected == actual;
    PeriodicExample* sample = hit ? ExampleSlot(finding->examples, validation)
                                  : ExampleSlot(finding->failures, validation, MessageBudget::Failures);
    if (sample)
        *sample = {point.raw,
                   point.field,
                   point.ordinal,
                   timed ? rule_.phase : phase,
                   point.time,
                   expected,
                   actual,
                   validation,
                   !actual             ? "UNKNOWN_VALUE"
                   : hit               ? "MATCH"
                   : !rule_.identifier ? "PHASE_MISMATCH"
                   : event             ? "EXTRA_EVENT"
                                       : "MISSING_EVENT",
                   point.inputs};
}

Metrics Meter::Finish() &&
{
    Close();
    const bool timed = rule_.axis == Axis::Timestamp;
    stats_.constant = Rate(modal_, stats_.known);
    if (timed)
        stats_.phaseCoverage = Rate(stats_.known, stats_.records - stats_.inactive);
    else if (!rule_.identifier && std::holds_alternative<type::ConditionalField>(rule_.selector))
    {
        std::size_t modeled = 0;
        std::size_t seen = 0;
        for (std::size_t i = 0; i < rule_.phases.size(); ++i)
        {
            if (!rule_.phases[i].known)
                continue;
            ++modeled;
            seen += phases_[i];
        }
        stats_.phaseCoverage = Rate(seen, modeled);
    }
    else
        stats_.phaseCoverage = Rate(std::ranges::count(phases_, true), phases_.size());
    stats_.stability = Rate(stable_, stats_.cycles);
    Lag& lag = stats_.lag;
    if (!timed)
    {
        lag.period = rule_.period;
        if (lag.pairs)
        {
            lag.background = background_ / lag.pairs;
            lag.gain = Rate(lag.equal, lag.pairs) - lag.background;
            if (lag.background < 1)
                lag.normalized = lag.gain / (1 - lag.background);
        }
    }
    Events& e = stats_.events;
    if (rule_.identifier)
    {
        e.missed = e.slots - std::min(e.slots, e.matched);
        e.extras = e.observed - std::min(e.observed, e.matched);
        e.precision = Rate(e.matched, e.observed);
        e.recall = Rate(e.matched, e.slots);
        e.f1 = e.precision + e.recall > 0 ? 2 * e.precision * e.recall / (e.precision + e.recall) : 0;
        if (timed)
        {
            stats_.stability = e.f1;
            if (!residuals_.empty())
            {
                std::ranges::sort(residuals_);
                e.median = residuals_[(residuals_.size() - 1) / 2];
                e.p95 = residuals_[(residuals_.size() * 95 - 1) / 100];
            }
            if (duration_ > 0)
                e.drift = 1e6 * drift_ / duration_;
        }
        stats_.gain = e.f1 - Rate(e.observed, stats_.known);
        stats_.independentGain = stats_.gain;
    }
    else
    {
        const double match = Rate(stats_.matched, stats_.comparable);
        stats_.gain = match - lag.background;
        stats_.independentGain = match - std::max(stats_.constant, Rate(stats_.unchanged, stats_.consecutive));
    }
    return stats_;
}

void Assess(PeriodicHypothesis& h, Support upstream)
{
    const Metrics& d = h.discovery;
    const Metrics& v = h.validation;
    const bool event = h.rule.identifier.has_value();
    const bool raw = h.rule.axis == Axis::ByteOffset;
    const bool counter = h.rule.kind == Kind::CounterProjection || h.rule.kind == Kind::ModularCounter ||
                         h.role == "CYCLIC_COUNTER" || h.role == "PERIODIC_PROJECTION";
    const bool structural = h.role == "FRAMING_PHASE" || h.role == "DERIVED_FIELD" || h.role == "ENDPOINT_ID" ||
                            h.role == "LENGTH" || h.role == "SESSION_ID";
    const bool failure =
        std::ranges::any_of(h.external, [](const CaptureCheck& check)
                            { return check.status == "FAILED" || check.status == "FRAMING_MISMATCH"; });
    const double match = event || raw ? v.events.f1 : Rate(v.matched, v.comparable);
    const double adjusted = h.permutation.adjustedP.value_or(1);
    const bool coarse = std::ranges::contains(h.reasons, "LOW_TIME_RESOLUTION");
    const bool support = d.cycles >= 4 && v.cycles >= 3 && v.comparable >= 16 && match >= 0.85 &&
                         v.phaseCoverage >= 0.8 && v.gain >= 0.2 && (!event || v.events.matched >= 3) &&
                         Rate(v.known, v.records - v.inactive) >= 0.8 &&
                         (event || raw || h.rule.stride > 1 || v.lag.gain >= 0.2) && h.confirmed && adjusted <= 0.05 &&
                         !failure && !coarse;
    if (support)
    {
        h.periodicity = Support::Supported;
        if (d.cycles >= 8 && v.cycles >= 6 && v.comparable >= 64 && match >= 0.95 && v.phaseCoverage >= 0.95 &&
            v.gain >= 0.35 && adjusted <= 0.01 && v.stability >= 0.8 && (!event || v.events.matched >= 6))
            h.periodicity = Support::Strong;
    }
    if (h.sourceControl >= match - 0.02 && h.sourceControl >= 0.8)
        h.reasons.push_back("SOURCE_CONTROL");
    if (h.lengthControl >= match - 0.02 && h.lengthControl >= 0.8)
        h.reasons.push_back("LENGTH_CONTROL");
    if (!h.confirmed)
        h.reasons.push_back("UNCONFIRMED_DISCOVERY");
    if (v.cycles < 3 || v.comparable < 16)
        h.reasons.push_back("INSUFFICIENT_VALIDATION");
    if (failure)
        h.reasons.push_back("CROSS_FILE_FAILURE");
    if (!h.permutation.adjustedP || adjusted > 0.05)
        h.reasons.push_back("SIGNIFICANCE_NOT_ESTABLISHED");
    const double rival = std::max(h.sourceControl, h.lengthControl);
    if (!raw)
        h.validation.independentGain = std::min(v.independentGain, match - rival);
    if (counter || structural)
        h.validation.independentGain = std::min(v.independentGain, 0.0);
    if (v.independentGain < 0.1 && !raw)
        h.reasons.push_back("NO_INDEPENDENT_GAIN");
    if (!raw && !counter && !structural && v.independentGain >= 0.1 && !failure)
        h.identifier = std::max(upstream, h.periodicity);
    h.support = raw ? h.periodicity : std::max(upstream, h.periodicity);
    const Metrics& c = h.confirmation;
    const bool enough = event || raw ? c.events.slots >= 2 || c.events.observed >= 2 : c.cycles && c.comparable >= 4;
    if (failure || (v.comparable >= 16 && match < 0.6) || (!h.confirmed && enough))
        h.conclusion = "INCONSISTENT";
    else if (!h.confirmed)
        h.conclusion = "INSUFFICIENT_DATA";
    else if (h.periodicity == Support::Weak)
        h.conclusion = "CANDIDATES";
    else
        h.conclusion = h.identifier != Support::Weak ? "IDENTIFIED" : "PERIOD_IDENTIFIED";
}
} // namespace protolens::analysis::message::periodic
