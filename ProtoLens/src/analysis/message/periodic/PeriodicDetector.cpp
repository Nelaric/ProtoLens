// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Replay frozen event schedules across splits and captures.
 */
module protolens.analysis.message.periodic;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.capture;
import protolens.analysis.message.validation;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;

namespace protolens::analysis::message::periodic
{
namespace
{
using Rows = std::span<const MessageRecord>;

using Group = std::pair<std::uint64_t, std::uint32_t>;

// A source or size bucket can itself explain the scheduled value.
// Train these competitors on the same prefix and score only real
// hold-out rows. Event classifiers use F1 on positives and misses.
class Rival final
{
public:
    explicit Rival(bool sender) : sender_(sender)
    {
    }

    void Fit(const Point& point, const PeriodicRule& rule)
    {
        if (!point.value || (sender_ && !point.source && !point.direction))
            return;
        ++counts_[Key(point)][Value(point, rule)];
    }

    void Freeze()
    {
        if (counts_.size() > 1)
        {
            for (const auto& [group, histogram] : counts_)
            {
                const auto& [value, count] =
                    *std::ranges::max_element(histogram, {}, [](const auto& entry) { return entry.second; });
                if (count >= 3)
                    modes_[group] = value;
            }
        }
        counts_.clear();
    }

    void Observe(const Point& point, const PeriodicRule& rule)
    {
        if (!point.value || modes_.empty() || (rule.axis == Axis::Timestamp && !point.time))
            return;
        ++eligible_;
        const std::uint64_t actual = Value(point, rule);
        if (rule.identifier)
            observed_ += actual;
        const auto mode = modes_.find(Key(point));
        if (mode == modes_.end())
            return;
        if (rule.identifier)
            predicted_ += mode->second;
        matched_ += mode->second == actual && (!rule.identifier || actual);
    }

    double RateOfSuccess(bool event) const
    {
        return event ? Rate(2 * matched_, predicted_ + observed_) : Rate(matched_, eligible_);
    }

private:
    Group Key(const Point& point) const
    {
        return sender_ ? Group{point.source, point.direction} : Group{point.length, 0};
    }

    static std::uint64_t Value(const Point& point, const PeriodicRule& rule)
    {
        return rule.identifier ? static_cast<std::uint64_t>(point.value == rule.identifier) : *point.value;
    }

    bool sender_;
    std::map<Group, std::map<std::uint64_t, std::size_t>> counts_;
    std::map<Group, std::uint64_t> modes_;
    std::uint64_t observed_ = 0;
    std::uint64_t predicted_ = 0;
    std::uint64_t matched_ = 0;
    std::uint64_t eligible_ = 0;
};

struct Runtime
{
    Rival source{true};
    Rival length{false};
    Cursor cursor;
    std::unique_ptr<Meter> verification;
};

bool Confirms(const PeriodicRule& rule, const Metrics& confirmation)
{
    if (rule.identifier)
        return confirmation.events.matched >= 2 && confirmation.events.f1 >= 0.8;
    return confirmation.cycles >= 1 && confirmation.comparable >= 4 &&
           Rate(confirmation.matched, confirmation.comparable) >= 0.8 && confirmation.phaseCoverage >= 0.75;
}

void Train(PeriodicHypothesis& h, Runtime& runtime, ControlSample& controls, Rows rows)
{
    const DiscoverySplit split(rows);
    Meter discovery(h.rule);
    for (const MessageRecord& row : split.fit)
        if (const std::optional<Point> point = runtime.cursor.Next(row, h.rule))
        {
            runtime.source.Fit(*point, h.rule);
            runtime.length.Fit(*point, h.rule);
            discovery.Observe(*point, &h);
        }
    runtime.source.Freeze();
    runtime.length.Freeze();
    Meter confirmation(h.rule, nullptr, discovery.Origin());
    for (const MessageRecord& row : split.confirm)
    {
        if (const std::optional<Point> point = runtime.cursor.Next(row, h.rule))
        {
            discovery.Observe(*point, &h);
            confirmation.Observe(*point);
        }
    }
    runtime.verification = std::make_unique<Meter>(h.rule, &controls, discovery.Origin());
    h.discovery = std::move(discovery).Finish();
    h.confirmation = std::move(confirmation).Finish();
    h.confirmed = Confirms(h.rule, h.confirmation);
}

std::string Conclusion(std::span<const PeriodicHypothesis> findings, std::size_t rows)
{
    std::string best = rows < 12 ? "INSUFFICIENT_DATA" : "NO_PERIODIC_EVIDENCE";
    for (const PeriodicHypothesis& h : findings)
    {
        if (h.conclusion == "IDENTIFIED")
            return h.conclusion;
        if (h.conclusion == "PERIOD_IDENTIFIED" || (h.conclusion == "CANDIDATES" && best == "NO_PERIODIC_EVIDENCE"))
            best = h.conclusion;
    }
    return best;
}
} // namespace

struct PeriodicDetector::State
{
    const ReplayPlan& plan;
    SignalScope& scope;
    std::stop_token stop;
    std::vector<PeriodicHypothesis> findings;
    std::vector<ControlSample> controls;
    std::vector<Runtime> trials;
    std::uint64_t last = 0;
    bool restored = false;

    State(const ReplayPlan& view, SignalScope& report, std::stop_token token) : plan(view), scope(report), stop(token)
    {
    }
};

PeriodicDetector::PeriodicDetector(const ReplayPlan& plan, Rows rows, const type::FieldAnalysis& fields,
                                   SignalScope& scope, std::stop_token stop)
    : state_(std::make_unique<State>(plan, scope, stop))
{
    State& s = *state_;
    const DiscoverySplit split(rows);
    scope.scopeId = plan.info.id;
    scope.fit = split.fit.size();
    scope.confirmation = split.confirm.size();
    scope.search.sampled = rows.size();
    for (const MessageRecord& row : rows)
        scope.timed += row.context.timestamp.has_value();
    if (!rows.empty())
        s.last = rows.back().ordinal;
    s.findings = Nominate(plan, split.fit, fields, scope, stop);
    scope.search.verified = s.findings.size();
    s.controls.resize(s.findings.size());
    s.trials.resize(s.findings.size());
    for (std::size_t i = 0; i < s.findings.size() && !stop.stop_requested(); ++i)
        Train(s.findings[i], s.trials[i], s.controls[i], rows);
}

PeriodicDetector::PeriodicDetector(const ReplayPlan& plan, const std::vector<PeriodicHypothesis>& saved,
                                   SignalScope& scope, std::stop_token stop)
    : state_(std::make_unique<State>(plan, scope, stop))
{
    state_->findings = saved;
    state_->restored = true;
}

PeriodicDetector::~PeriodicDetector() = default;

std::span<const PeriodicHypothesis> PeriodicDetector::Frozen() const noexcept
{
    return state_->findings;
}

void PeriodicDetector::Observe(const MessageRecord& row)
{
    State& s = *state_;
    if (s.restored || (row.ordinal <= s.last && !row.validation))
        return;
    s.scope.timed += row.context.timestamp.has_value();
    s.scope.validation += row.validation;
    for (std::size_t i = 0; i < s.trials.size(); ++i)
    {
        Runtime& trial = s.trials[i];
        PeriodicHypothesis& h = s.findings[i];
        // A truncated discovery prefix still consumes its true positions.
        // The extra records cannot change phase modes or validation counts.
        const std::optional<Point> point = trial.cursor.Next(row, h.rule);
        if (point && row.validation && trial.verification)
        {
            trial.source.Observe(*point, h.rule);
            trial.length.Observe(*point, h.rule);
            trial.verification->Observe(*point, &h, true);
        }
    }
}

void PeriodicDetector::Validate(std::string_view file, Rows rows, std::string_view status, std::size_t bit)
{
    State& s = *state_;
    for (PeriodicHypothesis& h : s.findings)
    {
        if (h.rule.bit != bit || s.stop.stop_requested())
            continue;
        Cursor cursor;
        Meter meter(h.rule);
        for (const MessageRecord& row : rows)
            if (const std::optional<Point> point = cursor.Next(row, h.rule))
                meter.Observe(*point);
        const Metrics stats = std::move(meter).Finish();
        std::string outcome(status);
        if (stats.records)
            outcome = !stats.known && h.rule.axis == Axis::Timestamp ? "UNAVAILABLE"
                      : stats.known < 8                              ? "INSUFFICIENT_DATA"
                      : stats.cycles < 2 || stats.comparable < 8     ? "INSUFFICIENT_DATA"
                      : Confirms(h.rule, stats)                      ? "PASSED"
                                                                     : "FAILED";
        h.external.push_back({std::string(file), h.ruleIds.front(), outcome, stats.records, stats.comparable,
                              stats.matched, stats.cycles, stats.missing, stats.inactive});
    }
}

std::vector<PeriodicHypothesis> PeriodicDetector::Finish() &&
{
    State& s = *state_;
    if (s.restored)
    {
        for (auto& h : s.findings)
            if (std::ranges::any_of(h.external, [](const CaptureCheck& check)
                                    { return check.status == "FAILED" || check.status == "FRAMING_MISMATCH"; }))
            {
                h.conclusion = "INCONSISTENT";
                h.identifier = h.periodicity = h.support = Support::Weak;
                if (!std::ranges::contains(h.reasons, "CROSS_FILE_FAILURE"))
                    h.reasons.push_back("CROSS_FILE_FAILURE");
            }
        return std::move(s.findings);
    }
    std::vector<type::PermutationTest> tests = Calibrate(s.controls, s.stop);
    for (std::size_t i = 0; i < s.trials.size(); ++i)
    {
        PeriodicHypothesis& h = s.findings[i];
        if (!s.trials[i].verification)
            continue;
        if (s.plan.capture)
        {
            const std::vector<std::string>& labels = s.plan.capture->labels;
            if (h.rule.source && h.rule.source < labels.size())
                h.sourceLabel = labels[h.rule.source];
            if (h.rule.direction && h.rule.direction < labels.size())
                h.directionLabel = labels[h.rule.direction];
        }
        h.validation = std::move(*s.trials[i].verification).Finish();
        h.permutation = std::move(tests[i]);
        h.sourceControl = s.trials[i].source.RateOfSuccess(h.rule.identifier.has_value());
        h.lengthControl = s.trials[i].length.RateOfSuccess(h.rule.identifier.has_value());
        Assess(h, s.plan.Strength(1ull << h.rule.bit));
        if (h.conclusion == "INCONSISTENT")
        {
            ++s.scope.search.rejected;
            ++s.scope.rejected[h.confirmed ? "VALIDATION_MISMATCH" : "CONFIRMATION_MISMATCH"];
        }
    }
    std::ranges::stable_sort(s.findings, {},
                             [](const PeriodicHypothesis& h)
                             {
                                 return std::tuple{h.periodicity,
                                                   h.identifier,
                                                   h.conclusion == "INCONSISTENT",
                                                   !h.confirmed,
                                                   h.rule.selector.index(),
                                                   h.rule.identifier.has_value(),
                                                   -h.validation.independentGain};
                             });
    for (std::size_t i = 0; i < s.findings.size(); ++i)
        s.findings[i].scopeTrial = i + 1;
    s.scope.conclusion = Conclusion(s.findings, s.scope.search.sampled);
    return std::move(s.findings);
}
} // namespace protolens::analysis::message::periodic
