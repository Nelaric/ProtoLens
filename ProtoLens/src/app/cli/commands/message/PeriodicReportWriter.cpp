// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render event precision, lag controls, phase modes and time errors.
 */
module protolens.cli.commands.message.reports;

import std;
import protolens.cli.commands.message.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.type.report;

namespace protolens::cli::signals
{
using evidence::Json;
using namespace analysis::message;
namespace
{
using namespace periodic;
constexpr std::array axes{"BYTE_OFFSET", "RECORD_ORDINAL", "TIMESTAMP"};
constexpr std::array units{"BYTES", "RECORDS", "NANOSECONDS"};
constexpr std::array kinds{"BYTE_MARKER",          "VALUE_CYCLE",     "IDENTIFIER_OCCURRENCE",
                           "TIME_SCHEDULE",        "MODULAR_COUNTER", "COUNTER_PROJECTION",
                           "INTERLEAVED_SEQUENCE", "REPEATING_BLOCK", "HIERARCHICAL_CYCLE"};

void LagJson(Json& item, const Lag& lag)
{
    item.Put("period", lag.period);
    item.Put("eligible", lag.pairs);
    item.Put("equal", lag.equal);
    if (lag.pairs)
    {
        item.Put("agreement", Rate(lag.equal, lag.pairs));
        item.Put("background", lag.background);
        item.Put("gain", lag.gain);
    }
    else
    {
        item.Null("agreement");
        item.Null("background");
        item.Null("gain");
    }
    item.Number("normalized_gain", lag.normalized);
}

void Measures(Json& item, const Metrics& m)
{
    item.Put("records", m.records);
    item.Put("segments", m.segments);
    item.Put("complete_cycles", m.cycles);
    item.Put("resets", m.resets);
    item.Put("known", m.known);
    item.Put("missing", m.missing);
    item.Put("not_applicable", m.inactive);
    item.Put("comparable", m.comparable);
    item.Put("matched", m.matched);
    if (m.comparable)
        item.Put("match_rate", Rate(m.matched, m.comparable));
    else
        item.Null("match_rate");
    item.Put("phase_coverage", m.phaseCoverage);
    item.Put("stability", m.stability);
    item.Put("constant_control", m.constant);
    item.Put("adjacent_control", Rate(m.unchanged, m.consecutive));
    item.Put("gain", m.gain);
    item.Put("independent_gain", m.independentGain);
    if (m.lag.period)
        item.Object("lag", [&](Json& lag) { LagJson(lag, m.lag); });
    item.Object("events",
                [&](Json& event)
                {
                    const Events& e = m.events;
                    event.Put("observed", e.observed);
                    event.Put("slots", e.slots);
                    event.Put("matched", e.matched);
                    event.Put("missed", e.missed);
                    event.Put("extras", e.extras);
                    event.Put("duplicates", e.duplicates);
                    event.Put("warmup", e.warmup);
                    event.Put("precision", e.precision);
                    event.Put("recall", e.recall);
                    event.Put("f1", e.f1);
                    event.Number("jitter_median_ns", e.median);
                    event.Number("jitter_p95_ns", e.p95);
                    event.Number("jitter_max_ns", e.maximum);
                    event.Number("drift_ppm", e.drift);
                });
}

void PeriodicSample(Json& item, const PeriodicExample& e)
{
    item.Range("range", e.record);
    if (e.field.Size())
        item.Range("field_range", e.field);
    item.List("fields", e.inputs | std::views::filter([](ByteRange span) { return span.Size() != 0; }),
              [](Json& entry, ByteRange span) { entry.Range("range", span); });
    item.Put("ordinal", e.ordinal);
    item.Put("phase", e.phase);
    item.Integer("timestamp", e.timestamp);
    item.Integer("expected", e.expected);
    item.Integer("actual", e.actual);
    item.Put("validation", e.validation);
    item.Put("reason", e.reason);
}
} // namespace

void Schedule(Json& object, const PeriodicHypothesis& h)
{
    const PeriodicRule& r = h.rule;
    object.Put("id", h.id);
    object.Put("scope_id", h.scopeId);
    object.Put("scope_trial", h.scopeTrial);
    object.Put("rule_ids", h.ruleIds);
    object.Put("axis", axes[std::to_underlying(r.axis)]);
    object.Put("kind", kinds[std::to_underlying(r.kind)]);
    object.Put("period", r.period);
    object.Put("unit", units[std::to_underlying(r.axis)]);
    object.Put("phase", r.phase);
    object.Put("role", h.role);
    object.Put("conclusion", h.conclusion);
    object.Put("discovery_confirmed", h.confirmed);
    object.Put("evidence", Strength(h.support));
    object.Put("periodicity_evidence", Strength(h.periodicity));
    object.Put("independent_id_evidence", Strength(h.identifier));
    if (r.axis == Axis::ByteOffset)
        object.Put("marker_hex", boundary::WireBytes::Hex(r.marker));
    else
    {
        object.Object("selector", [&](Json& item) { evidence::Selector(item, r.selector); });
        object.Integer("identifier", r.identifier);
        if (r.identifier)
            object.Put("identifier_display", evidence::Value(r.selector, *r.identifier));
        if (r.source)
        {
            object.Put("source_id", r.source);
            object.Put("source", h.sourceLabel);
        }
        if (r.direction)
        {
            object.Put("direction_id", r.direction);
            object.Put("direction", h.directionLabel);
        }
    }
    if (r.axis == Axis::Timestamp)
    {
        object.Put("tolerance_ns", r.tolerance);
        object.Put("resolution_ns", r.resolution);
    }
    if (r.modulus)
    {
        object.Put("modulus", r.modulus);
        object.Put("stride", r.stride);
        object.Put("step", r.step);
    }
    object.Put("purity", h.purity);
    object.Put("entropy", h.entropy);
    object.Put("conditional_entropy", h.conditionalEntropy);
    object.Number("explained_information", h.explained);
    object.Put("source_control", h.sourceControl);
    object.Put("length_control", h.lengthControl);
    object.Put("harmonics", h.harmonics);
    object.Put("subperiods", h.subperiods);
    object.List("alternative_lags", h.alternatives, LagJson);
    std::size_t phase = 0;
    object.List("phases", r.phases,
                [&](Json& item, const Phase& p)
                {
                    item.Put("index", phase++);
                    item.Put("known", p.known);
                    item.Put("hits", p.hits);
                    if (p.known)
                        item.Put("mode", p.value);
                    else
                        item.Null("mode");
                });
    object.Object("discovery", [&](Json& item) { Measures(item, h.discovery); });
    object.Object("confirmation", [&](Json& item) { Measures(item, h.confirmation); });
    object.Object("validation", [&](Json& item) { Measures(item, h.validation); });
    Calibration(object, h.external, h.permutation);
    object.Put("reasons", h.reasons);
    object.List("examples", h.examples, PeriodicSample);
    object.List("failures", h.failures, PeriodicSample);
}

void Preview(std::ostream& out, const PeriodicHypothesis& h)
{
    const PeriodicRule& r = h.rule;
    const Metrics& v = h.validation;
    std::println(out, "\nPeriod {}  scope {}  {}  {}  {}", h.id, h.scopeId, kinds[std::to_underlying(r.kind)], h.role,
                 h.conclusion);
    std::print(out, "  {}  {}  period {} {}  phase {}", axes[std::to_underlying(r.axis)],
               r.axis == Axis::ByteOffset ? boundary::WireBytes::Hex(r.marker) : evidence::Describe(r.selector),
               r.period, units[std::to_underlying(r.axis)], r.phase);
    if (r.identifier)
        std::print(out, "  ID {}", evidence::Value(r.selector, *r.identifier));
    if (r.source)
        std::print(out, "  source {}", h.sourceLabel);
    if (r.direction)
        std::print(out, "  direction {}", h.directionLabel);
    out << '\n';
    std::println(out, "  Periodicity evidence {}  independent ID evidence {}  effective {}", Strength(h.periodicity),
                 Strength(h.identifier), Strength(h.support));
    std::println(out, "  Discovery {}/{}  confirmation {}/{}  validation {}/{}  complete cycles {}",
                 h.discovery.matched, h.discovery.comparable, h.confirmation.matched, h.confirmation.comparable,
                 v.matched, v.comparable, v.cycles);
    if (v.lag.period)
        std::println(out, "  Lag agreement {}/{}  background {:.2f}%  gain {:+.2f}%  independent gain {:+.2f}%",
                     v.lag.equal, v.lag.pairs, 100 * v.lag.background, 100 * v.lag.gain, 100 * v.independentGain);
    if (!r.phases.empty())
        std::println(out, "  Purity {:.3f}  phase coverage {:.3f}  stability {:.3f}  harmonics {}", h.purity,
                     v.phaseCoverage, v.stability, h.harmonics);
    const Events& e = v.events;
    if (r.identifier || !r.marker.empty())
        std::println(out,
                     "  Events {}/{}  missed {}  extras {}  duplicates {}  precision {:.3f}  recall {:.3f}  F1 {:.3f}",
                     e.matched, e.slots, e.missed, e.extras, e.duplicates, e.precision, e.recall, e.f1);
    if (r.axis == Axis::Timestamp)
    {
        const auto number = [](const std::optional<double> value)
        { return value ? std::format("{:.3f}", *value) : "n/a"; };
        std::println(out, "  Tolerance {} ns  jitter median {}  p95 {}  max {} ns  drift {} ppm  warmup {}",
                     r.tolerance, number(e.median), number(e.p95), number(e.maximum), number(e.drift), e.warmup);
    }
    Checks(out, h.external, h.permutation);
    if (!h.reasons.empty())
        std::println(out, "  Reasons  {}", h.reasons);
}
} // namespace protolens::cli::signals
