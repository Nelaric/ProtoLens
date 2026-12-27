// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Search unpruned values, projections, encodings and clock events.
 */
module protolens.analysis.message.periodic;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.validation;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.proposals;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;

namespace protolens::analysis::message::periodic
{
namespace
{
using namespace type;
using Rows = std::span<const MessageRecord>;
using Points = std::span<const Point>;

struct Proposal
{
    PeriodicHypothesis finding;
    double merit;
};

std::vector<Field> Positions(Rows rows)
{
    std::vector<Field> distinct;
    std::set<std::vector<std::uint64_t>> seen;
    for (const Field& field : FieldPositions(rows))
    {
        std::vector<std::uint64_t> offsets;
        std::uint64_t variation = 0;
        std::optional<unsigned> first;
        for (const MessageRecord& row : rows)
        {
            const Reading reading = row.Read(field);
            offsets.push_back(reading ? reading.index + 1 : 0);
            if (!reading)
                continue;
            if (!first)
                first = reading.value;
            variation |= reading.value ^ *first;
        }
        if (variation && seen.insert(std::move(offsets)).second)
            distinct.push_back(field);
    }
    return distinct;
}

std::vector<Field> Masks(Rows rows, Field position)
{
    std::vector<Field> masks;
    const auto offer = [&](unsigned mask)
    {
        Field field = position;
        field.mask = static_cast<std::uint8_t>(mask);
        if (mask && mask < 255 && !std::ranges::contains(masks, field))
            masks.push_back(field);
    };
    // Joint flags can be non-contiguous. Intersect unchanged bits for
    // each short lag, then validate the resulting mask on the full run.
    unsigned variation = 0;
    std::vector<Reading> samples;
    std::size_t consecutive = 0;
    std::array<unsigned, 17> consistent;
    consistent.fill(255);
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (!i || !rows[i].Follows(rows[i - 1]))
            consecutive = 0;
        const Reading value = rows[i].Read(position);
        samples.push_back(value);
        if (value)
        {
            if (consecutive && samples[i - 1])
                variation |= value.value ^ samples[i - 1].value;
            for (std::size_t lag = 2; lag <= std::min<std::size_t>(16, consecutive); ++lag)
                if (samples[i - lag])
                    consistent[lag] &= ~(value.value ^ samples[i - lag].value);
        }
        ++consecutive;
    }
    for (std::size_t lag = 2; lag < consistent.size() && lag * 4 <= rows.size(); ++lag)
        if (consistent[lag] != 255)
            offer(consistent[lag] & variation);
    for (unsigned mask : {240u, 224u, 31u, 15u, 128u, 192u, 127u, 63u, 248u, 7u, 3u, 1u})
        if ((mask & variation) && (variation & ~mask))
            offer(mask);
    return masks;
}

std::vector<TypeRule> Expressions(Rows rows, SignalScope& scope, std::stop_token stop)
{
    const std::vector<Field> fields = Positions(rows);
    std::vector<TypeRule> rules(fields.begin(), fields.end());
    std::vector<TypeRule> special;
    std::vector<TypeRule> joint;
    std::vector<TypeRule> bytes;
    boundary::SearchSummary proposals;
    Propose(rows, proposals, stop,
            [&](const TypeRule& rule)
            {
                if (const Field* field = std::get_if<Field>(&rule);
                    field && field->encoding == Encoding::Uleb128 && field->anchor != Anchor::RecordEnd &&
                    std::ranges::any_of(rows, [&](const MessageRecord& row) { return row.Read(*field).width > 1; }))
                    special.push_back(rule);
                if (std::holds_alternative<VariableOffset>(rule) || std::holds_alternative<StringToken>(rule) ||
                    std::holds_alternative<ConditionalField>(rule))
                    special.push_back(rule);
                if (std::holds_alternative<CompositeRule>(rule) || std::holds_alternative<Hierarchy>(rule))
                    joint.push_back(rule);
                if (std::holds_alternative<ByteSequence>(rule))
                    bytes.push_back(rule);
            });
    for (const std::string& limit : proposals.limits)
        scope.search.Limit(limit);
    std::vector<TypeRule> words;
    std::vector<std::vector<Field>> masks;
    for (const Field field : fields)
        masks.push_back(Masks(rows, field));
    for (const Encoding encoding : {Encoding::UInt16BE, Encoding::UInt16LE, Encoding::UInt32BE, Encoding::UInt32LE})
        for (Field field : fields)
        {
            field.encoding = encoding;
            words.push_back(field);
        }
    std::vector<TypeRule> bits;
    for (std::size_t k = 0; k < 32; ++k)
        for (const std::vector<Field>& choices : masks)
            if (k < choices.size())
                bits.emplace_back(choices[k]);
    std::ranges::stable_sort(bytes, {}, [](const TypeRule& r) { return std::get<ByteSequence>(r).width; });
    // Give every method a turn. Scalar cardinality is never truncated to
    // the type vocabulary limit, even for a full byte-wide counter.
    for (std::size_t i = 0; i < std::max({words.size(), bits.size(), special.size(), joint.size(), bytes.size()}); ++i)
    {
        if (i < special.size())
            rules.push_back(std::move(special[i]));
        if (i < bits.size())
            rules.push_back(std::move(bits[i]));
        if (i < words.size())
            rules.push_back(std::move(words[i]));
        if (i < joint.size())
            rules.push_back(std::move(joint[i]));
        if (i < bytes.size())
            rules.push_back(std::move(bytes[i]));
    }
    if (rules.size() > Budget::Fields)
    {
        rules.resize(Budget::Fields);
        scope.search.Limit("PERIODIC_FIELDS");
    }
    return rules;
}

double Control(Points points, bool sender)
{
    using Group = std::pair<std::uint64_t, std::uint32_t>;
    std::map<Group, std::map<std::uint64_t, std::size_t>> groups;
    std::uint64_t count = 0;
    for (const Point& p : points)
    {
        if (!p.value || (sender && !p.source && !p.direction))
            continue;
        ++groups[sender ? Group{p.source, p.direction} : Group{p.length, 0}][*p.value];
        ++count;
    }
    if (groups.size() < 2)
        return 0;
    std::uint64_t hits = 0;
    for (const auto& [key, values] : groups)
    {
        const std::size_t best =
            std::ranges::max_element(values, {}, [](const auto& entry) { return entry.second; })->second;
        if (best >= 3)
            hits += best;
    }
    return Rate(hits, count);
}

struct Operand
{
    Sources inputs;
    std::uint8_t mask = 255;
};

void Interpret(PeriodicHypothesis& h, const FieldAnalysis& fields, Sources inputs, const ScopeInfo& scope,
               std::span<const Operand> parts)
{
    RuleEvidence evidence;
    evidence.rule = h.rule.selector;
    static_cast<void>(fields.Annotate(evidence, inputs));
    const auto has = [&](Role role) { return std::ranges::contains(evidence.roles, role); };
    const Field* field = std::get_if<Field>(&h.rule.selector);
    const auto confirmed = [&](Role role)
    {
        if (!parts.empty())
            return std::ranges::any_of(parts, [&](const Operand& operand)
                                       { return fields.Confirmed(operand.inputs, role, operand.mask); });
        return fields.Confirmed(inputs, role, field ? field->mask : 255);
    };
    if (confirmed(Role::Counter) || confirmed(Role::Sequence))
    {
        const bool projected = !field || has(Role::CounterProjection) || field->mask != 255;
        if (!h.rule.identifier)
            h.rule.kind = projected ? Kind::CounterProjection : Kind::ModularCounter;
        h.role = projected ? "PERIODIC_PROJECTION" : "CYCLIC_COUNTER";
        h.reasons.push_back(projected ? "COUNTER_PROJECTION" : "COUNTER");
        if (field && field->CounterMaximum())
            h.rule.modulus = static_cast<std::uint64_t>(*field->CounterMaximum()) + 1;
        if (h.rule.phases.size() > 1)
            h.rule.step =
                static_cast<std::int64_t>(h.rule.phases[1].value) - static_cast<std::int64_t>(h.rule.phases[0].value);
    }
    else if (confirmed(Role::Length))
        h.role = "LENGTH";
    else if (confirmed(Role::SessionId))
        h.role = "SESSION_ID";
    else if (h.sourceControl >= 0.98 || confirmed(Role::EndpointId))
        h.role = "ENDPOINT_ID";
    else if (scope.phasePeriod && !scope.wirePhase && scope.phasePeriod % h.rule.period == 0 &&
             h.rule.axis == Axis::RecordOrdinal)
        h.role = "FRAMING_PHASE";
    else if (has(Role::DerivedField))
        h.role = "DERIVED_FIELD";
    else if (h.rule.source || h.rule.direction)
    {
        h.role = "INTERLEAVED_IDENTIFIER";
        if (!h.rule.identifier)
            h.rule.kind = Kind::InterleavedSequence;
    }
    else if (h.rule.identifier)
        h.role = "PERIODIC_IDENTIFIER";
    else
        h.role = h.rule.kind == Kind::RepeatingBlock ? "SLOT_ID" : "PERIODIC_IDENTIFIER";
}

// Recognize a real modular progression, including a modulus below the
// integer width. At least two complete wraps are required for that case.
bool Progression(Points points, const Field& field, std::size_t distinct, PeriodicRule& rule)
{
    if (!field.CounterMaximum() || distinct < 8 || points.size() < 24)
        return false;
    std::uint64_t high = 0;
    std::uint64_t low = *field.CounterMaximum();
    for (const Point& point : points)
        if (point.value)
        {
            high = std::max(high, *point.value);
            low = std::min(low, *point.value);
        }
    const std::uint64_t natural = static_cast<std::uint64_t>(*field.CounterMaximum()) + 1;
    for (std::size_t stride = 1; stride <= Budget::Lanes && stride * 4 <= points.size(); ++stride)
    {
        for (int attempt = 0; attempt < 2; ++attempt)
        {
            const std::uint64_t modulus = attempt ? high + 1 : natural;
            if (attempt && (low || modulus == natural || distinct != modulus))
                continue;
            std::optional<std::int64_t> step;
            std::size_t matches = 0;
            std::size_t wraps = 0;
            for (std::size_t i = stride; i < points.size(); ++i)
            {
                const Point& a = points[i - stride];
                const Point& b = points[i];
                if (!a.value || !b.value || a.segment != b.segment)
                    continue;
                const std::uint64_t delta = (*b.value + modulus - *a.value) % modulus;
                const std::int64_t change =
                    static_cast<std::int64_t>(delta) - (delta > modulus / 2 ? static_cast<std::int64_t>(modulus) : 0);
                if (!change || std::abs(change) > 16 || (step && *step != change))
                {
                    matches = 0;
                    break;
                }
                step = change;
                wraps += (change > 0) != (*b.value > *a.value);
                ++matches;
            }
            if (matches < 16 || matches * 5 < points.size() * 3 || (attempt && wraps < 2))
                continue;
            rule.stride = static_cast<std::uint32_t>(stride);
            rule.modulus = modulus;
            rule.step = *step;
            return true;
        }
    }
    return false;
}

class Search final
{
public:
    Search(const ReplayPlan& plan, Rows fit, const FieldAnalysis& fields, SignalScope& scope, std::stop_token stop)
        : plan_(plan), fit_(fit), fields_(fields), scope_(scope), stop_(stop)
    {
        for (const MessageRecord& row : fit)
            timed_ += row.context.timestamp.has_value();
    }

    void Test(const TypeRule& expression)
    {
        PeriodicRule rule;
        rule.selector = expression;
        operands_.clear();
        if (const CompositeRule* joint = std::get_if<CompositeRule>(&expression))
            for (const Field& part : {joint->major, joint->minor})
            {
                Operand& operand = operands_.emplace_back();
                operand.mask = part.mask;
                for (const MessageRecord& row : fit_)
                    if (const Reading value = row.Read(part))
                        operand.inputs |= Inputs(row, value);
            }
        std::vector<Point> full;
        Sources inputs;
        std::uint64_t common = ~0ull;
        std::uint64_t segment = 0;
        std::uint64_t index = 0;
        for (std::size_t i = 0; i < fit_.size(); ++i)
        {
            const MessageRecord& row = fit_[i];
            if (!i || !row.Follows(fit_[i - 1]))
            {
                ++segment;
                index = 0;
            }
            const Selection value = Select(expression, row);
            Point point{{},      index++,        segment,    row.context.timestamp, row.ordinal,
                        row.raw, value.spans[0], row.length, row.context.source,    row.context.direction};
            point.active = value.state != Assignment::NotApplicable;
            if (value.state == Assignment::Assigned)
            {
                point.value = value.value;
                inputs |= value.inputs;
                common &= value.rules;
            }
            full.push_back(point);
        }
        if (!common || inputs.none())
            return;
        rule.bit = std::countr_zero(common);
        Analyze(full, rule, inputs);
        const Field* scalar = std::get_if<Field>(&expression);
        if (!scalar || scalar->mask != 255 || scalar->encoding != Encoding::UInt8)
            return;
        for (bool sender : {true, false})
        {
            std::map<std::uint32_t, std::vector<Point>> lanes;
            for (const Point& point : full)
            {
                const std::uint32_t id = sender ? point.source : point.direction;
                if (!id)
                    continue;
                if (lanes.size() == Budget::Lanes && !lanes.contains(id))
                {
                    scope_.search.Limit("PERIODIC_LANES");
                    continue;
                }
                std::vector<Point>& lane = lanes[id];
                Point copy = point;
                copy.index = lane.empty() || lane.back().segment != copy.segment ? 0 : lane.back().index + 1;
                lane.push_back(copy);
            }
            if (lanes.size() > 1)
                for (const auto& [id, lane] : lanes)
                {
                    PeriodicRule local = rule;
                    if (sender)
                        local.source = id;
                    else
                        local.direction = id;
                    Analyze(lane, local, inputs);
                }
        }
    }

    std::vector<PeriodicHypothesis> Finish()
    {
        std::ranges::stable_sort(candidates_, std::greater{}, &Proposal::merit);
        std::vector<PeriodicHypothesis> result;
        // Cover physical signals, occurrence and time models before
        // spending verification slots on alternate encodings.
        std::set<std::tuple<Axis, Kind, std::size_t, std::uint64_t, std::uint32_t, std::uint32_t>> selected;
        std::vector<bool> included(candidates_.size());
        for (int pass = 0; pass < 2; ++pass)
        {
            for (std::size_t i = 0; i < candidates_.size() && result.size() < Budget::Rules; ++i)
            {
                if (included[i])
                    continue;
                PeriodicHypothesis& h = candidates_[i].finding;
                const PeriodicRule& r = h.rule;
                const Field* field = std::get_if<Field>(&r.selector);
                const std::size_t method = field ? std::to_underlying(field->encoding) + (field->mask != 255 ? 7 : 0)
                                                 : 16 + r.selector.index();
                if (!pass && !selected.emplace(r.axis, r.kind, method, r.period, r.source, r.direction).second)
                    continue;
                included[i] = true;
                result.push_back(std::move(h));
            }
        }
        if (result.size() < candidates_.size())
            scope_.search.Limit("PERIODIC_VERIFICATION");
        return result;
    }

private:
    void Offer(PeriodicHypothesis h, Sources inputs, double merit)
    {
        ++scope_.search.shortlisted;
        h.scopeId = plan_.info.id;
        h.ruleIds.push_back(h.rule.bit < plan_.info.ruleIds.size() ? plan_.info.ruleIds[h.rule.bit] : h.rule.bit + 1);
        if (h.role == "UNRESOLVED")
            Interpret(h, fields_, inputs, plan_.info, operands_);
        const Field* field = std::get_if<Field>(&h.rule.selector);
        if (field && field->encoding == Encoding::UInt8)
            merit += field->mask == 255 ? 10 : field->mask == 240 || field->mask == 224 ? 6 : 2;
        if (field && field->encoding == Encoding::Uleb128)
            merit += 4;
        if (h.rule.axis == Axis::Timestamp)
            merit += 5;
        if (h.rule.source || h.rule.direction)
            merit -= 1;
        candidates_.push_back({std::move(h), merit});
    }

    void Analyze(Points points, const PeriodicRule& rule, Sources inputs)
    {
        if (points.size() < 8 || stop_.stop_requested())
            return;
        ++scope_.search.tested;
        std::map<std::uint64_t, std::size_t> counts;
        for (const Point& p : points)
            if (p.value)
                ++counts[*p.value];
        if (counts.size() < 2)
        {
            ++scope_.rejected["CONSTANT_OR_MISSING"];
            return;
        }
        PeriodicHypothesis cycle;
        cycle.rule = rule;
        const Field* scalar = std::get_if<Field>(&rule.selector);
        const bool stepped = scalar && Progression(points, *scalar, counts.size(), cycle.rule);
        const bool found = FitCycle(points, cycle, &scope_);
        if (stepped && (found || cycle.rule.stride > 1))
        {
            cycle.role = "CYCLIC_COUNTER";
            cycle.reasons.push_back(cycle.rule.stride > 1 ? "INTERLEAVED_STEP" : "MODULAR_STEP");
            cycle.rule.kind = cycle.rule.stride > 1 ? Kind::InterleavedSequence : Kind::ModularCounter;
            if (!found && cycle.rule.stride > 1)
            {
                cycle.rule.period = cycle.rule.stride;
                cycle.rule.phases.clear();
                for (const Point& p : points.first(cycle.rule.stride))
                    cycle.rule.phases.push_back({p.value.value_or(0), p.value.has_value(), p.value.has_value()});
                cycle.purity = 1;
                cycle.reasons.push_back("LANE_PROGRESSION");
                Offer(cycle, inputs, 12);
            }
        }
        if (found)
        {
            cycle.sourceControl = Control(points, true);
            cycle.lengthControl = Control(points, false);
            if (const CompositeRule* parts = std::get_if<CompositeRule>(&rule.selector))
            {
                for (Field field : {parts->major, parts->minor})
                    if (periods_.contains(field))
                        cycle.subperiods.push_back(periods_.at(field));
                if (cycle.subperiods.size() == 2 && cycle.rule.period > std::ranges::max(cycle.subperiods))
                    cycle.rule.kind = Kind::HierarchicalCycle;
            }
            if (const Field* field = std::get_if<Field>(&rule.selector); field && !rule.source && !rule.direction)
                periods_[*field] = cycle.rule.period;
            const double merit = 10 * cycle.purity + cycle.explained.value_or(0);
            Offer(std::move(cycle), inputs, merit);
        }
        else
            ++scope_.rejected["NO_REPEATABLE_PHASE"];
        if (scalar && scalar->mask != 255 && !found)
            return;
        std::vector<std::pair<std::uint64_t, std::size_t>> active;
        for (const auto& [value, count] : counts)
            if (count >= 4)
                active.emplace_back(value, count);
        std::ranges::stable_sort(active, std::greater{}, &std::pair<std::uint64_t, std::size_t>::second);
        if (active.size() > Budget::Events)
            scope_.search.Limit("PERIODIC_IDS");
        for (const auto& [value, count] : active | std::views::take(Budget::Events))
        {
            ++scope_.search.anchored;
            PeriodicHypothesis occurrence;
            occurrence.rule = rule;
            occurrence.rule.identifier = value;
            if (stepped)
            {
                occurrence.role = "CYCLIC_COUNTER";
                occurrence.reasons.push_back("MODULAR_STEP");
            }
            if (FitOccurrence(points, occurrence))
            {
                const double merit = 5 * occurrence.purity + Rate(count, points.size());
                Offer(std::move(occurrence), inputs, merit);
            }
            if (timed_ < 6)
                continue;
            PeriodicHypothesis clock;
            clock.rule = rule;
            clock.rule.identifier = value;
            if (stepped)
            {
                clock.role = "CYCLIC_COUNTER";
                clock.reasons.push_back("MODULAR_STEP");
            }
            if (FitClock(points, clock))
                Offer(std::move(clock), inputs, 6);
        }
    }

    const ReplayPlan& plan_;
    Rows fit_;
    const FieldAnalysis& fields_;
    SignalScope& scope_;
    std::stop_token stop_;
    std::vector<Operand> operands_;
    std::vector<Proposal> candidates_;
    std::map<Field, std::uint64_t> periods_;
    std::size_t timed_ = 0;
};
} // namespace

std::vector<PeriodicHypothesis> Nominate(const ReplayPlan& plan, Rows fit, const type::FieldAnalysis& fields,
                                         SignalScope& scope, std::stop_token stop)
{
    if (fit.size() < 8)
        return {};
    Search search(plan, fit, fields, scope, stop);
    for (const type::TypeRule& expression : Expressions(fit, scope, stop))
    {
        if (stop.stop_requested())
            return {};
        search.Test(expression);
    }
    return search.Finish();
}
} // namespace protolens::analysis::message::periodic
