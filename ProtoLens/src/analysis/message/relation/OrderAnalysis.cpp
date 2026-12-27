// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare ordered predictions at equal observation horizons.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.record;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::relation
{
namespace
{
using Labels = std::vector<std::uint32_t>;
using Summary = boundary::SearchSummary;

bool Comparable(const MessageRecord& row, Repeat kind)
{
    if (kind == Repeat::Exact)
        return row.wire.size() == row.raw.Size() || row.bodyId;
    if (row.opaque)
        return false;
    if (row.logical.size() == row.length)
        return true;
    return row.bodyId && (kind == Repeat::Logical || !row.overhead);
}

bool Same(const MessageRecord& a, const MessageRecord& b, const RelationRule& rule)
{
    if (!Comparable(a, rule.repeat) || !Comparable(b, rule.repeat))
        return false;
    const bool sameBody = a.raw.Size() == b.raw.Size() && a.bodyId == b.bodyId;
    if (rule.repeat == Repeat::Exact)
        return sameBody && a.wire == b.wire;
    if (a.length != b.length)
        return false;
    const bool inlineBytes = a.logical.size() == a.length && b.logical.size() == b.length;
    // The only nonliteral transformation with a known value is a
    // doubled escape. Its encoding is unique within one logical view.
    if (!inlineBytes && !sameBody)
        return false;
    const std::vector<std::byte>& left = inlineBytes ? a.logical : a.wire;
    const std::vector<std::byte>& right = inlineBytes ? b.logical : b.wire;
    if (rule.repeat == Repeat::Logical)
        return left == right;
    const std::size_t pos = rule.counter->offset;
    if (pos >= left.size() || left.size() != right.size() || left[pos] == right[pos] || !a.Read(*rule.counter) ||
        !b.Read(*rule.counter))
        return false;
    return std::equal(left.begin(), left.begin() + pos, right.begin()) &&
           std::equal(left.begin() + pos + 1, left.end(), right.begin() + pos + 1);
}

std::optional<Field> Counter(const LabeledRows& data)
{
    for (int col = 0; col < 32; ++col)
    {
        const Field field{Anchor::RecordStart, col};
        std::size_t steps = 0;
        std::size_t trials = 0;
        Reading previous;
        for (std::size_t i = 0; i < data.rows.size(); ++i)
        {
            const Reading value = data.rows[i].Read(field);
            if (value && previous && data.Together(i - 1, i))
            {
                steps += ((previous.value + 1) & 255) == value.value;
                ++trials;
            }
            previous = value;
        }
        if (trials >= 3 && trials * 2 >= data.rows.size() && steps * 5 >= trials * 4)
            return field;
    }
    return {};
}

std::optional<bool> Scheduled(const RelationBlock& block, const RelationRule& rule, std::size_t i)
{
    const Schedule& schedule = rule.schedule;
    std::optional<bool> expected;
    const auto compare = [&](std::size_t j)
    {
        const MessageRecord& row = block.data.rows[j];
        const std::uint64_t index = row.ordinal - block.origin;
        if (!schedule.phases.empty())
        {
            const std::uint32_t mode = schedule.phases[index % schedule.phases.size()];
            if (mode)
                expected = expected.value_or(false) || rule.To(mode);
        }
        if (schedule.period)
            expected = expected.value_or(false) || index % schedule.period == schedule.phase;
        if (schedule.nanoseconds && row.context.timestamp && row.Sequence() == schedule.sequence &&
            *row.context.timestamp >= schedule.epoch)
        {
            const std::uint64_t offset = (*row.context.timestamp - schedule.epoch) % schedule.nanoseconds;
            expected =
                expected.value_or(false) || std::min(offset, schedule.nanoseconds - offset) <= schedule.tolerance;
        }
    };
    if (rule.kind == Kind::Sequence)
        compare(i + rule.window);
    else
        for (std::size_t k = 1; k <= rule.window; ++k)
        {
            compare(i + k);
            if (rule.kind == Kind::CoOccurrence)
                compare(i - k);
        }
    return expected;
}

struct Observation
{
    bool source = false;
    bool eligible = false;
    bool unknown = false;
    std::size_t first = 0;
    unsigned count = 0;
};

/// Unknown type assignments occupy real positions. Do not close gaps.
Observation Inspect(const RelationRule& rule, const LabeledRows& data, std::size_t i, std::uint64_t origin = 1,
                    std::span<const std::string> labels = {})
{
    const std::size_t size = data.rows.size();
    Observation observation{};
    const auto target = [&](std::size_t pos)
    {
        if (!data.labels[pos])
        {
            observation.unknown = true;
            return false;
        }
        if (!rule.To(data.labels[pos]))
            return false;
        const auto accepted = Applies(rule.targetCondition, data.rows[pos], data.labels[pos], origin, labels);
        observation.unknown |= !accepted.has_value();
        return accepted.value_or(false);
    };
    if (rule.kind == Kind::Repeat)
    {
        observation.source = true;
        if (i + rule.window >= size || !data.Together(i, i + rule.window))
            return observation;
        const MessageRecord& row = data.rows[i];
        observation.unknown = !Comparable(row, rule.repeat);
        if (observation.unknown)
            return observation;
        for (std::size_t j = i + 1; j <= i + rule.window; ++j)
        {
            observation.unknown |= !Comparable(data.rows[j], rule.repeat);
            if (Same(row, data.rows[j], rule) && !observation.count++)
                observation.first = j;
        }
        observation.eligible = observation.count || !observation.unknown;
        return observation;
    }
    if (!data.labels[i])
    {
        observation.unknown = true;
        return observation;
    }
    observation.source = rule.From(data.labels[i]);
    if (i + rule.window >= size || !data.Together(i, i + rule.window))
        return observation;
    if (rule.kind == Kind::Sequence)
    {
        // Compare the final prediction with its shorter suffix. Histories
        // differing only at the first position form the negative control.
        for (std::size_t k = 1; k < rule.window; ++k)
        {
            if (data.labels[i + k] != rule.sequence[k])
                return {};
        }
        if (!data.labels[i + rule.window])
        {
            observation.unknown = true;
            return observation;
        }
        observation.first = i + rule.window;
        observation.count = target(observation.first);
        observation.eligible = !observation.unknown;
        return observation;
    }
    const bool both = rule.kind == Kind::CoOccurrence;
    if (both && (i < rule.window || !data.Together(i - rule.window, i)))
        return observation;
    for (std::size_t distance = 1; distance <= rule.window; ++distance)
    {
        const auto probe = [&](std::size_t j)
        {
            if (!data.labels[j])
                observation.unknown = true;
            if (target(j) && !observation.count++)
                observation.first = j;
        };
        probe(i + distance);
        if (both)
            probe(i - distance);
    }
    observation.eligible = observation.count || !observation.unknown;
    return observation;
}

Prediction Measure(const RelationRule& rule, const LabeledRows& data)
{
    Prediction prediction;
    for (std::size_t i = 0; i < data.rows.size(); ++i)
    {
        const Observation o = Inspect(rule, data, i);
        if (!o.eligible)
            continue;
        if (o.source)
        {
            ++prediction.eligible;
            prediction.matched += o.count != 0;
        }
        else
        {
            ++prediction.controls;
            prediction.background += o.count != 0;
        }
    }
    return prediction;
}

void Transitions(const LabeledRows& data, std::vector<RelationRule>& rules, Summary& search)
{
    std::map<std::uint32_t, unsigned> counts;
    for (std::uint32_t label : data.labels)
        if (label)
            ++counts[label];
    std::vector<std::pair<std::uint32_t, unsigned>> active(counts.begin(), counts.end());
    std::ranges::stable_sort(active, std::greater{}, &std::pair<std::uint32_t, unsigned>::second);
    if (active.size() > 8)
    {
        active.resize(8);
        search.Limit("TRANSITION_TYPES");
    }
    for (const auto& [a, n] : active)
    {
        if (n < 2)
            continue;
        for (const auto& [b, m] : active)
        {
            if (m < 2)
                continue;
            RelationRule rule{};
            rule.trial = data.trial;
            rule.source = a;
            rule.target = b;
            ++search.tested;
            const Prediction next = Measure(rule, data);
            if (next.matched >= 2)
                rules.push_back(rule);
            for (const Kind kind : {Kind::Follow, Kind::CoOccurrence})
            {
                if (kind == Kind::CoOccurrence && a >= b)
                    continue;
                rule.kind = kind;
                double merit = -1;
                std::optional<RelationRule> best;
                for (unsigned w : {2u, 4u, 8u, 16u, 32u})
                {
                    if (w >= data.rows.size())
                        break;
                    rule.window = w;
                    ++search.tested;
                    const Prediction p = Measure(rule, data);
                    if (p.matched < 2 || p.matched * 4 < p.eligible)
                        continue;
                    const double score = p.Gain() + 0.25 * Rate(p.matched, p.eligible) - 0.01 * w;
                    if (score > merit)
                    {
                        merit = score;
                        best = rule;
                    }
                }
                if (best && (merit >= 0.33 || data.rows.size() < 12))
                    rules.push_back(*best);
            }
        }
    }
}

void Sequences(const LabeledRows& data, std::vector<RelationRule>& rules, Summary& search)
{
    std::map<Labels, std::size_t> counts;
    for (std::size_t i = 0; i < data.rows.size(); ++i)
    {
        Labels path;
        for (std::size_t j = i; j < data.rows.size() && j < i + MessageBudget::Sequence; ++j)
        {
            if (!data.labels[j] || !data.Together(i, j))
                break;
            path.push_back(data.labels[j]);
            if (path.size() >= 3)
                ++counts[path];
        }
    }
    std::vector<std::pair<Labels, std::size_t>> repeated;
    for (const auto& [sequence, count] : counts)
    {
        ++search.tested;
        if (count >= 2)
            repeated.emplace_back(sequence, count);
    }
    std::ranges::stable_sort(repeated, std::greater{}, &std::pair<Labels, std::size_t>::second);
    if (repeated.size() > 6)
        search.Limit("TYPE_SEQUENCES");
    for (const auto& [sequence, count] : repeated | std::views::take(6))
    {
        RelationRule rule{};
        rule.kind = Kind::Sequence;
        rule.trial = data.trial;
        rule.source = sequence.front();
        rule.target = sequence.back();
        rule.window = static_cast<std::uint32_t>(sequence.size() - 1);
        rule.sequence = sequence;
        const Prediction p = Measure(rule, data);
        if (p.matched * 2 >= p.eligible && (p.Gain() >= 0.1 || !p.controls || p.matched == p.eligible))
            rules.push_back(std::move(rule));
    }
}

void Repeats(const LabeledRows& data, std::vector<RelationRule>& rules, Summary& search)
{
    const std::optional<Field> counter = Counter(data);
    for (Repeat kind : {Repeat::Exact, Repeat::Logical, Repeat::Structural})
    {
        if (kind == Repeat::Structural && !counter)
            continue;
        if (kind == Repeat::Logical &&
            std::ranges::none_of(data.rows, [](const MessageRecord& row) { return row.overhead != 0; }))
            continue;
        RelationRule rule{};
        rule.kind = Kind::Repeat;
        rule.repeat = kind;
        if (kind == Repeat::Structural)
            rule.counter = counter;
        // A single duplicate is still useful evidence on a short input.
        for (unsigned w : {1u, 2u, 4u, 8u, 16u, 32u})
        {
            rule.window = w;
            ++search.tested;
            if (Measure(rule, data).matched)
            {
                rules.push_back(rule);
                break;
            }
        }
    }
}
} // namespace

std::vector<RelationRule> DiscoverOrder(const LabeledRows& data, Summary& search)
{
    std::vector<RelationRule> rules;
    if (data.trial)
    {
        if (data.rows.size() >= 6)
        {
            Transitions(data, rules, search);
            if (rules.size() > 16)
            {
                search.Limit("TRANSITIONS");
                std::vector<std::pair<double, RelationRule>> ordered;
                for (const RelationRule& rule : rules)
                {
                    const Prediction p = Measure(rule, data);
                    ordered.emplace_back(p.Gain() + Rate(p.matched, p.eligible) / 4.0, rule);
                }
                std::ranges::stable_sort(ordered, std::greater{}, &std::pair<double, RelationRule>::first);
                rules.clear();
                for (const std::pair<double, RelationRule>& entry : ordered | std::views::take(16))
                    rules.push_back(entry.second);
            }
            Sequences(data, rules, search);
        }
    }
    else
        Repeats(data, rules, search);
    search.shortlisted += rules.size();
    return rules;
}

void ControlOrder(std::span<RelationRule> rules, const LabeledRows& data,
                  std::span<const periodic::PeriodicHypothesis> schedules)
{
    if (!data.trial || data.rows.size() < 8)
        return;
    std::vector<periodic::Point> points;
    std::size_t origin = 0;
    for (std::size_t i = 0; i < data.rows.size(); ++i)
    {
        if (i && !data.Together(i - 1, i))
            origin = i;
        const std::uint32_t label = data.labels[i];
        points.push_back({label ? std::optional<std::uint64_t>{label} : std::nullopt, i - origin, data.segments[i]});
    }
    periodic::PeriodicHypothesis cycle;
    std::vector<std::uint32_t> phases;
    if (periodic::FitCycle(points, cycle))
        for (const periodic::Phase& phase : cycle.rule.phases)
            phases.push_back(phase.known ? static_cast<std::uint32_t>(phase.value) : 0);
    // An individual event can be scheduled even when the other slots
    // contain many unrelated types. Match its observed membership to a
    // label, so an equivalent encoding receives the same control.
    std::map<std::uint32_t, Schedule> events;
    for (const periodic::PeriodicHypothesis& h : schedules)
    {
        const periodic::PeriodicRule& r = h.rule;
        if (!h.confirmed || !r.identifier || r.source || r.direction)
            continue;
        std::optional<std::uint32_t> label;
        std::size_t hits = 0;
        bool valid = true;
        for (std::size_t i = 0; i < data.rows.size(); ++i)
        {
            const type::Selection selection = type::Select(r.selector, data.rows[i]);
            if (selection.state != type::Assignment::Assigned || selection.value != *r.identifier)
                continue;
            if (!data.labels[i] || (label && *label != data.labels[i]))
            {
                valid = false;
                break;
            }
            label = data.labels[i];
            ++hits;
        }
        if (!valid || !label || hits < 4 || hits != static_cast<std::size_t>(std::ranges::count(data.labels, *label)))
            continue;
        Schedule& event = events[*label];
        if (r.axis == periodic::Axis::Timestamp && !event.nanoseconds)
        {
            event.nanoseconds = r.period;
            event.epoch = r.phase;
            event.tolerance = r.tolerance;
            event.sequence = data.rows.front().Sequence();
        }
        if (r.axis == periodic::Axis::RecordOrdinal && !event.period)
        {
            event.period = r.period;
            event.phase = r.phase;
        }
    }
    for (RelationRule& rule : rules)
    {
        rule.schedule = rule.targetCondition.categories.size() > 1 ? Schedule{} : events[rule.target];
        rule.schedule.phases = phases;
        rule.periodic = !phases.empty() || rule.schedule.period || rule.schedule.nanoseconds;
    }
}

void ObserveOrder(const RelationBlock& block, Trial& trial)
{
    const auto& data = block.data;
    Relationship& result = trial.result;
    const auto& rule = result.rule;
    auto& evidence = block.validation ? result.validation : result.discovery;
    auto& p = evidence.prediction;
    const bool repeat = rule.kind == Kind::Repeat;
    const auto left = rule.kind == Kind::CoOccurrence && block.begin >= rule.window ? block.begin - rule.window : 0;
    const auto ownedEnd =
        block.begin + std::min(block.end - block.begin, MessageBudget::ValidationRows - trial.sampled);
    TestBlock* sample = nullptr;
    if (block.validation && ownedEnd > block.begin)
    {
        sample = &trial.sample.emplace_back();
        sample->origin = data.rows[left].ordinal;
        const auto last = std::min(data.rows.size(), ownedEnd + rule.window);
        for (std::size_t pos = left; pos < last; ++pos)
        {
            const auto& row = data.rows[pos];
            auto& saved = sample->rows.emplace_back();
            saved.label = data.labels[pos];
            saved.sender = row.context.source;
            saved.direction = row.context.direction;
            saved.phase = rule.schedule.phases.empty() ? 0 : (row.ordinal - block.origin) % rule.schedule.phases.size();
            saved.owned = pos >= block.begin && pos < ownedEnd;
            saved.targetKnown =
                Applies(rule.targetCondition, row, saved.label, block.origin, trial.labels).value_or(false);
            saved.sourceKnown =
                Applies(rule.sourceCondition, row, saved.label, block.origin, trial.labels).value_or(false);
        }
        trial.sampled += ownedEnd - block.begin;
    }
    for (std::size_t i = block.begin; i < block.end; ++i)
    {
        const auto& row = data.rows[i];
        const auto o = Inspect(rule, data, i, block.origin, trial.labels);
        const auto accepted = Applies(rule.sourceCondition, row, data.labels[i], block.origin, trial.labels);
        RelationExample event{};
        event.source = row.raw;
        event.validation = block.validation;
        event.from = Locate(row, data.labels[i]);
        Decision decision{};
        decision.segment = block.origin;
        const auto reject = [&](Outcome state, std::string_view reason)
        {
            event.reason = reason;
            decision.state = state;
            RecordDecision(trial, row, decision, event);
            if (trial.specified && state != Outcome::Filtered)
                if (auto* slot = ExampleSlot(result.failures, block.validation, MessageBudget::Failures))
                    *slot = event;
        };
        if (!o.source && accepted == false)
            continue;
        if (o.source && accepted == false)
        {
            ++evidence.notApplicable;
            evidence.conditionHits += o.count > 0;
            reject(Outcome::Filtered, "NOT_APPLICABLE");
            continue;
        }
        if (!o.eligible || !accepted)
        {
            if (o.unknown || !accepted)
            {
                ++evidence.unknown;
                if (o.source)
                    reject(Outcome::Unknown, "UNKNOWN_COMPETITOR");
            }
            else if (o.source)
            {
                ++evidence.incomplete;
                reject(Outcome::Incomplete, "INCOMPLETE_WINDOW");
            }
            continue;
        }
        if (sample && i < ownedEnd)
            sample->rows[i - left].eligible = true;
        if (!o.source)
        {
            ++p.controls;
            p.background += o.count != 0;
            continue;
        }
        if (repeat && i + 2 * rule.window < data.rows.size())
        {
            bool hit = false, known = true;
            for (std::size_t j = i + rule.window + 1; j <= i + 2 * rule.window; ++j)
            {
                known &= Comparable(data.rows[j], rule.repeat);
                hit |= Same(row, data.rows[j], rule);
            }
            if (hit || known)
            {
                ++p.controls;
                p.background += hit;
                evidence.sameOrigins = true;
                evidence.controlOnlyHits += o.count > 0;
                if (sample && i < ownedEnd)
                {
                    auto& item = sample->rows[i - left];
                    item.value = o.count != 0;
                    item.target = hit;
                    item.targetKnown = true;
                    item.sourceMask = 1;
                }
            }
        }
        if (rule.periodic)
        {
            const auto expected = Scheduled(block, rule, i);
            if (expected)
            {
                ++evidence.scheduled.eligible;
                ++evidence.scheduled.controls;
                evidence.scheduled.matched += o.count != 0;
                evidence.scheduled.background += *expected && o.count != 0;
            }
        }
        ++p.eligible;
        ++evidence.counts[o.count];
        if (o.count)
        {
            ++p.matched;
            evidence.edgeCount += o.count;
            decision.state = Outcome::Matched;
            decision.target = data.rows[o.first].ordinal;
            event.distance = i < o.first ? o.first - i : i - o.first;
            event.target = data.rows[o.first].raw;
            event.to = Locate(data.rows[o.first], data.labels[o.first]);
            ++evidence.distances[static_cast<std::uint32_t>(event.distance)];
            if (auto* slot = ExampleSlot(result.examples, block.validation))
                *slot = event;
        }
        else
        {
            ++evidence.unmatched;
            decision.state = Outcome::Missed;
            event.target = data.rows[i + rule.window].raw;
            event.to = Locate(data.rows[i + rule.window], data.labels[i + rule.window]);
            event.distance = rule.window;
            event.reason = "PREDICTION_MISSED";
            if (auto* slot = ExampleSlot(result.failures, block.validation, MessageBudget::Failures))
                *slot = event;
        }
        RecordDecision(trial, row, decision, event);
    }
}
} // namespace protolens::analysis::message::relation
