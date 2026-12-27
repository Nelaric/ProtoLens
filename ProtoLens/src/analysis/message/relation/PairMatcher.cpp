// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep all target and source contenders until a window closes.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.record;
import protolens.analysis.message.type;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::relation
{
namespace
{
// Stored checks are descriptive only, after an independent match.
// Never compare preview fragments as if they were complete fields.
void DescribeChecks(const MessageRecord& a, const MessageRecord& b, RelationEvidence& evidence)
{
    if (a.wire.size() != a.raw.Size() || b.wire.size() != b.raw.Size())
        return;
    for (std::size_t i = 0; i < a.checksums.size(); ++i)
    {
        const ByteRange x = a.checksums[i];
        const ByteRange y = b.checksums[i];
        if (!x.Size() || x.Size() != y.Size())
            continue;
        ++evidence.checksumPairs;
        evidence.checksumEqual += std::ranges::equal(std::span(a.wire).subspan(x.begin - a.raw.begin, x.Size()),
                                                     std::span(b.wire).subspan(y.begin - b.raw.begin, y.Size()));
    }
}

void Timing(const MessageRecord& a, const MessageRecord& b, Timings& stats)
{
    const auto& x = a.context;
    const auto& y = b.context;
    if (!x.direction || !y.direction)
        ++stats.unknown;
    else if (x.direction == y.direction)
        ++stats.same;
    else
        ++stats.opposite;
    if (!x.timestamp || !y.timestamp)
        ++stats.missing;
    else if (*y.timestamp < *x.timestamp)
        ++stats.negative;
    else
    {
        const auto ns = *y.timestamp - *x.timestamp;
        if (!stats.comparable++ || ns < stats.minimum)
            stats.minimum = ns;
        stats.maximum = std::max(stats.maximum, ns);
        if (stats.sample.size() < 1024)
            stats.sample.push_back(ns);
        else
        {
            const auto slot = (stats.comparable * 11400714819323198485ull >> 16) % stats.comparable;
            if (slot < stats.sample.size())
                stats.sample[slot] = ns;
        }
    }
}

std::size_t First(std::size_t i, std::uint32_t bits)
{
    return i + 1 + std::countr_zero(bits);
}
} // namespace

void BuildGrid(std::span<const TestRow> rows, std::uint32_t window, bool sameRole, std::vector<Neighbours>& edges)
{
    edges.assign(rows.size(), {});
    // The same operation is used for measured, shifted and randomized keys.
    // Count all rivals before deciding any edge, even for an earlier source.
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        const TestRow& a = rows[i];
        if (!a.sourceKnown && !a.unknownSource)
            continue;
        const auto end = std::min(rows.size(), i + window + 1);
        for (std::size_t j = i + 1; j < end; ++j)
        {
            const TestRow& b = rows[j];
            edges[i].opaqueTarget |= b.unknownTarget;
            edges[j].opaqueSource |= a.unknownSource;
            if (!a.sourceKnown || !b.targetKnown || a.value != b.target || !(a.sourceMask & b.targetMask))
                continue;
            const std::uint32_t bit = 1u << (j - i - 1);
            edges[i].outgoing |= bit;
            edges[j].incoming |= bit;
        }
    }
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        Neighbours& current = edges[i];
        if (!std::has_single_bit(current.outgoing))
            continue;
        const Neighbours& target = edges[First(i, current.outgoing)];
        current.roleConflict = sameRole && (current.incoming || target.outgoing);
        current.unique = std::has_single_bit(target.incoming) && !current.roleConflict && !current.opaqueTarget &&
                         !target.opaqueSource && (!sameRole || (!current.opaqueSource && !target.opaqueTarget));
    }
}

namespace
{
struct Operand
{
    Reading main, extra;
    std::optional<bool> applicable;
    std::string_view reason;
};

std::string_view Explain(const LabeledRows& data, std::size_t i, Field field)
{
    const auto& row = data.rows[i];
    const auto normal = row.Read(field);
    if (normal && data.selectors[i].Uses(normal))
        return "TYPE_SELECTOR_OVERLAP";
    if (normal && data.frozen && data.frozen->fields &&
        data.frozen->fields->Dependent(data.selectors[i].inputs, type::Inputs(row, normal)))
        return "TYPE_SELECTOR_DEPENDENCY";
    if (normal.state == FieldState::Structural)
    {
        if (std::ranges::any_of(row.checksums, [](const auto& range) { return range.Size() != 0; }))
        {
            MessageRecord unprotected = row;
            unprotected.checksums = {};
            if (unprotected.Read(field))
                return "CHECKSUM_CONFIRMED";
        }
        return "STRUCTURAL_FIELD";
    }
    if (normal.state == FieldState::Excluded)
        return "SELECTOR_OUTSIDE_REGION";
    if (normal.state == FieldState::Unavailable)
        return "KEY_NOT_PROJECTED";
    if (normal.state == FieldState::Missing)
        return "MISSING_FIELD";
    return "UNKNOWN_FIELD";
}

std::uint64_t Pack(std::uint32_t a, std::uint32_t b)
{
    return (std::uint64_t{a} << 32) | b;
}

/// Explicit lane projections are also used by the null simulations.
class Matches final
{
public:
    Matches(const RelationBlock& block, Trial& trial)
        : block_(block), data_(block.data), rule_(trial.result.rule), key_(*rule_.key), rows_(data_.rows.size()),
          source_(rows_.size()), target_(rows_.size())
    {
        for (std::size_t i = 0; i < rows_.size(); ++i)
        {
            auto& r = rows_[i];
            const auto& row = data_.rows[i];
            r.label = data_.labels[i];
            r.direction = row.context.direction;
            r.sender = row.context.source;
            r.owned = i >= block.begin && i < block.end;
            r.phase =
                rule_.schedule.targetKeys.empty() ? 0 : (row.ordinal - block.origin) % rule_.schedule.targetKeys.size();
            if (data_.trial && !r.label)
            {
                r.unknownSource = r.unknownTarget = true;
                continue;
            }
            if (rule_.From(r.label))
                Read(i, true, source_[i], trial);
            if (rule_.To(r.label))
                Read(i, false, target_[i], trial);
            if (r.targetKnown)
                targets_.push_back(i);
        }
        BuildGrid(rows_, rule_.window, rule_.SharedRole(), edges_);
    }

    void Score(Trial& trial)
    {
        auto& result = trial.result;
        auto& evidence = block_.validation ? result.validation : result.discovery;
        auto& p = evidence.prediction;
        const std::size_t w = rule_.window;
        trial.pairs.assign(block_.end - block_.begin, 0);
        std::vector<std::size_t> controls;
        for (std::size_t i = block_.begin; i < block_.end; ++i)
        {
            const auto& row = data_.rows[i];
            const auto& edge = edges_[i];
            auto& r = rows_[i];
            if (r.targetKnown)
                Inverse(i, trial, evidence);
            else if (rule_.To(r.label) && r.unknownTarget)
            {
                ++evidence.unknownTargets;
                if (!target_[i].reason.empty())
                    ++evidence.reasons[std::string(target_[i].reason)];
            }
            if (!rule_.From(r.label))
                continue;
            RelationExample event{};
            event.source = row.raw;
            event.from = Locate(row, r.label);
            event.validation = block_.validation;
            const Operand& a = source_[i];
            if (a.main)
            {
                event.sourceField = a.main.raw;
                event.value = a.main.value;
                if (a.extra)
                {
                    event.from.second = a.extra.value;
                    event.from.secondField = a.extra.raw;
                }
            }
            Decision d{};
            d.segment = block_.origin;
            const auto reject = [&](Outcome state, std::string_view reason)
            {
                d.state = state;
                event.reason = reason;
                RecordDecision(trial, row, d, event);
                if (state != Outcome::Filtered && trial.specified)
                    Keep(result.failures, event);
            };
            if (a.applicable == false)
            {
                ++evidence.notApplicable;
                evidence.conditionHits += ConditionalHit(i);
                reject(Outcome::Filtered, "NOT_APPLICABLE");
                continue;
            }
            if ((block_.validation && i < w) || (i + w >= rows_.size() && (block_.validation || !edge.outgoing)))
            {
                ++evidence.incomplete;
                reject(Outcome::Incomplete, "INCOMPLETE_WINDOW");
                continue;
            }
            if (!r.sourceKnown || (edge.opaqueTarget && !edge.outgoing))
            {
                ++evidence.unknown;
                reject(Outcome::Unknown, !r.sourceKnown ? a.reason : "UNKNOWN_COMPETITOR");
                continue;
            }
            r.eligible = true;
            ++p.eligible;
            trial.validMask &= a.main.rules;
            if (a.extra)
                trial.validMask &= a.extra.rules;
            if (!rule_.schedule.counters.empty())
            {
                ++evidence.counter.eligible;
                ++evidence.counter.controls;
            }
            if (rule_.periodic)
            {
                ++evidence.scheduled.eligible;
                ++evidence.scheduled.controls;
            }
            if (targets_.size() >= 4 && !edge.opaqueTarget)
                controls.push_back(i);
            const auto count = std::popcount(edge.outgoing);
            evidence.edgeCount += count;
            ++evidence.counts[count];
            if (!count)
            {
                ++evidence.unmatched;
                d.state = Outcome::Missed;
                event.reason = "UNMATCHED_SOURCE";
                if (trial.specified)
                    ExplainMiss(i, event);
                Keep(result.failures, event);
                RecordDecision(trial, row, d, event);
                continue;
            }
            ++p.matched;
            const auto j = First(i, edge.outgoing);
            const auto& b = target_[j];
            const auto& to = data_.rows[j];
            d.unique = edge.unique;
            d.state = d.unique ? Outcome::Matched : Outcome::Ambiguous;
            d.target = to.ordinal;
            d.targets = edge.outgoing;
            event.target = to.raw;
            event.targetField = b.main.raw;
            event.other = b.main.value;
            event.to = Locate(to, rows_[j].label);
            event.distance = j - i;
            event.unique = d.unique;
            trial.validMask &= b.main.rules;
            if (b.extra)
            {
                event.to.second = b.extra.value;
                event.to.secondField = b.extra.raw;
                trial.validMask &= b.extra.rules;
            }
            const auto distance = static_cast<std::uint32_t>(j - i);
            ++evidence.distances[distance];
            const auto value = Pack(a.main.value, a.extra.value);
            AddKey(trial.values[block_.validation], value, evidence.distinctLimited);
            const auto& clock = rule_.schedule.counters;
            if (!clock.empty())
            {
                const auto x = row.ordinal - block_.origin;
                const auto y = to.ordinal - block_.origin;
                const bool explained = clock[0].Predict(x) == a.main.value && clock[1].Predict(y) == b.main.value &&
                                       (clock.size() == 2 ||
                                        (clock[2].Predict(x) == a.extra.value && clock[3].Predict(y) == b.extra.value));
                ++evidence.counter.matched;
                evidence.counter.background += explained;
                trial.counterPairs[block_.validation] += explained && edge.unique;
            }
            bool scheduled = false;
            if (rule_.periodic)
            {
                const auto& schedule = rule_.schedule;
                scheduled =
                    !schedule.sourceKeys.empty() && !schedule.targetKeys.empty() &&
                    schedule.sourceKeys[(row.ordinal - block_.origin) % schedule.sourceKeys.size()] == a.main.value &&
                    schedule.targetKeys[(to.ordinal - block_.origin) % schedule.targetKeys.size()] == b.main.value;
                if (rule_.secondary)
                    scheduled =
                        scheduled && !schedule.secondarySource.empty() && !schedule.secondaryTarget.empty() &&
                        schedule.secondarySource[(row.ordinal - block_.origin) % schedule.secondarySource.size()] ==
                            a.extra.value &&
                        schedule.secondaryTarget[(to.ordinal - block_.origin) % schedule.secondaryTarget.size()] ==
                            b.extra.value;
                ++evidence.scheduled.matched;
                evidence.scheduled.background += scheduled;
            }
            if (edge.unique)
            {
                ++evidence.unique;
                DescribeChecks(row, to, evidence);
                Timing(row, to, evidence.timing);
                trial.scheduledPairs[block_.validation] += scheduled;
                ++trial.uniqueDistances[block_.validation][distance];
                trial.pairs[i - block_.begin] = static_cast<std::uint8_t>(distance);
                AddKey(trial.uniqueKeys[block_.validation], value, trial.keysLimited[block_.validation]);
                Keep(trial.uniqueExamples, event, MessageBudget::Examples);
            }
            else
            {
                ++evidence.ambiguous;
                ExplainConflict(i, event, evidence);
                Keep(result.failures, event);
            }
            Keep(result.examples, event, MessageBudget::Examples);
            RecordDecision(trial, row, d, event);
        }
        evidence.distinct = trial.values[block_.validation].size();
        if (!block_.validation && !evidence.distances.empty() && !rule_.fixedDistance)
        {
            const auto best =
                std::ranges::max_element(evidence.distances, {}, [](const auto& entry) { return entry.second; });
            result.rule.fixedDistance = best->first;
        }
        if (!controls.empty())
            Displace(controls, trial, evidence);
        if (block_.validation)
        {
            CompareOrder(trial);
            Sample(trial);
        }
    }

private:
    void Read(std::size_t i, bool left, Operand& operand, Trial& trial)
    {
        TestRow& row = rows_[i];
        const EndpointGuard& c = left ? rule_.sourceCondition : rule_.targetCondition;
        operand.applicable = Applies(c, data_.rows[i], row.label, block_.origin, trial.labels);
        if (operand.applicable == false)
            return;
        bool& unknown = left ? row.unknownSource : row.unknownTarget;
        unknown = true;
        if (!operand.applicable)
        {
            operand.reason = "UNKNOWN_CONDITION";
            return;
        }
        const Field field = left ? key_.source : key_.target;
        operand.main = data_.Key(i, field);
        if (!operand.main)
        {
            operand.reason = Explain(data_, i, field);
            return;
        }
        auto mask = operand.main.rules & key_.rules;
        if (rule_.secondary)
        {
            const Field extra = left ? rule_.secondary->source : rule_.secondary->target;
            operand.extra = data_.Key(i, extra);
            if (!operand.extra)
            {
                operand.reason = Explain(data_, i, extra);
                return;
            }
            if (operand.extra.Overlaps(operand.main) ||
                (data_.frozen && data_.frozen->fields &&
                 data_.frozen->fields->Dependent(type::Inputs(data_.rows[i], operand.main),
                                                 type::Inputs(data_.rows[i], operand.extra))))
            {
                operand.reason = "DEPENDENT_KEY_COMPONENTS";
                return;
            }
            mask &= operand.extra.rules & rule_.secondary->rules;
        }
        if (!mask)
        {
            operand.reason = "INCOMPATIBLE_FRAMING";
            return;
        }
        unknown = false;
        if (left)
        {
            row.sourceKnown = true;
            const auto a = key_.Expected(operand.main.value);
            const auto b = rule_.secondary ? rule_.secondary->Expected(operand.extra.value) : std::optional{0u};
            if (a && b)
            {
                row.value = Pack(*a, *b);
                row.sourceMask = mask;
            }
        }
        else
        {
            row.targetKnown = true;
            row.target = Pack(operand.main.value, operand.extra.value);
            row.targetMask = mask;
        }
    }

    bool ConditionalHit(std::size_t i) const
    {
        const auto key = data_.Key(i, key_.source);
        if (!key)
            return false;
        Reading extra;
        if (rule_.secondary && !(extra = data_.Key(i, rule_.secondary->source)))
            return false;
        for (std::size_t j = i + 1; j < rows_.size() && j <= i + rule_.window; ++j)
            if (rows_[j].targetKnown && key_.Expected(key.value) == target_[j].main.value &&
                (!rule_.secondary || rule_.secondary->Expected(extra.value) == target_[j].extra.value))
                return true;
        return false;
    }

    static void Keep(std::vector<RelationExample>& entries, const RelationExample& event,
                     std::size_t cap = MessageBudget::Failures)
    {
        if (auto* slot = ExampleSlot(entries, event.validation, cap))
            *slot = event;
    }

    static void AddKey(std::set<std::uint64_t>& seen, std::uint64_t value, bool& limited)
    {
        if (seen.size() < 4096)
            seen.insert(value);
        else
            limited |= !seen.contains(value);
    }

    void Inverse(std::size_t j, Trial& trial, RelationEvidence& evidence) const
    {
        if (j < rule_.window)
        {
            ++evidence.incompleteTargets;
            return;
        }
        const auto& edge = edges_[j];
        if (edge.opaqueSource && !edge.incoming)
        {
            ++evidence.unknownTargets;
            return;
        }
        ++evidence.eligibleTargets;
        if (edge.incoming)
            return;
        ++evidence.orphanTargets;
        ++evidence.reasons["ORPHAN_TARGET"];
        const auto& target = data_.rows[j];
        RelationExample event{};
        event.to = Locate(target, rows_[j].label);
        event.from.context.file = target.context.file;
        event.target = target.raw;
        event.targetField = target_[j].main.raw;
        event.other = target_[j].main.value;
        event.reason = "ORPHAN_TARGET";
        event.validation = block_.validation;
        Keep(trial.result.orphans, event);
        RecordTrace(trial, event);
    }

    void ExplainMiss(std::size_t i, RelationExample& event) const
    {
        const auto end = std::min(i + MessageBudget::Distance + 1, rows_.size());
        for (std::size_t j = i + 1; j < end; ++j)
        {
            const auto& to = data_.rows[j];
            if (rows_[j].targetKnown && rows_[j].target == rows_[i].value &&
                (rows_[i].sourceMask & rows_[j].targetMask) && j > i + rule_.window)
            {
                event.competitors.push_back({to.ordinal, to.raw, "OUTSIDE_WINDOW", target_[j].main.value});
                break;
            }
            if (j > i + rule_.window || event.competitors.size() >= MessageBudget::Failures)
                continue;
            if (!rule_.To(rows_[j].label))
                event.competitors.push_back({to.ordinal, to.raw, "TYPE_MISMATCH", {}});
            else if (target_[j].applicable == false)
                event.competitors.push_back(
                    {to.ordinal,
                     to.raw,
                     rule_.targetCondition.direction.empty() ? "CONDITION_MISMATCH" : "DIRECTION_MISMATCH",
                     {}});
            else if (target_[j].main)
                event.competitors.push_back({to.ordinal, to.raw, "KEY_MISMATCH", target_[j].main.value});
        }
    }

    void ExplainConflict(std::size_t i, RelationExample& event, RelationEvidence& evidence) const
    {
        const auto& edge = edges_[i];
        std::uint32_t destinations = edge.outgoing;
        const bool many = std::popcount(destinations) > 1;
        bool rival = false, unknown = edge.opaqueTarget;
        const auto append = [&](std::size_t index, std::string_view code, const Operand& key)
        {
            if (event.competitors.size() < 2 * MessageBudget::Distance)
                event.competitors.push_back({data_.rows[index].ordinal, data_.rows[index].raw, std::string(code),
                                             key.main ? std::optional{key.main.value} : std::nullopt});
        };
        while (destinations)
        {
            const auto j = First(i, destinations);
            destinations &= destinations - 1;
            if (many)
                append(j, "MULTIPLE_TARGETS", target_[j]);
            unknown |= edges_[j].opaqueSource;
            auto sources = edges_[j].incoming;
            while (sources)
            {
                const auto k = j - 1 - std::countr_zero(sources);
                sources &= sources - 1;
                if (k != i)
                {
                    rival = true;
                    append(k, "MULTIPLE_SOURCES", source_[k]);
                }
            }
            if (edges_[j].opaqueSource)
                for (auto k = j > rule_.window ? j - rule_.window : 0; k < j; ++k)
                    if (rows_[k].unknownSource)
                        append(k, "UNKNOWN_COMPETITOR", source_[k]);
        }
        if (edge.opaqueTarget)
            for (std::size_t j = i + 1; j <= i + rule_.window && j < rows_.size(); ++j)
                if (rows_[j].unknownTarget)
                    append(j, "UNKNOWN_COMPETITOR", target_[j]);
        evidence.multipleTargets += many;
        evidence.multipleSources += rival;
        event.reason = unknown             ? "UNKNOWN_COMPETITOR"
                       : edge.roleConflict ? "ROLE_CONFLICT"
                       : many              ? "MULTIPLE_TARGETS"
                       : rival             ? "MULTIPLE_SOURCES"
                                           : "UNKNOWN_COMPETITOR";
    }

    void Displace(const std::vector<std::size_t>& controls, Trial& trial, RelationEvidence& evidence) const
    {
        auto shifted = rows_;
        std::array<std::vector<Neighbours>, 3> grids;
        std::array<std::uint64_t, 3> hits{}, pairs{};
        for (std::size_t k = 0; k < grids.size(); ++k)
        {
            const auto offset = targets_.size() * (k + 1) / 4;
            for (std::size_t rank = 0; rank < targets_.size(); ++rank)
            {
                const auto& value = rows_[targets_[(rank + offset) % targets_.size()]];
                auto& row = shifted[targets_[rank]];
                row.target = value.target;
                row.targetMask = value.targetMask;
            }
            BuildGrid(shifted, rule_.window, rule_.SharedRole(), grids[k]);
            for (const auto i : controls)
            {
                hits[k] += grids[k][i].outgoing != 0;
                pairs[k] += grids[k][i].unique;
            }
        }
        const auto hit = std::ranges::max_element(hits) - hits.begin();
        const auto pair = std::ranges::max_element(pairs) - pairs.begin();
        evidence.sameOrigins = true;
        evidence.prediction.controls += controls.size();
        evidence.prediction.background += hits[hit];
        trial.pairBackground[block_.validation] += pairs[pair];
        for (auto i : controls)
        {
            evidence.controlOnlyHits += edges_[i].outgoing != 0;
            trial.pairHits[block_.validation] += edges_[i].unique;
            if (!block_.validation)
                continue;
            const auto& row = data_.rows[i];
            const auto label = [&](const std::string& id)
            {
                auto found = evidence.strata.find(id);
                if (found == evidence.strata.end())
                    return;
                auto& s = found->second;
                ++s.controls;
                s.background += grids[hit][i].outgoing != 0;
                s.pairedBackground += grids[pair][i].unique;
            };
            label(std::format("BLOCK/{}", (row.ordinal - 1) / 32));
            if (row.context.session)
                label(std::format("SESSION/{}", row.context.session));
            if (row.context.source)
                label(std::format("SOURCE/{}", row.context.source));
        }
    }

    void CompareOrder(Trial& trial) const
    {
        auto& contrasts = trial.result.contrasts;
        constexpr std::array names{"NEXT_AVAILABLE", "FIFO",         "LIFO",           "FIXED_DISTANCE",
                                   "TYPE_ONLY",      "SESSION_ONLY", "DIRECTION_ONLY", "COUNTER_ONLY"};
        if (contrasts.empty())
            for (const auto name : names)
                contrasts.emplace_back().kind = name;
        std::array<std::deque<std::size_t>, 2> queues;
        std::vector<std::array<std::size_t, 2>> allocation(rows_.size());
        for (std::size_t i = 0; i < rows_.size(); ++i)
        {
            for (std::size_t mode = 0; mode < 2; ++mode)
            {
                auto& q = queues[mode];
                while (!q.empty() && q.front() + rule_.window < i)
                    q.pop_front();
                if (!q.empty() && rows_[i].targetKnown)
                {
                    const auto s = mode ? q.back() : q.front();
                    allocation[s][mode] = i;
                    if (mode)
                        q.pop_back();
                    else
                        q.pop_front();
                }
                if (rows_[i].sourceKnown)
                    q.push_back(i);
            }
        }
        for (std::size_t i = block_.begin; i < block_.end; ++i)
        {
            if (!rows_[i].eligible)
                continue;
            std::array<std::size_t, names.size()> rivals{};
            rivals[1] = allocation[i][0];
            rivals[2] = allocation[i][1];
            unsigned n = 0;
            for (std::size_t j = i + 1; j <= i + rule_.window && j < rows_.size(); ++j)
            {
                if (!rows_[j].targetKnown)
                    continue;
                ++n;
                if (!rivals[0])
                    rivals[0] = j;
                if (j - i == rule_.fixedDistance)
                    rivals[3] = j;
                if (!rivals[6] && rows_[i].direction && rows_[j].direction && rows_[i].direction != rows_[j].direction)
                    rivals[6] = j;
                if (!rivals[7] && target_[j].main.value == static_cast<std::uint64_t>(source_[i].main.value) + 1)
                    rivals[7] = j;
            }
            if (n == 1)
            {
                rivals[4] = rivals[0];
                if (data_.rows[i].context.session)
                    rivals[5] = rivals[0];
            }
            for (std::size_t k = 0; k < rivals.size(); ++k)
            {
                if ((k == 3 && !rule_.fixedDistance) || (k == 5 && !data_.rows[i].context.session) ||
                    (k == 6 && !rows_[i].direction))
                    continue;
                Contrast& c = contrasts[k];
                const auto target = edges_[i].unique ? First(i, edges_[i].outgoing) : 0;
                ++c.common;
                c.same += target && target == rivals[k];
                c.different += target && rivals[k] && target != rivals[k];
                c.left += target && !rivals[k];
                c.right += !target && rivals[k];
                if (k == 3)
                    c.window = rule_.fixedDistance;
            }
        }
    }

    void Sample(Trial& trial)
    {
        if (trial.sampled >= MessageBudget::ValidationRows || trial.result.validation.prediction.eligible == 0)
            return;
        const auto count = std::min(MessageBudget::ValidationRows - trial.sampled, block_.end - block_.begin);
        const auto start = block_.begin > 2 * rule_.window ? block_.begin - 2 * rule_.window : 0;
        const auto end = std::min(rows_.size(), block_.begin + count + 2 * rule_.window);
        for (auto j = block_.begin + count; j < end; ++j)
            rows_[j].owned = false;
        TestBlock& sample = trial.sample.emplace_back();
        sample.origin = data_.rows[start].ordinal;
        sample.rows.assign(rows_.begin() + start, rows_.begin() + end);
        trial.sampled += count;
    }

    const RelationBlock& block_;
    const LabeledRows& data_;
    const RelationRule& rule_;
    const CorrelationKey& key_;
    std::vector<TestRow> rows_;
    std::vector<Operand> source_, target_;
    std::vector<std::size_t> targets_;
    std::vector<Neighbours> edges_;
};
} // namespace

void MatchKeys(const RelationBlock& block, Trial& trial)
{
    trial.validMask &= trial.result.rule.key->rules;
    Matches(block, trial).Score(trial);
}
} // namespace protolens::analysis::message::relation
