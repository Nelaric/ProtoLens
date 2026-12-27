// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Search finite displacements between independently varying keys.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.type;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.report;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::relation
{
LabeledRows::LabeledRows(std::span<const MessageRecord> messages, const type::TypeModel* model)
    : rows(messages), frozen(model), trial(model ? model->evidence.trial : 0), mask(model ? model->mask : ~0ull)
{
    labels.reserve(rows.size());
    segments.reserve(rows.size());
    std::size_t segment = 0;
    selectors.reserve(rows.size());
    for (const MessageRecord& row : rows)
    {
        if (!segments.empty() && !row.Follows(rows[segments.size() - 1]))
            ++segment;
        segments.push_back(segment);
        selectors.push_back(model ? type::Select(model->evidence.rule, row) : type::Selection{});
        labels.push_back(model ? model->Label(selectors.back()) : 0);
    }
}

bool LabeledRows::Together(std::size_t i, std::size_t j) const noexcept
{
    return segments[i] == segments[j];
}

Reading LabeledRows::Key(std::size_t index, Field field) const
{
    Reading reading = rows[index].Read(field);
    if (reading)
    {
        reading.rules &= mask;
        if (!reading.rules || selectors[index].Uses(reading) ||
            (frozen && frozen->fields &&
             frozen->fields->Dependent(selectors[index].inputs, type::Inputs(rows[index], reading))))
            return {FieldState::Structural};
    }
    return reading;
}

namespace
{
using Summary = boundary::SearchSummary;

struct KeyColumn
{
    Field field;
    std::vector<Reading> values;
    std::size_t distinct;
    std::uint64_t mask;
    double priority;
};

struct Lane
{
    std::uint32_t label;
    std::vector<std::size_t> positions;
    std::vector<KeyColumn> columns;
};

bool SameExpression(const KeyColumn& a, const KeyColumn& b)
{
    if (a.field.mask != b.field.mask)
        return false;
    for (std::size_t i = 0; i < a.values.size(); ++i)
    {
        const Reading& x = a.values[i];
        const Reading& y = b.values[i];
        if (x.state != y.state || x.value != y.value || x.raw.begin != y.raw.begin || x.raw.end != y.raw.end)
            return false;
    }
    return true;
}

// A shifted tail can move between two constant header bytes. When a
// field is determined by length alone it provides no independent key.
bool LengthDependent(const LabeledRows& data, Field field)
{
    std::map<std::uint64_t, std::uint32_t> values;
    bool repeated = false;
    for (std::size_t i = 0; i < data.rows.size(); ++i)
    {
        const Reading reading = data.Key(i, field);
        if (!reading)
            continue;
        const auto [entry, first] = values.emplace(data.rows[i].length, reading.value);
        if (!first && entry->second != reading.value)
            return false;
        repeated |= !first;
    }
    return repeated && values.size() > 1;
}

/// Retain diverse positions before adding less common representations.
void Propose(const LabeledRows& data, Lane& lane, Field field, std::map<std::string, std::uint64_t>* diagnostics)
{
    KeyColumn column{field, {}, 0, ~0ull, 0.0};
    std::set<std::uint32_t> values;
    std::size_t seen = 0;
    for (std::size_t i : lane.positions)
    {
        const Reading observation = data.Key(i, field);
        column.values.push_back(observation);
        if (observation)
        {
            column.mask &= observation.rules;
            ++seen;
            values.insert(observation.value);
        }
    }
    if (!column.mask || values.size() < 2 || seen * 5 < lane.positions.size() * 3)
    {
        if (diagnostics)
            ++(*diagnostics)[!column.mask        ? "INCOMPATIBLE_FRAMING"
                             : !seen             ? "NO_READABLE_KEY"
                             : values.size() < 2 ? "CONSTANT_KEY"
                                                 : "LOW_KEY_COVERAGE"];
        return;
    }
    if (LengthDependent(data, field))
    {
        if (diagnostics)
            ++(*diagnostics)["LENGTH_DEPENDENT"];
        return;
    }
    column.distinct = values.size();
    const double simplicity = field.mask != 255 ? 1.0 : field.encoding == Encoding::UInt8 ? 9.0 : 5.0;
    column.priority = simplicity + Rate(seen, lane.positions.size()) + 2 * Rate(values.size(), seen) -
                      std::abs(field.offset) * 0.025 - std::to_underlying(field.anchor) * 0.25;
    if (std::ranges::any_of(lane.columns, [&](const KeyColumn& old) { return SameExpression(old, column); }))
        return;
    lane.columns.push_back(std::move(column));
}

void Columns(const LabeledRows& data, Lane& lane, Summary& search, std::map<std::string, std::uint64_t>* diagnostics)
{
    for (const Field& position : FieldPositions(data.rows))
    {
        for (const Encoding encoding : {Encoding::UInt8, Encoding::UInt16LE, Encoding::UInt16BE, Encoding::UInt32LE,
                                        Encoding::UInt32BE, Encoding::Uleb128})
        {
            Field field = position;
            field.encoding = encoding;
            if (data.rows.size() >= 8 || encoding == Encoding::UInt8)
                Propose(data, lane, field, diagnostics);
        }
        if (data.rows.size() < 8)
            continue;
        for (unsigned mask : {127u, 254u, 15u, 240u})
        {
            Field field = position;
            field.mask = static_cast<std::uint8_t>(mask);
            Propose(data, lane, field, diagnostics);
        }
    }
    std::ranges::stable_sort(lane.columns, std::greater{}, &KeyColumn::priority);
    if (lane.columns.size() > 24)
    {
        search.Limit("KEY_FIELDS");
        // Keep room for byte-order changes and masks even on wide rows.
        std::vector<KeyColumn> keep;
        std::array<unsigned, 3> retained{};
        for (KeyColumn& column : lane.columns)
        {
            const unsigned kind = column.field.mask != 255 ? 2 : column.field.encoding != Encoding::UInt8;
            if (retained[kind]++ < std::array{12u, 8u, 4u}[kind])
                keep.push_back(std::move(column));
        }
        lane.columns = std::move(keep);
    }
}

struct Candidate
{
    RelationRule rule;
    double score;
};

/// Determine the smallest tested window covering the training matches.
std::optional<Candidate> Test(const LabeledRows& data, const Lane& source, const Lane& target, const KeyColumn& left,
                              const KeyColumn& right, std::int64_t delta)
{
    const std::uint64_t mask = left.mask & right.mask;
    if (!mask)
        return {};
    Comparison comparison = Comparison::ByteEqual;
    if (delta)
        comparison = delta == 1 ? Comparison::SequenceIncrement : Comparison::ConstantDelta;
    else if (left.field.mask != 255 || right.field.mask != 255)
        comparison = Comparison::MaskedEqual;
    else if (left.field.encoding != right.field.encoding)
        comparison = Comparison::IntegerEqual;
    const CorrelationKey key{left.field, right.field, comparison, delta, mask};
    std::array<unsigned, MessageBudget::Distance + 1> distances{};
    unsigned hits = 0;
    unsigned eligible = 0;
    std::size_t start = 0;
    std::set<std::uint32_t> keys;
    for (std::size_t s = 0; s < source.positions.size(); ++s)
    {
        const std::size_t i = source.positions[s];
        if (!left.values[s])
            continue;
        while (start < target.positions.size() && target.positions[start] <= i)
            ++start;
        if (start == target.positions.size() || !data.Together(i, target.positions[start]))
            continue;
        ++eligible;
        const std::optional<std::uint32_t> expected = key.Expected(left.values[s].value);
        for (std::size_t t = start; t < target.positions.size(); ++t)
        {
            const std::size_t j = target.positions[t];
            if (j - i > MessageBudget::Distance || !data.Together(i, j))
                break;
            if (right.values[t] && right.values[t].value == expected)
            {
                // A consecutive run of the same target key is evidence for
                // one-to-many behavior. Keep the whole run visible.
                std::size_t last = j;
                for (std::size_t k = t + 1; k < target.positions.size(); ++k)
                {
                    const std::size_t other = target.positions[k];
                    if (other - i > MessageBudget::Distance || !data.Together(i, other) || !right.values[k] ||
                        right.values[k].value != right.values[t].value)
                        break;
                    last = other;
                }
                ++distances[last - i];
                ++hits;
                keys.insert(left.values[s].value);
                break;
            }
        }
    }
    if (hits < 2 || hits * 4 < eligible || keys.size() < 2)
        return {};
    unsigned window = 1;
    unsigned covered = distances[1];
    while (window < MessageBudget::Distance && covered * 10 < hits * 9)
    {
        for (unsigned d = window + 1; d <= window * 2; ++d)
            covered += distances[d];
        window *= 2;
    }
    RelationRule rule{};
    rule.kind = Kind::FieldMatch;
    rule.trial = data.trial;
    rule.source = source.label;
    rule.target = target.label;
    rule.window = window;
    rule.key = key;
    const double score = 100 * Rate(covered, eligible) + 18 * Rate(keys.size(), hits) +
                         std::log2(static_cast<double>(keys.size())) + left.priority + right.priority -
                         2 * std::log2(static_cast<double>(window)) - (delta ? 12.0 : 0.0);
    return Candidate{rule, score};
}

/// Consider only deltas repeated at nearby eligible records in training.
std::optional<std::int64_t> Offset(const LabeledRows& data, const Lane& a, const Lane& b, const KeyColumn& left,
                                   const KeyColumn& right)
{
    if (left.field.mask != 255 || right.field.mask != 255 || a.positions.size() < 4)
        return {};
    std::map<std::int64_t, unsigned> counts;
    std::size_t start = 0;
    unsigned best = 0;
    std::int64_t delta = 0;
    for (std::size_t s = 0; s < a.positions.size(); ++s)
    {
        const std::size_t pos = a.positions[s];
        if (!left.values[s])
            continue;
        while (start < b.positions.size() && b.positions[start] <= pos)
            ++start;
        if (start == b.positions.size() || b.positions[start] - pos > MessageBudget::Distance ||
            !data.Together(pos, b.positions[start]) || !right.values[start])
            continue;
        const std::int64_t difference = static_cast<std::int64_t>(right.values[start].value) - left.values[s].value;
        const unsigned count = ++counts[difference];
        if (count > best)
        {
            best = count;
            delta = difference;
        }
    }
    if (delta && best >= 3 && best * 2 >= a.positions.size())
        return delta;
    return {};
}
// A second scalar is nominated only when the first is ambiguous on
// discovery. Both controls use exactly the same horizon and training rows.
void CombineKeys(const LabeledRows& data, std::vector<RelationRule>& keys, std::size_t limit, Summary& search,
                 std::map<std::string, std::uint64_t>* diagnostics, std::stop_token stop)
{
    if (keys.size() < 2 || data.rows.size() < 16)
        return;
    const auto count = keys.size();
    std::vector<std::optional<RelationEvidence>> singles(count);
    const auto measure = [&](const RelationRule& r)
    {
        Trial test{};
        test.result.rule = r;
        std::size_t i = 0;
        while (i < data.rows.size())
        {
            auto j = i + 1;
            while (j < data.rows.size() && data.Together(i, j))
                ++j;
            const auto sample = data.rows.subspan(i, j - i);
            const LabeledRows subset(sample, data.frozen);
            MatchKeys({subset, 0, j - i, false, sample.front().ordinal}, test);
            i = j;
        }
        return test.result.discovery;
    };
    const auto read = [&](std::size_t i) -> const RelationEvidence&
    {
        if (!singles[i])
            singles[i] = measure(keys[i]);
        return *singles[i];
    };
    std::size_t work = 0;
    std::set<std::pair<std::uint32_t, std::uint32_t>> done;
    for (std::size_t i = 0; i < count; ++i)
    {
        const auto& a = keys[i];
        if (a.secondary || a.key->comparison == Comparison::SequenceIncrement || stop.stop_requested())
            continue;
        for (std::size_t j = i + 1; j < count; ++j)
        {
            const auto& b = keys[j];
            if (b.secondary || b.key->comparison == Comparison::SequenceIncrement || a.source != b.source ||
                a.target != b.target || a.window != b.window || a.key->source == b.key->source ||
                a.key->target == b.key->target || !(a.key->rules & b.key->rules) || done.contains({a.source, a.target}))
                continue;
            if (work++ >= 12)
            {
                search.Limit("COMPOSITE_KEY_BUDGET");
                return;
            }
            const auto& left = read(i);
            const auto& right = read(j);
            if (!left.ambiguous || !right.ambiguous)
                continue;
            ++search.tested;
            auto both = a;
            both.secondary = b.key;
            const auto joint = measure(both);
            if (joint.unique < 2 || joint.unique <= std::max(left.unique, right.unique))
            {
                if (diagnostics)
                    ++(*diagnostics)[joint.reasons.contains("DEPENDENT_KEY_COMPONENTS") ? "DEPENDENT_KEY_COMPONENTS"
                                                                                        : "NO_INCREMENTAL_PAIR_GAIN"];
                continue;
            }
            done.emplace(a.source, a.target);
            const auto siblings = std::ranges::count_if(keys, [&](const auto& key)
                                                        { return key.source == a.source && key.target == a.target; });
            if (keys.size() < limit && siblings < 5)
                keys.push_back(both);
            else
            {
                // Replace only an unused lower-ranked alias. Keep both
                // scalar controls available for holdout ablation.
                auto slot = count;
                while (slot > j + 1)
                {
                    const auto& possible = keys[slot - 1];
                    if (!possible.secondary && possible.source == a.source && possible.target == a.target)
                        break;
                    --slot;
                }
                if (slot <= j + 1)
                {
                    search.Limit("COMPOSITE_KEY_BUDGET");
                    continue;
                }
                keys[slot - 1] = std::move(both);
            }
            ++search.shortlisted;
            break;
        }
    }
}
} // namespace

std::vector<RelationRule> DiscoverKeys(const LabeledRows& data, std::size_t limit, Summary& search,
                                       std::stop_token stop, std::map<std::string, std::uint64_t>* diagnostics)
{
    if (!limit)
        return {};
    std::map<std::uint32_t, Lane> groups;
    for (std::size_t i = 0; i < data.rows.size(); ++i)
    {
        if (data.trial && !data.labels[i])
            continue;
        Lane& lane = groups[data.labels[i]];
        lane.label = data.labels[i];
        lane.positions.push_back(i);
    }
    std::vector<Lane*> lanes;
    for (auto& [label, lane] : groups)
        if (lane.positions.size() >= 2)
            lanes.push_back(&lane);
    std::ranges::stable_sort(lanes, std::greater{}, [](const Lane* lane) { return lane->positions.size(); });
    if (lanes.size() > 8)
    {
        lanes.resize(8);
        search.Limit("KEY_TYPES");
    }
    for (Lane* lane : lanes)
        Columns(data, *lane, search, diagnostics);

    std::vector<Candidate> candidates;
    for (const Lane* a : lanes)
    {
        for (const Lane* b : lanes)
        {
            for (const KeyColumn& left : a->columns)
            {
                if (stop.stop_requested())
                    return {};
                for (const KeyColumn& right : b->columns)
                {
                    if (!(left.mask & right.mask) || left.field.mask != right.field.mask)
                        continue;
                    ++search.tested;
                    std::optional<Candidate> candidate = Test(data, *a, *b, left, right, 0);
                    if (candidate)
                        candidates.push_back(std::move(*candidate));
                    else if (diagnostics)
                        ++(*diagnostics)["INSUFFICIENT_KEY_MATCHES"];
                    const std::optional<std::int64_t> delta = Offset(data, *a, *b, left, right);
                    if (delta)
                    {
                        ++search.tested;
                        candidate = Test(data, *a, *b, left, right, *delta);
                        if (candidate)
                            candidates.push_back(std::move(*candidate));
                    }
                }
            }
        }
    }
    search.shortlisted += candidates.size();
    std::ranges::stable_sort(candidates, std::greater{}, &Candidate::score);
    if (candidates.size() > limit)
        search.Limit("CORRELATION_KEYS");
    std::vector<RelationRule> result;
    // Preserve the best candidate in each transformation family before
    // spending slots on aliases, such as individual bytes of a word.
    std::set<std::tuple<std::uint32_t, std::uint32_t, Comparison>> families;
    std::vector<Candidate> aliases;
    using LanePair = std::pair<std::uint32_t, std::uint32_t>;
    std::map<LanePair, std::vector<CorrelationKey>> bytePositions;
    std::vector<Candidate> distinctBytes;
    std::vector<Candidate> leaders;
    for (const Candidate& candidate : candidates)
    {
        const RelationRule& rule = candidate.rule;
        const bool first = families.emplace(rule.source, rule.target, rule.key->comparison).second;
        // A second byte can be a cyclic slot or an independent key.
        // Test it before filling the pair quota with wider aliases.
        const bool byte = rule.key->comparison == Comparison::ByteEqual &&
                          rule.key->source.encoding == Encoding::UInt8 && rule.key->target.encoding == Encoding::UInt8;
        auto& positions = bytePositions[{rule.source, rule.target}];
        const bool distinct =
            byte && positions.size() < 2 &&
            std::ranges::none_of(positions,
                                 [&](const auto& previous) {
                                     return previous.source == rule.key->source || previous.target == rule.key->target;
                                 });
        if (distinct)
            positions.push_back(*rule.key);
        (distinct ? distinctBytes : first ? leaders : aliases).push_back(candidate);
    }
    // Two disjoint operands must survive before filling all five places
    // with comparison aliases on the first byte.
    leaders.insert(leaders.begin(), distinctBytes.begin(), distinctBytes.end());
    leaders.append_range(std::move(aliases));
    std::map<std::pair<std::uint32_t, std::uint32_t>, unsigned> perPair;
    for (const Candidate& candidate : leaders)
    {
        const RelationRule& rule = candidate.rule;
        if (perPair[{rule.source, rule.target}]++ >= 5)
        {
            search.Limit("KEYS_PER_PAIR");
            continue;
        }
        result.push_back(rule);
        if (result.size() == limit)
            break;
    }
    if (diagnostics && leaders.size() > result.size())
        (*diagnostics)["KEY_NOT_EVALUATED"] += leaders.size() - result.size();
    CombineKeys(data, result, limit, search, diagnostics, stop);
    return result;
}
} // namespace protolens::analysis::message::relation
