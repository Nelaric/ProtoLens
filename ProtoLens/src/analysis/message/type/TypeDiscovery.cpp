// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Nominate scalar, joint and structural message partitions.
 * @details Rank independently observed features before freezing rules.
 */
module protolens.analysis.message.type;

import std;
import protolens.analysis.message.replay;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::type
{
std::uint32_t TypeModel::Label(const Selection& selection) const
{
    if (selection.state != Assignment::Assigned || !(selection.rules & mask))
        return 0;
    const std::map<std::uint64_t, std::uint32_t>::const_iterator found = vocabulary.find(selection.value);
    return found == vocabulary.end() ? 0 : found->second;
}

std::uint32_t TypeModel::Classify(const MessageRecord& row) const
{
    return Label(Select(evidence.rule, row));
}

namespace
{
using Summary = boundary::SearchSummary;
using Signature = std::vector<std::uint8_t>;
constexpr std::size_t ProbeRows = 256;
constexpr std::size_t ProbeGroups = 128;

/// Prefer simple, readable fields. Numeric value magnitude has no weight.
double Simplicity(const TypeRule& rule, bool wide)
{
    if (const Field* field = std::get_if<Field>(&rule))
    {
        const double location = std::abs(field->offset) * 0.05 + std::to_underlying(field->anchor) * 0.4;
        if (field->encoding == Encoding::UInt8)
            return (field->mask == 255
                        ? 36.0
                        : (field->mask == 128 || field->mask == 15 || field->mask == 240 || field->mask == 127 ? 19.0
                                                                                                               : 17.0) -
                              std::popcount(field->mask) * 0.15) -
                   location;
        if (field->encoding == Encoding::Uleb128)
            return (wide ? 34.0 : 18.0) - location;
        return (field->encoding <= Encoding::UInt16BE ? 25.0 : 20.0) - location;
    }
    if (std::holds_alternative<CompositeRule>(rule))
        return 23;
    return std::holds_alternative<StructuralRule>(rule) ? 12 : 4;
}

struct Training
{
    TypeModel model;
    Signature labels;
    std::vector<Selection> selections;
};

/// First occurrence supplies canonical labels, independent of encoding.
std::optional<Training> Fit(const TypeRule& rule, std::span<const MessageRecord> rows, Summary& summary)
{
    Training fit;
    TypeModel& model = fit.model;
    RuleEvidence& e = model.evidence;
    e.rule = rule;
    model.mask = ~0ull;
    fit.labels.reserve(rows.size());
    fit.selections.reserve(rows.size());
    std::array<std::uint32_t, MessageBudget::Classes> counts{};
    std::optional<std::uint64_t> previous;
    const Field* scalar = std::get_if<Field>(&rule);
    const std::optional<std::uint32_t> maximum = scalar ? scalar->CounterMaximum() : std::nullopt;
    std::uint64_t increments = 0;
    std::uint64_t decrements = 0;
    std::uint64_t comparable = 0;
    bool wide = false;
    for (const MessageRecord& row : rows)
    {
        const Selection selection = Select(rule, row);
        fit.selections.push_back(selection);
        if (selection.state != Assignment::Assigned)
        {
            fit.labels.push_back(
                static_cast<std::uint8_t>(MessageBudget::Classes + std::to_underlying(selection.state)));
            previous.reset();
            continue;
        }
        model.mask &= selection.rules;
        if (!model.mask)
            return {};
        const auto [it, inserted] =
            model.vocabulary.try_emplace(selection.value, static_cast<std::uint32_t>(model.vocabulary.size() + 1));
        if (inserted)
        {
            if (it->second > MessageBudget::Classes)
            {
                summary.Limit("TYPE_CLASSES");
                return {};
            }
            e.values.push_back(selection.value);
        }
        ++counts[it->second - 1];
        fit.labels.push_back(static_cast<std::uint8_t>(it->second));
        ++e.observations;
        wide |= selection.width > 1;
        if (previous)
        {
            ++comparable;
            const bool wrap = maximum && *previous == *maximum && !selection.value;
            e.wraps += wrap;
            // Alternating adjacent codes are not a monotonic counter.
            increments += wrap || selection.value == *previous + 1;
            decrements += *previous == selection.value + 1 || (maximum && !*previous && selection.value == *maximum);
        }
        previous = selection.value;
    }
    e.distinct = e.values.size();
    if (e.distinct < 2 || e.distinct == e.observations || e.observations * 5 < rows.size() * 3)
        return {};
    for (std::uint32_t count : counts)
    {
        if (!count)
            continue;
        const double p = Rate(count, e.observations);
        e.entropy -= p * std::log2(p);
        e.dominantRate = std::max(e.dominantRate, p);
        if (count == 1)
            e.singletonRate += p;
    }
    e.repeatRate = 1 - e.singletonRate;
    e.monotonicRate = Rate(std::max(increments, decrements), comparable);
    if (e.repeatRate < 0.5 || (rows.size() >= 8 && e.singletonRate > 0.3))
        return {};
    model.merit = Simplicity(rule, wide) + 12 * Rate(e.observations, rows.size()) + 10 * e.repeatRate -
                  4 * std::log2(static_cast<double>(e.distinct)) - (comparable >= 8 && e.monotonicRate > 0.85 ? 30 : 0);
    return fit;
}

/// Sparse observations are a separate presence prediction, never a zero.
struct Column
{
    Field field;
    bool presence = false;
    std::vector<Reading> readings;
    std::vector<std::uint32_t> values;
    std::uint32_t mode = 0;
    std::uint32_t distinct = 0;
    std::uint32_t available = 0;
};

struct Histogram
{
    std::array<unsigned, 256> counts{};
    unsigned mode = 0;
    unsigned best = 0;
    unsigned total = 0;

    void Add(unsigned value)
    {
        const unsigned n = ++counts[value];
        ++total;
        if (n > best || (n == best && value < mode))
        {
            mode = value;
            best = n;
        }
    }
};

Column Measure(Field field, bool presence, std::span<const MessageRecord> rows)
{
    Column column{field, presence, {}, {}};
    Histogram counts;
    for (const MessageRecord& row : rows)
    {
        const Reading reading = row.Read(field);
        column.readings.push_back(reading);
        if (!reading && !(presence && reading.state == FieldState::Missing))
        {
            column.values.push_back(256);
            continue;
        }
        const unsigned value = presence ? static_cast<unsigned>(bool(reading)) : reading.value;
        column.values.push_back(value);
        column.distinct += !counts.counts[value];
        counts.Add(value);
    }
    column.mode = counts.mode;
    column.available = counts.total;
    return column;
}

bool Alias(const Column& a, const Column& b)
{
    if (a.field.mask != b.field.mask || a.presence != b.presence)
        return false;
    for (std::size_t i = 0; i < a.readings.size(); ++i)
    {
        const Reading& left = a.readings[i];
        const Reading& right = b.readings[i];
        if (left.state != right.state || left.raw.begin != right.raw.begin || left.raw.end != right.raw.end)
            return false;
    }
    return true;
}

/// Freeze per-class modes and compare to modes at the same logical length.
std::optional<Predictor> Predict(const Training& fit, const Column& column, std::span<const MessageRecord> rows)
{
    // Existence at a fixed offset is implied by record length and
    // therefore cannot confirm a length-only partition.
    if (std::holds_alternative<LengthGroup>(fit.model.evidence.rule))
    {
        // A tail-relative position may move over a constant prefix when
        // lengths change. An apparent dependence then follows from the
        // coordinate system alone. Compare only aligned interior bytes.
        if (column.presence || column.field.anchor == Anchor::RecordEnd)
            return {};
        bool direct = true;
        std::optional<std::int64_t> adjustment;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            if (column.values[i] >= 256)
                continue;
            const std::int64_t difference = static_cast<std::int64_t>(rows[i].length) - column.values[i];
            if (adjustment && *adjustment != difference)
            {
                direct = false;
                break;
            }
            adjustment = difference;
        }
        if (direct)
            return {};
    }
    if (column.distinct < 2 || column.available * 5 < rows.size() * 3)
        return {};
    Predictor predictor{column.field, column.presence, column.mode, {}, {}};
    std::vector<Histogram> classes(fit.model.vocabulary.size());
    std::map<std::uint64_t, Histogram> lengths;
    std::size_t trials = 0;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        const std::uint8_t label = fit.labels[i];
        if (label > classes.size() || column.values[i] == 256)
            continue;
        const Reading& observed = column.readings[i];
        if (fit.selections[i].Uses(observed) || (observed && !(observed.rules & fit.model.mask)))
            return {};
        if (observed)
            predictor.rules &= observed.rules;
        classes[label - 1].Add(column.values[i]);
        if (lengths.size() < 64 || lengths.contains(rows[i].length))
            lengths[rows[i].length].Add(column.values[i]);
        ++trials;
    }
    if (trials * 2 < rows.size() || !(predictor.rules & fit.model.mask))
        return {};
    std::int64_t gain = 0;
    for (const Histogram& group : classes)
    {
        predictor.modes.push_back(group.total ? group.mode : 256u);
        gain += group.best;
    }
    for (const auto& [length, group] : lengths)
        if (group.total >= 2 && !std::holds_alternative<LengthGroup>(fit.model.evidence.rule))
            predictor.lengths.emplace(length, group.mode);
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (fit.labels[i] > classes.size() || column.values[i] == 256)
            continue;
        const std::map<std::uint64_t, std::uint32_t>::const_iterator it = predictor.lengths.find(rows[i].length);
        gain -= column.values[i] == (it == predictor.lengths.end() ? predictor.background : it->second);
    }
    predictor.gain = static_cast<double>(gain) / trials;
    if (predictor.gain <= 0)
        return {};
    return predictor;
}

struct Proposal
{
    TypeRule rule;
    double merit;
    std::uint64_t classes;
};

struct Family
{
    std::vector<Proposal> rules;
    double merit = 0;
    std::size_t id = 0;
    const Signature* labels = nullptr;
    std::optional<Predictor> witness;
    std::uint64_t classes = 0;
};

/// Bound nomination costs before evaluating the entire discovery sample.
class Discovery final
{
public:
    Discovery(const ReplayPlan& plan, std::span<const MessageRecord> rows, Summary& summary, std::stop_token stop)
        : plan_(plan), rows_(rows), summary_(summary), stop_(stop)
    {
        if (rows.size() <= ProbeRows)
        {
            sample_.assign(rows.begin(), rows.end());
            return;
        }
        // Include both ends and short contiguous runs. Sampling a single
        // row at a fixed stride can entirely hide alternating message codes.
        constexpr std::size_t run = 8;
        constexpr std::size_t groups = ProbeRows / run;
        for (std::size_t i = 0; i < groups; ++i)
        {
            const std::size_t start = i * (rows.size() - run) / (groups - 1);
            sample_.append_range(rows.subspan(start, run));
        }
    }

    std::vector<TypeModel> Run()
    {
        Nominate(LengthGroup{});
        for (const Field& position : FieldPositions(sample_))
        {
            if (stop_.stop_requested())
                return {};
            Scalars(position);
        }
        if (rows_.size() >= 8)
            Joint();
        std::vector<Family*> order;
        for (auto& [labels, family] : families_)
        {
            family.id = order.size() + 1;
            family.labels = &labels;
            family.classes = family.rules.front().classes;
            family.merit = family.rules.front().merit;
            order.push_back(&family);
        }
        const auto rank = [](const Family* a, const Family* b) { return a->merit > b->merit; };
        std::ranges::stable_sort(order, rank);
        if (order.size() > ProbeGroups)
        {
            summary_.Limit("TYPE_SHORTLIST");
            PreserveLength(order, ProbeGroups);
        }
        for (Family* family : order)
        {
            if (stop_.stop_requested())
                return {};
            const std::optional<Training> fit = Fit(family->rules.front().rule, sample_, summary_);
            if (fit)
            {
                family->witness = Best(*fit);
                if (family->witness && rows_.size() >= 8)
                    family->merit += 180 * family->witness->gain;
            }
        }
        std::ranges::stable_sort(order, rank);
        std::vector<Family*> selected;
        for (Family* family : order)
        {
            if (Keep(*family, selected))
                selected.push_back(family);
            else
                ++summary_.rejected;
        }
        return Freeze(selected);
    }

private:
    static bool LengthFamily(const Family& family)
    {
        return std::ranges::any_of(family.rules,
                                   [](const Proposal& p) { return std::holds_alternative<LengthGroup>(p.rule); });
    }

    static void PreserveLength(std::vector<Family*>& order, std::size_t limit)
    {
        const std::vector<Family*>::iterator length =
            std::ranges::find_if(order, [](const Family* family) { return LengthFamily(*family); });
        if (length != order.end() && length >= order.begin() + limit)
            std::iter_swap(length, order.begin() + limit - 1);
        order.resize(limit);
    }

    // A refinement must explain something that its coarser partition
    // cannot already predict. Extra constant bits and size-dependent
    // suffixes otherwise manufacture convincing but redundant subtypes.
    bool Keep(const Family& family, const std::vector<Family*>& selected) const
    {
        const TypeRule& rule = family.rules.front().rule;
        const Field* field = std::get_if<Field>(&rule);
        if (LengthFamily(family))
            return true;
        if (rows_.size() < 8)
        {
            if (family.classes > 2 && family.classes * 2 > rows_.size())
                return false;
            if (family.classes * 2 > rows_.size() && !selected.empty())
                return false;
            if (field && field->mask == 255)
                return true;
            return family.classes * 2 <= rows_.size() && family.witness && family.witness->gain >= 0.25;
        }
        if (!family.witness || family.witness->gain < 0.08)
        {
            if (!field || field->mask != 255 || family.classes * 3 > rows_.size())
                return false;
        }
        for (const Family* simpler : selected)
        {
            if (simpler->classes >= family.classes)
                continue;
            if (family.witness && (!simpler->witness || family.witness->gain > simpler->witness->gain + 0.05))
                continue;
            std::array<std::uint8_t, MessageBudget::Classes + 1> mapping{};
            bool refines = true;
            for (std::size_t i = 0; i < family.labels->size(); ++i)
            {
                const std::uint8_t label = (*family.labels)[i];
                const std::uint8_t parent = (*simpler->labels)[i];
                if (label > MessageBudget::Classes || parent > MessageBudget::Classes)
                {
                    refines &= label == parent;
                    continue;
                }
                if (mapping[label] && mapping[label] != parent)
                {
                    refines = false;
                    break;
                }
                mapping[label] = parent;
            }
            if (refines)
                return false;
        }
        return true;
    }

    void Nominate(const TypeRule& rule)
    {
        ++summary_.tested;
        std::optional<Training> fit = Fit(rule, sample_, summary_);
        if (!fit)
        {
            ++summary_.rejected;
            return;
        }
        ++summary_.shortlisted;
        Family& family = families_[fit->labels];
        family.rules.push_back({rule, fit->model.merit, fit->model.evidence.distinct});
        std::ranges::stable_sort(family.rules, std::greater{}, &Proposal::merit);
        if (family.rules.size() > 24)
        {
            summary_.Limit("EQUIVALENT_RULES");
            const std::vector<Proposal>::iterator length = std::ranges::find_if(
                family.rules, [](const Proposal& p) { return std::holds_alternative<LengthGroup>(p.rule); });
            if (length != family.rules.end() && length >= family.rules.begin() + 24)
                std::iter_swap(length, family.rules.begin() + 23);
            family.rules.resize(24);
        }
    }

    void Scalars(Field position)
    {
        const Column column = Measure(position, false, sample_);
        if (column.available * 5 < sample_.size() * 3)
        {
            if (column.available && column.available < sample_.size())
                AddColumn(Measure(position, true, sample_));
            return;
        }
        Nominate(position);
        for (Encoding encoding :
             {Encoding::UInt16LE, Encoding::UInt16BE, Encoding::UInt32LE, Encoding::UInt32BE, Encoding::Uleb128})
        {
            Field encoded = position;
            encoded.encoding = encoding;
            Nominate(encoded);
        }
        if (column.available < sample_.size())
            AddColumn(Measure(position, true, sample_));
        if (column.distinct < 2)
            return;
        const bool alias = std::ranges::any_of(columns_, [&](const Column& old) { return Alias(column, old); });
        if (column.distinct <= 32)
            AddColumn(column);
        for (unsigned mask : {15u, 240u})
        {
            position.mask = static_cast<std::uint8_t>(mask);
            AddColumn(Measure(position, false, sample_));
        }
        if (alias || rows_.size() < 4)
            return;
        // An unchanged mask that selects no varying bit cannot split rows.
        unsigned varying = 0;
        for (unsigned value : column.values)
            if (value < 256)
                varying |= value ^ column.mode;
        for (unsigned first = 0; first < 8; ++first)
        {
            for (unsigned width = 1; width <= 8 - first; ++width)
            {
                const unsigned mask = ((1u << width) - 1) << first;
                if (mask == 255 || !(mask & varying))
                    continue;
                if ((mask & varying) == varying && mask != varying && mask != 15 && mask != 240 && mask != 127)
                    continue;
                if (width > 1 && mask != 15 && mask != 240 && mask != 127 && mask != 254 &&
                    (!(varying & (1u << first)) || !(varying & (1u << (first + width - 1)))))
                    continue;
                position.mask = static_cast<std::uint8_t>(mask);
                Nominate(position);
            }
        }
    }

    void AddColumn(Column column)
    {
        if (column.distinct < 2 || std::ranges::any_of(columns_, [&](const Column& old) { return Alias(column, old); }))
            return;
        columns_.push_back(std::move(column));
    }

    void Joint()
    {
        std::vector<const Column*> units;
        for (const Column& column : columns_)
        {
            if (column.distinct > 12 || column.available * 5 < sample_.size() * 4)
                continue;
            if (units.size() >= 16)
            {
                summary_.Limit("JOINT_COLUMNS");
                break;
            }
            units.push_back(&column);
            if (column.presence || column.distinct > 2)
                Nominate(StructuralRule{
                    {ShapeTerm{column.field, column.presence ? std::nullopt : std::optional{column.mode}}}});
        }
        for (std::size_t i = 0; i < units.size(); ++i)
        {
            for (std::size_t j = i + 1; j < units.size(); ++j)
            {
                const Column& a = *units[i];
                const Column& b = *units[j];
                if (a.field.anchor == b.field.anchor && a.field.offset == b.field.offset)
                    continue;
                if (!a.presence && !b.presence)
                {
                    std::set<std::pair<unsigned, unsigned>> pairs;
                    for (std::size_t k = 0; k < sample_.size(); ++k)
                        if (a.values[k] < 256 && b.values[k] < 256)
                            pairs.emplace(a.values[k], b.values[k]);
                    if (pairs.size() > std::max(a.distinct, b.distinct) && pairs.size() * 2 <= sample_.size())
                        Nominate(CompositeRule{a.field, b.field});
                }
                const ShapeTerm left{a.field, a.presence ? std::nullopt : std::optional{a.mode}};
                const ShapeTerm right{b.field, b.presence ? std::nullopt : std::optional{b.mode}};
                Nominate(StructuralRule{{left, right}});
            }
        }
    }

    std::optional<Predictor> Best(const Training& fit) const
    {
        std::optional<Predictor> best;
        for (const Column& column : columns_)
        {
            std::optional<Predictor> candidate = Predict(fit, column, sample_);
            if (candidate && (!best || candidate->gain > best->gain))
                best = std::move(candidate);
        }
        return best;
    }

    std::optional<TypeModel> FreezeOne(const Proposal& proposal, std::size_t family)
    {
        const std::optional<Training> probe = Fit(proposal.rule, sample_, summary_);
        if (!probe)
            return {};
        const std::optional<Predictor> predictor = Best(*probe);
        std::optional<Training> fit = Fit(proposal.rule, rows_, summary_);
        if (!fit)
            return {};
        TypeModel& model = fit->model;
        if (predictor)
        {
            const Column column = Measure(predictor->field, predictor->presence, rows_);
            model.predictor = Predict(*fit, column, rows_);
            if (model.predictor && rows_.size() >= 8)
                model.merit += 180 * model.predictor->gain;
        }
        model.family = family;
        for (std::size_t i = 0; i < plan_.info.ruleIds.size(); ++i)
            if (model.mask & (1ull << i))
                model.evidence.ruleIds.push_back(plan_.info.ruleIds[i]);
        return std::move(model);
    }

    std::vector<TypeModel> Freeze(std::vector<Family*>& order)
    {
        std::vector<TypeModel> models;
        // Compare alternative encodings exactly on the full replay.
        // Give the leading partition enough trials for competing offsets,
        // masks and both integer byte orders.
        if (order.size() > 6)
        {
            summary_.Limit("TYPE_PARTITIONS");
            PreserveLength(order, 6);
        }
        std::vector<std::pair<Family*, std::size_t>> schedule;
        for (std::size_t round = 0; round < 24; ++round)
        {
            for (Family* family : order)
            {
                if (round < family->rules.size())
                    schedule.emplace_back(family, round);
            }
        }
        if (!order.empty())
        {
            std::ranges::stable_partition(schedule,
                                          [&](const std::pair<Family*, std::size_t>& entry)
                                          {
                                              return (entry.first == order.front() && entry.second < 8) ||
                                                     std::holds_alternative<LengthGroup>(
                                                         entry.first->rules[entry.second].rule);
                                          });
        }
        for (const auto& [family, round] : schedule)
        {
            if (models.size() >= MessageBudget::TypeRules)
            {
                summary_.Limit("TYPE_VERIFICATION");
                return models;
            }
            if (stop_.stop_requested())
                return {};
            std::optional<TypeModel> model = FreezeOne(family->rules[round], family->id);
            if (!model)
                continue;
            model->evidence.trial = models.size() + 1;
            models.push_back(std::move(*model));
        }
        return models;
    }

    const ReplayPlan& plan_;
    std::span<const MessageRecord> rows_;
    Summary& summary_;
    std::stop_token stop_;
    std::vector<MessageRecord> sample_;
    std::vector<Column> columns_;
    std::map<Signature, Family> families_;
};
} // namespace

std::vector<TypeModel> Discover(const ReplayPlan& plan, std::span<const MessageRecord> rows,
                                boundary::SearchSummary& summary, std::stop_token stop)
{
    if (rows.size() < 3)
        return {};
    return Discovery(plan, rows, summary, stop).Run();
}
} // namespace protolens::analysis::message::type
