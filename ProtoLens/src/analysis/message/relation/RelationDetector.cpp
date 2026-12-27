// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Freeze per-partition relations and retain complete windows.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.type;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::relation
{
namespace
{
using Summary = boundary::SearchSummary;
using type::TypeModel;
constexpr std::size_t Core = 1024;
constexpr std::size_t Halo = 2 * MessageBudget::Distance;

struct Partition
{
    const TypeModel* model;
    std::vector<Trial> trials;
};

Support Assess(const Relationship& result)
{
    const RelationEvidence& data = result.validation;
    const Prediction& p = data.prediction;
    const bool key = result.rule.key.has_value();
    const double rate = Rate(p.matched, p.eligible);
    if (p.eligible < 16 || p.controls < 16 || data.IndependentGain() < 0.2 || rate < 0.8 ||
        (result.rule.periodic && data.scheduled.eligible < 8) || (key && data.distinct < 8) ||
        Rate(p.eligible, p.eligible + data.unknown) < 0.8)
        return Support::Weak;
    if (p.eligible >= 64 && p.controls >= 64 && data.IndependentGain() >= 0.35 && rate >= 0.95 &&
        (!key || data.distinct >= 32))
        return Support::Strong;
    return Support::Supported;
}

Cardinality Degrees(const RelationEvidence& data)
{
    if (!data.prediction.matched)
        return Cardinality::Unresolved;
    if (data.multipleSources && data.multipleTargets)
        return Cardinality::ManyToMany;
    if (data.multipleSources)
        return Cardinality::ManyToOne;
    if (data.multipleTargets)
        return Cardinality::OneToMany;
    return data.ambiguous ? Cardinality::Unresolved : Cardinality::OneToOne;
}

void Evaluate(Relationship& result, const ScopeInfo& info)
{
    result.scopeId = info.id;
    result.localSupport = Assess(result);
    result.support = std::max(result.localSupport, info.support);
    const RelationEvidence& data = result.validation.prediction.eligible ? result.validation : result.discovery;
    std::vector<Question>& questions = result.questions;
    if (result.rule.key)
    {
        result.cardinality = Degrees(data);
        if (data.ambiguous)
        {
            questions.push_back({"AMBIGUOUS_MATCH", "Capture overlapping records with distinct keys.", {}});
            questions.push_back({"KEY_COLLISION", "Compare another varying field within the conflicting records.", {}});
        }
        if (data.prediction.matched > data.distinct && !data.distinctLimited)
            questions.push_back({"REUSED_KEY", "Observe whether this key is reused after a reset or wrap.", {}});
        if (result.cardinality != Cardinality::OneToOne)
            questions.push_back({"CARDINALITY", "Repeat each key with a different number of subsequent records.", {}});
        if (result.rule.kind == Kind::Pair)
        {
            if (!data.timing.same && !data.timing.opposite)
                questions.push_back(
                    {"DIRECTION_UNKNOWN", "Capture independent direction metadata before assigning roles.", {}});
            if (data.distances.size() == 1)
                questions.push_back(
                    {"ORDER_OR_KEY", "Overlap multiple transactions and change their completion order.", {}});
        }
    }
    if (result.rule.key && result.rule.periodic)
        questions.push_back({"SCHEDULED_KEY", "Repeat with transaction keys out of cycle.", {}});
    if (!result.rule.key && (result.rule.periodic || info.periodic))
    {
        if (info.periodic || data.scheduled.eligible < 8 || data.IndependentGain() < 0.2)
            result.support = Support::Weak;
        questions.push_back({"PERIODIC_SEQUENCE", "Check the relation outside the repeated cycle.", {}});
    }
    if (!result.validation.prediction.controls)
        questions.push_back({"NO_INDEPENDENT_CONTROL", "Collect additional comparable records outside discovery.", {}});
    if (result.validation.incomplete)
        questions.push_back({"INCOMPLETE_WINDOW", "Extend the input on both sides of the observed sequence.", {}});
    if (data.prediction.controls && Rate(data.prediction.background, data.prediction.controls) >= 0.8)
        questions.push_back({"COMMON_TARGET", "Compare windows where the target type occurs less frequently.", {}});
}

void RecordParent(Trial& trial, const MessageRecord& parent, std::uint32_t parentLabel, unsigned count, ByteRange first,
                  const Endpoint& endpoint, bool unknown)
{
    auto& result = trial.result;
    auto& data = parent.validation ? result.validation : result.discovery;
    auto& p = data.prediction;
    if ((result.rule.source && !parentLabel) || (unknown && !count))
    {
        ++data.unknown;
        RelationExample missed{};
        missed.source = parent.raw;
        missed.validation = parent.validation;
        missed.from = Locate(parent, parentLabel);
        missed.reason = "UPSTREAM_UNCLASSIFIED";
        Decision d{};
        d.state = Outcome::Unknown;
        d.segment = parent.raw.begin;
        RecordDecision(trial, parent, d, missed);
        if (auto* slot = ExampleSlot(result.failures, parent.validation, MessageBudget::Failures))
            *slot = missed;
        return;
    }
    if (parent.validation && trial.sampled < MessageBudget::ValidationRows)
    {
        if (trial.sample.empty() || trial.sample.back().origin != parent.context.session)
            trial.sample.push_back({{}, parent.context.session});
        auto& row = trial.sample.back().rows.emplace_back();
        row.owned = row.sourceKnown = true;
        row.label = parentLabel;
        row.target = count != 0;
        row.direction = parent.context.direction;
        row.sender = parent.context.source;
        row.targetMask = parent.length;
        ++trial.sampled;
    }
    if (result.rule.source != parentLabel)
    {
        ++p.controls;
        p.background += count != 0;
        return;
    }
    ++p.eligible;
    p.matched += count != 0;
    data.edgeCount += count;
    ++data.counts[count];
    RelationExample event{parent.raw, first, {}, {}, 0, {}, {}, {}, parent.validation};
    event.from = Locate(parent, parentLabel);
    event.to = endpoint;
    Decision d{};
    d.segment = parent.raw.begin;
    if (count)
    {
        d.state = Outcome::Matched;
        d.target = endpoint.ordinal;
        d.targets = count;
        if (auto* slot = ExampleSlot(result.examples, parent.validation))
            *slot = event;
    }
    else
    {
        ++data.unmatched;
        event.reason = "CHILD_ABSENT";
        d.state = Outcome::Missed;
        if (auto* slot = ExampleSlot(result.failures, parent.validation, MessageBudget::Failures))
            *slot = event;
    }
    RecordDecision(trial, parent, d, event);
}

void PairCounts(RelationEvidence& counts, Trial& trial, std::size_t index)
{
    counts.prediction.matched = counts.unique;
    counts.prediction.background = trial.pairBackground[index];
    counts.controlOnlyHits = trial.pairHits[index];
    counts.counter.matched = counts.counter.eligible ? counts.unique : 0;
    counts.counter.background = trial.counterPairs[index];
    counts.scheduled.matched = counts.scheduled.eligible ? counts.unique : 0;
    counts.scheduled.background = trial.scheduledPairs[index];
    counts.distances = std::move(trial.uniqueDistances[index]);
    counts.counts.clear();
    if (counts.unique)
        counts.counts[1] = counts.unique;
    if (counts.prediction.eligible > counts.unique)
        counts.counts[0] = counts.prediction.eligible - counts.unique;
    counts.distinct = trial.uniqueKeys[index].size();
    counts.distinctLimited = trial.keysLimited[index];
    for (auto& [key, entry] : counts.strata)
    {
        entry.matched = entry.unique;
        entry.background = entry.pairedBackground;
    }
}

void SetOutcome(External& file, bool typed, bool keyed)
{
    const auto& e = file.stats;
    const auto& p = e.prediction;
    if (file.framing != "PASSED")
    {
        file.types = "UNAVAILABLE";
        file.status = file.framing;
        return;
    }
    file.types = typed ? (p.eligible ? "COMPARABLE" : "UNAVAILABLE") : "NOT_APPLICABLE";
    if (!p.eligible)
        file.status = e.unknown ? "UNAVAILABLE" : "INSUFFICIENT_DATA";
    else if (p.eligible < 16)
        file.status = "INSUFFICIENT_DATA";
    else if (Rate(p.matched, p.eligible) < 0.8)
        file.status = "UNSTABLE";
    else if (p.controls < 16 || (keyed && e.distinct < 8))
        file.status = "UNAVAILABLE";
    else
        file.status = Rate(p.matched, p.eligible) >= 0.8 && e.IndependentGain() >= 0.2 ? "PASSED" : "UNSTABLE";
}
} // namespace

struct RelationDetector::State
{
    ScopeInfo info;
    const Request* request = nullptr;
    std::span<const std::string> labels;
    std::map<std::string, std::uint64_t> rejected;
    std::vector<Trial*> originals;
    std::array<Endpoint, MessageBudget::Classes + 1> endpoints{};
    std::uint64_t parentCount = 0;
    std::stop_token stop;
    const TypeModel* parentModel;
    const TypeModel* childModel = nullptr;
    std::vector<Partition> partitions;
    std::vector<Trial> containment;
    std::optional<MessageRecord> parent;
    std::array<unsigned, MessageBudget::Classes + 1> children{};
    std::array<ByteRange, MessageBudget::Classes + 1> firstChild{};
    std::vector<MessageRecord> pending;
    std::size_t begin = 0;
    std::uint64_t origin = 1;

    State(const ScopeInfo& scope, std::stop_token token, const TypeModel* outer)
        : info(scope), stop(token), parentModel(outer)
    {
        pending.reserve(Core + 2 * Halo);
    }

    void Configure(Trial& trial, const TypeModel* model, RelationRule rule, std::string_view purpose)
    {
        trial.specified = request && request->selector.has_value();
        trial.requirePair = rule.kind == Kind::Pair;
        if (trial.requirePair)
            rule.kind = Kind::FieldMatch;
        trial.labels = labels;
        if (trial.specified)
            trial.trace = request->trace;
        rule.trial = model ? model->evidence.trial : 0;
        const auto mask = model ? model->mask : ~0ull;
        auto allowed = mask;
        for (auto* key : {&rule.key, &rule.secondary})
            if (*key)
            {
                (*key)->rules = ((*key)->rules ? (*key)->rules : mask) & mask;
                allowed &= (*key)->rules;
            }
        const auto preferred = model ? model->ValidationRule() : 0;
        if (!request || !request->previous || !request->verify)
            rule.cut = static_cast<std::uint32_t>((allowed & (1ull << preferred)) ? preferred
                                                  : allowed                       ? std::countr_zero(allowed)
                                                                                  : 0);
        trial.validationBit = rule.cut;
        auto& result = trial.result;
        if (trial.specified && request->incremental)
        {
            const auto& base = trial.requirePair ? *request->underlying : *request->previous;
            result = base;
            result.id = result.typeId = result.keyRelationId = result.group = 0;
            result.traces.clear();
            result.traceTotal = 0;
            result.questions.clear();
        }
        result.rule = std::move(rule);
        if (result.rule.kind == Kind::Contains)
            result.parentTypeId = parentModel ? parentModel->evidence.trial : 0;
        result.purpose = purpose;
        if (request && request->previous && purpose == "REQUESTED")
            result.origin = trial.requirePair && request->underlying ? request->underlying->id : request->previous->id;
        if (!allowed)
            result.rejection = "INCOMPATIBLE_FRAMING";
    }

    void Specify(std::span<const MessageRecord> rows, Summary& search,
                 std::span<const periodic::PeriodicHypothesis> schedules,
                 const std::map<Field, std::vector<std::uint32_t>>& repeated)
    {
        const auto* model = request->typed ? childModel : nullptr;
        auto rule = *request->selector;
        if (rule.kind == Kind::Contains)
        {
            Configure(containment.emplace_back(), model, std::move(rule), "REQUESTED");
            ++search.tested;
            return;
        }
        Partition partition{model, {}};
        const auto add = [&](RelationRule spec, std::string_view purpose)
        {
            if (!request->verify)
            {
                spec.periodic = false;
                spec.schedule = {};
                if (spec.key)
                {
                    ApplySchedule(spec, repeated);
                    CounterControl(spec, LabeledRows(rows, model));
                }
                else if (model)
                    ControlOrder(std::span(&spec, 1), LabeledRows(rows, model), schedules);
            }
            Configure(partition.trials.emplace_back(), model, std::move(spec), purpose);
            ++search.tested;
        };
        add(rule, "REQUESTED");
        if (rule.secondary && !request->verify)
        {
            auto component = rule;
            component.secondary.reset();
            add(component, "CONTROL_A");
            component.key = rule.secondary;
            add(component, "CONTROL_B");
        }
        if (request->windows)
            for (unsigned w : {1u, 2u, 4u, 8u, 16u, 32u})
                if (w != rule.window)
                {
                    auto candidate = rule;
                    candidate.window = w;
                    candidate.fixedDistance = 0;
                    add(candidate, "WINDOW");
                }
        partitions.push_back(std::move(partition));
    }

    // Fit only exact ordinal progressions on discovery. Looking up by
    // ordinal, rather than by class index, distinguishes a shared clock
    // from a transaction number reused by interleaved messages.
    static std::optional<Progression> Fit(const LabeledRows& data, Field field, std::uint32_t label)
    {
        const auto mask = field.CounterMaximum();
        if (!mask)
            return {};
        std::vector<std::pair<std::uint64_t, std::uint32_t>> points;
        std::size_t origin = 0;
        std::set<std::uint32_t> distinct;
        for (std::size_t i = 0; i < data.rows.size(); ++i)
        {
            if (i && !data.Together(i - 1, i))
                origin = i;
            if (data.labels[i] != label)
                continue;
            const auto value = data.Key(i, field);
            if (!value)
                continue;
            points.emplace_back(data.rows[i].ordinal - data.rows[origin].ordinal, value.value);
            distinct.insert(value.value);
        }
        if (points.size() < 8 || distinct.size() < 4)
            return {};
        const auto [x, y] = points.front();
        for (const auto& [u, v] : points)
        {
            if (u <= x || v == y)
                continue;
            const auto gap = u - x;
            const auto step = (v - y) & *mask;
            if (step % gap)
                continue;
            Progression fit{static_cast<std::uint32_t>(y - x * (step / gap)) & *mask,
                            static_cast<std::uint32_t>(step / gap), *mask};
            if (std::ranges::all_of(points, [&](const auto& p) { return fit.Predict(p.first) == p.second; }))
                return fit;
            return {};
        }
        return {};
    }

    static void CounterControl(RelationRule& rule, const LabeledRows& data)
    {
        if (!rule.key || rule.sourceCondition.categories.size() > 1 || rule.targetCondition.categories.size() > 1)
            return;
        std::vector<Progression> fits;
        for (const auto* term : {&rule.key, &rule.secondary})
        {
            if (!*term)
                break;
            const auto a = Fit(data, (*term)->source, rule.source);
            const auto b = Fit(data, (*term)->target, rule.target);
            if (!a || !b)
                return;
            fits.push_back(*a);
            fits.push_back(*b);
        }
        rule.schedule.counters = std::move(fits);
    }

    static void ApplySchedule(RelationRule& key, const std::map<Field, std::vector<std::uint32_t>>& repeated)
    {
        if (!repeated.contains(key.key->source) || !repeated.contains(key.key->target))
            return;
        if (key.secondary && (!repeated.contains(key.secondary->source) || !repeated.contains(key.secondary->target)))
            return;
        key.periodic = true;
        key.schedule.sourceKeys = repeated.at(key.key->source);
        key.schedule.targetKeys = repeated.at(key.key->target);
        if (key.secondary)
        {
            key.schedule.secondarySource = repeated.at(key.secondary->source);
            key.schedule.secondaryTarget = repeated.at(key.secondary->target);
        }
    }

    void Freeze(std::span<const TypeModel> models, std::span<const MessageRecord> rows, Summary& search,
                std::span<const periodic::PeriodicHypothesis> schedules)
    {
        const std::span<const MessageRecord> all = rows;
        std::vector<const TypeModel*> selected;
        std::set<std::size_t> partitionsSeen;
        for (const TypeModel& model : models)
            if (partitionsSeen.insert(model.family).second)
                selected.push_back(&model);
        if (selected.size() > MessageBudget::Partitions)
        {
            selected.resize(MessageBudget::Partitions);
            search.Limit("RELATION_PARTITIONS");
        }
        if (!selected.empty())
            childModel = selected.front();
        // Global discovery also keeps a raw key comparison. An explicitly
        // bound vocabulary narrows this lane to content repeats.
        selected.push_back(nullptr);
        if (rows.size() > 512 && !(request && request->selector))
        {
            rows = rows.first(512);
            search.Limit("RELATION_DISCOVERY");
        }
        std::map<Field, std::vector<std::uint32_t>> repeated;
        for (const periodic::PeriodicHypothesis& h : schedules)
        {
            const periodic::PeriodicRule& r = h.rule;
            const Field* scalar = std::get_if<Field>(&r.selector);
            // A steadily advancing transaction key has no closed cycle.
            // Only repeated phase values can explain equality by schedule.
            if (!h.confirmed || !scalar || r.identifier || r.source || r.direction || r.phases.empty() ||
                (r.stride > 1 && r.period == r.stride) ||
                std::ranges::any_of(r.phases, [](const periodic::Phase& phase) { return !phase.known; }))
                continue;
            std::vector<std::uint32_t>& modes = repeated[*scalar];
            if (modes.empty())
                for (const periodic::Phase& phase : r.phases)
                    modes.push_back(static_cast<std::uint32_t>(phase.value));
        }
        if (request && request->selector)
        {
            Specify(rows, search, schedules, repeated);
            return;
        }
        std::size_t keysLeft = MessageBudget::Keys;
        std::size_t remaining = selected.size();
        for (const TypeModel* model : selected)
        {
            if (stop.stop_requested())
                return;
            const LabeledRows data(rows, model);
            std::vector<RelationRule> rules = DiscoverOrder(data, search);
            if (model && !rules.empty())
                ControlOrder(rules, LabeledRows(all, model), schedules);
            if (rows.size() >= 4 &&
                (model || !childModel || childModel->targets.empty() || (request && !request->typed)))
            {
                const std::size_t share = keysLeft / remaining;
                std::vector<RelationRule> keys = DiscoverKeys(data, share, search, stop, &rejected);
                for (RelationRule& key : keys)
                {
                    ApplySchedule(key, repeated);
                    CounterControl(key, data);
                }
                keysLeft -= keys.size();
                rules.append_range(std::move(keys));
            }
            --remaining;
            Partition partition{model, {}};
            for (RelationRule& rule : rules)
            {
                Configure(partition.trials.emplace_back(), model, std::move(rule), "DISCOVERED");
            }
            if (!partition.trials.empty())
                partitions.push_back(std::move(partition));
        }
        if (info.parentId)
        {
            const std::size_t sources = parentModel ? parentModel->vocabulary.size() : 1;
            const std::size_t targets = childModel ? childModel->vocabulary.size() : 1;
            if (sources > 8 || targets > 8)
                search.Limit("CONTAINMENT_TYPES");
            for (std::uint32_t a = 0; a < std::min<std::size_t>(sources, 8); ++a)
            {
                for (std::uint32_t b = 0; b < std::min<std::size_t>(targets, 8); ++b)
                {
                    ++search.tested;
                    RelationRule spec{};
                    spec.kind = Kind::Contains;
                    spec.window = 0;
                    spec.source = parentModel ? a + 1 : 0;
                    spec.target = childModel ? b + 1 : 0;
                    Configure(containment.emplace_back(), childModel, std::move(spec), "DISCOVERED");
                }
            }
        }
    }

    void Flush(bool last)
    {
        if (pending.empty())
            return;
        const std::size_t end = last ? pending.size() : pending.size() - Halo;
        for (Partition& partition : partitions)
        {
            const LabeledRows data(pending, partition.model);
            const RelationBlock block{data, begin, end, pending.front().validation, origin};
            // Compare all unique pair edges. Merely sharing a hit count or
            // the first few examples is insufficient to establish equality.
            using Pairing = std::tuple<std::size_t, std::uint32_t, std::uint32_t, std::vector<std::uint8_t>>;
            std::map<Pairing, std::size_t> pairings;
            for (Trial& trial : partition.trials)
            {
                if (stop.stop_requested())
                    return;
                if (trial.result.rule.key)
                {
                    MatchKeys(block, trial);
                    const RelationRule& rule = trial.result.rule;
                    const Pairing pairing{trial.pairingGroup, rule.source, rule.target, std::move(trial.pairs)};
                    trial.pairingGroup = pairings.try_emplace(pairing, pairings.size() + 1).first->second;
                }
                else
                    ObserveOrder(block, trial);
            }
        }
        if (last)
        {
            pending.clear();
            begin = 0;
        }
        else
        {
            // The last two horizons remain available to the next core.
            // Origins in the left halo have already contributed once.
            pending.erase(pending.begin(), pending.begin() + end - Halo);
            begin = Halo;
        }
    }

    void FinishParent()
    {
        if (!parent)
            return;
        std::uint32_t label = 0;
        if (parentModel)
        {
            type::Selection selection = type::Select(parentModel->evidence.rule, *parent);
            // A projected parent carries the single actual framing rule.
            // Check applicability in the enclosing scope before binding it.
            selection.rules = parentModel->mask;
            label = parentModel->Label(selection);
        }
        for (Trial& trial : containment)
        {
            const std::uint32_t target = trial.result.rule.target;
            RecordParent(trial, *parent, label, children[target], firstChild[target], endpoints[target],
                         childModel && children[0]);
        }
        endpoints.fill({});
        children.fill(0);
        firstChild.fill({});
        parent.reset();
    }
};

RelationDetector::RelationDetector(const ScopeInfo& info, std::span<const TypeModel> models, const TypeModel* parent,
                                   std::span<const MessageRecord> discovery, Summary& search, std::stop_token stop,
                                   std::span<const periodic::PeriodicHypothesis> schedules, const Request* request,
                                   std::span<const std::string> labels)
    : state_(std::make_unique<State>(info, stop, parent))
{
    state_->request = request;
    state_->labels = labels;
    state_->Freeze(models, discovery, search, schedules);
}

RelationDetector::~RelationDetector() = default;

void RelationDetector::Observe(const MessageRecord& row, const MessageRecord* parent)
{
    State& s = external_ ? *external_ : *state_;
    if (s.pending.empty())
        s.origin = row.ordinal;
    if (!s.pending.empty() && (row.validation != s.pending.front().validation || !row.Follows(s.pending.back())))
    {
        const bool continuous = row.Follows(s.pending.back());
        s.Flush(true);
        if (!continuous)
            s.origin = row.ordinal;
        s.FinishParent();
    }
    if (parent)
    {
        if (!s.parent)
        {
            s.parent = *parent;
            if (!s.parent->ordinal)
                s.parent->ordinal = ++s.parentCount;
            if (!s.parent->context.file && row.context.file)
                s.parent->context.file = row.context.file;
        }
        const std::uint32_t label = s.childModel ? s.childModel->Classify(row) : 0;
        if (!s.children[label]++)
        {
            s.firstChild[label] = row.raw;
            s.endpoints[label] = Locate(row, label);
        }
    }
    s.pending.push_back(row);
    if (s.pending.size() == Core + 2 * Halo)
        s.Flush(false);
}

void RelationDetector::ObserveParent(const MessageRecord& parent, std::string_view reason)
{
    auto& s = external_ ? *external_ : *state_;
    if (s.containment.empty())
        return;
    s.Flush(true);
    s.FinishParent();
    if (reason == "EMPTY_PAYLOAD")
    {
        s.parent = parent;
        s.FinishParent();
        return;
    }
    for (auto& trial : s.containment)
    {
        auto& v = parent.validation ? trial.result.validation : trial.result.discovery;
        const bool absent = reason == "LAYOUT_NOT_APPLICABLE";
        if (absent)
            ++v.notApplicable;
        else
            ++v.unknown;
        RelationExample sample{};
        sample.from = Locate(parent, 0);
        sample.source = parent.raw;
        sample.validation = parent.validation;
        sample.reason = reason;
        Decision d{};
        d.segment = parent.raw.begin;
        d.state = absent ? Outcome::Filtered : Outcome::Unknown;
        RecordDecision(trial, parent, d, sample);
        if (auto* slot = ExampleSlot(trial.result.failures, parent.validation, MessageBudget::Failures))
            *slot = sample;
    }
}

const std::map<std::string, std::uint64_t>& RelationDetector::Rejections() const
{
    return state_->rejected;
}

std::set<std::size_t> RelationDetector::RequiredBits() const
{
    std::set<std::size_t> bits;
    for (const auto& partition : state_->partitions)
        for (const auto& trial : partition.trials)
            bits.insert(trial.validationBit);
    for (const auto& trial : state_->containment)
        bits.insert(trial.validationBit);
    return bits;
}

bool RelationDetector::BeginFile(std::size_t bit)
{
    State& main = *state_;
    main.Flush(true);
    main.FinishParent();
    auto next = std::make_unique<State>(main.info, main.stop, main.parentModel);
    next->childModel = main.childModel;
    const auto copy = [&](Trial& trial, std::vector<Trial>& tests)
    {
        if (trial.validationBit != bit)
            return;
        next->originals.push_back(&trial);
        Trial& test = tests.emplace_back();
        test.result.rule = trial.result.rule;
        test.labels = trial.labels;
        test.specified = trial.specified;
        test.requirePair = trial.requirePair;
        test.trace = trial.trace;
    };
    for (auto& partition : main.partitions)
    {
        Partition output{partition.model, {}};
        for (auto& trial : partition.trials)
            copy(trial, output.trials);
        if (!output.trials.empty())
            next->partitions.push_back(std::move(output));
    }
    for (auto& trial : main.containment)
        copy(trial, next->containment);
    if (next->originals.empty())
        return false;
    external_ = std::move(next);
    return true;
}

void RelationDetector::EndFile(std::size_t file, std::string_view status)
{
    auto current = std::move(external_);
    if (status.empty())
    {
        current->Flush(true);
        current->FinishParent();
    }
    std::size_t next = 0;
    const auto finish = [&](Trial& trial)
    {
        Trial& owner = *current->originals.at(next++);
        auto& x = owner.result.external.emplace_back();
        x.file = file;
        x.framing = status.empty() ? "PASSED" : std::string(status);
        const bool typed = trial.result.rule.trial != 0;
        if (status.empty())
        {
            x.stats = std::move(trial.result.validation);
            x.examples = std::move(trial.result.examples);
            x.failures = std::move(trial.result.failures);
            x.orphans = std::move(trial.result.orphans);
            x.decisions = std::move(trial.result.decisions);
            x.limited = trial.result.limited;
            owner.result.traceTotal += trial.result.traceTotal;
            owner.result.traces.append_range(std::move(trial.result.traces));
        }
        SetOutcome(x, typed, owner.result.rule.key.has_value());
        if (owner.result.rule.key)
        {
            auto& pairs = owner.pairFiles.emplace_back(x);
            if (status.empty())
            {
                PairCounts(pairs.stats, trial, 1);
                pairs.examples = std::move(trial.uniqueExamples);
                SetOutcome(pairs, typed, true);
            }
        }
    };
    for (auto& partition : current->partitions)
        for (auto& trial : partition.trials)
            finish(trial);
    for (auto& trial : current->containment)
        finish(trial);
}

std::vector<Relationship> RelationDetector::Finish(Summary& search) &&
{
    auto& s = *state_;
    s.Flush(true);
    s.FinishParent();
    const bool reuse = s.request && s.request->incremental;
    const bool frozen = s.request && s.request->verify;
    std::vector<Trial*> ranked;
    const auto evaluate = [&](Trial& trial)
    {
        ++search.verified;
        auto& result = trial.result;
        if (!reuse && (!trial.validMask || !result.discovery.prediction.matched))
        {
            const std::string reason = trial.validMask ? "NO_DISCOVERY_MATCH" : "INCOMPATIBLE_FRAMING";
            ++s.rejected[reason];
            if (!trial.specified)
            {
                ++search.rejected;
                return;
            }
            if (!trial.validMask)
                result.rejection = reason;
            if (!result.validation.prediction.eligible && result.rule.key)
                for (const auto code : {"CHECKSUM_CONFIRMED", "TYPE_SELECTOR_OVERLAP", "TYPE_SELECTOR_DEPENDENCY",
                                        "DEPENDENT_KEY_COMPONENTS", "STRUCTURAL_FIELD", "SELECTOR_OUTSIDE_REGION"})
                    if (result.discovery.reasons.contains(code) || result.validation.reasons.contains(code))
                    {
                        result.rejection = code;
                        break;
                    }
        }
        if (result.rule.key && trial.validMask)
            result.rule.key->rules &= trial.validMask;
        if (frozen)
        {
            const auto& prior = trial.requirePair ? *s.request->underlying : *s.request->previous;
            result.significance = prior.significance;
            trial.pairSignificance = s.request->previous->significance;
            if (!reuse)
            {
                result.external = prior.external;
                for (const auto& control : prior.contrasts)
                    if (control.kind.starts_with("CONTROL_") || control.kind == "WINDOW")
                        result.contrasts.push_back(control);
            }
        }
        Evaluate(result, s.info);
        ranked.push_back(&trial);
    };
    for (auto& partition : s.partitions)
        for (auto& trial : partition.trials)
            evaluate(trial);
    for (auto& trial : s.containment)
        evaluate(trial);
    if (!frozen)
        Calibrate(ranked, search, s.stop);
    std::ranges::stable_sort(ranked, {},
                             [](const Trial* trial)
                             {
                                 const auto& r = trial->result;
                                 const auto& p = r.validation.prediction;
                                 return std::tuple{r.purpose != "REQUESTED",     r.support,
                                                   !r.rule.key.has_value(),      -r.validation.IndependentGain(),
                                                   -Rate(p.matched, p.eligible), r.rule.trial};
                             });
    std::map<std::pair<std::size_t, std::size_t>, std::vector<Field>> explanations;
    for (const auto* trial : ranked)
    {
        const auto& rule = trial->result.rule;
        if (!rule.key || rule.key->comparison == Comparison::SequenceIncrement || trial->uniqueExamples.empty())
            continue;
        auto& fields = explanations[{rule.trial, trial->pairingGroup}];
        fields.push_back(rule.key->source);
        fields.push_back(rule.key->target);
    }
    std::vector<Relationship> results;
    for (auto* trial : ranked)
    {
        auto& match = results.emplace_back(std::move(trial->result));
        if (!match.rule.key)
            continue;
        const auto& evidence = match.validation.prediction.eligible ? match.validation : match.discovery;
        if ((trial->specified && !trial->requirePair) ||
            (!trial->requirePair && (!evidence.unique || match.rule.key->comparison == Comparison::SequenceIncrement)))
        {
            if (!trial->specified)
                ++s.rejected[evidence.unique ? "SEQUENCE_INCREMENT" : "NO_UNIQUE_PAIR"];
            continue;
        }
        Relationship pair = match;
        pair.rule.kind = Kind::Pair;
        pair.questions.clear();
        if (trial->requirePair)
        {
            if (match.purpose == "REQUESTED")
                match.purpose = "UNDERLYING_FIELD_MATCH";
            if (s.request->previous)
                pair.origin = s.request->previous->id;
            match.traces.clear();
            match.traceTotal = 0;
        }
        pair.significance = trial->pairSignificance;
        pair.examples = std::move(trial->uniqueExamples);
        if (frozen)
        {
            if (reuse)
            {
                pair.discovery = s.request->previous->discovery;
                pair.validation = s.request->previous->validation;
                pair.examples = s.request->previous->examples;
            }
            pair.external = s.request->previous->external;
        }
        else
            pair.external.clear();
        pair.external.append_range(std::move(trial->pairFiles));
        const auto& fields = explanations[{match.rule.trial, trial->pairingGroup}];
        if (fields.size() > 2)
        {
            const Question question{"MULTIPLE_KEYS", "Find a transaction where the competing keys differ.", fields};
            match.questions.push_back(question);
            pair.questions.push_back(question);
        }
        if (!reuse)
        {
            PairCounts(pair.discovery, *trial, 0);
            PairCounts(pair.validation, *trial, 1);
        }
        if (pair.rule.key->comparison == Comparison::SequenceIncrement)
            pair.rejection = "SEQUENCE_INCREMENT";
        Evaluate(pair, s.info);
        results.push_back(std::move(pair));
    }
    return results;
}
} // namespace protolens::analysis::message::relation
