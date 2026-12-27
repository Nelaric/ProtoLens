// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Freeze per-partition relations and retain complete windows.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.type;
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
    if (p.eligible < 16 || p.controls < 16 || p.Gain() < 0.2 || rate < 0.8 || result.rule.periodic ||
        (key && data.distinct < 8) || Rate(p.eligible, p.eligible + data.unknown) < 0.8)
        return Support::Weak;
    if (p.eligible >= 64 && p.controls >= 64 && p.Gain() >= 0.35 && rate >= 0.95 && (!key || data.distinct >= 32))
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
            questions.push_back(
                {"DIRECTION_UNKNOWN", "Capture independent direction metadata before assigning roles.", {}});
            if (data.distances.size() == 1)
                questions.push_back(
                    {"ORDER_OR_KEY", "Overlap multiple transactions and change their completion order.", {}});
        }
    }
    if (result.rule.periodic || info.periodic)
    {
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

void RecordParent(Trial& trial, const MessageRecord& parent, std::uint32_t parentLabel, unsigned count, ByteRange first)
{
    Relationship& result = trial.result;
    RelationEvidence& data = parent.validation ? result.validation : result.discovery;
    Prediction& p = data.prediction;
    if (result.rule.source && !parentLabel)
    {
        ++data.unknown;
        return;
    }
    if (result.rule.source != parentLabel)
    {
        ++p.controls;
        p.background += count != 0;
        return;
    }
    ++p.eligible;
    p.matched += count != 0;
    ++data.counts[count];
    if (count)
    {
        if (RelationExample* example = ExampleSlot(result.examples, parent.validation))
            *example = {parent.raw, first, {}, {}, 0, {}, {}, {}, parent.validation};
    }
    else
    {
        ++data.unmatched;
        if (RelationExample* example = ExampleSlot(result.failures, parent.validation, MessageBudget::Failures))
            *example = {parent.raw, {}, {}, {}, 0, {}, {}, "CHILD_ABSENT", parent.validation};
    }
}
} // namespace

struct RelationDetector::State
{
    ScopeInfo info;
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

    State(const ScopeInfo& scope, std::stop_token token, const TypeModel* outer)
        : info(scope), stop(token), parentModel(outer)
    {
        pending.reserve(Core + 2 * Halo);
    }

    void Freeze(std::span<const TypeModel> models, std::span<const MessageRecord> rows, Summary& search)
    {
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
        // A raw lane is always available for repeats and for field matches
        // when there is no usable type partition.
        selected.push_back(nullptr);
        if (rows.size() > 512)
        {
            rows = rows.first(512);
            search.Limit("RELATION_DISCOVERY");
        }
        std::size_t keysLeft = MessageBudget::Keys;
        std::size_t remaining = selected.size();
        for (const TypeModel* model : selected)
        {
            if (stop.stop_requested())
                return;
            const LabeledRows data(rows, model);
            std::vector<RelationRule> rules = DiscoverOrder(data, search);
            if (rows.size() >= 4 && (model || !childModel || !childModel->predictor))
            {
                const std::size_t share = keysLeft / remaining;
                std::vector<RelationRule> keys = DiscoverKeys(data, share, search, stop);
                keysLeft -= keys.size();
                rules.append_range(std::move(keys));
            }
            --remaining;
            Partition partition{model, {}};
            for (RelationRule& rule : rules)
            {
                Trial& trial = partition.trials.emplace_back();
                trial.result.rule = std::move(rule);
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
                    Relationship& result = containment.emplace_back().result;
                    result.rule.kind = Kind::Contains;
                    result.rule.window = 0;
                    result.rule.source = parentModel ? a + 1 : 0;
                    result.rule.target = childModel ? b + 1 : 0;
                    result.parentTypeId = parentModel ? parentModel->evidence.trial : 0;
                    result.rule.trial = childModel ? childModel->evidence.trial : 0;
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
            const RelationBlock block{data, begin, end, pending.front().validation};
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
            RecordParent(trial, *parent, label, children[target], firstChild[target]);
        }
        children.fill(0);
        firstChild.fill({});
        parent.reset();
    }
};

RelationDetector::RelationDetector(const ScopeInfo& info, std::span<const TypeModel> models, const TypeModel* parent,
                                   std::span<const MessageRecord> discovery, Summary& search, std::stop_token stop)
    : state_(std::make_unique<State>(info, stop, parent))
{
    state_->Freeze(models, discovery, search);
}

RelationDetector::~RelationDetector() = default;

void RelationDetector::Observe(const MessageRecord& row, const MessageRecord* parent)
{
    State& s = *state_;
    if (!s.pending.empty() &&
        (row.validation != s.pending.front().validation || row.parent.begin != s.pending.front().parent.begin ||
         row.parent.end != s.pending.front().parent.end))
    {
        s.Flush(true);
        s.FinishParent();
    }
    if (parent)
    {
        if (!s.parent)
            s.parent = *parent;
        const std::uint32_t label = s.childModel ? s.childModel->Classify(row) : 0;
        if (!s.children[label]++)
            s.firstChild[label] = row.raw;
    }
    s.pending.push_back(row);
    if (s.pending.size() == Core + 2 * Halo)
        s.Flush(false);
}

std::vector<Relationship> RelationDetector::Finish(Summary& search) &&
{
    State& s = *state_;
    s.Flush(true);
    s.FinishParent();
    std::vector<Trial*> ranked;
    const auto evaluate = [&](Trial& trial)
    {
        ++search.verified;
        Relationship& result = trial.result;
        if (!trial.validMask || !result.discovery.prediction.matched)
        {
            ++search.rejected;
            return;
        }
        if (result.rule.key)
            result.rule.key->rules &= trial.validMask;
        Evaluate(result, s.info);
        ranked.push_back(&trial);
    };
    for (Partition& partition : s.partitions)
        for (Trial& trial : partition.trials)
            evaluate(trial);
    for (Trial& trial : s.containment)
        evaluate(trial);
    std::ranges::stable_sort(ranked, {},
                             [](const Trial* trial)
                             {
                                 const Relationship& r = trial->result;
                                 const Prediction& p = r.validation.prediction;
                                 return std::tuple{r.support, !r.rule.key.has_value(), -p.Gain(),
                                                   -Rate(p.matched, p.eligible), r.rule.trial};
                             });
    std::map<std::pair<std::size_t, std::size_t>, std::vector<Field>> explanations;
    for (const Trial* trial : ranked)
    {
        const RelationRule& rule = trial->result.rule;
        if (!rule.key || rule.key->comparison == Comparison::SequenceIncrement || trial->uniqueExamples.empty())
            continue;
        std::vector<Field>& fields = explanations[{rule.trial, trial->pairingGroup}];
        fields.push_back(rule.key->source);
        fields.push_back(rule.key->target);
    }
    std::vector<Relationship> results;
    for (Trial* trial : ranked)
    {
        Relationship& match = results.emplace_back(std::move(trial->result));
        if (!match.rule.key)
            continue;
        const RelationEvidence& evidence = match.validation.prediction.eligible ? match.validation : match.discovery;
        if (match.rule.key->comparison == Comparison::SequenceIncrement || !evidence.unique)
            continue;
        Relationship pair = match;
        pair.rule.kind = Kind::Pair;
        pair.questions.clear();
        pair.examples = std::move(trial->uniqueExamples);
        const std::vector<Field>& fields = explanations[{match.rule.trial, trial->pairingGroup}];
        if (fields.size() > 2)
        {
            const Question question{"MULTIPLE_KEYS", "Find a transaction where the competing keys differ.", fields};
            match.questions.push_back(question);
            pair.questions.push_back(question);
        }
        for (std::size_t index = 0; index < 2; ++index)
        {
            RelationEvidence& counts = index ? pair.validation : pair.discovery;
            counts.prediction.matched = counts.unique;
            counts.distances = std::move(trial->uniqueDistances[index]);
            counts.counts.clear();
            if (counts.unique)
                counts.counts[1] = counts.unique;
            if (counts.prediction.eligible > counts.unique)
                counts.counts[0] = counts.prediction.eligible - counts.unique;
            counts.distinct = trial->uniqueKeys[index].size();
            counts.distinctLimited = trial->keysLimited[index];
        }
        Evaluate(pair, s.info);
        results.push_back(std::move(pair));
    }
    return results;
}
} // namespace protolens::analysis::message::relation
