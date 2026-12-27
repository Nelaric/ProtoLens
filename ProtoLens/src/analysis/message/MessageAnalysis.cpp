// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Coordinate discovery, frozen replay and deterministic reduction.
 */
module protolens.analysis.message;

import std;
import protolens.analysis.engine;
import protolens.analysis.message.record;
import protolens.analysis.message.capture;
import protolens.analysis.message.replay;
import protolens.analysis.message.type;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.repeats;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message
{
namespace
{
using namespace boundary;
using namespace type;
using namespace relation;

// Child tasks borrow the frozen parent vocabulary only after the parent
// has finished writing its exclusive result slot.
struct ScopeResult
{
    ScopeInfo info;
    SearchSummary types;
    Diagnostics diagnostics;
    SearchSummary relations;
    std::vector<TypeHypothesis> partitions;
    std::vector<Relationship> links;
    std::optional<TypeModel> primary;
    std::map<std::size_t, std::size_t> ids;
    std::map<std::pair<std::size_t, std::size_t>, std::map<std::uint32_t, std::uint64_t>> childCounts;
};

// These descriptive histograms are computed after training. They cannot
// influence which parent vocabulary or child rules will be evaluated.
class ParentProfiles final
{
public:
    ParentProfiles(const ScopeResult* parent, ScopeResult& child) : parent_(parent), child_(child)
    {
    }

    void Observe(const MessageRecord& parent)
    {
        if (!current_ || parent.raw.begin != current_->raw.begin || parent.raw.end != current_->raw.end)
        {
            Finish();
            current_ = parent;
        }
        ++count_;
    }

    void Finish()
    {
        if (!current_ || !parent_)
            return;
        for (const TypeHypothesis& partition : parent_->partitions)
        {
            for (const RuleEvidence& rule : partition.rules)
            {
                if (!std::ranges::contains(rule.ruleIds, child_.info.parentRule))
                    continue;
                const Selection selection = Select(rule.rule, *current_);
                if (selection.state == Assignment::Assigned)
                {
                    const std::vector<std::uint64_t>::const_iterator found =
                        std::ranges::find(rule.values, selection.value);
                    if (found != rule.values.end())
                    {
                        const std::size_t label = found - rule.values.begin();
                        ++child_.childCounts[{rule.trial, label}][count_];
                    }
                }
                break;
            }
        }
        current_.reset();
        count_ = 0;
    }

private:
    const ScopeResult* parent_;
    ScopeResult& child_;
    std::optional<MessageRecord> current_;
    std::uint32_t count_ = 0;
};

class ScopeTask final : public Task
{
public:
    ScopeTask(const InputFile& input, const ReplayPlan& plan, ScopeResult& slot, const ScopeResult* parent,
              bool relations, std::size_t sampleBytes)
        : input_(input), plan_(plan), slot_(slot), parent_(parent), relations_(relations), sampleBytes_(sampleBytes)
    {
    }

private:
    Result<void> ValidateFiles(TypeVerifier& verifier, std::span<const TypeModel> models, std::stop_token stop) const
    {
        const CaptureContext& capture = *plan_.capture;
        std::set<std::size_t> required;
        for (const TypeModel& model : models)
            required.insert(model.ValidationRule());
        for (std::size_t i = 0; i < capture.validation.size(); ++i)
        {
            for (const std::size_t bit : required)
            {
                if (stop.stop_requested())
                    return std::unexpected(Error::From(TaskCancelled{}));
                ReplayPlan frozen = plan_;
                frozen.file = static_cast<std::uint32_t>(i + 1);
                frozen.ruleBit = bit;
                frozen.info.validationStart = 0;
                frozen.rules = {plan_.rules.at(bit)};
                frozen.info.ruleIds = {plan_.info.ruleIds.at(bit)};
                const RecordReplay replay(capture.validation[i], frozen);
                std::vector<MessageRecord> sample;
                std::size_t bytes = 0;
                const auto collect = [&](const MessageRecord& row, const MessageRecord*)
                {
                    const std::size_t size = sizeof(MessageRecord) + row.wire.size() + row.logical.size() +
                                             row.interior.size() * sizeof(Symbol);
                    if (sample.size() < MessageBudget::Samples && size <= sampleBytes_ - bytes)
                    {
                        sample.push_back(row);
                        bytes += size;
                    }
                    else
                        slot_.types.Limit("VALIDATION_SAMPLE");
                    // Continue checking every cut even after sampling stops.
                    return true;
                };
                const Result<std::uint64_t> count = replay.Visit(collect, stop);
                std::string_view status = "UNAVAILABLE";
                if (!count)
                {
                    if (count.error().As<BoundaryFailure>() != BoundaryFailure::Replay)
                        return std::unexpected(count.error());
                    sample.clear();
                    status = "FRAMING_MISMATCH";
                }
                else if (!*count && plan_.info.dimension.empty())
                    status = capture.validation[i].Size() ? "FRAMING_MISMATCH" : "INSUFFICIENT_DATA";
                verifier.Validate(capture.names[i + 1], sample, status, bit);
            }
        }
        return {};
    }

    Result<void> Execute(std::stop_token stop) const override
    {
        const RecordReplay replay(input_, plan_);
        slot_.info = plan_.info;
        std::vector<MessageRecord> training;
        std::size_t used = 0;
        const auto collect = [&](const MessageRecord& row, const MessageRecord*)
        {
            if (row.validation)
                return false;
            const std::size_t size =
                sizeof(MessageRecord) + row.wire.size() + row.logical.size() + row.interior.size() * sizeof(Symbol);
            if (training.size() >= MessageBudget::Samples || size > sampleBytes_ - used)
            {
                slot_.types.Limit("TYPE_SAMPLE");
                return false;
            }
            used += size;
            training.push_back(row);
            return true;
        };
        const Result<std::uint64_t> sampled = replay.Visit(collect, stop);
        if (!sampled)
            return std::unexpected(sampled.error());
        slot_.info.sampled = training.size();
        slot_.types.sampled = training.size();
        slot_.diagnostics.scopeId = plan_.info.id;
        const std::vector<TypeModel> models = Discover(plan_, training, slot_.types, stop, &slot_.diagnostics);
        if (!models.empty())
            slot_.primary = models.front();
        TypeVerifier verifier(plan_, models, &slot_.diagnostics, stop);
        std::optional<RelationDetector> relations;
        if (relations_)
        {
            const TypeModel* outer =
                parent_ && parent_->primary &&
                        std::ranges::contains(parent_->primary->evidence.ruleIds, plan_.info.parentRule)
                    ? &*parent_->primary
                    : nullptr;
            slot_.relations.sampled = std::min<std::size_t>(training.size(), 512);
            RepeatIndex discovery(input_, stop);
            for (MessageRecord& row : training | std::views::take(slot_.relations.sampled))
            {
                const Result<void> result = discovery.Identify(row);
                if (!result)
                    return result;
            }
            relations.emplace(slot_.info, models, outer, training, slot_.relations, stop);
        }
        std::vector<MessageRecord>().swap(training);
        RepeatIndex repeats(input_, stop);
        Result<void> compared;
        ParentProfiles profiles(parent_, slot_);
        const auto observe = [&](const MessageRecord& row, const MessageRecord* parent)
        {
            slot_.info.validation += row.validation;
            if (parent)
                profiles.Observe(*parent);
            verifier.Observe(row);
            if (relations && row.raw.Size() > MessageBudget::RepeatBytes)
            {
                MessageRecord indexed = row;
                compared = repeats.Identify(indexed);
                if (!compared)
                    return false;
                relations->Observe(indexed, parent);
            }
            else if (relations)
                relations->Observe(row, parent);
            return !stop.stop_requested();
        };
        const Result<std::uint64_t> count = replay.Visit(observe, stop);
        if (!count)
            return std::unexpected(count.error());
        if (!compared)
            return compared;
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        profiles.Finish();
        const Result<void> checked = ValidateFiles(verifier, models, stop);
        if (!checked)
            return checked;
        slot_.info.records = *count;
        slot_.partitions = std::move(verifier).Finish(slot_.types);
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        slot_.diagnostics.conclusion = Conclude(slot_.partitions, slot_.info);
        slot_.diagnostics.limits = slot_.types.limits;
        if (relations)
            slot_.links = std::move(*relations).Finish(slot_.relations);
        return {};
    }

    const InputFile& input_;
    const ReplayPlan& plan_;
    ScopeResult& slot_;
    const ScopeResult* parent_;
    bool relations_;
    std::size_t sampleBytes_;
};

void Merge(SearchSummary& total, const SearchSummary& part)
{
    total.tested += part.tested;
    total.anchored += part.anchored;
    total.shortlisted += part.shortlisted;
    total.sampled += part.sampled;
    total.verified += part.verified;
    total.rejected += part.rejected;
    for (const std::string& limit : part.limits)
        total.Limit(limit);
}

MessageStatus Status(const TypeReport& types, bool any, bool global)
{
    if (types.boundary.status == BoundaryStatus::NoSignal)
        return MessageStatus::NoSignal;
    if (types.boundary.status == BoundaryStatus::InsufficientData && types.scopes.empty())
        return MessageStatus::InsufficientData;
    if (types.scopes.empty())
        return MessageStatus::NoUsableBoundary;
    if (types.scopes.front().records < 4)
        return MessageStatus::InsufficientData;
    if (!any)
        return MessageStatus::NoCandidate;
    return global ? MessageStatus::Candidates : MessageStatus::LocalOnly;
}

void PublishLinks(RelationReport& report, ScopeResult& slot, const ScopeResult* parent, const ReplayPlan& plan)
{
    for (Relationship& link : slot.links)
    {
        if (link.rule.trial)
        {
            if (!slot.ids.contains(link.rule.trial))
                continue;
            link.typeId = slot.ids.at(link.rule.trial);
            const TypeHypothesis& partition = report.types.hypotheses.at(link.typeId - 1);
            link.support = std::max(link.support, partition.support);
            if (link.rule.source && link.rule.kind != Kind::Contains)
                link.support = std::max(link.support, partition.types.at(link.rule.source - 1).support);
            if (link.rule.target)
                link.support = std::max(link.support, partition.types.at(link.rule.target - 1).support);
        }
        if (link.parentTypeId)
        {
            if (!parent || !parent->ids.contains(link.parentTypeId))
                continue;
            link.parentTypeId = parent->ids.at(link.parentTypeId);
            const TypeHypothesis& outer = report.types.hypotheses.at(link.parentTypeId - 1);
            link.support = std::max(link.support, outer.types.at(link.rule.source - 1).support);
        }
        if (link.rule.key)
            link.support = std::max(link.support, plan.Strength(link.rule.key->rules));
        link.id = report.relationships.size() + 1;
        if (link.rule.kind == Kind::Pair)
            link.keyRelationId = link.id - 1;
        report.relationships.push_back(std::move(link));
    }
}

// Local messages and children have their own conclusions. A supported
// child grammar cannot establish a type for its outer envelope.
Conclusion Overall(const TypeReport& report)
{
    for (const TypeHypothesis& h : report.hypotheses)
    {
        const ScopeInfo& scope = report.scopes.at(h.scopeId - 1);
        if (!scope.local && !scope.parentId && scope.dimension.empty() && h.support != Support::Weak)
            return report.diagnostics.at(scope.id - 1).conclusion;
    }
    Conclusion result = Conclusion::InsufficientData;
    for (const ScopeInfo& scope : report.scopes)
    {
        if (scope.local || scope.parentId || !scope.dimension.empty())
            continue;
        const Conclusion local = report.diagnostics.at(scope.id - 1).conclusion;
        if (local == Conclusion::Candidates ||
            (result == Conclusion::InsufficientData && local == Conclusion::NoTypeEvidence))
            result = local;
    }
    return result;
}

Result<RelationReport> Analyze(const AnalysisEngine& engine, const MessageRequest& request, bool includeRelations)
{
    const BoundaryDetector detector(engine);
    Result<FramedInput> input = detector.Inspect({request.input, request.maxPeriod});
    if (!input)
        return std::unexpected(input.error());
    RelationReport report{};
    TypeReport& types = report.types;
    types.boundary = std::move(input->report);
    const Result<CaptureContext> capture =
        CaptureContext::Open(request.input, input->input.Size(), request.validate, request.context);
    if (!capture)
        return std::unexpected(capture.error());
    types.files = capture->names;
    for (const std::vector<CaptureInterval>& ranges : capture->intervals)
        types.contextRanges.push_back(ranges.size());
    const Result<std::vector<ReplayPlan>> selected =
        ReplayPlan::WithContext(types.boundary, types.search, *capture, detector, input->input);
    if (!selected)
        return std::unexpected(selected.error());
    const std::vector<ReplayPlan>& plans = *selected;
    std::vector<ScopeResult> slots(plans.size());
    if (!plans.empty())
    {
        TaskPlan graph;
        std::map<std::size_t, std::optional<TaskHandle>> lanes;
        for (const ReplayPlan& plan : plans)
            lanes.try_emplace((plan.info.boundaryId - 1) % MessageBudget::Groups);
        // Allocate the discovery allowance by logical lane, never by
        // thread count or completion order. Children reuse a released slot.
        const std::size_t share = MessageBudget::Bytes / lanes.size();
        for (const ReplayPlan& plan : plans)
        {
            const std::size_t parent = plan.info.parentId;
            std::optional<TaskHandle>& lane = lanes.at((plan.info.boundaryId - 1) % MessageBudget::Groups);
            // Process descendants in preorder on the same lane to bound
            // simultaneous samples regardless of pool size or tree depth.
            const std::span<const TaskHandle> before =
                lane ? std::span<const TaskHandle>(&*lane, 1) : std::span<const TaskHandle>{};
            lane = graph.EmplaceTask<ScopeTask>(before, input->input, plan, slots[plan.info.id - 1],
                                                parent ? &slots[parent - 1] : nullptr, includeRelations, share);
        }
        const Result<void> result = engine.Submit(std::move(graph)).Get();
        if (!result)
            return std::unexpected(result.error());
    }
    if (!input->input.Unchanged() || !capture->Unchanged())
        return std::unexpected(Error::From(BoundaryFailure::Changed));
    bool globalTypes = false;
    bool globalRelations = false;
    for (ScopeResult& slot : slots)
    {
        Merge(types.search, slot.types);
        Merge(report.search, slot.relations);
        types.scopes.push_back(slot.info);
        types.diagnostics.push_back(std::move(slot.diagnostics));
        for (TypeHypothesis& hypothesis : slot.partitions)
        {
            globalTypes |= !slot.info.local && !slot.info.parentId;
            types.hypotheses.push_back(std::move(hypothesis));
        }
    }
    // Rank partitions before assigning IDs. A usable global interpretation
    // must remain visible even when the first boundary explanation is weak.
    const auto scopeOrder = [&](std::size_t id)
    {
        const ScopeInfo& info = types.scopes.at(id - 1);
        const FramingRegion& region = types.boundary.hypotheses.at(info.boundaryId - 1).region;
        return std::tuple{info.local, !info.path.empty(), region.lengths.total != types.boundary.sizeBytes, info.id};
    };
    std::ranges::stable_sort(types.hypotheses, {},
                             [&](const TypeHypothesis& h)
                             {
                                 const auto [local, nested, partial, id] = scopeOrder(h.scopeId);
                                 // Preserve the within-scope ranking used by Conclude. The
                                 // upstream cap is already reflected in effective support.
                                 return std::tuple{local || nested, h.support, partial, -h.validation.independentGain,
                                                   id};
                             });
    std::size_t typeId = 0;
    for (TypeHypothesis& h : types.hypotheses)
    {
        h.id = ++typeId;
        for (const RuleEvidence& rule : h.rules)
            slots.at(h.scopeId - 1).ids.emplace(rule.trial, h.id);
    }
    for (ScopeResult& child : slots)
    {
        if (!child.info.parentId)
            continue;
        const ScopeResult& parent = slots.at(child.info.parentId - 1);
        for (auto& [key, counts] : child.childCounts)
        {
            const std::size_t id = parent.ids.at(key.first);
            MessageType& owner = types.hypotheses.at(id - 1).types.at(key.second);
            owner.children.push_back({child.info.id, std::move(counts)});
        }
    }
    std::vector<ScopeResult*> ordered;
    for (ScopeResult& slot : slots)
        ordered.push_back(&slot);
    std::ranges::stable_sort(ordered, {},
                             [&](const ScopeResult* slot)
                             {
                                 Support support = Support::Weak;
                                 for (const auto& [trial, id] : slot->ids)
                                     support = std::min(support, types.hypotheses[id - 1].support);
                                 return std::tuple{support, scopeOrder(slot->info.id)};
                             });
    for (ScopeResult* result : ordered)
    {
        ScopeResult& slot = *result;
        const std::size_t old = report.relationships.size();
        PublishLinks(report, slot, slot.info.parentId ? &slots[slot.info.parentId - 1] : nullptr,
                     plans[slot.info.id - 1]);
        globalRelations |= report.relationships.size() != old && !slot.info.local;
    }
    types.status = Status(types, !types.hypotheses.empty(), globalTypes);
    types.conclusion = Overall(types);
    report.status = Status(types, !report.relationships.empty(), globalRelations);
    return report;
}
} // namespace

Result<boundary::BoundaryReport> MessageAnalysis::AnalyzeBoundary(const boundary::BoundaryRequest& request) const
{
    return boundary::BoundaryDetector(engine_).Run(request);
}

Result<type::TypeReport> MessageAnalysis::AnalyzeType(const MessageRequest& request) const
{
    Result<relation::RelationReport> report = Analyze(engine_, request, false);
    if (!report)
        return std::unexpected(report.error());
    return std::move(report->types);
}

Result<relation::RelationReport> MessageAnalysis::AnalyzeRelation(const MessageRequest& request) const
{
    return Analyze(engine_, request, true);
}
} // namespace protolens::analysis::message
