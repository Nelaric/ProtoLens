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
import protolens.analysis.message.run;
import protolens.analysis.message.run.signal;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.validation;
import protolens.analysis.message.checksum;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.periodic;
import protolens.analysis.message.periodic.report;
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

enum class Layer
{
    Checksum,
    Periodic,
    Type,
    Relation
};

struct AnalysisResults
{
    RunState state;
    RelationReport relation;
    periodic::PeriodicReport periodic;
    checksum::ChecksumReport checksum;
};

// Child tasks borrow the frozen parent vocabulary only after the parent
// has finished writing its exclusive result slot.
struct ScopeResult
{
    ScopeInfo info;
    ScopeCache cache;
    std::vector<RuleAudit> audits;
    SignalScope checksums;
    SignalScope periods;
    std::vector<checksum::ChecksumHypothesis> constraints;
    std::vector<periodic::PeriodicHypothesis> schedules;
    SearchSummary types;
    Diagnostics diagnostics;
    SearchSummary relations;
    std::vector<TypeHypothesis> partitions;
    std::map<std::string, std::uint64_t> rejected;
    std::vector<Relationship> links;
    std::optional<TypeModel> primary;
    std::map<std::size_t, std::size_t> ids;
    std::map<std::pair<std::size_t, std::size_t>, std::map<std::uint32_t, std::uint64_t>> childCounts;
};

void SummarizeSignals(ScopeResult& slot)
{
    Diagnostics& d = slot.diagnostics;
    for (const checksum::ChecksumHypothesis& h : slot.constraints)
    {
        SignalEvidence& evidence = d.signals.emplace_back();
        evidence.scopeTrial = h.scopeTrial;
        evidence.family = "CHECKSUM";
        evidence.method = checksum::Profiles()[h.rule.profile].name;
        evidence.conclusion = h.conclusion;
        evidence.confirmed = h.confirmed;
        evidence.matched = h.validation.matched;
        evidence.comparable = h.validation.comparable;
        evidence.support = h.support;
        evidence.reasons = h.reasons;
        if (!h.examples.empty())
            evidence.storage = h.examples.front().storage;
        if (h.confirmed && h.conclusion == "INCONSISTENT")
            evidence.reasons.push_back("FROZEN_EXCLUSION_CONTRADICTED");
    }
    for (const periodic::PeriodicHypothesis& h : slot.schedules)
    {
        SignalEvidence& evidence = d.signals.emplace_back();
        evidence.scopeTrial = h.scopeTrial;
        evidence.family = "PERIODIC";
        evidence.method = h.role;
        evidence.axis = h.rule.axis == periodic::Axis::Timestamp ? "TIMESTAMP" : "RECORD_ORDINAL";
        evidence.period = h.rule.period;
        evidence.identifier = h.rule.identifier;
        evidence.selector = h.rule.selector;
        evidence.conclusion = h.conclusion;
        evidence.confirmed = h.confirmed;
        evidence.matched = h.validation.matched;
        evidence.comparable = h.validation.comparable;
        evidence.support = h.support;
        evidence.reasons = h.reasons;
    }
    for (const SignalScope* signal : {&slot.checksums, &slot.periods})
        for (const std::string& limit : signal->search.limits)
            slot.types.Limit(limit);
}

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
    ScopeTask(const InputFile& input, const ReplayPlan& plan, ScopeResult& slot, const ScopeResult* parent, Layer layer,
              std::size_t sampleBytes, const RunRequest* operation, const RunState* state)
        : input_(input), plan_(plan), slot_(slot), parent_(parent), layer_(layer), sampleBytes_(sampleBytes),
          operation_(operation), state_(state)
    {
    }

private:
    void SaveCoverage(std::span<const MessageRecord> rows) const
    {
        std::uint64_t maximum = 0;
        for (const MessageRecord& row : rows)
            maximum = std::max(maximum, row.length);
        std::vector<ByteRange>& covered = slot_.cache.searched;
        const auto add = [&](std::uint64_t begin, std::uint64_t end)
        {
            if (begin < end)
                covered.push_back({begin, end});
        };
        if (plan_.window && !plan_.window->ranges.empty())
        {
            for (const auto& field : plan_.window->starts)
                if (field.anchor == Anchor::RecordStart && field.offset >= 0 &&
                    static_cast<unsigned>(field.offset) < maximum && plan_.window->Contains(field.offset))
                    add(field.offset, field.offset + 1);
        }
        else
            add(0, std::min<std::uint64_t>(32, maximum));
        std::ranges::sort(covered, {}, &ByteRange::begin);
        std::vector<ByteRange> merged;
        for (ByteRange part : covered)
        {
            if (!merged.empty() && merged.back().end >= part.begin)
                merged.back().end = std::max(merged.back().end, part.end);
            else
                merged.push_back(part);
        }
        covered = std::move(merged);
        if (operation_->selector || !operation_->verify.empty() || !plan_.window)
            return;
        for (const ByteRange part : plan_.window->ranges)
        {
            const std::uint64_t end = std::min(maximum, part.end);
            if (part.begin < end &&
                !std::ranges::any_of(covered, [&](ByteRange c) { return c.begin <= part.begin && c.end >= end; }))
                slot_.types.Limit("FIELD_POSITION_BUDGET");
        }
    }

    Result<void> ValidateFiles(TypeVerifier& verifier, std::span<const TypeModel> models,
                               checksum::ChecksumDetector& checks, std::optional<periodic::PeriodicDetector>& periods,
                               std::optional<RelationDetector>& relations, std::stop_token stop) const
    {
        const CaptureContext& capture = *plan_.capture;
        std::set<std::size_t> required;
        for (const TypeModel& model : models)
            required.insert(model.ValidationRule());
        if (relations)
            required.merge(relations->RequiredBits());
        if (slot_.cache.primaryReused)
            for (const auto& h : operation_->parent->state.scopes.at(plan_.info.id - 1).checksums)
                required.insert(h.rule.bit);
        for (const checksum::ChecksumHypothesis& h : checks.Frozen())
        {
            required.insert(h.rule.bit);
            for (const checksum::Alternative& alternative : h.alternatives)
                required.insert(alternative.rule.bit);
        }
        if (periods)
            for (const periodic::PeriodicHypothesis& h : periods->Frozen())
                required.insert(h.rule.bit);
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
                const RecordReplay replay(capture.validation[i], frozen); // Borrows the per-file observer.
                std::vector<MessageRecord> sample;
                std::size_t bytes = 0;
                const bool score = relations && relations->BeginFile(bit);
                if (score && !frozen.path.empty())
                    frozen.parentGap = [&](const MessageRecord& parent, std::string_view reason)
                    { relations->ObserveParent(parent, reason); };
                RepeatIndex repeated(capture.validation[i], stop);
                Result<void> observed;
                const auto collect = [&](const MessageRecord& row, const MessageRecord* parent)
                {
                    if (score)
                    {
                        // Keep streaming past the upstream sample cap. The
                        // relation detector needs true unbroken windows.
                        MessageRecord copy = row;
                        observed = checks.Protect(copy, &capture.validation[i]);
                        if (!observed)
                            return false;
                        if (copy.raw.Size() > MessageBudget::RepeatBytes)
                        {
                            observed = repeated.Identify(copy);
                            if (!observed)
                                return false;
                        }
                        copy.restricted = plan_.window && !plan_.window->ranges.empty();
                        relations->Observe(copy, parent);
                    }
                    const std::size_t size = row.RetainedBytes();
                    if (sample.size() < MessageBudget::Samples && size <= sampleBytes_ - bytes)
                    {
                        sample.push_back(row);
                        bytes += size;
                    }
                    else
                    {
                        slot_.types.Limit("VALIDATION_SAMPLE");
                        slot_.checksums.search.Limit("VALIDATION_SAMPLE");
                        slot_.periods.search.Limit("VALIDATION_SAMPLE");
                    }
                    // Continue checking every cut even after sampling stops.
                    return true;
                };
                const Result<std::uint64_t> count = replay.Visit(collect, stop);
                if (!observed)
                    return observed;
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
                if (score)
                    relations->EndFile(i + 2 + plan_.priorFiles, count && *count ? std::string_view{} : status);
                const std::string& name = capture.names[i + 1];
                const Result<void> checked = checks.Validate(name, &capture.validation[i], sample, status, bit);
                if (!checked)
                    return checked;
                if (periods)
                {
                    for (MessageRecord& row : sample)
                    {
                        const Result<void> protectedRow = checks.Protect(row, &capture.validation[i]);
                        if (!protectedRow)
                            return protectedRow;
                    }
                    periods->Validate(name, sample, status, bit);
                }
                for (auto& row : sample)
                    row.restricted = plan_.window && !plan_.window->ranges.empty();
                if (!models.empty())
                    verifier.Validate(name, sample, status, bit);
            }
        }
        return {};
    }

    Result<void> Execute(std::stop_token stop) const override
    {
        ReplayPlan observedPlan = plan_;
        const RecordReplay replay(input_, observedPlan);
        slot_.info = plan_.info;
        const ScopeCache* previous = nullptr;
        if (operation_ && operation_->parent && state_->boundaryReused)
        {
            const auto& prior = operation_->parent->state.scopes.at(plan_.info.id - 1);
            if (prior.active)
                previous = &prior;
        }
        ScopeCache& cache = slot_.cache;
        const bool frozen = operation_ && (!operation_->rules.empty() || operation_->verify == "RAW");
        // A published partition already owns all primary measurements. Only
        // an explicit reproduction or a changed hypothesis needs primary replay.
        const bool incremental =
            previous && frozen && (layer_ == Layer::Type || operation_->links.incremental) &&
            !plan_.capture->validation.empty() &&
            (operation_->actionKind.empty() || operation_->actionKind == "VALIDATE_EXTERNAL" ||
             operation_->actionKind == "DISAMBIGUATE_RULES") &&
            std::ranges::all_of(operation_->rules, [&](std::size_t id)
                                { return operation_->parent->report.audits.at(id - 1).hypothesis != 0; });
        cache.primaryReused = incremental;
        const bool reuseDiscovery =
            incremental || (previous && frozen && (layer_ == Layer::Type || operation_->links.verify) &&
                            plan_.capture->validation.empty() && operation_->actionKind != "CONDITIONAL_TYPE_ANALYSIS");
        std::vector<MessageRecord> training;
        std::size_t used = 0;
        const auto collect = [&](const MessageRecord& row, const MessageRecord*)
        {
            if (row.validation)
                return false;
            const std::size_t size = row.RetainedBytes();
            if (training.size() >= MessageBudget::Samples || size > sampleBytes_ - used)
            {
                slot_.types.Limit("TYPE_SAMPLE");
                slot_.checksums.search.Limit("CHECKSUM_SAMPLE");
                slot_.periods.search.Limit("PERIODIC_SAMPLE");
                return false;
            }
            used += size;
            training.push_back(row);
            return true;
        };
        const Result<std::uint64_t> sampled = reuseDiscovery ? Result<std::uint64_t>{0} : replay.Visit(collect, stop);
        if (!sampled)
            return std::unexpected(sampled.error());
        if (incremental)
            slot_.info = operation_->parent->report.scopes.at(plan_.info.id - 1);
        else if (reuseDiscovery)
            slot_.info.sampled = operation_->parent->report.scopes.at(plan_.info.id - 1).sampled;
        else
            slot_.info.sampled = training.size();
        slot_.types.sampled = training.size();
        slot_.diagnostics.scopeId = plan_.info.id;
        const bool reuseGraph = previous && operation_->parent->state.window.starts == state_->window.starts &&
                                operation_->parent->state.window.extra == state_->window.extra;
        const bool retainChecks = previous && (incremental || plan_.capture->validation.empty());
        const bool retainPeriods = reuseGraph;
        std::optional<SignalReplay> signal;
        if (previous && (operation_->actionKind == "VERIFY_CHECKSUM_REGION" ||
                         operation_->actionKind == "VERIFY_PERIODIC_IDENTIFIER"))
            signal.emplace(*operation_, *previous, plan_, input_, stop);
        checksum::ChecksumDetector checks(plan_, &input_, slot_.checksums, stop);
        if (retainChecks)
        {
            slot_.checksums = previous->checksumSearch;
            checks.Restore(previous->protection);
            if (incremental)
                checks.Extend(previous->checksums);
        }
        else
        {
            const Result<void> detected = checks.Discover(training, previous ? &previous->nominees : nullptr);
            if (!detected)
                return detected;
        }
        std::optional<periodic::PeriodicDetector> periods;
        std::vector<TypeModel> models;
        const bool restricted = plan_.window && !plan_.window->ranges.empty();
        if (layer_ != Layer::Checksum)
        {
            for (MessageRecord& row : training)
            {
                const auto protectedRow = checks.Protect(row);
                if (!protectedRow)
                    return protectedRow;
            }
            std::shared_ptr<FieldAnalysis> fields;
            if (reuseGraph)
            {
                fields = std::make_shared<FieldAnalysis>(previous->graph);
                const auto& prior = operation_->parent->report.diagnostics.at(plan_.info.id - 1);
                slot_.diagnostics.roles = prior.roles;
                std::erase_if(slot_.diagnostics.roles,
                              [](const RoleEvidence& role) { return role.basis == "FRAMING_LENGTH"; });
                slot_.diagnostics.dependencies = prior.dependencies;
                if (!incremental)
                    for (auto& dependency : slot_.diagnostics.dependencies)
                    {
                        dependency.checks = dependency.hits = 0;
                        dependency.failures.clear();
                    }
                for (const auto& limit : prior.limits)
                    if (limit.starts_with("DEPENDENCY_"))
                        slot_.types.Limit(limit);
            }
            else
                fields = std::make_shared<FieldAnalysis>(training, slot_.diagnostics, slot_.types, stop, &checks);
            if (retainPeriods)
            {
                slot_.periods = previous->periodicSearch;
                periods.emplace(plan_, previous->periods, slot_.periods, stop);
            }
            else
                periods.emplace(plan_, training, *fields, slot_.periods, stop);
            if (layer_ != Layer::Periodic)
            {
                if (!reuseGraph)
                    fields->Periods(training, periods->Frozen(), slot_.diagnostics);
                for (MessageRecord& row : training)
                    row.restricted = restricted;
                if (frozen)
                {
                    const auto& prior = operation_->parent->report.diagnostics.at(plan_.info.id - 1);
                    for (const auto& role : prior.roles)
                        if (role.basis == "FRAMING_LENGTH")
                            slot_.diagnostics.roles.push_back(role);
                    for (const auto id : operation_->rules)
                    {
                        const auto& audit = operation_->parent->report.audits.at(id - 1);
                        if (audit.scopeId != plan_.info.id)
                            continue;
                        TypeModel model = previous->models.at(audit.rule.trial - 1);
                        model.fields = fields;
                        model.calibration = audit.validation.permutation;
                        model.evidence.trial = models.size() + 1;
                        model.origin = id;
                        model.parentHypothesis = audit.hypothesis;
                        model.priorFailures = audit.externalFailures;
                        model.comparisonRun =
                            audit.comparisonRun.empty() ? operation_->parent->state.id : audit.comparisonRun;
                        model.purpose = "REPLAY";
                        model.evidence.external = audit.rule.external;
                        std::erase_if(model.checks,
                                      [](const ValidationCheck& check) { return check.kind == "CROSS_FILE"; });
                        model.checks.append_range(audit.rule.external);
                        if (operation_->actionKind == "CONDITIONAL_TYPE_ANALYSIS")
                        {
                            cache.priorGain = audit.validation.independentGain;
                            Condition(model, training, operation_->phase);
                        }
                        else if (model.phaseControl)
                            cache.priorGain = previous->priorGain;
                        models.push_back(std::move(model));
                    }
                }
                else if (operation_ && operation_->selector)
                    models = Specify(plan_, training, *operation_->selector, slot_.types, slot_.diagnostics,
                                     slot_.audits, fields, stop);
                else if (!(layer_ == Layer::Relation && operation_ && operation_->links.selector &&
                           !operation_->links.typed))
                    models = Discover(plan_, training, slot_.types, stop, &slot_.diagnostics, fields);
                if (operation_)
                {
                    for (auto& model : models)
                        model.exploratory = state_->adaptive;
                    cache.graph = fields->Graph();
                    cache.graphReused = reuseGraph;
                    cache.signalsReused = previous && retainPeriods;
                    cache.nominees = retainChecks ? previous->nominees : checks.Nominees();
                    cache.protection.assign(checks.Frozen().begin(), checks.Frozen().end());
                    if (reuseDiscovery)
                        cache.searched = previous->searched;
                    else
                        SaveCoverage(training);
                }
            }
        }
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        if (!models.empty())
            slot_.primary = models.front();
        TypeVerifier verifier(plan_, models, &slot_.diagnostics, stop);
        if (incremental)
            verifier.RestorePrimary(operation_->parent->report);
        std::optional<RelationDetector> relations;
        if (layer_ == Layer::Relation && operation_->links.parentScope != slot_.info.id)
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
            if (operation_->links.parentScope && !outer)
                return std::unexpected(Error::From(RunFailure::Scope));
            relations.emplace(slot_.info, models, outer, training, slot_.relations, stop, periods->Frozen(),
                              &operation_->links, plan_.capture->labels);
            if (!plan_.path.empty())
                observedPlan.parentGap = [&](const MessageRecord& parent, std::string_view reason)
                { relations->ObserveParent(parent, reason); };
        }
        std::vector<MessageRecord>().swap(training);
        RepeatIndex repeats(input_, stop);
        Result<void> compared;
        ParentProfiles profiles(parent_, slot_);
        const bool protectedFields = std::ranges::any_of(checks.Frozen(), &checksum::ChecksumHypothesis::confirmed);
        const auto observe = [&](const MessageRecord& original, const MessageRecord* parent)
        {
            slot_.info.validation += original.validation;
            if (!retainChecks)
                compared = checks.Observe(original);
            if (!compared)
                return false;
            if (!periods)
                return !stop.stop_requested();
            std::optional<MessageRecord> copy;
            if (protectedFields || restricted || (relations && original.raw.Size() > MessageBudget::RepeatBytes))
                copy = original;
            if (protectedFields)
            {
                compared = checks.Protect(*copy);
                if (!compared)
                    return false;
            }
            const MessageRecord& row = copy ? *copy : original;
            if (signal)
            {
                compared = signal->Observe(row);
                if (!compared)
                    return false;
            }
            periods->Observe(row);
            if (layer_ == Layer::Periodic)
                return !stop.stop_requested();
            if (parent)
                profiles.Observe(*parent);
            if (restricted)
                copy->restricted = true;
            verifier.Observe(row);
            if (relations)
            {
                if (row.raw.Size() > MessageBudget::RepeatBytes)
                {
                    compared = repeats.Identify(*copy);
                    if (!compared)
                        return false;
                }
                relations->Observe(row, parent);
            }
            return !stop.stop_requested();
        };
        const Result<std::uint64_t> count =
            incremental ? Result<std::uint64_t>{slot_.info.records} : replay.Visit(observe, stop);
        if (!count)
            return std::unexpected(count.error());
        if (!compared)
            return compared;
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        profiles.Finish();
        if (signal)
            cache.review = std::move(*signal).Finish();
        const Result<void> checked = ValidateFiles(verifier, models, checks, periods, relations, stop);
        if (!checked)
            return checked;
        slot_.info.records = *count;
        slot_.constraints = retainChecks && !incremental ? previous->checksums : std::move(checks).Finish();
        if (periods)
            slot_.schedules = std::move(*periods).Finish();
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        if (layer_ == Layer::Checksum || layer_ == Layer::Periodic)
            return {};
        SummarizeSignals(slot_);
        slot_.partitions = std::move(verifier).Finish(slot_.types, &slot_.audits);
        if (operation_ && operation_->selector)
            std::ranges::stable_sort(slot_.audits, {},
                                     [](const RuleAudit& audit) {
                                         return audit.purpose == "REQUESTED" ? 0 : audit.purpose == "CONTROL_A" ? 1 : 2;
                                     });
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        if (relations)
        {
            slot_.links = std::move(*relations).Finish(slot_.relations);
            slot_.rejected = relations->Rejections();
        }
        if (operation_ && (layer_ == Layer::Type || layer_ == Layer::Relation))
        {
            cache.checksumSearch = slot_.checksums;
            cache.periodicSearch = slot_.periods;
            cache.checksums = std::move(slot_.constraints);
            cache.periods = std::move(slot_.schedules);
            for (auto& model : models)
            {
                model.fields.reset();
                model.priorFailures = {};
            }
            cache.models = std::move(models);
        }
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        slot_.diagnostics.conclusion = Conclude(slot_.partitions, slot_.info);
        slot_.diagnostics.limits = slot_.types.limits;
        return {};
    }

    const InputFile& input_;
    const ReplayPlan& plan_;
    ScopeResult& slot_;
    const ScopeResult* parent_;
    Layer layer_;
    std::size_t sampleBytes_;
    const RunRequest* operation_;
    const RunState* state_;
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

MessageStatus Status(const TypeReport& types, bool any, bool global, std::size_t selected = 0)
{
    if (types.boundary.status == BoundaryStatus::NoSignal)
        return MessageStatus::NoSignal;
    if (types.boundary.status == BoundaryStatus::InsufficientData && types.scopes.empty())
        return MessageStatus::InsufficientData;
    if (types.scopes.empty())
        return MessageStatus::NoUsableBoundary;
    if (selected)
    {
        const auto& scope = types.scopes.at(selected - 1);
        if (scope.records < 4)
            return MessageStatus::InsufficientData;
        if (!any)
            return MessageStatus::NoCandidate;
        return scope.local || scope.parentId ? MessageStatus::LocalOnly : MessageStatus::Candidates;
    }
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
            for (const auto* condition : {&link.rule.sourceCondition, &link.rule.targetCondition})
                for (auto category : condition->categories)
                    link.support = std::max(link.support, partition.types.at(category - 1).support);
            for (auto category : link.rule.sequence)
                link.support = std::max(link.support, partition.types.at(category - 1).support);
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

class MarkerTask final : public Task
{
public:
    MarkerTask(const InputFile& input, const BoundaryReport& report, const CaptureContext& capture,
               ScopeResult& destination)
        : input_(input), report_(report), capture_(capture), destination_(destination)
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        Result<std::vector<periodic::PeriodicHypothesis>> markers =
            periodic::RawMarkers(input_, report_, &capture_, destination_.periods, stop);
        if (!markers)
            return std::unexpected(markers.error());
        destination_.schedules = std::move(*markers);
        return {};
    }

    const InputFile& input_;
    const BoundaryReport& report_;
    const CaptureContext& capture_;
    ScopeResult& destination_;
};

template <class TFinding>
void PublishSignals(SignalReport<TFinding>& report, TypeReport& source, std::span<ScopeResult> slots, ScopeResult& raw)
{
    constexpr bool periodicReport = std::same_as<TFinding, periodic::PeriodicHypothesis>;
    report.boundary = std::move(source.boundary);
    report.files = std::move(source.files);
    report.contextRanges = std::move(source.contextRanges);
    report.search = std::move(source.search);
    const bool insufficient = report.boundary.status == BoundaryStatus::InsufficientData;
    report.conclusion = insufficient                       ? "INSUFFICIENT_DATA"
                        : !periodicReport && slots.empty() ? "NO_USABLE_BOUNDARY"
                        : periodicReport                   ? "NO_PERIODIC_EVIDENCE"
                                                           : "NO_CHECKSUM_EVIDENCE";
    int rank = 0;
    Support authority = Support::Weak;
    bool global = false;
    const auto viable = [](const TFinding& h)
    { return h.conclusion != "INCONSISTENT" && h.conclusion != "INSUFFICIENT_DATA"; };
    const auto collect = [&](ScopeResult& slot, SignalScope& scope, std::vector<TFinding>& findings)
    {
        const ScopeInfo& info = slot.info;
        const bool root = !info.local && !info.parentId && info.dimension.empty();
        if (info.id)
            report.scopes.push_back(info);
        if (root)
        {
            const std::string& conclusion = scope.conclusion;
            const int priority = conclusion == "IDENTIFIED"                                                   ? 6
                                 : conclusion == "AMBIGUOUS"                                                  ? 5
                                 : conclusion == "CONSTRAINT_IDENTIFIED" || conclusion == "PERIOD_IDENTIFIED" ? 4
                                 : conclusion == "CANDIDATES"                                                 ? 3
                                 : conclusion == "INSUFFICIENT_DATA"                                          ? 1
                                                                                                              : 2;
            Support strength = Support::Weak;
            if constexpr (!periodicReport)
                for (const TFinding& h : findings)
                    if (h.conclusion == conclusion)
                        strength = std::min(strength, h.support);
            if (strength < authority || (strength == authority && priority > rank))
            {
                authority = strength;
                rank = priority;
                report.conclusion = conclusion;
            }
        }
        Merge(report.search, scope.search);
        if (!info.id)
            report.search.sampled -= scope.search.sampled;
        report.diagnostics.push_back(std::move(scope));
        const std::size_t first = report.hypotheses.size();
        for (TFinding& h : findings)
        {
            if constexpr (!periodicReport)
                for (std::size_t& id : h.coveredChecks)
                    id += first;
            if (viable(h))
                global |= root;
            h.id = report.hypotheses.size() + 1;
            if (!h.scopeTrial)
                h.scopeTrial = h.id - first;
            report.hypotheses.push_back(std::move(h));
        }
    };
    for (ScopeResult& slot : slots)
    {
        if constexpr (periodicReport)
        {
            for (const std::string& limit : slot.checksums.search.limits)
                slot.periods.search.Limit(limit);
            collect(slot, slot.periods, slot.schedules);
        }
        else
            collect(slot, slot.checksums, slot.constraints);
    }
    if constexpr (periodicReport)
        collect(raw, raw.periods, raw.schedules);
    // Keep scoped references stable even when a later framing supplies
    // the strongest global result. Only report-wide identifiers move.
    std::ranges::stable_sort(
        report.hypotheses, {},
        [&](const TFinding& h)
        {
            const ScopeInfo* info = h.scopeId ? &report.scopes.at(h.scopeId - 1) : nullptr;
            const bool local = info && (info->parentId || info->local || !info->dimension.empty());
            const bool complete = !info || report.boundary.hypotheses.at(info->boundaryId - 1).region.lengths.total ==
                                               report.boundary.sizeBytes;
            return std::tuple{!viable(h), local,    h.conclusion != report.conclusion, h.support, !complete,
                              !h.scopeId, h.scopeId};
        });
    std::vector<std::size_t> remap(report.hypotheses.size() + 1);
    std::size_t id = 0;
    for (TFinding& h : report.hypotheses)
    {
        remap[h.id] = ++id;
        h.id = id;
    }
    if constexpr (!periodicReport)
        for (TFinding& h : report.hypotheses)
            for (std::size_t& covered : h.coveredChecks)
                covered = remap.at(covered);
    if (global)
        report.status = MessageStatus::Candidates;
    else if (std::ranges::any_of(report.hypotheses, viable))
        report.status = MessageStatus::LocalOnly;
    else if (report.boundary.status == BoundaryStatus::NoSignal)
        report.status = MessageStatus::NoSignal;
    else if (report.conclusion == "NO_USABLE_BOUNDARY")
        report.status = MessageStatus::NoUsableBoundary;
    else if (report.conclusion != "INSUFFICIENT_DATA")
        report.status = MessageStatus::NoCandidate;
}

Result<FramedInput> OpenPrimary(const BoundaryDetector& detector, const MessageRequest& request,
                                const AnalysisRun* parent)
{
    if (!parent)
        return detector.Inspect({request.input, request.maxPeriod});
    auto file = InputFile::Open(request.input);
    if (!file)
        return std::unexpected(file.error());
    return FramedInput{std::move(*file), parent->report.boundary};
}

Result<AnalysisResults> Analyze(const AnalysisEngine& engine, const MessageRequest& request, Layer layer,
                                const RunRequest* operation = nullptr)
{
    const BoundaryDetector detector(engine);
    const AnalysisRun* parentRun = operation ? operation->parent : nullptr;
    Result<FramedInput> input = OpenPrimary(detector, request, parentRun);
    if (!input)
        return std::unexpected(input.error());
    AnalysisResults results{};
    RunState& state = results.state;
    RelationReport& report = results.relation;
    TypeReport& types = report.types;
    types.boundary = std::move(input->report);
    auto capture = CaptureContext::Open(request.input, input->input.Size(), request.validate, request.context);
    if (!capture)
        return std::unexpected(capture.error());
    if (operation)
    {
        state.maxPeriod = request.maxPeriod;
        const auto prepared = PrepareRun(*operation, input->input, !request.context.empty(), *capture, types, state);
        if (!prepared)
            return std::unexpected(prepared.error());
        if (parentRun && !state.boundaryReused)
        {
            auto reframed = detector.Inspect({request.input, state.maxPeriod});
            if (!reframed)
                return std::unexpected(reframed.error());
            types.boundary = std::move(reframed->report);
        }
        if (layer == Layer::Relation && operation->links.selector)
        {
            const auto& rule = *operation->links.selector;
            // Project extra key bytes at the original logical anchors. Never
            // widen a parent's exclusions or shift the type selector.
            std::vector<Field> extra;
            for (const auto* key : {&rule.key, &rule.secondary})
                if (*key)
                {
                    extra.push_back((*key)->source);
                    extra.push_back((*key)->target);
                }
            for (const auto* guard : {&rule.sourceCondition, &rule.targetCondition})
                if (guard->field)
                    extra.push_back(*guard->field);
            for (const Field f : extra)
            {
                const TypeRule key = f;
                auto added = ProjectFields(state.window.ranges, &key);
                if (!added)
                    return std::unexpected(Error::From(RunFailure::Region));
                for (const auto& x : added->extra)
                    if (!std::ranges::contains(state.window.extra, x))
                        state.window.extra.push_back(x);
                for (const auto& x : added->starts)
                    if (!std::ranges::contains(state.window.starts, x) && state.window.starts.size() < 48)
                        state.window.starts.push_back(x);
            }
            if (state.window.extra.size() > 128)
                return std::unexpected(Error::From(RunFailure::Limit));
        }
        if (layer == Layer::Relation)
        {
            const auto& link = operation->links;
            report.targeted = link.selector.has_value();
            report.reused = link.incremental;
            report.parentScope = link.parentScope;
            report.action = link.operation;
            report.mode = link.action     ? "APPLY_ACTION"
                          : link.verify   ? (link.incremental ? "EXTERNAL_VALIDATE" : "REPRODUCE")
                          : link.selector ? "VERIFY_RELATION"
                                          : "DISCOVER";
            if (parentRun && link.typed)
            {
                report.sourceRun = parentRun->state.id;
                report.sourceType = operation->verify;
            }
            if (parentRun)
                report.typeRun = parentRun->relations ? parentRun->relations->typeRun : parentRun->state.id;
            // type_reference is always relative to the immediate parent.
            // typeRun retains the identity of the original discovery.
        }
    }
    else
    {
        types.files = capture->names;
        for (const auto& ranges : capture->intervals)
            types.contextRanges.push_back(ranges.size());
    }
    std::vector<ReplayPlan> plans;
    if (state.boundaryReused)
    {
        types.scopes = parentRun->report.scopes;
        plans = RestorePlans(parentRun->state, types, *capture);
        types.scopes.clear();
    }
    else
    {
        auto selected = ReplayPlan::WithContext(types.boundary, types.search, *capture, detector, input->input);
        if (!selected)
            return std::unexpected(selected.error());
        plans = std::move(*selected);
    }
    if (state.scope > plans.size())
        return std::unexpected(Error::From(RunFailure::Scope));
    std::vector<ScopeResult> slots(plans.size());
    const auto window = state.window.starts.empty() && state.window.ranges.empty()
                            ? std::shared_ptr<const FieldWindow>{}
                            : std::make_shared<const FieldWindow>(state.window);
    for (ReplayPlan& plan : plans)
    {
        plan.window = window;
        plan.priorFiles = static_cast<std::uint32_t>(types.files.size() - capture->names.size());
        ScopeResult& slot = slots.at(plan.info.id - 1);
        slot.info = plan.info;
        slot.diagnostics.scopeId = plan.info.id;
        slot.cache.originalPeriod = plan.info.phasePeriod;
        slot.cache.strengths = plan.strengths;
        slot.cache.parents = plan.parents;
        slot.cache.active = !state.scope || state.scope == plan.info.id || plan.info.id == report.parentScope;
        if (state.phase && slot.cache.active)
        {
            plan.info.phasePeriod = plan.phaseControl = state.phase;
            plan.info.wirePhase = false;
        }
    }
    ScopeResult raw;
    if (!plans.empty() || layer == Layer::Periodic)
    {
        TaskPlan graph;
        if (layer == Layer::Periodic)
            static_cast<void>(graph.EmplaceTask<MarkerTask>(std::span<const TaskHandle>{}, input->input, types.boundary,
                                                            *capture, raw));
        std::map<std::size_t, std::optional<TaskHandle>> lanes;
        for (const ReplayPlan& plan : plans)
            lanes.try_emplace((plan.info.boundaryId - 1) % MessageBudget::Groups);
        // Allocate the discovery allowance by logical lane, never by
        // thread count or completion order. Children reuse a released slot.
        const std::size_t share = MessageBudget::Bytes / std::max<std::size_t>(1, lanes.size());
        for (const ReplayPlan& plan : plans)
        {
            if (!slots.at(plan.info.id - 1).cache.active)
                continue;
            const std::size_t parent = plan.info.parentId;
            std::optional<TaskHandle>& lane = lanes.at((plan.info.boundaryId - 1) % MessageBudget::Groups);
            // Process descendants in preorder on the same lane to bound
            // simultaneous samples regardless of pool size or tree depth.
            const std::span<const TaskHandle> before =
                lane ? std::span<const TaskHandle>(&*lane, 1) : std::span<const TaskHandle>{};
            lane = graph.EmplaceTask<ScopeTask>(before, input->input, plan, slots[plan.info.id - 1],
                                                parent ? &slots[parent - 1] : nullptr, layer, share, operation, &state);
        }
        const Result<void> result = engine.Submit(std::move(graph)).Get();
        if (!result)
            return std::unexpected(result.error());
    }
    if (!input->input.Unchanged() || !capture->Unchanged())
        return std::unexpected(Error::From(BoundaryFailure::Changed));
    if (layer == Layer::Checksum || layer == Layer::Periodic)
    {
        if (layer == Layer::Checksum)
            PublishSignals(results.checksum, types, slots, raw);
        else
            PublishSignals(results.periodic, types, slots, raw);
        return results;
    }
    bool globalTypes = false;
    bool globalRelations = false;
    for (ScopeResult& slot : slots)
    {
        Merge(types.search, slot.types);
        Merge(report.search, slot.relations);
        for (const auto& [reason, count] : slot.rejected)
            report.rejections[reason] += count;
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
    for (ScopeResult& slot : slots)
    {
        for (RuleAudit& audit : slot.audits)
        {
            audit.id = types.audits.size() + 1;
            if (const auto id = slot.ids.find(audit.rule.trial); id != slot.ids.end())
                audit.hypothesis = id->second;
            types.audits.push_back(std::move(audit));
        }
        if (operation)
            state.scopes.push_back(std::move(slot.cache));
    }
    types.status = Status(types, !types.hypotheses.empty(), globalTypes, state.scope);
    types.conclusion = state.scope ? types.diagnostics.at(state.scope - 1).conclusion : Overall(types);
    report.status = Status(types, !report.relationships.empty(), globalRelations, state.scope);
    return results;
}
} // namespace

Result<boundary::BoundaryReport> MessageAnalysis::AnalyzeBoundary(const boundary::BoundaryRequest& request) const
{
    return boundary::BoundaryDetector(engine_).Run(request);
}

Result<periodic::PeriodicReport> MessageAnalysis::AnalyzePeriodic(const MessageRequest& request) const
{
    Result<AnalysisResults> report = Analyze(engine_, request, Layer::Periodic);
    if (!report)
        return std::unexpected(report.error());
    return std::move(report->periodic);
}

Result<checksum::ChecksumReport> MessageAnalysis::AnalyzeChecksum(const MessageRequest& request) const
{
    Result<AnalysisResults> report = Analyze(engine_, request, Layer::Checksum);
    if (!report)
        return std::unexpected(report.error());
    return std::move(report->checksum);
}

Result<type::TypeReport> MessageAnalysis::AnalyzeType(const MessageRequest& request) const
{
    Result<AnalysisResults> report = Analyze(engine_, request, Layer::Type);
    if (!report)
        return std::unexpected(report.error());
    return std::move(report->relation.types);
}

Result<AnalysisRun> MessageAnalysis::AnalyzeRun(const MessageRequest& request, RunRequest operation) const
{
    const auto resolved = Resolve(operation);
    if (!resolved)
        return std::unexpected(resolved.error());
    if (operation.action && request.validate.empty() &&
        (operation.actionKind == "VALIDATE_EXTERNAL" || operation.actionKind == "DISAMBIGUATE_RULES"))
        return std::unexpected(Error::From(RunFailure::Action));
    auto results = Analyze(engine_, request, Layer::Type, &operation);
    if (!results)
        return std::unexpected(results.error());
    AnalysisRun run;
    run.report = std::move(results->relation.types);
    run.state = std::move(results->state);
    IndexRun(run);
    return run;
}

Result<AnalysisRun> MessageAnalysis::AnalyzeRelationRun(const MessageRequest& request, RunRequest operation) const
{
    const auto resolved = ResolveRelations(operation, !request.validate.empty());
    if (!resolved)
        return std::unexpected(resolved.error());
    auto result = Analyze(engine_, request, Layer::Relation, &operation);
    if (!result)
        return std::unexpected(result.error());
    AnalysisRun run;
    run.state = std::move(result->state);
    run.report = std::move(result->relation.types);
    if (result->relation.typeRun.empty())
    {
        IndexRun(run);
        result->relation.typeRun = run.state.id;
        run.actions.clear();
    }
    run.relations.emplace(std::move(static_cast<Findings&>(result->relation)));
    auto& findings = *run.relations;
    if (!findings.targeted)
        findings.generated = findings.search.tested;
    if (!findings.reused)
        for (std::size_t i = 0; i < run.state.scopes.size(); ++i)
            if (run.state.scopes[i].active && i + 1 != findings.parentScope)
                findings.primaryReplayed += run.report.scopes[i].records;
    run.state.operation = findings.mode;
    run.state.action = findings.action;
    if (operation.links.previous)
        run.state.source = ObjectId('L', operation.links.previous->id);
    run.state.adaptive |= operation.links.exploratory;
    if (operation.links.verify && operation.parent)
        run.state.adaptive = operation.parent->state.adaptive;
    if (findings.targeted && findings.relationships.empty() && operation.parent && operation.links.typed)
        return std::unexpected(Error::From(RunFailure::Unfrozen));
    for (auto& link : findings.relationships)
    {
        if (link.typeId)
            for (const auto& audit : run.report.audits)
                if (audit.scopeId == link.scopeId && audit.rule.trial == link.rule.trial)
                {
                    link.upstreamRule = audit.id;
                    break;
                }
        for (auto& file : link.external)
        {
            if (!link.upstreamRule || file.file > run.report.files.size() || file.framing != "PASSED")
                continue;
            const auto& checks = run.report.audits.at(link.upstreamRule - 1).rule.external;
            if (file.file > 1 && file.file - 2 < checks.size())
                file.types = checks[file.file - 2].status;
        }
    }
    IndexRun(run);
    return run;
}

Result<relation::RelationReport> MessageAnalysis::AnalyzeRelation(const MessageRequest& request,
                                                                  RunRequest operation) const
{
    auto run = AnalyzeRelationRun(request, std::move(operation));
    if (!run)
        return std::unexpected(run.error());
    return relation::RelationReport{std::move(*run->relations), std::move(run->report)};
}
} // namespace protolens::analysis::message
