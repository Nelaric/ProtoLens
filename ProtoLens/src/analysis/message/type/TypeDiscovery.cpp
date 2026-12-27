// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Nominate scalar, joint and structural message partitions.
 * @details Rank independently observed features before freezing rules.
 */
module protolens.analysis.message.type;

import std;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.type.prediction;
import protolens.analysis.message.type.proposals;
import protolens.analysis.message.type.evidence;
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

std::size_t TypeModel::ValidationRule() const noexcept
{
    std::uint64_t valid = mask;
    for (const Predictor& target : targets)
        valid &= target.rules;
    return std::countr_zero(valid);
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

using Rows = std::span<const MessageRecord>;

/// Baseline cost represents expression complexity, never business meaning.
double Cost(const TypeRule& rule, bool wide)
{
    if (const Field* field = std::get_if<Field>(&rule))
    {
        const double distance = std::abs(field->offset) * 0.05 + std::to_underlying(field->anchor) * 0.4;
        if (field->encoding == Encoding::UInt8)
        {
            if (field->mask == 255)
                return distance;
            const bool conventional =
                field->mask == 128 || field->mask == 240 || field->mask == 15 || field->mask == 127;
            return distance + (conventional ? 10 : 13) + std::popcount(field->mask) * 0.1;
        }
        if (field->encoding == Encoding::Uleb128)
            return distance + (wide ? 3 : 15);
        return distance + (field->encoding <= Encoding::UInt16BE ? 7 : 12);
    }
    if (const ByteSequence* bytes = std::get_if<ByteSequence>(&rule))
        return 12 + bytes->width + std::abs(bytes->start.offset) * 0.1;
    if (const StringToken* token = std::get_if<StringToken>(&rule))
        return std::abs(token->start.offset) * 0.5;
    if (std::holds_alternative<CompositeRule>(rule))
        return 12;
    if (std::holds_alternative<Hierarchy>(rule))
        return 14;
    if (std::holds_alternative<EnumRange>(rule))
        return 15;
    if (std::holds_alternative<VariableOffset>(rule) || std::holds_alternative<ConditionalField>(rule))
        return 13;
    return std::holds_alternative<LengthGroup>(rule) ? 19 : 18;
}

struct Training
{
    TypeModel model;
    TrainingLabels data;
    Signature signature;
};

std::string_view Reason(const RuleEvidence& evidence)
{
    for (Role role : {Role::CounterProjection, Role::Counter, Role::ChecksumConfirmed, Role::Checksum, Role::Timestamp,
                      Role::SessionId, Role::EndpointId, Role::Length, Role::Sequence})
        if (std::ranges::contains(evidence.roles, role))
            return RoleCode(role);
    return "NON_TYPE_FIELD";
}

bool RelatedParts(const TypeRule& rule, const MessageRecord& row, const FieldAnalysis& fields)
{
    Field left;
    Field right;
    std::optional<Field> third;
    if (const CompositeRule* composite = std::get_if<CompositeRule>(&rule))
    {
        left = composite->major;
        right = composite->minor;
    }
    else if (const Hierarchy* tree = std::get_if<Hierarchy>(&rule))
    {
        left = tree->major;
        right = tree->minor;
        const auto branch = tree->branches.find(row.Read(left).value);
        if (branch != tree->branches.end())
            right = branch->second;
        third = tree->leaf;
    }
    else
        return false;
    const Sources a = Inputs(row, row.Read(left));
    const Sources b = Inputs(row, row.Read(right));
    return fields.Dependent(a, b) || (third && fields.Dependent(a | b, Inputs(row, row.Read(*third))));
}

/**
 * @brief An exact signature preserves distinct errors. Numerical code order
 * does not influence the first-occurrence canonical label assignment.
 */
std::optional<Training> Fit(const TypeRule& rule, Rows rows, const FieldAnalysis& fields, Summary& summary,
                            Diagnostics& diagnostics, std::string_view stage, const ScopeInfo& scope,
                            RuleAudit* audit = nullptr)
{
    Training fit;
    TypeModel& model = fit.model;
    TrainingLabels& data = fit.data;
    RuleEvidence& e = model.evidence;
    e.rule = rule;
    const auto reject = [&](std::string_view reason, bool budget = false) -> std::optional<Training>
    {
        if (audit)
        {
            audit->scopeId = scope.id;
            if (reason == "CHECKSUM_CONFIRMED" || reason == "FIELD_PROTECTED" ||
                (!e.roles.empty() && reason == Reason(e)))
                audit->stage = "FIELD_ROLE";
            else if (reason == "DEPENDENT_FIELDS")
                audit->stage = "DEPENDENCY";
            else if (reason == "FIELD_MISSING" || reason == "FIELD_UNAVAILABLE" || reason == "FIELD_EXCLUDED" ||
                     reason == "ANCHOR_UNAVAILABLE" || reason == "INVALID_ENCODING" ||
                     reason == "OVERLAPPING_OR_INCOMPATIBLE_FIELDS")
                audit->stage = "DECODE";
            else
                audit->stage = stage;
            audit->disposition = budget ? "NOT_EVALUATED" : "REJECTED";
            audit->rule = e;
            audit->rule.reasons.emplace_back(reason);
        }
        diagnostics.Record(stage, budget ? "NOT_EVALUATED" : "REJECTED", reason, rule, e.dependencies);
        if (!budget)
            ++summary.rejected;
        return {};
    };
    model.mask = ~0ull;
    data.labels.reserve(rows.size());
    data.selections.reserve(rows.size());
    fit.signature.reserve(rows.size());
    std::array<std::uint32_t, MessageBudget::Classes> counts{};
    const Field* scalar = std::get_if<Field>(&rule);
    const std::optional<std::uint32_t> maximum = scalar ? scalar->CounterMaximum() : std::nullopt;
    std::size_t applicable = rows.size();
    std::uint64_t increments = 0;
    std::uint64_t decrements = 0;
    std::uint64_t comparable = 0;
    std::uint64_t switches = 0;
    bool wide = false;
    bool dependent = false;
    Sources inputs;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        const MessageRecord& row = rows[i];
        const Selection selection = Select(rule, row);
        data.selections.push_back(selection);
        if (selection.state != Assignment::Assigned)
        {
            if (selection.state == Assignment::NotApplicable)
                --applicable;
            data.labels.push_back(0);
            fit.signature.push_back(
                static_cast<std::uint8_t>(MessageBudget::Classes + std::to_underlying(selection.state)));
            continue;
        }
        inputs |= selection.inputs;
        if (!dependent && (std::holds_alternative<CompositeRule>(rule) || std::holds_alternative<Hierarchy>(rule)))
            dependent = RelatedParts(rule, row, fields);
        model.mask &= selection.rules;
        if (!model.mask)
            return reject("INCOMPATIBLE_FRAMING");
        const auto [it, inserted] =
            model.vocabulary.try_emplace(selection.value, static_cast<std::uint32_t>(model.vocabulary.size() + 1));
        if (inserted)
        {
            if (it->second > MessageBudget::Classes)
            {
                if (fields.Annotate(e, inputs))
                    return reject(Reason(e));
                summary.Limit("TYPE_CLASSES");
                return reject("TYPE_CLASSES", true);
            }
            e.values.push_back(selection.value);
        }
        ++counts[it->second - 1];
        data.labels.push_back(static_cast<std::uint8_t>(it->second));
        fit.signature.push_back(data.labels.back());
        ++e.observations;
        wide |= selection.width > 1;
        if (i && data.labels[i - 1] && row.Follows(rows[i - 1]))
        {
            ++comparable;
            const std::uint64_t previous = data.selections[i - 1].value;
            const bool wrap = maximum && previous == *maximum && !selection.value;
            e.wraps += wrap;
            increments += wrap || selection.value == previous + 1;
            decrements += previous == selection.value + 1 || (maximum && !previous && selection.value == *maximum);
            switches += previous != selection.value;
        }
    }
    e.distinct = e.values.size();
    data.classes = e.values.size();
    data.applicable = applicable;
    data.rules = model.mask;
    data.byLength = std::holds_alternative<LengthGroup>(rule);
    data.phasePeriod = scope.phasePeriod;
    data.wirePhase = scope.wirePhase;
    const std::uint8_t reserved = scalar && scalar->encoding == Encoding::UInt8 ? fields.CounterBits(inputs) : 0;
    if (reserved)
    {
        const std::uint8_t counter = scalar->mask & reserved;
        if (counter && counter != scalar->mask)
        {
            Field first = *scalar;
            Field second = *scalar;
            first.mask &= ~counter;
            second.mask = counter;
            data.parts = {first, second};
            for (Selection& part : data.selections)
            {
                part.parts[1] = part.parts[0] & second.mask;
                part.parts[0] &= first.mask;
            }
        }
    }
    if (audit && !e.observations)
    {
        if (rows.empty())
            return reject("INSUFFICIENT_DATA");
        for (Field operand : Operands(rule))
        {
            bool readable = false;
            std::string_view reason = "FIELD_MISSING";
            for (const MessageRecord& row : rows)
            {
                const Reading part = row.Read(operand);
                if (part)
                {
                    readable = true;
                    break;
                }
                if (part.state == FieldState::Structural)
                {
                    MessageRecord original = row;
                    original.checksums = {};
                    if (original.Read(operand))
                    {
                        e.roles.push_back(Role::ChecksumConfirmed);
                        return reject("CHECKSUM_CONFIRMED");
                    }
                    reason = "FIELD_PROTECTED";
                }
                else if (part.state == FieldState::Excluded)
                    reason = "FIELD_EXCLUDED";
                else if (part.state == FieldState::Invalid)
                    reason = "INVALID_ENCODING";
                else if (part.state == FieldState::Unknown || part.state == FieldState::Unavailable)
                    reason = "FIELD_UNAVAILABLE";
                else if ((operand.anchor == Anchor::PayloadStart && !row.payloadStart) ||
                         (operand.anchor == Anchor::FieldEnd && !row.fieldEnd))
                    reason = "ANCHOR_UNAVAILABLE";
            }
            if (!readable)
                return reject(reason);
        }
        return reject("OVERLAPPING_OR_INCOMPATIBLE_FIELDS");
    }
    if (e.distinct < 2)
        return reject(!e.observations ? "UNREADABLE" : "CONSTANT");
    const bool excluded = fields.Annotate(e, inputs);
    if (dependent)
        return reject("DEPENDENT_FIELDS");
    if (excluded)
        return reject(Reason(e));
    // Do not spend a full trial on a joint rule that is guaranteed to
    // enumerate counter, checksum or length values as extra leaf codes.
    if (const CompositeRule* pair = std::get_if<CompositeRule>(&rule))
    {
        for (const Field& part : {pair->major, pair->minor})
        {
            Sources component;
            for (const MessageRecord& row : rows)
                component |= Inputs(row, row.Read(part));
            RuleEvidence detail{};
            detail.rule = part;
            if (fields.Annotate(detail, component))
                return reject(Reason(detail));
        }
    }
    if (e.distinct == e.observations || e.observations * 5 < applicable * 3)
        return reject(e.distinct == e.observations ? "UNIQUE_VALUES" : "LOW_COVERAGE");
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
        return reject("LOW_TYPE_SUPPORT");
    if (comparable >= 12 && Rate(switches, comparable) < 0.08)
        e.penalty += 5;
    // A proven counter specifies the mask for its complement exactly.
    // Preserve that interpretation before exploring arbitrary bit subsets.
    const bool complement = reserved && scalar->mask == static_cast<std::uint8_t>(~reserved);
    e.penalty += (complement ? 4.0 : Cost(rule, wide)) + 4 * std::log2(static_cast<double>(e.distinct));
    model.merit = 36 + 12 * Rate(e.observations, rows.size()) + 10 * e.repeatRate - e.penalty;
    if (!e.roles.empty() && stage == "PROBE")
        diagnostics.Record(stage, "DEPRIORITIZED", RoleCode(e.roles.front()), rule, e.dependencies);
    return fit;
}

struct Proposal
{
    TypeRule rule;
    double merit;
    std::size_t classes;
};

struct Family
{
    std::vector<Proposal> rules;
    double merit = 0;
    std::size_t id = 0;
    Predictions predictions;
};

bool Special(const TypeRule& rule)
{
    return !std::holds_alternative<Field>(rule) && !std::holds_alternative<ByteSequence>(rule);
}

/**
 * @brief Keep the first representative of every method before spending the
 * remaining budget on interchangeable masks and integer encodings.
 */
void Diversify(std::vector<Proposal>& rules)
{
    std::set<std::size_t> seen;
    for (std::size_t i = 0, next = 0; i < rules.size(); ++i)
    {
        std::size_t key = rules[i].rule.index();
        if (const Field* field = std::get_if<Field>(&rules[i].rule))
        {
            const unsigned pattern = field->mask >> std::countr_zero(static_cast<unsigned>(field->mask));
            key = 32 + std::to_underlying(field->encoding);
            if (field->mask != 255)
                key = (pattern & (pattern + 1)) ? 49 : 48;
        }
        if (seen.insert(key).second)
        {
            std::rotate(rules.begin() + next, rules.begin() + i, rules.begin() + i + 1);
            ++next;
        }
    }
}

// A framing length is excluded from the corresponding field reader.
// Keep the reason visible in the field and comparison reports as well.
void FramingRoles(const ReplayPlan& plan, Rows rows, Diagnostics& report)
{
    std::set<Field> seen;
    const auto add = [&](const auto& base)
    {
        Field field{Anchor::RecordStart, static_cast<int>(base.field.offset)};
        std::uint32_t width = 1;
        if constexpr (requires { base.field.encoding; })
        {
            field.encoding = static_cast<Encoding>(base.field.encoding);
            width = boundary::FixedIntegerField::Width(base.field.encoding);
        }
        else
            field.encoding = Encoding::Uleb128;
        if (!seen.insert(field).second)
            return;
        const bool excluded = std::ranges::all_of(rows, [&](const MessageRecord& row)
                                                  { return row.Read(field).state == FieldState::Structural; });
        report.roles.push_back(
            {field, Role::Length, excluded, rows.size(), rows.size(), 0, 0, "FRAMING_LENGTH", width});
    };
    for (const boundary::FramingRule& framing : plan.rules)
    {
        if (const auto* fixed = std::get_if<boundary::LengthFieldRule>(&framing))
            add(*fixed);
        else if (const auto* variable = std::get_if<boundary::VarIntRule>(&framing))
            add(*variable);
        else if (const auto* escaped = std::get_if<boundary::EscapedLengthRule>(&framing))
            std::visit(add, escaped->base);
    }
}

// Walk only confirmed shared provenance. An undirected search alone would
// incorrectly disqualify the two independent operands of a joint expression.
std::vector<std::size_t> Trace(const FieldGraph& graph, Sources from, Sources to, Sources ancestors)
{
    std::vector<std::size_t> previous(graph.edges.size(), 0);
    std::vector<std::size_t> queue;
    const auto expand = [&](const Sources& current, std::size_t parent)
    {
        for (std::size_t i = 0; i < graph.edges.size(); ++i)
            if (!previous[i] && (current & graph.edges[i]).any() && (graph.edges[i] & ~ancestors).none())
            {
                previous[i] = parent;
                queue.push_back(i);
            }
    };
    expand(from, graph.edges.size() + 1);
    for (std::size_t i = 0; i < queue.size(); ++i)
    {
        const std::size_t edge = queue[i];
        if ((to & graph.edges[edge]).any())
        {
            std::vector<std::size_t> path;
            for (std::size_t next = edge + 1; next <= graph.edges.size(); next = previous[next - 1])
                path.push_back(next);
            std::ranges::reverse(path);
            return path;
        }
        expand(graph.edges[edge], edge + 1);
    }
    return {};
}

using AuditColumns = std::vector<std::pair<Field, Sources>>;

// Inspect raw field positions once per scope, including columns screened
// before predictive modeling and aliases with identical physical readings.
AuditColumns ColumnSources(Rows rows)
{
    AuditColumns result;
    std::set<std::vector<std::uint64_t>> distinct;
    for (const Field field : FieldPositions(rows))
    {
        Sources column;
        std::vector<std::uint64_t> observations;
        observations.reserve(rows.size());
        for (const MessageRecord& row : rows)
        {
            const auto value = row.Read(field);
            observations.push_back(value ? value.index + 1 : 0);
            column |= Inputs(row, value);
        }
        if (column.any() && distinct.insert(std::move(observations)).second)
            result.emplace_back(field, column);
    }
    return result;
}

void AuditTargets(TypeModel& model, Sources used, const AuditColumns& columns)
{
    const FieldAnalysis& fields = *model.fields;
    const FieldGraph& graph = fields.Graph();
    if (used.none())
        return;
    model.evidence.dependencies.clear();
    for (std::size_t i = 0; i < graph.edges.size(); ++i)
        if ((used & graph.edges[i]).any())
            model.evidence.dependencies.push_back(i + 1);
    // Probe raw columns here as well as potential predictors. In particular a
    // counter projection can be screened out before Features returns it.
    const auto* scalar = std::get_if<Field>(&model.evidence.rule);
    for (const auto& [position, column] : columns)
    {
        Field field = position;
        if (scalar && scalar->mask != 255)
            field.mask = scalar->mask;
        Target target{Dimension::Stable, field};
        if ((used & column).any())
            model.excluded.push_back({target, "SELECTOR_OVERLAP", {}});
        else if (fields.Dependent(used, column))
        {
            auto path = Trace(graph, used, column, fields.Origins(used | column));
            for (const auto id : path)
                if (!std::ranges::contains(model.evidence.dependencies, id))
                    model.evidence.dependencies.push_back(id);
            model.excluded.push_back({target, "DERIVED_FROM_SELECTOR", std::move(path)});
        }
        else if (fields.Excluded(column, field.mask))
            model.excluded.push_back({target, "CONFIRMED_NON_TYPE_ROLE", {}});
    }
    std::ranges::stable_sort(
        model.excluded, {},
        [](const auto& target) {
            return target.reason == "DERIVED_FROM_SELECTOR" ? 0 : target.reason == "SELECTOR_OVERLAP" ? 1 : 2;
        });
}

class Discovery final
{
public:
    Discovery(const ReplayPlan& plan, Rows rows, Summary& summary, Diagnostics& diagnostics, std::stop_token stop,
              std::shared_ptr<const FieldAnalysis> fields)
        : plan_(plan), rows_(rows), summary_(summary), diagnostics_(diagnostics), stop_(stop),
          fields_(fields ? std::move(fields) : std::make_shared<FieldAnalysis>(rows, diagnostics, summary, stop))
    {
        if (rows.size() <= ProbeRows)
        {
            sample_.assign(rows.begin(), rows.end());
            return;
        }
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
        if (stop_.stop_requested())
            return {};
        columns_ = Features(sample_, *fields_);
        sources_ = ColumnSources(sample_);
        clusters_ = ClusterLayouts(sample_, columns_, *fields_, stop_);
        if (clusters_)
            Nominate(clusters_->rule);
        Propose(sample_, summary_, stop_, [&](const TypeRule& rule) { Nominate(rule); });
        std::vector<Family*> order;
        for (auto& [labels, family] : families_)
        {
            family.id = order.size() + 1;
            std::ranges::stable_sort(family.rules, std::greater{}, &Proposal::merit);
            family.merit = family.rules.front().merit;
            Diversify(family.rules);
            if (family.rules.size() > 24)
            {
                summary_.Limit("EQUIVALENT_RULES");
                for (const Proposal& omitted : std::span(family.rules).subspan(24))
                    diagnostics_.Record("PROBE", "NOT_EVALUATED", "EQUIVALENT_RULES", omitted.rule);
                family.rules.resize(24);
            }
            order.push_back(&family);
        }
        const auto rank = [](const Family* a, const Family* b) { return a->merit > b->merit; };
        std::ranges::stable_sort(order, rank);
        Limit(order, ProbeGroups, "TYPE_SHORTLIST");
        for (Family* family : order)
        {
            if (stop_.stop_requested())
                return {};
            const Proposal& primary = family->rules.front();
            const std::optional<Training> fit =
                Fit(primary.rule, sample_, *fields_, summary_, diagnostics_, "SCREEN", plan_.info);
            if (!fit)
                continue;
            family->predictions = Screen(sample_, fit->data, columns_, *fields_);
            if (rows_.size() >= 8)
                family->merit += family->predictions.merit;
        }
        std::ranges::stable_sort(order, rank);
        std::vector<Family*> selected;
        for (Family* family : order)
        {
            const Proposal& first = family->rules.front();
            const Field* field = std::get_if<Field>(&first.rule);
            const bool explainable =
                std::ranges::any_of(family->rules, [](const Proposal& proposal) { return Special(proposal.rule); });
            const bool repeated = first.classes * 3 <= rows_.size();
            if (!family->predictions.targets.empty() || explainable ||
                (field && field->mask == 255 && (repeated || rows_.size() < 8)))
                selected.push_back(family);
            else
            {
                for (const Proposal& proposal : family->rules)
                {
                    diagnostics_.Record("SCREEN", "REJECTED", "NO_INDEPENDENT_TARGET", proposal.rule);
                    ++summary_.rejected;
                }
            }
        }
        Limit(selected, 10, "TYPE_PARTITIONS");
        return Freeze(selected);
    }

    std::vector<TypeModel> Requested(const TypeRule& requested, std::vector<RuleAudit>& rejected)
    {
        std::vector<TypeRule> rules{requested};
        if (const auto* pair = std::get_if<CompositeRule>(&requested))
        {
            rules.push_back(pair->major);
            rules.push_back(pair->minor);
        }
        std::vector<TypeModel> models;
        columns_ = Features(sample_, *fields_);
        sources_ = ColumnSources(sample_);
        for (std::size_t i = 0; i < rules.size() && !stop_.stop_requested(); ++i)
        {
            ++summary_.tested;
            RuleAudit failure;
            failure.purpose = !i ? "REQUESTED" : i == 1 ? "CONTROL_A" : "CONTROL_B";
            auto fit = Fit(rules[i], rows_, *fields_, summary_, diagnostics_, "FREEZE", plan_.info, &failure);
            if (!fit)
            {
                TypeModel declined;
                declined.fields = fields_;
                declined.evidence = std::move(failure.rule);
                Sources inputs;
                for (const MessageRecord& row : sample_)
                {
                    const auto selection = Select(rules[i], row);
                    inputs |= selection.inputs;
                    ++failure.assignments[std::to_underlying(selection.state)];
                }
                AuditTargets(declined, inputs, sources_);
                failure.rule = std::move(declined.evidence);
                failure.excluded = std::move(declined.excluded);
                rejected.push_back(std::move(failure));
                continue;
            }
            ++summary_.shortlisted;
            // Use the full discovery vocabulary, even when a rare code was absent
            // from the probe. The held-out rows are still completely untouched.
            TrainingLabels labels = fit->data;
            labels.selections.clear();
            labels.labels.clear();
            labels.applicable = 0;
            for (const MessageRecord& row : sample_)
            {
                const auto choice = Select(rules[i], row);
                labels.applicable += choice.state != Assignment::NotApplicable;
                labels.selections.push_back(choice);
                labels.labels.push_back(static_cast<std::uint8_t>(fit->model.Label(choice)));
            }
            const Predictions proposal = Screen(sample_, labels, columns_, *fields_);
            TypeModel frozen = Complete(*fit, proposal, i + 1, nullptr);
            frozen.evidence.trial = models.size() + 1;
            frozen.purpose = failure.purpose;
            models.push_back(std::move(frozen));
        }
        return models;
    }

private:
    void Limit(std::vector<Family*>& order, std::size_t limit, std::string_view reason)
    {
        if (order.size() <= limit)
            return;
        summary_.Limit(std::string(reason));
        // Reserve one candidate for each method, including structure-first
        // families, then fill by merit without changing the leader.
        std::set<std::size_t> seen;
        std::set<std::size_t> keep;
        for (const Family* family : order)
        {
            if (keep.size() >= limit)
                break;
            if (keep.size() < 3)
                keep.insert(family->id);
            for (const Proposal& proposal : family->rules)
            {
                if (seen.insert(proposal.rule.index()).second)
                    keep.insert(family->id);
            }
        }
        for (const Family* family : order)
        {
            if (keep.size() >= limit)
                break;
            keep.insert(family->id);
        }
        std::erase_if(order,
                      [&](const Family* family)
                      {
                          if (keep.contains(family->id))
                              return false;
                          for (const Proposal& proposal : family->rules)
                              diagnostics_.Record("SHORTLIST", "NOT_EVALUATED", reason, proposal.rule);
                          return true;
                      });
    }

    void Nominate(const TypeRule& rule)
    {
        ++summary_.tested;
        const std::optional<Training> fit = Fit(rule, sample_, *fields_, summary_, diagnostics_, "PROBE", plan_.info);
        if (!fit)
            return;
        ++summary_.shortlisted;
        Family& family = families_[fit->signature];
        family.rules.push_back({rule, fit->model.merit, fit->data.classes});
    }

    std::optional<TypeModel> FreezeOne(const Family& family, std::size_t index)
    {
        TypeRule rule = family.rules[index].rule;
        std::optional<Training> probe = Fit(rule, sample_, *fields_, summary_, diagnostics_, "SCREEN", plan_.info);
        if (!probe)
            return {};
        const Predictions proposal = index == 0 ? family.predictions : Screen(sample_, probe->data, columns_, *fields_);
        // A probe dictionary can omit a rare token. Extend it only here,
        // before reading any held-out byte, using exact string equality.
        if (StringToken* token = std::get_if<StringToken>(&rule))
        {
            for (const MessageRecord& row : rows_)
            {
                const std::optional<std::string> text = Token(row, token->start);
                if (!text || std::ranges::contains(token->tokens, *text))
                    continue;
                if (token->tokens.size() >= MessageBudget::Classes)
                {
                    summary_.Limit("TYPE_CLASSES");
                    diagnostics_.Record("FREEZE", "NOT_EVALUATED", "TYPE_CLASSES", rule);
                    return {};
                }
                token->tokens.push_back(*text);
            }
        }
        std::optional<Training> fit = Fit(rule, rows_, *fields_, summary_, diagnostics_, "FREEZE", plan_.info);
        if (!fit)
            return {};
        return Complete(*fit, proposal, family.id, &probe->data);
    }

    TypeModel Complete(Training& fit, const Predictions& proposal, std::size_t family, const TrainingLabels* probe)
    {
        TypeModel& model = fit.model;
        const TypeRule& rule = model.evidence.rule;
        Predictions frozen = FreezePredictions(rows_, fit.data, proposal, rule, *fields_);
        if (rows_.size() >= 8)
            model.merit += frozen.merit;
        model.evidence.ablation = std::move(frozen.ablation);
        model.targets = std::move(frozen.targets);
        model.checks = std::move(frozen.checks);
        model.fields = fields_;
        model.family = family;
        model.phaseControl = plan_.phaseControl;
        Sources used;
        for (const Selection& selection : fit.data.selections)
            if (selection.state == Assignment::Assigned)
                used |= selection.inputs;
        AuditTargets(model, used, sources_);
        if (clusters_ && probe && !std::holds_alternative<Clusters>(rule))
            model.evidence.clusterAgreement = clusters_->Agreement(sample_, *probe, *fields_);
        if (model.targets.empty())
        {
            model.evidence.reasons.push_back("NO_INDEPENDENT_TARGET");
            if (plan_.info.phasePeriod)
                model.evidence.reasons.push_back("FRAMING_PHASE_CONTROL");
        }
        for (std::size_t i = 0; i < plan_.info.ruleIds.size(); ++i)
            if (model.mask & (1ull << i))
                model.evidence.ruleIds.push_back(plan_.info.ruleIds[i]);
        return std::move(model);
    }

    std::vector<TypeModel> Freeze(const std::vector<Family*>& order)
    {
        std::vector<TypeModel> models;
        std::vector<std::pair<const Family*, std::size_t>> schedule;
        for (std::size_t round = 0; round < 24; ++round)
            for (const Family* family : order)
                if (round < family->rules.size())
                    schedule.emplace_back(family, round);
        std::set<std::size_t> reserved;
        std::vector<std::pair<const Family*, std::size_t>> priority;
        std::vector<std::pair<const Family*, std::size_t>> remaining;
        for (const auto& [family, index] : schedule)
        {
            const TypeRule& rule = family->rules[index].rule;
            const bool firstMethod = reserved.insert(rule.index()).second;
            const bool joint = std::holds_alternative<CompositeRule>(rule) &&
                               std::ranges::any_of(family->rules, [](const Proposal& other)
                                                   { return std::holds_alternative<Hierarchy>(other.rule); });
            if (!index || firstMethod || joint || (family == order.front() && index < 10))
                priority.emplace_back(family, index);
            else
                remaining.emplace_back(family, index);
        }
        priority.append_range(remaining);
        for (const auto& [family, index] : priority)
        {
            if (stop_.stop_requested())
                return {};
            if (models.size() >= MessageBudget::TypeRules)
            {
                summary_.Limit("TYPE_VERIFICATION");
                diagnostics_.Record("FREEZE", "NOT_EVALUATED", "TYPE_VERIFICATION", family->rules[index].rule);
                continue;
            }
            std::optional<TypeModel> model = FreezeOne(*family, index);
            if (!model)
                continue;
            model->evidence.trial = models.size() + 1;
            models.push_back(std::move(*model));
        }
        return models;
    }

    const ReplayPlan& plan_;
    Rows rows_;
    Summary& summary_;
    Diagnostics& diagnostics_;
    std::stop_token stop_;
    std::shared_ptr<const FieldAnalysis> fields_;
    std::vector<MessageRecord> sample_;
    std::vector<FeatureColumn> columns_;
    AuditColumns sources_;
    std::optional<ClusterTraining> clusters_;
    std::map<Signature, Family> families_;
};
} // namespace

void Condition(TypeModel& model, Rows rows, std::uint32_t period)
{
    TrainingLabels data;
    data.phasePeriod = period;
    data.rules = model.mask;
    data.classes = model.vocabulary.size();
    data.byLength = std::holds_alternative<LengthGroup>(model.evidence.rule);
    if (model.evidence.ablation)
        data.parts = model.evidence.ablation->components;
    for (const auto& row : rows)
    {
        Selection selected = Select(model.evidence.rule, row);
        if (data.parts.size() == 2 && std::holds_alternative<Field>(model.evidence.rule))
        {
            selected.parts[1] = selected.parts[0] & data.parts[1].mask;
            selected.parts[0] &= data.parts[0].mask;
        }
        data.applicable += selected.state != Assignment::NotApplicable;
        data.labels.push_back(static_cast<std::uint8_t>(model.Label(selected)));
        data.selections.push_back(selected);
    }
    Predictions proposal;
    proposal.targets = std::move(model.targets);
    Predictions conditioned = FreezePredictions(rows, data, proposal, model.evidence.rule, *model.fields);
    model.targets = std::move(conditioned.targets);
    model.checks = std::move(conditioned.checks);
    model.evidence.ablation = std::move(conditioned.ablation);
    model.evidence.external.clear();
    model.priorFailures = {};
    model.comparisonRun.clear();
    model.calibration.reset();
    model.phaseControl = period;
    model.purpose = "CONDITIONAL";
}

std::vector<TypeModel> Specify(const ReplayPlan& plan, Rows rows, const TypeRule& requested, Summary& summary,
                               Diagnostics& diagnostics, std::vector<RuleAudit>& rejected,
                               std::shared_ptr<const FieldAnalysis> fields, std::stop_token stop)
{
    diagnostics.scopeId = plan.info.id;
    FramingRoles(plan, rows, diagnostics);
    return Discovery(plan, rows, summary, diagnostics, stop, std::move(fields)).Requested(requested, rejected);
}

std::vector<TypeModel> Discover(const ReplayPlan& plan, Rows rows, boundary::SearchSummary& summary,
                                std::stop_token stop, Diagnostics* diagnostics,
                                std::shared_ptr<const FieldAnalysis> fields)
{
    if (rows.size() < 3)
        return {};
    Diagnostics local;
    Diagnostics& report = diagnostics ? *diagnostics : local;
    report.scopeId = plan.info.id;
    FramingRoles(plan, rows, report);
    return Discovery(plan, rows, summary, report, stop, std::move(fields)).Run();
}
} // namespace protolens::analysis::message::type
