// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Retain addressable outcomes without changing the scoring population.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.record;

namespace protolens::analysis::message::relation
{
Endpoint Locate(const MessageRecord& row, std::uint32_t label)
{
    return {row.ordinal, row.parent, row.context, label};
}

std::optional<bool> Applies(const EndpointGuard& c, const MessageRecord& row, std::uint32_t label, std::uint64_t origin,
                            std::span<const std::string> labels)
{
    if (!c.categories.empty() && !label)
        return {};
    if (!c.direction.empty())
    {
        const auto d = row.context.direction;
        if (!d || d >= labels.size())
            return {};
        if (labels[d] != c.direction)
            return false;
    }
    if (c.period && (row.ordinal - origin) % c.period != c.phase)
        return false;
    if (!c.field)
        return true;
    const auto key = row.Read(*c.field);
    if (key.state == FieldState::Missing)
        return c.absent;
    if (!key)
        return {};
    return !c.absent && (!c.value || *c.value == key.value);
}

void RecordTrace(Trial& trial, const RelationExample& sample)
{
    const TraceRequest& trace = trial.trace;
    if (!trace.limit || trace.file != sample.from.context.file ||
        (trace.ordinal &&
         (trace.ordinal != sample.from.ordinal && trace.ordinal != sample.to.ordinal &&
          std::ranges::none_of(sample.competitors, [&](const Contender& c) { return c.ordinal == trace.ordinal; }))))
        return;
    const bool conflict = sample.reason == "AMBIGUOUS_MATCH" || sample.reason == "UNKNOWN_COMPETITOR" ||
                          sample.reason == "ROLE_CONFLICT" || sample.reason == "MULTIPLE_SOURCES" ||
                          sample.reason == "MULTIPLE_TARGETS";
    const bool match = sample.reason.empty() || (!trial.requirePair && conflict && sample.other.has_value());
    if ((trace.filter == "MATCHES" && !match) ||
        (trace.filter == "COUNTEREXAMPLES" && (sample.reason.empty() || sample.reason == "NOT_APPLICABLE")) ||
        (trace.filter == "CONFLICTS" && !conflict))
        return;
    Relationship& result = trial.result;
    if (result.traceTotal++ >= trace.offset && result.traces.size() < trace.limit)
        result.traces.push_back(sample);
}

void RecordDecision(Trial& trial, const MessageRecord& row, Decision decision, const RelationExample& example)
{
    auto& result = trial.result;
    auto& data = row.validation ? result.validation : result.discovery;
    decision.ordinal = row.ordinal;
    decision.validation = row.validation;
    decision.file = row.context.file;
    decision.sourceClass = example.from.label;
    decision.targetClass = example.to.label;
    // Reserve half the index for held-out origins on long streams.
    // All counters, samples and explicit searches continue beyond this cap.
    if (result.decisions.size() < (row.validation ? 2048u : 1024u))
        result.decisions.push_back(decision);
    else
        result.limited = true;
    if (!example.reason.empty())
        ++data.reasons[example.reason];
    const bool match = decision.state == Outcome::Matched || decision.state == Outcome::Ambiguous;
    if (match || decision.state == Outcome::Missed)
    {
        auto count = [&](const std::string& id)
        {
            if (data.strata.size() >= 96 && !data.strata.contains(id))
            {
                ++data.reasons["STRATA_LIMIT"];
                return;
            }
            Stratum& s = data.strata[id];
            ++s.eligible;
            s.matched += match;
            s.unique += decision.unique;
        };
        if (row.validation)
            count(std::format("BLOCK/{}", (row.ordinal - 1) / 32));
        if (row.context.session)
            count(std::format("SESSION/{}", row.context.session));
        if (row.context.source)
            count(std::format("SOURCE/{}", row.context.source));
    }
    RecordTrace(trial, example);
}

namespace
{
bool Eligible(const Decision& d)
{
    return d.state == Outcome::Missed || d.state == Outcome::Matched || d.state == Outcome::Ambiguous;
}
void CompareSplit(Contrast& c, std::span<const Decision> left, std::span<const Decision> right, bool keyed,
                  bool validationOnly = false)
{
    const auto coverage = [&](std::span<const Decision> entries, std::uint64_t& total, std::uint64_t& edges)
    {
        for (const auto& d : entries)
            if ((!validationOnly || d.validation) && Eligible(d))
            {
                ++total;
                edges += keyed ? d.unique : d.state != Outcome::Missed;
            }
    };
    coverage(left, c.leftEligible, c.leftEdges);
    coverage(right, c.rightEligible, c.rightEdges);
    std::size_t j = 0;
    for (const Decision& a : left)
    {
        if (validationOnly && !a.validation)
            continue;
        while (j < right.size() && right[j].ordinal < a.ordinal)
            ++j;
        if (j == right.size() || right[j].ordinal != a.ordinal)
            continue;
        const Decision& b = right[j];
        if (a.file != b.file || a.validation != b.validation || a.segment != b.segment)
            continue;
        const bool identical =
            a.state == b.state && a.target == b.target && a.targets == b.targets && a.unique == b.unique;
        c.identical += identical;
        if (!Eligible(a) || !Eligible(b))
            continue;
        ++c.common;
        const bool x = a.state != Outcome::Missed, y = b.state != Outcome::Missed;
        const bool u = keyed ? a.unique : x, v = keyed ? b.unique : y;
        c.same += u && v && a.target == b.target;
        c.different += u && v && a.target != b.target;
        c.left += u && !v;
        c.right += v && !u;
        c.hitChange += int(x) - int(y);
        c.ambiguityChange += int(b.state == Outcome::Ambiguous) - int(a.state == Outcome::Ambiguous);
        c.newlyMissed += !x && y;
        if (!identical && c.disagreements.size() < MessageBudget::Failures)
        {
            c.disagreements.push_back(a);
            c.disagreements.push_back(b);
        }
    }
}
} // namespace

Contrast Compare(const Relationship& left, const Relationship& right, bool validationOnly)
{
    Contrast c;
    c.limited = left.limited || right.limited;
    const bool keyed = left.rule.key.has_value() && right.rule.key.has_value();
    CompareSplit(c, left.decisions, right.decisions, keyed, validationOnly);
    if (validationOnly)
    {
        std::set<std::uint64_t> reference, candidate;
        const auto collect = [](const auto& entries, auto& targets)
        {
            for (const auto& d : entries)
                if (d.validation)
                    for (auto bits = d.targets; bits; bits &= bits - 1)
                        targets.insert(d.ordinal + 1 + std::countr_zero(bits));
        };
        collect(left.decisions, reference);
        collect(right.decisions, candidate);
        for (auto t : candidate)
            c.newlyOrphaned += !reference.contains(t);
        return c;
    }
    std::size_t aCount = left.decisions.size(), bCount = right.decisions.size();
    const bool equivalent = !c.limited && c.same && c.leftEdges == c.same && c.rightEdges == c.same;
    if (left.external.size() != right.external.size())
        c.limited = true;
    for (const auto& a : left.external)
    {
        const auto b = std::ranges::find(right.external, a.file, &External::file);
        if (b == right.external.end())
        {
            c.limited = true;
            continue;
        }
        c.limited |= a.limited || b->limited;
        CompareSplit(c, a.decisions, b->decisions, keyed);
        aCount += a.decisions.size();
        bCount += b->decisions.size();
    }
    c.broken = equivalent && !c.limited && (c.leftEdges != c.same || c.rightEdges != c.same);
    if (!c.common || c.limited)
        c.kind = "INSUFFICIENT_COMPARISON";
    else if (c.different)
        c.kind = "CONFLICTING_PAIRS";
    else if (c.identical == aCount && c.identical == bCount)
        c.kind = "EQUIVALENT_DECISIONS";
    else if (c.same && c.leftEdges == c.same && c.rightEdges == c.same)
        c.kind = "EQUIVALENT_PAIRS";
    else if (c.same && (c.leftEdges == c.same || c.rightEdges == c.same))
        c.kind = "SUBSET_RELATION";
    else if (!c.same && c.left && c.right)
        c.kind = "COMPLEMENTARY_KEYS";
    else
        c.kind = "PARTIAL_OVERLAP";
    return c;
}
} // namespace protolens::analysis::message::relation
