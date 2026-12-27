// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Count novel inputs and separate constraint from location strength.
 */
module protolens.analysis.message.checksum.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.coverage;

namespace protolens::analysis::message::checksum
{
std::uint32_t InputIndex::Identify(const std::vector<std::byte>& bytes, std::uint64_t size)
{
    if (bytes.size() != size)
        return 0;
    const auto found = inputs_.find(bytes);
    if (found != inputs_.end())
        return found->second;
    if (bytes.size() > Budget::Diversity - bytes_ || inputs_.size() >= 65536)
        return 0;
    bytes_ += bytes.size();
    const std::uint32_t id = static_cast<std::uint32_t>(inputs_.size() + 1);
    inputs_.emplace(bytes, id);
    return id;
}

bool Population::Add(Counts& counts, const Comparison& result, std::uint32_t key, const Population* training)
{
    ++counts.records;
    if (result.state == Outcome::NotApplicable)
    {
        ++counts.notApplicable;
        return false;
    }
    ++counts.applicable;
    if (!result.Comparable())
    {
        if (result.state == Outcome::Missing || result.state == Outcome::Invalid)
            ++counts.missing;
        else
            ++counts.unknown;
        return false;
    }
    ++counts.comparable;
    counts.matched += result.state == Outcome::Match;
    if (!key || (outputs.size() >= MessageBudget::Samples && !outputs.contains(key)))
    {
        counts.limited = true;
        return false;
    }
    predictions.insert(result.computed);
    counts.distinctOutputs = predictions.size();
    const auto [it, inserted] = outputs.try_emplace(key, result.stored);
    counts.distinct = outputs.size();
    const bool prior = training && training->outputs.contains(key);
    if ((!inserted && it->second != result.stored) || (prior && training->outputs.at(key) != result.stored))
        ++counts.conflicts;
    if (!inserted || prior)
        return false;
    ++counts.novel;
    counts.novelMatched += result.state == Outcome::Match;
    return true;
}

void Contrast::Compare(const Comparison& left, const Comparison& right, ByteRange record)
{
    if (left.Comparable() && right.Comparable())
    {
        const auto includes = [](const Comparison& outer, ByteRange inner)
        {
            return std::ranges::any_of(std::span(outer.parts).first(outer.count), [&](ByteRange part)
                                       { return part.begin <= inner.begin && part.end >= inner.end; });
        };
        ++common;
        coversRight &= includes(left, right.raw);
        coversLeft &= includes(right, left.raw);
        location |= left.raw.begin != right.raw.begin || left.raw.end != right.raw.end;
        separate |= left.raw.end <= right.raw.begin || right.raw.end <= left.raw.begin;
        ranges |= left.count != right.count;
        for (unsigned k = 0; k < std::min(left.count, right.count); ++k)
            ranges |= left.parts[k].begin != right.parts[k].begin || left.parts[k].end != right.parts[k].end;
    }
    if (left.state != right.state || left.computed != right.computed || left.stored != right.stored)
    {
        equivalent = false;
        ++differences;
        if (!first)
            first = record;
    }
}

void CheckTrial::ObserveCopies(const MessageRecord& row, const Comparison& value)
{
    if (!value.Comparable() || copies.none() || value.raw.Size() != finding.rule.Width())
        return;
    const ByteRange span = value.raw;
    const std::uint64_t width = span.Size();
    const std::uint64_t at = span.begin - row.raw.begin;
    const auto source = [&](std::uint64_t position) -> std::span<const std::byte>
    {
        if (position + width <= row.wire.size())
            return std::span(row.wire).subspan(position, width);
        if (row.raw.Size() > MessageBudget::RepeatBytes && position + width <= row.raw.Size() &&
            row.raw.Size() - position <= row.wireTail.size())
            return std::span(row.wireTail).subspan(row.wireTail.size() - (row.raw.Size() - position), width);
        return {};
    };
    const std::span<const std::byte> stored = source(at);
    if (stored.empty())
        return;
    ++compared;
    for (std::size_t k = 0; k < copies.size(); ++k)
    {
        if (!copies[k])
            continue;
        const std::uint64_t distance = k > 32 ? k - 32 : 32 - k;
        if (distance < width || (k < 32 && at < distance) || (k > 32 && distance > row.raw.end - span.end) ||
            !std::ranges::equal(stored, source(k < 32 ? at - distance : at + distance)))
            copies.reset(k);
    }
}

std::size_t CheckTrial::Diversity() const
{
    if (probes.size() < 4)
        return 0;
    // Collapse literal copies and one-to-one recodings. A changing
    // length also supplies one dimension, never one per missing byte.
    std::set<std::vector<unsigned>> partitions;
    const auto offer = [&](const auto& read)
    {
        std::map<std::size_t, unsigned> ids;
        std::vector<unsigned> pattern;
        for (const std::vector<std::byte>& probe : probes)
        {
            const std::optional<std::size_t> value = read(probe);
            if (!value)
                return;
            pattern.push_back(ids.try_emplace(*value, static_cast<unsigned>(ids.size())).first->second);
        }
        if (ids.size() > 1)
            partitions.insert(std::move(pattern));
    };
    offer([](const auto& probe) { return probe.size(); });
    for (unsigned k = 0; k < 64; ++k)
    {
        offer(
            [&](const auto& probe) -> std::optional<std::size_t>
            {
                if (k >= probe.size())
                    return {};
                return std::to_integer<unsigned>(probe[k]);
            });
        offer(
            [&](const auto& probe) -> std::optional<std::size_t>
            {
                if (k >= probe.size())
                    return {};
                return std::to_integer<unsigned>(probe[probe.size() - 1 - k]);
            });
    }
    return partitions.size();
}

bool CheckTrial::Symmetric() const
{
    const ChecksumRule& rule = finding.rule;
    if (rule.storage == Storage::AsciiHex)
        return false;
    const Profile& profile = Profiles()[rule.profile];
    if (profile.method == Method::Xor)
        return profile.width == 1 ||
               (rule.storage == Storage::Big &&
                std::ranges::all_of(probes, [&](const auto& probe) { return probe.size() % profile.width == 0; }));
    return profile.width == 1 && (profile.method == Method::Negative || profile.method == Method::Complement);
}

namespace
{
bool Plausible(const ChecksumHypothesis& h)
{
    const Counts& d = h.discovery;
    return d.comparable >= 6 && d.distinct >= 3 && d.distinctOutputs >= 2 && Rate(d.matched, d.comparable) >= 0.85 &&
           Rate(d.comparable, d.applicable) >= 0.6;
}

bool Supported(const Counts& counts, std::uint64_t minimum, double rate)
{
    return counts.novel >= minimum && Rate(counts.matched, counts.comparable) >= rate &&
           Rate(counts.novelMatched, counts.novel) >= rate && Rate(counts.comparable, counts.applicable) >= 0.8;
}

bool Confirmable(const ChecksumHypothesis& h)
{
    return h.discovery.comparable >= 24 && h.discovery.distinct >= 16 && h.discovery.distinctOutputs >= 8 &&
           h.discovery.matched == h.discovery.comparable && !h.discovery.conflicts && !h.discovery.limited &&
           !h.discovery.missing && h.controls.empty() && h.varyingInputs >= 2 && Supported(h.confirmation, 6, 1) &&
           (h.rule.condition.test == Test::Always || h.confirmation.notApplicable >= 2);
}

void Assess(ChecksumHypothesis& h, Support upstream)
{
    const Counts& d = h.discovery;
    const Counts& v = h.validation;
    const bool contradicted =
        std::ranges::any_of(h.external, [](const CaptureCheck& check)
                            { return check.status == "FAILED" || check.status == "FRAMING_MISMATCH"; });
    const bool partial = d.comparable != d.matched || v.comparable != v.matched || d.missing || v.missing;
    const bool mismatch = (v.comparable && Rate(v.matched, v.comparable) < 0.95) || contradicted ||
                          (v.applicable >= 16 && Rate(v.comparable, v.applicable) < 0.8);
    h.match = mismatch ? "INCONSISTENT" : partial ? "PARTIAL_MATCH" : "EXACT_MATCH";
    if (h.locationAmbiguous)
        h.reasons.push_back("CHECKSUM_LOCATION_AMBIGUOUS");
    if (h.coverageAmbiguous)
        h.reasons.push_back("CHECKSUM_COVERAGE_AMBIGUOUS");
    if (h.algorithmAmbiguous)
        h.reasons.push_back("CHECKSUM_ALGORITHM_AMBIGUOUS");
    if (h.varyingInputs < 2)
        h.reasons.push_back("SINGLE_VARIABLE_INPUT");
    if (d.conflicts || v.conflicts)
        h.reasons.push_back("CONFLICTING_OUTPUTS");
    if (contradicted)
        h.reasons.push_back("CROSS_FILE_FAILURE");
    if (v.novel < 16)
        h.reasons.push_back(v.comparable < 16 ? "INSUFFICIENT_VALIDATION" : "REPEATED_INPUT");
    if (!h.permutation.adjustedP || *h.permutation.adjustedP > 0.05)
        h.reasons.push_back("SIGNIFICANCE_NOT_ESTABLISHED");
    if (!Supported(h.confirmation, 4, 0.9))
        h.reasons.push_back("UNCONFIRMED_DISCOVERY");
    if (!mismatch && Supported(v, 16, 0.95) && Supported(h.confirmation, 4, 0.9) &&
        Rate(d.matched, d.comparable) >= 0.95 && d.distinctOutputs >= 4 && v.distinctOutputs >= 4 &&
        h.permutation.adjustedP.value_or(1) <= 0.05 && h.permutation.adjustedGain.value_or(0) >= 0.2)
    {
        h.constraint = Support::Supported;
        if (Supported(v, 64, 1) && Rate(v.comparable, v.applicable) >= 0.95 && !partial && Confirmable(h) &&
            h.permutation.adjustedP.value_or(1) <= 0.01 && !v.conflicts && v.distinctOutputs >= 8 && !d.limited)
            h.constraint = Support::Strong;
    }
    double background = h.background.value_or(0);
    for (const Rival& control : h.controls)
        background = std::max(background, Rate(control.matched, control.compared));
    if (v.comparable && (h.background || !h.controls.empty()))
        h.independentGain = Rate(v.matched, v.comparable) - background;
    const bool derived = !h.controls.empty() && h.independentGain.value_or(0) < 0.2;
    if (derived)
        h.reasons.push_back("SIMPLER_DERIVATION");
    h.algorithm = h.algorithmAmbiguous || derived ? Support::Weak : h.constraint;
    h.coverage = h.coverageAmbiguous ? Support::Weak : h.constraint;
    h.storage = h.locationAmbiguous || h.varyingInputs < 2 || derived ? Support::Weak : h.constraint;
    h.support = std::max(h.constraint, upstream);
    h.conclusion = mismatch                     ? "INCONSISTENT"
                   : h.support == Support::Weak ? "CANDIDATES"
                   : h.storage == Support::Weak ? "CONSTRAINT_IDENTIFIED"
                   : h.algorithmAmbiguous       ? "AMBIGUOUS"
                                                : "IDENTIFIED";
}

bool SameConstraint(const CheckTrial& a, const CheckTrial& b, const Contrast& delta)
{
    if (a.finding.rule.condition != b.finding.rule.condition)
        return a.finding.rule.condition.test == Test::Always && !delta.location &&
               a.finding.rule.profile == b.finding.rule.profile;
    if (!delta.location || !delta.separate || delta.equivalent)
        return true;
    return a.Symmetric() && b.Symmetric() && a.finding.rule.profile == b.finding.rule.profile;
}

void AddAlternative(ChecksumHypothesis& group, const ChecksumHypothesis& other, const Contrast& delta, bool frozen)
{
    const bool competitive =
        Rate(other.discovery.matched, other.discovery.comparable) + 0.01 >=
            Rate(group.discovery.matched, group.discovery.comparable) &&
        other.discovery.comparable * 10 >= group.discovery.comparable * 9 &&
        (frozen || (other.validation.comparable * 10 >= group.validation.comparable * 9 &&
                    Rate(other.validation.matched, other.validation.comparable) + 0.01 >=
                        Rate(group.validation.matched, group.validation.comparable) &&
                    std::ranges::none_of(other.external, [](const CaptureCheck& check)
                                         { return check.status == "FAILED" || check.status == "FRAMING_MISMATCH"; })));
    const bool differentProfile = other.rule.profile != group.rule.profile;
    const bool domain = other.rule.domain != group.rule.domain;
    const bool range = delta.ranges || domain ||
                       (other.rule.treatment == Treatment::ZeroFill) != (group.rule.treatment == Treatment::ZeroFill);
    if (competitive)
    {
        group.locationAmbiguous |= delta.location;
        group.coverageAmbiguous |= range;
        group.algorithmAmbiguous |= differentProfile;
        for (std::size_t id : other.ruleIds)
            if (!std::ranges::contains(group.ruleIds, id))
                group.ruleIds.push_back(id);
    }
    const std::string reason = !competitive       ? "CONTRADICTED_ALTERNATIVE"
                               : delta.location   ? "LOCATION_AMBIGUOUS"
                               : differentProfile ? "ALGORITHM_AMBIGUOUS"
                               : domain           ? "DOMAIN_AMBIGUOUS"
                               : range            ? "COVERAGE_AMBIGUOUS"
                                                  : "EQUIVALENT_EXPRESSION";
    group.alternatives.push_back(
        {other.rule, reason, delta.differences,
         other.discovery.comparable - other.discovery.matched + other.validation.comparable - other.validation.matched,
         delta.first});
}
} // namespace

std::vector<ChecksumHypothesis> Reduce(std::span<const CheckTrial> trials, std::span<const Contrast> contrasts,
                                       Support upstream, bool frozen, SignalScope& scope)
{
    std::vector<std::size_t> order;
    for (std::size_t i = 0; i < trials.size(); ++i)
        if (Plausible(trials[i].finding))
            order.push_back(i);
    std::ranges::stable_sort(order, {},
                             [&](std::size_t index)
                             {
                                 const ChecksumHypothesis& h = trials[index].finding;
                                 const Counts& v = h.validation;
                                 const bool failed = std::ranges::any_of(
                                     h.external, [](const CaptureCheck& e)
                                     { return e.status == "FAILED" || e.status == "FRAMING_MISMATCH"; });
                                 return std::tuple{failed,
                                                   -Rate(v.matched, v.records),
                                                   ~v.novelMatched,
                                                   -Rate(h.discovery.matched, h.discovery.applicable),
                                                   !Confirmable(h),
                                                   ~h.discovery.matched,
                                                   h.rule.condition.test != Test::Always,
                                                   h.rule.treatment != Treatment::Exclude};
                             });
    std::vector<ChecksumHypothesis> result;
    std::set<std::size_t> consumed;
    std::vector<std::size_t> representatives;
    for (std::size_t i : order)
    {
        if (consumed.contains(i))
            continue;
        if (result.size() == Budget::Outputs)
        {
            scope.search.Limit("CHECKSUM_OUTPUTS");
            break;
        }
        representatives.push_back(i);
        ChecksumHypothesis& h = result.emplace_back(trials[i].finding);
        h.scopeTrial = h.id = result.size();
        h.locationAmbiguous = trials[i].Symmetric();
        if (h.locationAmbiguous)
            h.reasons.push_back("EXCHANGEABLE_OUTPUT");
        if (trials[i].compared >= 8 && trials[i].copies.any())
        {
            h.locationAmbiguous = true;
            h.reasons.push_back("DUPLICATED_STORAGE");
            for (std::size_t k = 0; k < trials[i].copies.size(); ++k)
                if (trials[i].copies[k])
                    h.copyDisplacements.push_back(static_cast<int>(k) - 32);
        }
        for (std::size_t j : order)
        {
            if (i == j || consumed.contains(j))
                continue;
            const Contrast& delta = contrasts[std::min(i, j) * trials.size() + std::max(i, j)];
            if (!SameConstraint(trials[i], trials[j], delta))
                continue;
            consumed.insert(j);
            AddAlternative(h, trials[j].finding, delta, frozen);
        }
        consumed.insert(i);
        if (frozen)
        {
            h.confirmed = !h.locationAmbiguous && Confirmable(h) &&
                          !std::ranges::contains(scope.search.limits, "CHECKSUM_VERIFICATION");
            h.conclusion = h.confirmed           ? "CHECKSUM_CONFIRMED"
                           : h.locationAmbiguous ? "CHECKSUM_CONSTRAINT"
                                                 : "CHECKSUM_SUSPECTED";
        }
        else
            Assess(h, upstream);
    }
    // Attach a directed edge only when the entire other output lies
    // inside the actual input on every jointly readable observation.
    for (std::size_t a = 0; a < result.size(); ++a)
    {
        if (result[a].locationAmbiguous)
            continue;
        for (std::size_t b = 0; b < result.size(); ++b)
        {
            if (a == b || result[b].locationAmbiguous)
                continue;
            const std::size_t i = representatives[a];
            const std::size_t j = representatives[b];
            const Contrast& delta = contrasts[std::min(i, j) * trials.size() + std::max(i, j)];
            if (delta.common >= 8 && (i < j ? delta.coversRight : delta.coversLeft))
                result[a].coveredChecks.push_back(result[b].id);
        }
    }
    if (!frozen)
    {
        scope.search.rejected += trials.size() - order.size();
        scope.conclusion = scope.fit < 6 ? "INSUFFICIENT_DATA" : "NO_CHECKSUM_EVIDENCE";
        for (const ChecksumHypothesis& h : result)
        {
            if (h.conclusion == "IDENTIFIED")
            {
                scope.conclusion = h.conclusion;
                break;
            }
            if (h.conclusion == "CONSTRAINT_IDENTIFIED" || h.conclusion == "AMBIGUOUS" ||
                (h.conclusion == "CANDIDATES" && scope.conclusion == "NO_CHECKSUM_EVIDENCE"))
                scope.conclusion = h.conclusion;
        }
    }
    return result;
}
} // namespace protolens::analysis::message::checksum
