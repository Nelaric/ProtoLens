// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep all target and source contenders until a window closes.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::relation
{
namespace
{
/// A field window retains only the current batch and two bounded halos.
class Matches final
{
public:
    Matches(const RelationBlock& block, const RelationRule& rule)
        : block_(block), rule_(rule), key_(*rule.key), source_(block.data.rows.size()), target_(source_.size()),
          rank_(source_.size()), incoming_(source_.size()), outgoing_(source_.size()), first_(source_.size()),
          rival_(source_.size()), unknownTargets_(source_.size() + 1), unknownSources_(source_.size() + 1)
    {
        const LabeledRows& data = block.data;
        for (std::size_t i = 0; i < data.rows.size(); ++i)
        {
            if (data.labels[i] == rule.source)
                source_[i] = data.Key(i, key_.source);
            if (data.labels[i] == rule.target)
            {
                target_[i] = data.Key(i, key_.target);
                if (target_[i])
                {
                    rank_[i] = targets_.size();
                    targets_.push_back(i);
                    index_[target_[i].value].push_back(i);
                }
            }
            const bool unknownType = data.trial && !data.labels[i];
            unknownTargets_[i + 1] =
                unknownTargets_[i] + (unknownType || (data.labels[i] == rule.target && !target_[i]));
            unknownSources_[i + 1] =
                unknownSources_[i] + (unknownType || (data.labels[i] == rule.source && !source_[i]));
        }
        // Count rival sources in the left halo and rival targets in the
        // right halo. A greedy match would consume later evidence.
        std::vector<std::size_t> earliest(source_.size());
        for (std::size_t i = 0; i < source_.size(); ++i)
        {
            if (!source_[i])
                continue;
            const std::span<const std::size_t> positions = Candidates(i);
            for (std::span<const std::size_t>::iterator it = std::ranges::upper_bound(positions, i);
                 it != positions.end() && *it <= i + rule.window; ++it)
            {
                const std::size_t j = *it;
                if (!Equal(i, j))
                    continue;
                if (!outgoing_[i]++)
                    first_[i] = j;
                if (incoming_[j]++)
                {
                    rival_[i] = true;
                    rival_[earliest[j]] = true;
                }
                else
                    earliest[j] = i;
            }
        }
    }

    void Score(Trial& trial)
    {
        Relationship& result = trial.result;
        RelationEvidence& evidence = block_.validation ? result.validation : result.discovery;
        Prediction& p = evidence.prediction;
        std::set<std::uint32_t>& observed = trial.values[block_.validation];
        std::set<std::uint32_t>& paired = trial.uniqueKeys[block_.validation];
        trial.pairs.assign(block_.end - block_.begin, 0);
        std::array<std::uint64_t, 3> controls{};
        std::uint64_t controlTrials = 0;
        for (std::size_t i = block_.begin; i < block_.end; ++i)
        {
            if (block_.data.labels[i] != rule_.source)
                continue;
            const bool clipped = i < rule_.window || i + rule_.window >= source_.size();
            if ((block_.validation && clipped) || (i + rule_.window >= source_.size() && !outgoing_[i]))
            {
                ++evidence.incomplete;
                continue;
            }
            if (!source_[i])
            {
                ++evidence.unknown;
                continue;
            }
            const std::size_t end = std::min(source_.size(), i + rule_.window + 1);
            const bool opaque = unknownTargets_[end] != unknownTargets_[i + 1];
            if (opaque && !outgoing_[i])
            {
                ++evidence.unknown;
                continue;
            }
            ++p.eligible;
            trial.validMask &= source_[i].rules;
            if (targets_.size() >= 4)
            {
                ++controlTrials;
                for (std::size_t k = 0; k < controls.size(); ++k)
                    controls[k] += Control(i, end, targets_.size() * (k + 1) / 4);
            }
            ++evidence.counts[outgoing_[i]];
            const MessageRecord& source = block_.data.rows[i];
            if (!outgoing_[i])
            {
                ++evidence.unmatched;
                if (RelationExample* missed = ExampleSlot(result.failures, block_.validation, MessageBudget::Failures))
                    *missed = {source.raw, {},          source_[i].raw,   {}, 0, source_[i].value,
                               {},         "UNMATCHED", block_.validation};
                continue;
            }

            const std::size_t j = first_[i];
            trial.validMask &= target_[j].rules;
            ++p.matched;
            ++evidence.distances[static_cast<std::uint32_t>(j - i)];
            if (observed.size() < 4096)
                observed.insert(source_[i].value);
            else
                evidence.distinctLimited |= !observed.contains(source_[i].value);
            const bool opaqueSource = unknownSources_[j] != unknownSources_[j < rule_.window ? 0 : j - rule_.window];
            evidence.multipleTargets += outgoing_[i] > 1;
            evidence.multipleSources += rival_[i];
            const bool roleConflict = rule_.source == rule_.target && (incoming_[i] || outgoing_[j]);
            const bool unique = outgoing_[i] == 1 && !rival_[i] && !roleConflict && !opaque && !opaqueSource;
            RelationExample example{source.raw, block_.data.rows[j].raw, source_[i].raw,   target_[j].raw,
                                    j - i,      source_[i].value,        target_[j].value, {}};
            example.validation = block_.validation;
            if (RelationExample* sample = ExampleSlot(result.examples, block_.validation))
                *sample = example;
            if (unique)
            {
                ++evidence.unique;
                ++trial.uniqueDistances[block_.validation][static_cast<std::uint32_t>(j - i)];
                trial.pairs[i - block_.begin] = static_cast<std::uint8_t>(j - i);
                if (paired.size() < 4096)
                    paired.insert(source_[i].value);
                else
                    trial.keysLimited[block_.validation] |= !paired.contains(source_[i].value);
                if (RelationExample* uniqueSample = ExampleSlot(trial.uniqueExamples, block_.validation))
                    *uniqueSample = example;
            }
            else
            {
                ++evidence.ambiguous;
                if (RelationExample* conflict =
                        ExampleSlot(result.failures, block_.validation, MessageBudget::Failures))
                {
                    example.reason = opaque || opaqueSource ? "UNKNOWN_COMPETITOR" : "AMBIGUOUS_MATCH";
                    *conflict = example;
                }
            }
        }
        evidence.distinct = observed.size();
        p.controls += controlTrials;
        p.background += *std::ranges::max_element(controls);
    }

private:
    std::span<const std::size_t> Candidates(std::size_t i) const
    {
        const std::optional<std::uint32_t> value = key_.Expected(source_[i].value);
        if (!value)
            return {};
        const std::unordered_map<std::uint32_t, std::vector<std::size_t>>::const_iterator found = index_.find(*value);
        if (found == index_.end())
            return {};
        return found->second;
    }

    bool Equal(std::size_t i, std::size_t j) const
    {
        return (source_[i].rules & target_[j].rules & key_.rules) &&
               key_.Expected(source_[i].value) == target_[j].value;
    }

    // Preserve the observed positions and type frequencies. Displace only
    // the values in the target lane. Use the strongest of three controls.
    bool Control(std::size_t i, std::size_t end, std::size_t shift) const
    {
        const std::span<const std::size_t> candidates = Candidates(i);
        if (candidates.size() < end - i)
        {
            for (std::size_t pos : candidates)
            {
                const std::size_t j = targets_[(rank_[pos] + targets_.size() - shift) % targets_.size()];
                if (j > i && j < end && Equal(i, pos))
                    return true;
            }
            return false;
        }
        for (std::size_t j = i + 1; j < end; ++j)
            if (target_[j] && Equal(i, targets_[(rank_[j] + shift) % targets_.size()]))
                return true;
        return false;
    }

    const RelationBlock& block_;
    const RelationRule& rule_;
    const CorrelationKey& key_;
    std::vector<Reading> source_;
    std::vector<Reading> target_;
    std::vector<std::size_t> targets_;
    std::vector<std::size_t> rank_;
    std::vector<unsigned> incoming_;
    std::vector<unsigned> outgoing_;
    std::vector<std::size_t> first_;
    std::vector<bool> rival_;
    std::vector<unsigned> unknownTargets_;
    std::vector<unsigned> unknownSources_;
    std::unordered_map<std::uint32_t, std::vector<std::size_t>> index_;
};
} // namespace

void MatchKeys(const RelationBlock& block, Trial& trial)
{
    trial.validMask &= trial.result.rule.key->rules;
    Matches(block, trial.result.rule).Score(trial);
}
} // namespace protolens::analysis::message::relation
