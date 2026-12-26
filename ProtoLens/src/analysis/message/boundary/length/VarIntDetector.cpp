// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Probe changes of width without treating a sample cutoff as EOF.
 */
module protolens.analysis.message.boundary.length.variable;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.pattern;
import protolens.analysis.message.boundary.candidate;
import protolens.core.task;
import protolens.analysis.message.boundary.length.discovery;

namespace protolens::analysis::message::boundary
{
namespace
{
class VariableLengthSearch final
{
public:
    // Keep the direct enumeration cheap. Single-octet chains are already
    // searched as UINT8, with a separate allowance for their shadow trials.
    static bool Dynamic(DiscoverySample sample, std::uint64_t position, const VarIntRule& rule)
    {
        bool wide = false;
        // A width transition can arrive after the short-chain probe but
        // before the hold-out. Follow common origins farther in that case.
        const unsigned budget = position == 0 && rule.formula.unit == 1 && rule.formula.bias == 0 ? 256 : 16;
        for (unsigned count = 0; count < budget && position < sample.bytes.size(); ++count)
        {
            const RecordMeasure record = rule.Measure(sample.bytes.subspan(position), sample.size - position);
            if (record.status != RecordStatus::Complete)
            {
                return false;
            }
            wide |= record.width > 1;
            if (count >= 2 && wide)
            {
                return true;
            }
            position += record.length;
        }
        return false;
    }

    static void Probe(CandidateSet& set, DiscoverySample sample, std::uint64_t start, const VarIntRule& rule,
                      std::uint32_t votes)
    {
        if (!votes && !Dynamic(sample, start, rule))
        {
            return;
        }
        const SampleChain chain = SampleChain::Probe(sample, start, rule, sample.bytes.size());
        if (chain.count < 3 || (chain.stop != RecordStatus::Complete && chain.stop != RecordStatus::Truncated &&
                                chain.stop != RecordStatus::NeedMoreData))
        {
            return;
        }
        const std::int64_t score =
            (start == 0 ? 45 : 0) + (chain.Cuts().back() == sample.size ? 160 : 0) + (chain.feature ? 65 : 0) +
            (chain.varied ? 30 : 0) + (std::popcount(chain.widths) > 1 ? 65 : 0) + (rule.formula.bias == 0 ? 38 : 0) +
            (rule.formula.unit == 1 ? 12 : 0) + chain.count * 6 + (rule.field.offset == 0 ? 16 : 0) +
            std::min(12u, votes) * 3 - std::min<std::int64_t>(std::abs(rule.formula.bias), 32) - rule.field.offset;
        set.Offer({start, rule, votes, chain.feature}, score, chain.Cuts());
    }

    static void Anchored(DiscoverySample sample, const PatternStatistics& item, CandidateSet& set,
                         SearchSummary& summary)
    {
        for (std::uint32_t offset = 0; offset <= MaxOffset; ++offset)
        {
            const VarIntField field{offset};
            for (const LengthOrigin origin : {LengthOrigin::FieldEnd, LengthOrigin::RecordStart})
            {
                for (const std::uint32_t unit : LengthUnits)
                {
                    std::map<std::int64_t, std::pair<std::uint32_t, std::uint32_t>> counts;
                    bool wide = false;
                    for (std::size_t i = 0; i + 1 < item.positions.size(); ++i)
                    {
                        const std::uint32_t start = item.positions[i];
                        const std::uint32_t gap = item.positions[i + 1] - start;
                        const DecodedField decoded = field.Decode(sample.bytes.subspan(start), gap);
                        if (decoded.status != RecordStatus::Complete)
                        {
                            continue;
                        }
                        wide |= decoded.width > 1;
                        const std::int64_t base = origin == LengthOrigin::FieldEnd ? offset + decoded.width : 0;
                        const std::int64_t bias = gap - base - static_cast<std::int64_t>(decoded.value) * unit;
                        std::pair<std::uint32_t, std::uint32_t>& entry = counts[bias];
                        if (!entry.first++)
                        {
                            entry.second = start;
                        }
                    }
                    if (!wide)
                    {
                        continue;
                    }
                    for (const auto& [bias, entry] : counts)
                    {
                        if (entry.first >= 2)
                        {
                            ++summary.anchored;
                            Probe(set, sample, entry.second, {field, {unit, bias, origin}}, entry.first);
                        }
                    }
                }
            }
        }
    }
};
} // namespace

Result<std::vector<FrozenCandidate>> VarIntDetector::Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                              std::span<const LengthCandidate> fields,
                                                              SearchSummary& summary, std::stop_token stop) const
{
    std::vector<FrozenCandidate> provisional;
    for (const LengthCandidate& field : fields)
    {
        if (field.rule.field.encoding != IntegerEncoding::UInt8 || provisional.size() >= 4)
        {
            continue;
        }
        for (const LengthOrigin origin : {LengthOrigin::RecordStart, LengthOrigin::FieldEnd})
        {
            LengthFormula formula = field.rule.formula;
            formula.origin = origin;
            if (origin == LengthOrigin::FieldEnd)
            {
                formula.bias -= field.rule.field.offset + 1;
            }
            const VarIntRule alternative{{field.rule.field.offset}, formula};
            const SampleChain chain = SampleChain::Probe(sample, field.start, alternative, sample.bytes.size());
            if (chain.count >= 3 && chain.widths == 2)
            {
                provisional.push_back({field.start, alternative, field.votes, chain.feature, field.trainedThrough});
            }
        }
    }
    CandidateSet set(AnalysisBudget::VarInts - provisional.size(), summary);
    for (std::uint64_t start = 0; start < std::min<std::uint64_t>(StartCount, sample.bytes.size()); ++start)
    {
        for (std::uint32_t offset = 0; offset <= MaxOffset && 3 * (offset + 1) <= sample.size - start; ++offset)
        {
            if (stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            for (const std::uint32_t unit : LengthUnits)
            {
                for (const LengthOrigin origin : {LengthOrigin::FieldEnd, LengthOrigin::RecordStart})
                {
                    for (std::int64_t bias = 0; bias <= MaxBias; ++bias)
                    {
                        ++summary.tested;
                        VariableLengthSearch::Probe(set, sample, start, {{offset}, {unit, bias, origin}}, 0);
                    }
                }
            }
        }
    }
    for (const PatternStatistics& item : patterns.Patterns() | std::views::take(32))
    {
        if (stop.stop_requested())
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        VariableLengthSearch::Anchored(sample, item, set, summary);
    }
    std::vector<FrozenCandidate> result = std::move(set).Freeze();
    summary.shortlisted += provisional.size();
    summary.sampled += provisional.size();
    for (FrozenCandidate& pending : provisional)
    {
        if (std::ranges::none_of(result, [&](const FrozenCandidate& item)
                                 { return item.start == pending.start && item.rule == pending.rule; }))
        {
            result.push_back(std::move(pending));
        }
    }
    return result;
}
} // namespace protolens::analysis::message::boundary
