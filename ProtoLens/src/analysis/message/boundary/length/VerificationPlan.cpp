// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify ordered continuations and compare exact cuts per block.
 */
module protolens.analysis.message.boundary.length.verification;

import std;
import protolens.analysis.engine;
import protolens.core.task;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.layout;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.length.discovery;
import protolens.analysis.message.boundary.evaluation;
import protolens.utils.math;

namespace protolens::analysis::message::boundary
{
namespace
{
constexpr std::size_t Columns = 8;
constexpr std::size_t MaxColumnSamples = 2048;

struct State
{
    LengthCandidate candidate;
    FramingRegion region;
    LengthEvidence evidence;
    std::array<std::vector<std::byte>, Columns> values;
    std::uint64_t next;
    std::uint64_t previousSize = 0;
    std::unordered_set<std::uint64_t> sizes;
    // Only this block's endpoints survive until the next comparison.
    std::vector<std::uint64_t> ends;
    std::uint64_t blockStart = 0;
    std::size_t group = 0;

    State(const LengthCandidate& proposal, std::uint64_t size)
        : candidate(proposal), region{{0, size}, {0, proposal.start}, {size, size}, {}, {}}, next(proposal.start)
    {
        evidence.votes = candidate.votes;
        if (candidate.feature)
        {
            evidence.markerOffset = candidate.feature->first;
            evidence.markerByte = std::to_integer<std::uint8_t>(candidate.feature->second);
        }
    }
};

class WalkTask final : public Task
{
public:
    WalkTask(State& state, const BlockBuffer& block, std::uint64_t validationStart)
        : state_(state), block_(block), validationStart_(validationStart)
    {
    }

private:
    void Observe(std::span<const std::byte> bytes, std::uint64_t length) const
    {
        State& s = state_;
        const LengthFieldRule& rule = s.candidate.rule;
        LengthStatistics& stats = s.region.lengths;
        if (stats.count < 3)
        {
            s.region.records.push_back(
                {{s.next, s.next + length}, Hex(bytes.first(std::min<std::uint64_t>(32, length)))});
        }
        if (stats.count < MaxColumnSamples)
        {
            for (std::uint32_t col = 0; col < std::min<std::uint64_t>(Columns, length); ++col)
            {
                if (col < rule.offset || col >= rule.offset + Width(rule.encoding))
                {
                    s.values[col].push_back(bytes[col]);
                }
            }
        }
        if (s.next >= validationStart_ && stats.count)
        {
            LengthEvidence& e = s.evidence;
            if (e.validation && length != s.previousSize)
            {
                ++e.validationChanges;
            }
            ++e.validation;
            if (s.candidate.feature)
            {
                const auto [col, value] = *s.candidate.feature;
                ++e.trials;
                if (col < length)
                {
                    e.matches += bytes[col] == value;
                    // Compare the same marker one byte either side of
                    // its predicted absolute position, including seams.
                    const std::size_t index = s.next - block_.spec.read.begin + col;
                    for (const std::size_t adjacent : {index - 1, index + 1})
                    {
                        if (adjacent < block_.data.size())
                        {
                            ++e.controlTrials;
                            e.controls += block_.data[adjacent] == value;
                        }
                    }
                }
            }
        }
        if (!stats.capped)
        {
            if (s.sizes.size() < 256)
            {
                s.sizes.insert(length);
                stats.distinct = static_cast<std::uint32_t>(s.sizes.size());
            }
            else
            {
                stats.capped = !s.sizes.contains(length);
            }
        }
        s.previousSize = length;
        stats.minimum = stats.count ? std::min(stats.minimum, length) : length;
        stats.maximum = std::max(stats.maximum, length);
        ++stats.count;
        stats.total += length;
        s.next += length;
        s.ends.push_back(s.next);
    }

    Result<void> Execute(std::stop_token stop) const override
    {
        State& s = state_;
        s.evidence.validationStart = validationStart_;
        s.ends.clear();
        s.blockStart = s.next;
        while (s.evidence.stop == RecordStatus::Complete && s.next < block_.spec.core.end)
        {
            if ((s.ends.size() & 4095) == 0 && stop.stop_requested())
            {
                return std::unexpected(Error::From(TaskCancelled{}));
            }
            const std::span<const std::byte> bytes = std::span(block_.data).subspan(s.next - block_.spec.read.begin);
            const DecodedRecord record = DecodeRecord(bytes, s.region.range.end - s.next, s.candidate.rule);
            if (record.status != RecordStatus::Complete)
            {
                s.evidence.stop = record.status;
                break;
            }
            Observe(bytes, record.length);
        }
        s.region.suffix.begin = s.next;
        s.evidence.stopOffset = s.next;
        return {};
    }

    State& state_;
    const BlockBuffer& block_;
    std::uint64_t validationStart_;
};

// A group only splits. Compare all its offsets before releasing the
// block, including the final end that might lie many blocks ahead.
void Refine(std::vector<State>& states, LengthDiscovery& discovery)
{
    std::vector<std::size_t> nextGroups(states.size());
    for (std::size_t i = 0; i < states.size(); ++i)
    {
        const State& current = states[i];
        nextGroups[i] = i;
        for (std::size_t j = 0; j < i; ++j)
        {
            const State& other = states[j];
            if (nextGroups[j] != j || other.group != current.group || other.candidate.start != current.candidate.start)
            {
                continue;
            }
            // Compare with the representative once for identical chains,
            // but report each pair that separates in this block. Otherwise
            // the first differences reported can depend on the block size.
            if (other.ends == current.ends)
            {
                nextGroups[i] = nextGroups[j];
                break;
            }
        }
    }
    for (std::size_t i = 0; i < states.size(); ++i)
    {
        const State& current = states[i];
        for (std::size_t j = 0; j < i; ++j)
        {
            const State& other = states[j];
            if (current.group != other.group || current.candidate.start != other.candidate.start ||
                nextGroups[i] == nextGroups[j])
            {
                continue;
            }
            const auto [a, b] = std::ranges::mismatch(other.ends, current.ends);
            if (a != other.ends.end() && b != current.ends.end())
            {
                const std::uint64_t start = a == other.ends.begin() ? other.blockStart : *(a - 1);
                if (start > current.candidate.start)
                {
                    discovery.divergences.push_back({start, *a, *b, other.candidate.rule, current.candidate.rule});
                }
            }
        }
    }
    for (std::size_t i = 0; i < states.size(); ++i)
    {
        states[i].group = nextGroups[i];
    }
}

void Finish(std::vector<State>& states, double background, BoundaryReport& report)
{
    LengthDiscovery& discovery = report.length;
    std::map<std::size_t, std::size_t> groups;
    for (State& s : states)
    {
        const LengthStatistics& stats = s.region.lengths;
        const RecordStatus stop = s.evidence.stop;
        const bool invalid = stop != RecordStatus::Complete && stop != RecordStatus::Truncated;
        const bool aligned = s.candidate.feature.has_value() || s.candidate.votes > 0;
        const bool clean = s.next == report.sizeBytes;
        const LengthFieldRule& rule = s.candidate.rule;
        const bool headerless =
            s.candidate.start == 0 && rule.offset == 0 && (rule.bias == 0 || rule.bias == Width(rule.encoding));
        const bool unconfirmed =
            !aligned && !clean && !headerless && (stats.count < 6 || s.region.suffix.Size() > stats.maximum);
        // A constant field may explain exactly the same cuts as a
        // period, even when that stride was outside the fixed search.
        const bool constant = stats.minimum == stats.maximum;
        if (invalid || stats.count < 3 || unconfirmed || (constant && !aligned && !clean))
        {
            ++discovery.rejected;
            if (invalid || stop == RecordStatus::Truncated)
            {
                discovery.counterexamples.push_back({s.candidate.rule, s.candidate.start, s.next, stop});
            }
            continue;
        }
        if (stats.total >= report.sizeBytes - report.sizeBytes / 2)
        {
            discovery.status = BoundaryStatus::Candidates;
        }
        else if (discovery.status != BoundaryStatus::Candidates)
        {
            discovery.status = BoundaryStatus::LocalOnly;
        }
        for (std::uint32_t col = 0; col < Columns; ++col)
        {
            const std::vector<std::byte>& values = s.values[col];
            if (values.empty())
            {
                continue;
            }
            std::array<unsigned, 256> counts{};
            std::uint64_t pairs = 0;
            for (const std::byte value : values)
            {
                pairs += counts[std::to_integer<unsigned>(value)]++;
            }
            const std::uint32_t distinct = static_cast<std::uint32_t>(256 - std::ranges::count(counts, 0u));
            const double equal = values.size() < 2 ? 0.0
                                                   : 2.0 * static_cast<double>(pairs) /
                                                         static_cast<double>(values.size() * (values.size() - 1));
            s.evidence.columns.push_back(
                {col, values.size(), distinct, utils::math::ShannonEntropy(values), equal, background});
        }
        const Support support = AssessLength(s.region, s.evidence);
        const auto [group, first] = groups.emplace(s.group, report.hypotheses.size());
        if (first)
        {
            report.hypotheses.push_back({std::move(s.region), {}, {}, {}});
        }
        report.hypotheses[group->second].rules.push_back({s.candidate.rule, support, std::move(s.evidence)});
    }
}
} // namespace

Result<void> VerifyLengths(const AnalysisEngine& engine, const InputFile& input,
                           std::span<const LengthCandidate> candidates, BoundaryReport& report, std::uint32_t blockSize)
{
    if (candidates.empty())
    {
        return {};
    }
    const ScanLayout layout(input.Size(), blockSize, 1, MaxOffset + 3);
    std::vector<State> states;
    states.reserve(candidates.size());
    for (const LengthCandidate& candidate : candidates)
    {
        states.emplace_back(candidate, input.Size());
    }
    report.length.verified = states.size();
    BlockBuffer block;
    // All period scores use the full-stream byte histogram. Reuse its
    // collision probability, or sample a prefix if there were no scores.
    std::vector<std::byte> baseline;
    for (std::uint64_t index = 0; index < layout.BlockCount(); ++index)
    {
        TaskPlan plan;
        const TaskHandle read = plan.EmplaceTask<ReadBlockTask>({}, input, layout.Block(index), block);
        for (State& state : states)
        {
            plan.EmplaceTask<WalkTask>(std::array{read}, state, block,
                                       std::max(report.length.sampleBytes, state.candidate.trainedThrough));
        }
        const Result<void> result = engine.Submit(std::move(plan)).Get();
        if (!result)
        {
            return result;
        }
        if (report.fixed.periods.empty() && baseline.size() < 65536)
        {
            const std::span<const std::byte> sample =
                std::span(block.data)
                    .subspan(block.spec.core.begin - block.spec.read.begin,
                             std::min<std::uint64_t>(65536 - baseline.size(), block.spec.core.Size()));
            baseline.insert(baseline.end(), sample.begin(), sample.end());
        }
        Refine(states, report.length);
    }
    std::vector<Divergence>& differences = report.length.divergences;
    const auto key = [](const Divergence& d)
    {
        return std::tuple{d.first.offset != d.second.offset || d.first.unit != d.second.unit ||
                              d.first.bias != d.second.bias,
                          d.start,
                          d.left,
                          d.right,
                          d.first,
                          d.second};
    };
    std::ranges::sort(differences, {}, key);
    differences.erase(std::ranges::unique(differences, {}, key).begin(), differences.end());
    const double background = report.fixed.periods.empty() ? std::exp2(-utils::math::RenyiEntropy(baseline, 2))
                                                           : report.fixed.periods.front().global.backgroundRate;
    Finish(states, background, report);
    return {};
}
} // namespace protolens::analysis::message::boundary
