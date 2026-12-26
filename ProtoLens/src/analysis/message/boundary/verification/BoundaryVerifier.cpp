// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Read, match, advance and compare before reusing a block.
 */
module protolens.analysis.message.boundary.verification;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.matcher;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.layout;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.trial;
import protolens.utils.math;

namespace protolens::analysis::message::boundary
{
namespace
{
// A small repeated motif can vary apparent record lengths while also
// giving perfect shifted controls. Test the bytes themselves, independently
// of the user-selected fixed-period search bound.
class RepetitionControl final
{
public:
    void Observe(std::span<const std::byte> bytes)
    {
        if (rejected_)
            return;
        if (!period_)
        {
            const std::size_t n = std::min(bytes.size(), window_.size() - used_);
            std::ranges::copy(bytes.first(n), window_.begin() + used_);
            used_ += n;
            bytes = bytes.subspan(n);
            if (used_ < window_.size())
                return;
            period_ = Period();
            if (!period_)
            {
                rejected_ = true;
                return;
            }
        }
        // Check the phase at the seam, then compare the rest to this
        // already-verified block at a lag of one cycle.
        const std::size_t first = std::min<std::size_t>(period_, bytes.size());
        for (std::size_t i = 0; i < first; ++i)
        {
            if (bytes[i] != window_[(used_ + i) % period_])
            {
                rejected_ = true;
                return;
            }
        }
        if (bytes.size() > period_ && std::memcmp(bytes.data(), bytes.data() + period_, bytes.size() - period_) != 0)
        {
            rejected_ = true;
            return;
        }
        used_ += bytes.size();
    }

    std::optional<std::uint32_t> Finish(std::uint64_t size) const
    {
        if (rejected_ || used_ != size)
            return {};
        const std::uint32_t period = period_ ? period_ : Period();
        if (period)
            return period;
        return {};
    }

private:
    std::uint32_t Period() const
    {
        for (std::uint32_t lag = 1; lag <= used_ / 4; ++lag)
        {
            if (std::memcmp(window_.data(), window_.data() + lag, used_ - lag) == 0)
            {
                return lag;
            }
        }
        return 0;
    }
    std::array<std::byte, 1024> window_{};
    std::uint64_t used_ = 0;
    std::uint32_t period_ = 0;
    bool rejected_ = false;
};

class PatternMatchTask final : public Task
{
public:
    static bool RegisterPatterns(PatternMatcher& matcher, const FramingRule& rule)
    {
        if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
        {
            matcher.Add(delimiter->delimiter);
            return true;
        }
        if (const MarkerRule* marker = std::get_if<MarkerRule>(&rule))
        {
            if (marker->Prefix())
                matcher.Add(*marker->Prefix());
            if (marker->Suffix())
                matcher.Add(*marker->Suffix());
            return true;
        }
        return false;
    }

    PatternMatchTask(PatternMatcher& matcher, const BlockBuffer& block) : matcher_(matcher), block_(block)
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        if (!matcher_.Match(block_.data, block_.spec.read.begin, stop))
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        return {};
    }
    PatternMatcher& matcher_;
    const BlockBuffer& block_;
};

class VerifyBatchTask final : public Task
{
public:
    VerifyBatchTask(const BlockBuffer& block, const PatternMatcher* matcher, CandidateTrial& trial, CutBatch& cuts)
        : block_(block), matcher_(matcher), trial_(trial), cuts_(cuts)
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        const BlockView view{block_.data, block_.spec.read.begin, block_.spec.core.end, trial_.region.range.end,
                             matcher_};
        if (!trial_.Consume(view, cuts_, stop))
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        return {};
    }
    const BlockBuffer& block_;
    const PatternMatcher* matcher_;
    CandidateTrial& trial_;
    CutBatch& cuts_;
};

} // namespace

Result<void> BoundaryVerifier::Verify(std::span<const FrozenCandidate> candidates, BoundaryReport& report,
                                      std::uint32_t blockSize) const
{
    if (candidates.empty())
    {
        return {};
    }
    const ScanLayout layout(input_.Size(), blockSize, 1, FieldLookahead);
    std::vector<CandidateTrial> trials;
    std::vector<bool> needsMatches;
    PatternMatcher matcher;
    trials.reserve(candidates.size());
    for (const FrozenCandidate& candidate : candidates)
    {
        trials.emplace_back(candidate, report.sizeBytes, report.sampleBytes);
        needsMatches.push_back(PatternMatchTask::RegisterPatterns(matcher, candidate.rule));
    }
    BoundaryComparison comparison(candidates);
    std::vector<CutBatch> cuts(trials.size());
    std::vector<std::byte> baseline;
    RepetitionControl repetition;
    BlockBuffer block;
    for (std::uint64_t index = 0; index < layout.BlockCount(); ++index)
    {
        TaskPlan plan;
        const TaskHandle read = plan.EmplaceTask<ReadBlockTask>({}, input_, layout.Block(index), block);
        const TaskHandle match = plan.EmplaceTask<PatternMatchTask>(std::array{read}, matcher, block);
        for (std::size_t i = 0; i < trials.size(); ++i)
        {
            const bool patterns = needsMatches[i];
            plan.EmplaceTask<VerifyBatchTask>(std::array{patterns ? match : read}, block, patterns ? &matcher : nullptr,
                                              trials[i], cuts[i]);
        }
        const Result<void> result = engine_.Submit(std::move(plan)).Get();
        if (!result)
        {
            return result;
        }
        if (report.fixed.periods.empty() && baseline.size() < 65536)
        {
            const std::span<const std::byte> bytes =
                std::span(block.data)
                    .subspan(block.spec.core.begin - block.spec.read.begin,
                             std::min<std::uint64_t>(65536 - baseline.size(), block.spec.core.Size()));
            baseline.insert(baseline.end(), bytes.begin(), bytes.end());
        }
        repetition.Observe(
            std::span(block.data).subspan(block.spec.core.begin - block.spec.read.begin, block.spec.core.Size()));
        comparison.Compare(cuts);
        if (std::ranges::none_of(trials, &CandidateTrial::Active))
        {
            break;
        }
    }
    report.repeatedUnit = repetition.Finish(report.sizeBytes);
    const double background = report.fixed.periods.empty() ? std::exp2(-utils::math::RenyiEntropy(baseline, 2))
                                                           : report.fixed.periods.front().global.backgroundRate;
    std::map<std::size_t, std::size_t> groups;
    for (std::size_t i = 0; i < trials.size(); ++i)
    {
        std::optional<RuleObservation> observation = trials[i].Finish(background, report);
        if (!observation)
        {
            continue;
        }
        const auto [group, first] = groups.emplace(comparison.Group(i), report.hypotheses.size());
        if (first)
        {
            report.hypotheses.push_back({std::move(trials[i].region), {}, {}, {}});
        }
        report.hypotheses[group->second].rules.push_back(std::move(*observation));
    }
    comparison.Finish(report);
    return {};
}
} // namespace protolens::analysis::message::boundary
