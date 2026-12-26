// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare exact endpoint bitmaps and resolve delayed differences.
 */
module protolens.analysis.message.boundary.comparison;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.candidate;

namespace protolens::analysis::message::boundary
{
void CutBatch::Reset(ByteRange core, std::uint64_t previous)
{
    first_ = core.begin + 1;
    previous_ = previous;
    bits_.assign((core.Size() + 63) / 64, 0);
}

void CutBatch::Add(std::uint64_t end)
{
    const std::uint64_t index = end - first_;
    bits_[index / 64] |= 1ull << (index % 64);
}

bool CutBatch::Same(const CutBatch& other) const noexcept
{
    return bits_ == other.bits_;
}

std::uint64_t CutBatch::Difference(const CutBatch& other) const
{
    const auto [left, right] = std::ranges::mismatch(bits_, other.bits_);
    return first_ + (left - bits_.begin()) * 64 + std::countr_zero(*left ^ *right);
}

std::uint64_t CutBatch::Next(std::uint64_t position) const noexcept
{
    const std::uint64_t index = std::max(first_, position) - first_;
    std::uint64_t mask = ~0ull << (index % 64);
    for (std::size_t i = index / 64; i < bits_.size(); ++i)
    {
        const std::uint64_t word = bits_[i] & mask;
        if (word)
        {
            return first_ + i * 64 + std::countr_zero(word);
        }
        mask = ~0ull;
    }
    return 0;
}

std::uint64_t CutBatch::Previous(std::uint64_t end) const noexcept
{
    const std::uint64_t index = end - first_;
    std::uint64_t mask = (1ull << (index % 64)) - 1;
    for (std::size_t i = index / 64 + 1; i > 0; --i)
    {
        const std::uint64_t word = bits_[i - 1] & mask;
        if (word)
        {
            return first_ + (i - 1) * 64 + 63 - std::countl_zero(word);
        }
        mask = ~0ull;
    }
    return previous_;
}

BoundaryComparison::BoundaryComparison(std::span<const FrozenCandidate> candidates)
    : candidates_(candidates), groups_(candidates.size())
{
}

void BoundaryComparison::Compare(std::span<const CutBatch> batches)
{
    for (Difference& d : differences_)
    {
        if (!d.left)
        {
            d.left = batches[d.a].Next(0);
        }
        if (!d.right)
        {
            d.right = batches[d.b].Next(0);
        }
    }
    std::vector<std::size_t> next(groups_.size());
    for (std::size_t i = 0; i < batches.size(); ++i)
    {
        next[i] = i;
        for (std::size_t j = 0; j < i; ++j)
        {
            if (groups_[i] != groups_[j] || candidates_[i].start != candidates_[j].start)
            {
                continue;
            }
            if (next[j] == j && batches[i].Same(batches[j]))
            {
                next[i] = j;
                break;
            }
        }
    }
    for (std::size_t i = 0; i < batches.size(); ++i)
    {
        for (std::size_t j = 0; j < i; ++j)
        {
            if (groups_[i] != groups_[j] || next[i] == next[j] || candidates_[i].start != candidates_[j].start)
            {
                continue;
            }
            const std::uint64_t end = batches[j].Difference(batches[i]);
            const std::uint64_t shared = batches[j].Previous(end);
            if (shared > candidates_[i].start)
            {
                differences_.push_back({j, i, shared, batches[j].Next(end), batches[i].Next(end)});
            }
        }
    }
    groups_ = std::move(next);
}

void BoundaryComparison::Finish(BoundaryReport& report) const
{
    std::vector<Difference> complete;
    for (const Difference& d : differences_)
    {
        if (d.left && d.right)
        {
            complete.push_back(d);
        }
    }
    std::ranges::sort(complete, {}, [](const Difference& d) { return std::tuple{d.start, d.a, d.b}; });
    constexpr std::size_t Limit = 256;
    report.divergencesLimited = complete.size() + report.divergences.size() > Limit;
    for (const Difference& d : complete | std::views::take(Limit))
    {
        report.divergences.push_back({d.start, d.left, d.right, candidates_[d.a].rule, candidates_[d.b].rule});
    }
    std::ranges::stable_sort(report.divergences, {}, &Divergence::start);
    if (report.divergences.size() > Limit)
    {
        report.divergences.resize(Limit);
    }
}
} // namespace protolens::analysis::message::boundary
