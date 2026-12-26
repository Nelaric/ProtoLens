// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep absolute integer boundaries stable across block sizes.
 */
module protolens.analysis.inspect.layout;

import std;
import protolens.analysis.inspect.report;

namespace protolens::analysis::inspect
{
namespace
{
// Divide before multiplying to support files near the offset limit.
std::uint64_t Boundary(std::uint64_t size, std::uint64_t index, std::uint64_t count)
{
    return size / count * index + size % count * index / count;
}

std::vector<ByteRange> Subdivide(std::uint64_t size)
{
    std::set<std::uint64_t> cuts{0, size};
    for (std::uint32_t count = 2; count <= 8; ++count)
    {
        for (std::uint32_t index = 1; index < count; ++index)
        {
            cuts.insert(Boundary(size, index, count));
        }
    }
    std::vector<ByteRange> intervals;
    std::uint64_t begin = 0;
    for (const std::uint64_t end : cuts)
    {
        if (end > begin)
        {
            intervals.push_back({begin, end});
            begin = end;
        }
    }
    return intervals;
}
} // namespace

ScanLayout::ScanLayout(std::uint64_t size, std::uint32_t limit, std::uint32_t blockSize)
    : stream{0, size}, maxPeriod(limit), intervals(Subdivide(size)), blockSize_(blockSize)
{
    if (blockSize == 0 || limit < 2 || limit > 65536 || size / 3 < limit)
    {
        throw std::invalid_argument("Invalid inspection geometry");
    }
}

std::uint64_t ScanLayout::BlockCount() const noexcept
{
    return 1 + (stream.end - 1) / blockSize_;
}

BlockSpec ScanLayout::Block(std::uint64_t index) const
{
    const std::uint64_t begin = index * blockSize_;
    const std::uint64_t end = begin + std::min<std::uint64_t>(blockSize_, stream.end - begin);
    return {{begin, end},
            {begin > maxPeriod ? begin - maxPeriod : 0, end + std::min<std::uint64_t>(3, stream.end - end)}};
}

std::vector<ByteRange> ScanLayout::Segments(std::uint32_t period) const
{
    const std::uint64_t count = std::min<std::uint64_t>(8, stream.end / (6 * period));
    std::vector<ByteRange> regions;
    if (count >= 2)
    {
        for (std::uint64_t i = 0; i < count; ++i)
        {
            regions.push_back({Boundary(stream.end, i, count), Boundary(stream.end, i + 1, count)});
        }
    }
    return regions;
}
} // namespace protolens::analysis::inspect
