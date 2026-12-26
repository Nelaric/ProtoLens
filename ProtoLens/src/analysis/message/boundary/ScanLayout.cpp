// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Clip shared block geometry without assuming record alignment.
 */
module protolens.analysis.message.boundary.layout;

import std;

namespace protolens::analysis::message::boundary
{
ScanLayout::ScanLayout(std::uint64_t size, std::uint32_t blockSize, std::uint32_t left, std::uint32_t right)
    : stream{0, size}, blockSize_(blockSize), left_(left), right_(right)
{
    if (blockSize == 0)
    {
        throw std::invalid_argument("Zero inspection block size");
    }
}

std::uint64_t ScanLayout::BlockCount() const noexcept
{
    return stream.end == 0 ? 0 : 1 + (stream.end - 1) / blockSize_;
}

BlockSpec ScanLayout::Block(std::uint64_t index) const
{
    const std::uint64_t begin = index * blockSize_;
    const std::uint64_t end = begin + std::min<std::uint64_t>(blockSize_, stream.end - begin);
    return {{begin, end}, {begin > left_ ? begin - left_ : 0, end + std::min<std::uint64_t>(right_, stream.end - end)}};
}
} // namespace protolens::analysis::message::boundary
