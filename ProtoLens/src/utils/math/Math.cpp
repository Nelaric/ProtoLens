// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Measure entropy, bit agreement and dependence in byte samples.
 */
module protolens.utils.math;

import std;

namespace protolens::utils::math
{
/**
 * @brief Sum entropy contributions from observed symbols.
 * @param counts Frequency of each possible symbol.
 * @param sampleCount Total number of observations.
 * @assumes The counts sum to sampleCount.
 * @return Bits per symbol, or zero for an empty histogram.
 */
static double HistogramEntropy(std::span<const std::size_t> counts, std::size_t sampleCount) noexcept
{
    const double total = static_cast<double>(sampleCount);
    double entropy = 0.0;
    for (const std::size_t count : counts)
    {
        if (count != 0)
        {
            const double probability = static_cast<double>(count) / total;
            entropy -= probability * std::log2(probability);
        }
    }
    return entropy;
}

/// Frequencies indexed by unsigned byte value.
using ByteCounts = std::array<std::size_t, 256>;

/**
 * @brief Count each byte value once per occurrence.
 * @param data Sample shared by all requested orders.
 * @return A histogram whose entries sum to the sample size.
 */
static ByteCounts CountBytes(std::span<const std::byte> data) noexcept
{
    ByteCounts counts{};
    for (const std::byte value : data)
    {
        ++counts[std::to_integer<std::size_t>(value)];
    }
    return counts;
}

double ShannonEntropy(std::span<const std::byte> data) noexcept
{
    return HistogramEntropy(CountBytes(data), data.size());
}

/**
 * @brief Evaluate a Rényi order using an existing byte histogram.
 * @param counts Frequencies of byte values.
 * @param sampleCount Sum of all frequencies.
 * @param alpha Nonnegative order including positive infinity.
 * @assumes The caller has validated the order.
 * @return Bits per byte, or zero for empty input.
 */
static double RenyiFromCounts(const ByteCounts& counts, std::size_t sampleCount, double alpha) noexcept
{
    if (sampleCount == 0)
    {
        return 0.0;
    }
    if (alpha == 0.0)
    {
        const std::size_t distinct = counts.size() - std::ranges::count(counts, 0);
        return std::log2(static_cast<double>(distinct));
    }
    if (alpha == 1.0)
    {
        return HistogramEntropy(counts, sampleCount);
    }

    const double total = static_cast<double>(sampleCount);
    const double maximum = static_cast<double>(std::ranges::max(counts)) / total;
    if (std::isinf(alpha))
    {
        return -std::log2(maximum);
    }

    const double delta = alpha - 1.0;
    double sum = 0.0;
    if (std::abs(delta) < 0.125)
    {
        // Accumulate the difference from one to preserve small changes near Shannon entropy.
        for (const std::size_t count : counts)
        {
            if (count != 0)
            {
                const double probability = static_cast<double>(count) / total;
                sum += probability * std::expm1(delta * std::log(probability));
            }
        }
        return -std::log1p(sum) / delta / std::numbers::ln2;
    }

    // Factor out the largest probability for high orders to avoid underflow.
    const double scale = alpha > 2.0 ? maximum : 1.0;
    for (const std::size_t count : counts)
    {
        if (count != 0)
        {
            const double probability = static_cast<double>(count) / total;
            sum += probability * std::pow(probability / scale, delta);
        }
    }
    return -std::log2(scale) - std::log2(sum) / delta;
}

double RenyiEntropy(std::span<const std::byte> data, double alpha)
{
    if (std::isnan(alpha) || alpha < 0.0)
    {
        throw std::invalid_argument("Renyi entropy requires a nonnegative order");
    }
    return RenyiFromCounts(CountBytes(data), data.size(), alpha);
}

EntropyFeatures ComputeEntropyFeatures(std::span<const std::byte> data) noexcept
{
    const ByteCounts counts = CountBytes(data);
    constexpr double infinity = std::numeric_limits<double>::infinity();
    return {RenyiFromCounts(counts, data.size(), 0.5), HistogramEntropy(counts, data.size()),
            RenyiFromCounts(counts, data.size(), 2.0), RenyiFromCounts(counts, data.size(), infinity)};
}

std::array<double, 2> NibbleEntropy(std::span<const std::byte> data) noexcept
{
    std::array<std::size_t, 16> low{};
    std::array<std::size_t, 16> high{};
    for (const std::byte value : data)
    {
        const unsigned sample = std::to_integer<unsigned>(value);
        ++low[sample & 0x0F];
        ++high[sample >> 4];
    }
    return {HistogramEntropy(low, data.size()), HistogramEntropy(high, data.size())};
}

std::array<double, 8> BitwiseEntropy(std::span<const std::byte> data) noexcept
{
    std::array<std::array<std::size_t, 2>, 8> counts{};
    for (const std::byte value : data)
    {
        const unsigned sample = std::to_integer<unsigned>(value);
        for (std::size_t bit = 0; bit < counts.size(); ++bit)
        {
            ++counts[bit][(sample >> bit) & 1U];
        }
    }

    std::array<double, 8> entropy{};
    for (std::size_t bit = 0; bit < counts.size(); ++bit)
    {
        entropy[bit] = HistogramEntropy(counts[bit], data.size());
    }
    return entropy;
}

double BitwiseConsistency(std::span<const std::byte> data) noexcept
{
    if (data.size() < 2)
    {
        return 0.0;
    }

    double matchingBits = 0.0;
    for (std::size_t index = 1; index < data.size(); ++index)
    {
        const std::byte difference = data[index - 1] ^ data[index];
        matchingBits += 8 - std::popcount(std::to_integer<unsigned>(difference));
    }
    return matchingBits / (8.0 * static_cast<double>(data.size() - 1));
}

double NormalizedMutualInformation(std::span<const std::byte> first, std::span<const std::byte> second)
{
    if (first.size() != second.size())
    {
        throw std::invalid_argument("Mutual information requires equal sample counts");
    }

    const double firstEntropy = ShannonEntropy(first);
    const double secondEntropy = ShannonEntropy(second);
    if (firstEntropy == 0.0 || secondEntropy == 0.0)
    {
        return 0.0;
    }

    // Keep the 256-by-256 joint histogram off the stack.
    std::vector<std::size_t> joint(256 * 256);
    for (std::size_t index = 0; index < first.size(); ++index)
    {
        const std::size_t row = std::to_integer<std::size_t>(first[index]);
        const std::size_t column = std::to_integer<std::size_t>(second[index]);
        ++joint[row * 256 + column];
    }
    const double mutual = firstEntropy + secondEntropy - HistogramEntropy(joint, first.size());
    return std::clamp(mutual / std::sqrt(firstEntropy * secondEntropy), 0.0, 1.0);
}

std::vector<double> SlidingWindowEntropy(std::span<const std::byte> data, std::size_t windowSize)
{
    if (windowSize == 0 || windowSize > data.size())
    {
        return {};
    }

    // Define 0 * log2(0) by its limit so absent bytes contribute zero.
    std::vector<double> weights(windowSize + 1);
    for (std::size_t count = 1; count <= windowSize; ++count)
    {
        const double frequency = static_cast<double>(count);
        weights[count] = frequency * std::log2(frequency);
    }

    std::array<std::size_t, 256> counts{};
    for (const std::byte value : data.first(windowSize))
    {
        ++counts[std::to_integer<std::size_t>(value)];
    }
    double sum = 0.0;
    for (const std::size_t count : counts)
    {
        sum += weights[count];
    }

    const double size = static_cast<double>(windowSize);
    const double logSize = std::log2(size);
    std::vector<double> entropy(data.size() - windowSize + 1);
    entropy[0] = std::max(0.0, logSize - sum / size);
    for (std::size_t end = windowSize; end < data.size(); ++end)
    {
        const std::byte leaving = data[end - windowSize];
        const std::byte entering = data[end];
        if (leaving != entering)
        {
            std::size_t& outgoing = counts[std::to_integer<std::size_t>(leaving)];
            std::size_t& incoming = counts[std::to_integer<std::size_t>(entering)];
            sum += (weights[outgoing - 1] - weights[outgoing]) + (weights[incoming + 1] - weights[incoming]);
            --outgoing;
            ++incoming;
        }
        entropy[end - windowSize + 1] = std::max(0.0, logSize - sum / size);
    }
    return entropy;
}
} // namespace protolens::utils::math
