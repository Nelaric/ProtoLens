// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check entropy, adjacent bit agreement and byte dependencies.
 */
import std;
import protolens.utils;

/**
 * @brief Compare each rolling result with an independent full recount.
 * @param data Sample containing runs and transitions between byte values.
 * @param windowSize Size of a complete window in the sample.
 * @assumes The window is nonempty and fits in the sample.
 * @return True if every complete window has the expected entropy.
 */
static bool MatchesRecount(std::span<const std::byte> data, std::size_t windowSize)
{
    const std::vector<double> values = protolens::utils::math::SlidingWindowEntropy(data, windowSize);
    if (values.size() != data.size() - windowSize + 1)
    {
        return false;
    }
    for (std::size_t offset = 0; offset < values.size(); ++offset)
    {
        const double expected = protolens::utils::math::ShannonEntropy(data.subspan(offset, windowSize));
        if (!std::isfinite(values[offset]) || std::abs(values[offset] - expected) > 1e-12)
        {
            return false;
        }
    }
    return true;
}

/**
 * @brief Verify bit numbering and independent nibble distributions.
 * @return True if fixed, balanced and biased fields match their entropies.
 */
static bool CheckFieldEntropy()
{
    using protolens::utils::math::BitwiseEntropy;
    using protolens::utils::math::NibbleEntropy;

    const std::array<double, 8> fixedBits{};
    const std::array<double, 2> fixedNibbles{};
    const std::array repeated{std::byte{0xA5}, std::byte{0xA5}};
    if (BitwiseEntropy({}) != fixedBits || NibbleEntropy({}) != fixedNibbles || BitwiseEntropy(repeated) != fixedBits ||
        NibbleEntropy(repeated) != fixedNibbles)
    {
        return false;
    }

    // Bits 0 and 1 are balanced, bit 6 is fixed high and bit 7 is set once.
    const std::array samples{std::byte{0x40}, std::byte{0x41}, std::byte{0x42}, std::byte{0xC3}};
    const std::array<double, 8> bits = BitwiseEntropy(samples);
    const std::array<double, 2> nibbles = NibbleEntropy(samples);
    constexpr double biased = 0.8112781244591328;
    return bits[0] == 1.0 && bits[1] == 1.0 && bits[2] == 0.0 && bits[3] == 0.0 && bits[4] == 0.0 && bits[5] == 0.0 &&
           bits[6] == 0.0 && std::abs(bits[7] - biased) < 1e-12 && nibbles[0] == 2.0 &&
           std::abs(nibbles[1] - biased) < 1e-12;
}

/**
 * @brief Check limiting orders and a distribution with a three-to-one bias.
 * @return True if all four features and individual orders agree.
 */
static bool CheckRenyiEntropy()
{
    using protolens::utils::math::ComputeEntropyFeatures;
    using protolens::utils::math::EntropyFeatures;
    using protolens::utils::math::RenyiEntropy;

    constexpr double infinity = std::numeric_limits<double>::infinity();
    const std::array samples{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{255}};
    const EntropyFeatures features = ComputeEntropyFeatures(samples);
    if (!(std::abs(features.renyiHalf - 0.8999686269529916) < 1e-12 &&
          std::abs(features.shannon - 0.8112781244591328) < 1e-12 &&
          std::abs(features.collision - 0.6780719051126377) < 1e-12 &&
          std::abs(features.minEntropy - 0.4150374992788438) < 1e-12))
    {
        return false;
    }
    if (RenyiEntropy(samples, 0.0) != 1.0 || RenyiEntropy(samples, 0.5) != features.renyiHalf ||
        RenyiEntropy(samples, 1.0) != features.shannon || RenyiEntropy(samples, 2.0) != features.collision ||
        RenyiEntropy(samples, infinity) != features.minEntropy)
    {
        return false;
    }
    for (const double alpha : {std::nextafter(1.0, 0.0), std::nextafter(1.0, 2.0)})
    {
        if (!(std::abs(RenyiEntropy(samples, alpha) - features.shannon) < 1e-12))
        {
            return false;
        }
    }
    for (const double alpha : {-1.0, -infinity, std::numeric_limits<double>::quiet_NaN()})
    {
        try
        {
            (void)RenyiEntropy(samples, alpha);
            return false;
        }
        catch (const std::invalid_argument&)
        {
            // Invalid orders must be rejected before counting.
        }
    }
    return true;
}

/**
 * @brief Compare adjacent pairs with known Hamming distances.
 * @return True if the score weights each consecutive pair equally.
 */
static bool CheckBitwiseConsistency()
{
    using protolens::utils::math::BitwiseConsistency;
    const std::array samples{std::byte{0xFF}, std::byte{0xFF}, std::byte{0x00}, std::byte{0x0F}};
    const std::span<const std::byte> data(samples);
    return BitwiseConsistency({}) == 0.0 && BitwiseConsistency(data.first(1)) == 0.0 &&
           BitwiseConsistency(data.first(2)) == 1.0 && BitwiseConsistency(data.subspan(1, 2)) == 0.0 &&
           BitwiseConsistency(data.last(3)) == 0.25;
}

/**
 * @brief Compare aligned columns with known statistical relationships.
 * @return True if normalization, symmetry and sample pairing hold.
 */
static bool CheckMutualInformation()
{
    using protolens::utils::math::NormalizedMutualInformation;
    const std::array<std::byte, 4> fixed{};
    const std::array flags{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{1}};
    const std::array inverted{std::byte{255}, std::byte{255}, std::byte{0}, std::byte{0}};
    const std::array independent{std::byte{0}, std::byte{1}, std::byte{0}, std::byte{1}};
    const std::array codes{std::byte{0}, std::byte{1}, std::byte{254}, std::byte{255}};
    if (NormalizedMutualInformation({}, {}) != 0.0 || NormalizedMutualInformation(fixed, fixed) != 0.0 ||
        NormalizedMutualInformation(flags, fixed) != 0.0 || NormalizedMutualInformation(flags, inverted) != 1.0 ||
        NormalizedMutualInformation(flags, independent) != 0.0)
    {
        return false;
    }

    // The high bit of each two-bit category carries one of its two bits of information.
    const double score = NormalizedMutualInformation(flags, codes);
    if (!(std::abs(score - 1.0 / std::sqrt(2.0)) < 1e-12) || score != NormalizedMutualInformation(codes, flags))
    {
        return false;
    }
    try
    {
        (void)NormalizedMutualInformation(flags, {});
        return false;
    }
    catch (const std::invalid_argument&)
    {
        return true;
    }
}

/**
 * @brief Exercise empty, constant, skewed and uniform byte samples.
 * @return Zero if every entropy matches its expected value.
 */
int main()
{
    using protolens::utils::math::ShannonEntropy;
    using protolens::utils::math::SlidingWindowEntropy;

    const std::array<std::byte, 4> constant{};
    const std::array skewed{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{255}};
    std::array<std::byte, 256> uniform{};
    for (std::size_t index = 0; index < uniform.size(); ++index)
    {
        uniform[index] = static_cast<std::byte>(index);
    }

    if (!CheckBitwiseConsistency() || !CheckMutualInformation() || !CheckFieldEntropy() || !CheckRenyiEntropy())
    {
        return 1;
    }
    if (ShannonEntropy({}) != 0.0 || ShannonEntropy(constant) != 0.0)
    {
        return 1;
    }
    if (std::abs(ShannonEntropy(skewed) - 0.8112781244591328) > 1e-12)
    {
        return 1;
    }
    if (ShannonEntropy(uniform) != 8.0 || !SlidingWindowEntropy({}, 1).empty() ||
        !SlidingWindowEntropy(skewed, 0).empty() || !SlidingWindowEntropy(skewed, 5).empty())
    {
        return 1;
    }

    for (const double alpha : {0.0, 0.5, 1.0, 2.0, 10000.0, std::numeric_limits<double>::infinity()})
    {
        using protolens::utils::math::RenyiEntropy;
        if (RenyiEntropy({}, alpha) != 0.0 || RenyiEntropy(constant, alpha) != 0.0 ||
            RenyiEntropy(uniform, alpha) != 8.0)
        {
            return 1;
        }
    }

    std::array<std::byte, 512> sample{};
    std::ranges::copy(uniform, sample.begin() + 128);
    for (const std::size_t windowSize : {1, 4, 7, 8, 16, 32, 64, 128, 256, 512})
    {
        if (!MatchesRecount(sample, windowSize))
        {
            return 1;
        }
    }
    return 0;
}
