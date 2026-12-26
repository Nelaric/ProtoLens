// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Mathematical utilities shared across ProtoLens.
 */
export module protolens.utils.math;

import std;

/// Numerical operations on protocol data.
export namespace protolens::utils::math
{
/**
 * @brief Compute the empirical Shannon entropy of byte frequencies.
 * @param data Bytes to sample, borrowed only for this call.
 * @return Bits per byte, from zero to eight. Empty input returns zero.
 */
[[nodiscard]] double ShannonEntropy(std::span<const std::byte> data) noexcept;

/**
 * @brief Compute the Rényi entropy of observed byte values.
 * @param data Bytes to sample, borrowed only for this call.
 * @param alpha Nonnegative order, including positive infinity. Orders
 * zero, one, two and infinity give Hartley, Shannon, collision and
 * min-entropy respectively.
 * @return Bits per byte, or zero for empty input.
 * @throws std::invalid_argument If alpha is negative or NaN.
 */
[[nodiscard]] double RenyiEntropy(std::span<const std::byte> data, double alpha);

/// Entropies in bits per byte from one empirical distribution.
struct EntropyFeatures
{
    /// Order one-half gives rare byte values more weight than Shannon.
    double renyiHalf;
    /// Order one measures the average information per byte.
    double shannon;
    /// Order two measures the surprise of two independent draws matching.
    double collision;
    /// Infinite order depends only on the most frequent byte.
    double minEntropy;
};

/**
 * @brief Compute four entropy features using one byte histogram.
 * @param data Bytes to sample, borrowed only for this call.
 * @return Orders one-half, one, two and infinity, all zero for empty input.
 */
[[nodiscard]] EntropyFeatures ComputeEntropyFeatures(std::span<const std::byte> data) noexcept;

/**
 * @brief Measure each four-bit field independently across byte samples.
 * @param data Samples from the same byte offset in aligned messages.
 * @return Entropy in bits for the low nibble at index 0 and the high
 * nibble at index 1. Each ranges from zero to four. Empty input yields
 * zeros.
 */
[[nodiscard]] std::array<double, 2> NibbleEntropy(std::span<const std::byte> data) noexcept;

/**
 * @brief Measure the binary entropy of each bit across byte samples.
 * @param data Samples from the same byte offset in aligned messages.
 * @return Entropy in bits from zero to one per position. Index 0 is the
 * least significant bit and index 7 the most significant. Empty input
 * yields zeros.
 */
[[nodiscard]] std::array<double, 8> BitwiseEntropy(std::span<const std::byte> data) noexcept;

/**
 * @brief Measure how often adjacent bytes agree at the same bit position.
 * @param data Consecutive bytes from one message.
 * @return Fraction of matching bits across all adjacent pairs, from zero
 * to one. Fewer than two bytes yield zero.
 */
[[nodiscard]] double BitwiseConsistency(std::span<const std::byte> data) noexcept;

/**
 * @brief Divide mutual information by the geometric mean of both entropies.
 * @param first Byte samples from one message offset.
 * @param second Samples from another offset in the same message order.
 * @return Dependence from zero to one. Empty samples or a constant at
 * either offset yield zero.
 * @throws std::invalid_argument If the sample counts differ.
 */
[[nodiscard]] double NormalizedMutualInformation(std::span<const std::byte> first, std::span<const std::byte> second);

/**
 * @brief Compute Shannon entropy at each consecutive byte offset.
 * @param data Bytes to sample, borrowed only for this call.
 * @param windowSize Number of bytes in each complete window.
 * @return Bits per byte indexed by starting offset. A zero window size
 * or a window larger than the input yields an empty vector.
 */
[[nodiscard]] std::vector<double> SlidingWindowEntropy(std::span<const std::byte> data, std::size_t windowSize);
} // namespace protolens::utils::math
