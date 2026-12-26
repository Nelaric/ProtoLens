// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Share exact wire hits between the parsers of one block.
 */
export module protolens.analysis.message.boundary.matcher;

import std;
export import protolens.analysis.message.boundary.rule;

export namespace protolens::analysis::message::boundary
{
/// Bit positions are relative to the read window, including context.
class PatternMatches final
{
public:
    /**
     * @brief Find the first occurrence starting at or after a position.
     * @param position Absolute lower bound.
     * @return Absolute start or no remaining match in this block.
     */
    [[nodiscard]] std::optional<std::uint64_t> Next(std::uint64_t position) const noexcept;

private:
    friend class PatternMatcher;
    std::uint64_t begin_ = 0;         ///< First buffered byte.
    std::vector<std::uint64_t> bits_; ///< Match starts.
};

/// Build once from frozen rules, refill once per block before consumers.
class PatternMatcher final
{
public:
    /**
     * @brief Intern a head or terminator before the first scan.
     * @param pattern Key copied into the matcher.
     */
    void Add(const BytePattern& pattern);

    /**
     * @brief Replace all old hits with exact matches in one read window.
     * @param bytes Borrowed core plus context.
     * @param begin File position of its first byte.
     * @param stop Cooperative cancellation during long windows.
     * @return False when stopped. No consumer may inspect partial hits.
     */
    [[nodiscard]] bool Match(std::span<const std::byte> bytes, std::uint64_t begin, std::stop_token stop = {});

    /**
     * @brief Access a registered hit set.
     * @param key Previously interned wire sequence.
     * @return Borrowed results until the next mutation.
     * @throws std::out_of_range If the key is unregistered.
     */
    [[nodiscard]] const PatternMatches& For(const BytePattern& key) const;

private:
    /// Stable tree nodes own results in deterministic wire order.
    std::map<BytePattern, PatternMatches> hits_;
};
} // namespace protolens::analysis::message::boundary
