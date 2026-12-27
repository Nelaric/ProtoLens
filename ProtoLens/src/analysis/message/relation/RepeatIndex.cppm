// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Prove equality past the preview without retaining long payloads.
 */
export module protolens.analysis.message.relation.repeats;

import std;
import protolens.core.result;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.record;

export namespace protolens::analysis::message::relation
{
/// Exact suffix identities for the current sequence and control window.
class RepeatIndex final
{
public:
    /**
     * @brief Bind one replay pass to its original file metadata.
     * @param input File borrowed throughout the pass.
     * @param stop Cancellation checked between bounded reads.
     */
    RepeatIndex(const boundary::InputFile& input, std::stop_token stop) : input_(input), stop_(stop)
    {
    }

    /**
     * @brief Compare bytes after the retained prefix with recent records.
     * @param[in,out] row Projected message in increasing ordinal order.
     * @pre The row belongs to this input and has a positive ordinal.
     * @return Success or a read or cancellation error.
     */
    [[nodiscard]] Result<void> Identify(MessageRecord& row);

private:
    /// Never use the final bytes alone as proof of equality.
    struct Entry
    {
        std::uint64_t ordinal;         ///< Original order.
        std::uint64_t identity;        ///< Representative.
        ByteRange range;               ///< Raw suffix.
        std::array<std::byte, 8> tail; ///< Quick rejection.
    };

    /**
     * @brief Compare two candidate suffixes in bounded file blocks.
     * @param a First suffix.
     * @param b Second suffix of the same length.
     * @return Exact equality or originating failure.
     */
    [[nodiscard]] Result<bool> Equal(ByteRange a, ByteRange b);

    const boundary::InputFile& input_; ///< Borrowed file.
    std::stop_token stop_;             ///< Replay cancellation.
    std::vector<std::byte> left_;      ///< Read block.
    std::vector<std::byte> right_;     ///< Comparison block.
    std::deque<Entry> recent_;         ///< At most two horizons.
    SequenceKey sequence_{};           ///< Sequence boundary.
    bool validation_ = false;          ///< Data split.
};
} // namespace protolens::analysis::message::relation
