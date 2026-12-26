// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Load a core and its halos into an exclusively reserved slot.
 */
export module protolens.analysis.message.boundary.read_block;

import std;
import protolens.core.task;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.layout;

export namespace protolens::analysis::message::boundary
{
/// One slot's reusable storage. Readers finish before the next write.
struct BlockBuffer
{
    BlockSpec spec;              ///< Current file ranges.
    std::vector<std::byte> data; ///< Bytes of the read range.
};

/// Sole writer of a block until the next read in the same slot.
class ReadBlockTask final : public Task
{
public:
    /**
     * @brief Bind one independent file slice.
     * @param input File descriptor shared until the plan is joined.
     * @param spec Checked ranges owned by this task.
     * @param[out] output Slot storage retained through completion.
     */
    ReadBlockTask(const InputFile& input, BlockSpec spec, BlockBuffer& output)
        : input_{input}, spec_{spec}, output_{output}
    {
    }

private:
    /**
     * @brief Fill the buffer before releasing any consumers.
     * @param stop Cancellation checked by Run around this bounded read.
     * @return Input result.
     */
    Result<void> Execute([[maybe_unused]] std::stop_token stop) const override
    {
        output_.spec = spec_;
        output_.data.resize(static_cast<std::size_t>(spec_.read.Size()));
        return input_.ReadAt(spec_.read.begin, output_.data);
    }

    const InputFile& input_; ///< Shared read source.
    BlockSpec spec_;         ///< Owned offset bounds.
    BlockBuffer& output_;    ///< Reused by later tasks.
};
} // namespace protolens::analysis::message::boundary
