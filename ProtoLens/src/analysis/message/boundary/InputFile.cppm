// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Provide independent positioned reads against one input snapshot.
 */
export module protolens.analysis.message.boundary.input;

import std;
import protolens.core.result;

export namespace protolens::analysis::message::boundary
{
/// File identity and metadata shared by concurrent read operations.
class InputFile final
{
public:
    /**
     * @brief Check that the path names a readable regular file.
     * @param path Input supplied by the caller.
     * @return Initial metadata or an open failure.
     */
    [[nodiscard]] static Result<InputFile> Open(const std::filesystem::path& path);

    /**
     * @brief Borrow a bounded view without copying, writing or re-opening.
     * @param offset First byte relative to this input.
     * @param length Number of bytes to expose.
     * @validation Check that the entire interval belongs to this input.
     * @return Snapshot with local coordinates or a read error.
     */
    [[nodiscard]] Result<InputFile> Window(std::uint64_t offset, std::uint64_t length) const;

    /**
     * @brief Query the size used for both plans.
     * @return Stream size in bytes.
     */
    [[nodiscard]] std::uint64_t Size() const noexcept
    {
        return size_;
    }

    /**
     * @brief Read a slice with a private stream cursor.
     * @param offset Absolute byte position.
     * @param[out] destination Caller-owned writable storage.
     * @validation Check file bounds before seeking.
     * @return Success for a full read or an input error.
     */
    [[nodiscard]] Result<void> ReadAt(std::uint64_t offset, std::span<std::byte> destination) const;

    /**
     * @brief Recheck metadata before publishing a result.
     * @return True if file size and last write time still agree.
     */
    [[nodiscard]] bool Unchanged() const;

private:
    /**
     * @brief Capture a checked file description.
     * @param path Absolute source path.
     * @param size Initial length.
     * @param modified Initial last write time.
     */
    InputFile(std::filesystem::path path, std::uint64_t size, std::filesystem::file_time_type modified);

    std::filesystem::path path_;               ///< Input for all reads.
    std::uint64_t size_;                       ///< Visible byte count.
    std::uint64_t fullSize_;                   ///< Physical file size.
    std::uint64_t start_ = 0;                  ///< Window origin.
    std::filesystem::file_time_type modified_; ///< Original timestamp.
};
} // namespace protolens::analysis::message::boundary
