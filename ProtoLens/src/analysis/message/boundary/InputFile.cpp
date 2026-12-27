// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Read independent blocks without sharing seek state.
 */
module protolens.analysis.message.boundary.input;

import std;
import protolens.core.result;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message::boundary
{
InputFile::InputFile(std::filesystem::path path, std::uint64_t size, std::filesystem::file_time_type modified)
    : path_(std::move(path)), size_(size), fullSize_(size), modified_(modified)
{
}

Result<InputFile> InputFile::Open(const std::filesystem::path& path)
{
    std::error_code error;
    const std::filesystem::path absolute = std::filesystem::absolute(path, error);
    if (error || !std::filesystem::is_regular_file(absolute, error) || !std::ifstream(absolute, std::ios::binary))
    {
        return std::unexpected(Error::From(BoundaryFailure::Open));
    }
    const std::uint64_t size = std::filesystem::file_size(absolute, error);
    if (error || size > std::numeric_limits<std::int64_t>::max())
    {
        return std::unexpected(Error::From(BoundaryFailure::Open));
    }
    const std::filesystem::file_time_type modified = std::filesystem::last_write_time(absolute, error);
    if (error)
    {
        return std::unexpected(Error::From(BoundaryFailure::Open));
    }
    return InputFile(absolute, size, modified);
}

Result<InputFile> InputFile::Window(std::uint64_t offset, std::uint64_t length) const
{
    if (offset > size_ || length > size_ - offset)
        return std::unexpected(Error::From(BoundaryFailure::Read));
    InputFile result = *this;
    result.size_ = length;
    result.start_ += offset;
    return result;
}

Result<void> InputFile::ReadAt(std::uint64_t offset, std::span<std::byte> destination) const
{
    if (offset > size_ || destination.size() > size_ - offset)
    {
        return std::unexpected(Error::From(BoundaryFailure::Read));
    }
    std::ifstream stream(path_, std::ios::binary);
    stream.seekg(static_cast<std::streamoff>(start_ + offset));
    if (!stream.read(reinterpret_cast<char*>(destination.data()), static_cast<std::streamsize>(destination.size())))
    {
        return std::unexpected(Error::From(BoundaryFailure::Read));
    }
    return {};
}

bool InputFile::Unchanged() const
{
    std::error_code error;
    return std::filesystem::file_size(path_, error) == fullSize_ && !error &&
           std::filesystem::last_write_time(path_, error) == modified_ && !error;
}
} // namespace protolens::analysis::message::boundary
