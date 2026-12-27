// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Publish complete reports without replacing existing files.
 */
module protolens.cli.commands.message.output;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message;

namespace protolens::cli
{
analysis::message::MessageRequest InferenceOptions::Request() const
{
    return {input, static_cast<std::uint32_t>(maxPeriod), validate, context};
}

std::string MessageOutput::FileName(const std::filesystem::path& path)
{
    const std::u8string bytes = path.u8string();
    return std::string(bytes.begin(), bytes.end());
}

std::string MessageOutput::Escape(std::string_view name)
{
    std::string result;
    for (const unsigned char ch : name)
    {
        if (ch == '"' || ch == '\\')
        {
            result.push_back('\\');
        }
        if (ch < 32)
        {
            result += std::format("\\u{:04x}", ch);
        }
        else
        {
            result.push_back(static_cast<char>(ch));
        }
    }
    return result;
}

// Create the temporary file exclusively. A same-directory hard link
// publishes the complete bytes only if the destination is still free.
Result<void> MessageOutput::Publish(std::ostream& out, const std::filesystem::path& path, const Render& render)
{
    if (path.empty())
    {
        render(out);
        if (!out)
            return std::unexpected(Error::From(OutputFailed{}));
        return {};
    }
    std::filesystem::path temporary = path;
    temporary += std::format(".{}.tmp", std::random_device{}());
    std::ofstream file(temporary, std::ios::binary | std::ios::noreplace);
    if (!file)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    struct Cleanup
    {
        const std::filesystem::path& path;
        std::ofstream& file;

        ~Cleanup()
        {
            if (file.is_open())
            {
                file.close();
            }
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    } cleanup{temporary, file};
    render(file);
    file.close();
    if (!file)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    std::error_code error;
    std::filesystem::create_hard_link(temporary, path, error);
    if (error)
    {
        return std::unexpected(Error::From(OutputFailed{}));
    }
    return {};
}

Error MessageOutput::Context(MessageOperation operation, Error error)
{
    const std::optional<analysis::message::boundary::BoundaryFailure> reason =
        error.As<analysis::message::boundary::BoundaryFailure>();
    if (reason)
        return Error::From(MessageFailure{operation, *reason});
    return error;
}
} // namespace protolens::cli
