// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Pass argument boundaries and independent output sinks to reproc.
 * @details The library headers stay inside this implementation unit.
 */
module;
#include <reproc/run.h>

module protolens.process;

import std;

namespace protolens::tests
{
ProcessRunner::ProcessRunner(std::string_view executable) : executable_(executable)
{
    if (executable_.empty() || executable_.contains('\0'))
    {
        throw std::invalid_argument("Expected a non-empty executable path without embedded nulls");
    }
}

/**
 * @brief Append one output chunk to the selected stream buffer.
 * @param bytes Borrowed data supplied by reproc.
 * @param size Number of bytes in the chunk.
 * @param context Destination string kept alive until reproc_run_ex returns.
 * @return Zero on success or REPROC_ENOMEM if appending fails.
 */
static int Capture(REPROC_STREAM, const std::uint8_t* bytes, std::size_t size, void* context) noexcept
{
    try
    {
        if (size)
        {
            static_cast<std::string*>(context)->append(reinterpret_cast<const char*>(bytes), size);
        }
        return 0;
    }
    catch (...)
    {
        return REPROC_ENOMEM;
    }
}

ProcessResult ProcessRunner::Run(std::span<const char* const> arguments, std::chrono::milliseconds timeout) const
{
    if (std::ranges::contains(arguments, nullptr))
    {
        throw std::invalid_argument("A null argument would truncate the command line");
    }
    if (timeout.count() <= 0 || !std::in_range<int>(timeout.count()))
    {
        throw std::invalid_argument("Expected a positive process timeout that fits in an int in milliseconds");
    }

    std::vector<const char*> argv{executable_.c_str()};
    argv.append_range(arguments);
    argv.push_back(nullptr);

    reproc_options options{};
    options.deadline = static_cast<int>(timeout.count());
    // reproc inherits stderr by default, bypassing the error sink.
    options.redirect.err.type = REPROC_REDIRECT_PIPE;
    ProcessResult result{};
    result.code = reproc_run_ex(argv.data(), options, {Capture, &result.out}, {Capture, &result.err});
    if (result.code < 0)
    {
        throw std::runtime_error(reproc_strerror(result.code));
    }
    return result;
}
} // namespace protolens::tests
