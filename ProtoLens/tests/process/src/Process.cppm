// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Run the application selected by mcpp and capture both streams.
 */
export module protolens.process;

import std;

/// Process-level checks for the current build of ProtoLens.
export namespace protolens::tests
{
/// A completed invocation. Both streams preserve whitespace and zero bytes.
struct ProcessResult
{
    int code;        ///< Process exit status.
    std::string out; ///< Standard output.
    std::string err; ///< Standard error.
};

/**
 * @brief Launch one build of the application for independent test cases.
 * @details The runner owns its executable name. Each invocation keeps its
 * argument pointers and output buffers alive until the child has stopped.
 */
class ProcessRunner final
{
public:
    /**
     * @brief Select the executable for all invocations of this runner.
     * @param[in] executable Path supplied by the test environment.
     * @validation The constructor checks the path syntax for a C argument. The
     * process library checks availability at launch.
     * @throws std::invalid_argument If the path is empty or contains a null.
     */
    explicit ProcessRunner(std::string_view executable);

    /**
     * @brief Start the program without a shell and wait up to ten seconds.
     * @param[in] arguments Arguments following the executable name.
     * @pre Each non-null pointer names a terminated string until return.
     * @validation Run rejects null entries before building the C vector.
     * @return The child's exit status and both complete output streams.
     * @throws std::invalid_argument If an argument pointer is null.
     * @throws std::runtime_error If launch, capture or waiting fails.
     * @failure No partial result is returned. The runner remains reusable.
     * @sideeffects Starts a child process and waits for it to finish.
     */
    ProcessResult Run(std::span<const char* const> arguments) const;

private:
    /// Owned path providing a stable first argument for every invocation.
    std::string executable_;
};
} // namespace protolens::tests
