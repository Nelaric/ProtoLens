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
     * @brief Run the child without a shell and capture both streams.
     * @param[in] arguments Arguments following the executable name.
     * @param[in] timeout Per-invocation time limit, defaulting to ten seconds.
     * @pre Each non-null pointer names a terminated string until return.
     * @validation Run rejects null arguments and requires a positive timeout
     * representable as an int in milliseconds before starting the child.
     * @return The child's exit status and both complete output streams.
     * @throws std::invalid_argument For a null argument or invalid timeout.
     * @throws std::runtime_error If launch, capture or waiting fails.
     * @failure No partial result is returned. The runner remains reusable.
     * @sideeffects Starts a child process and waits for it to finish.
     */
    ProcessResult Run(std::span<const char* const> arguments,
                      std::chrono::milliseconds timeout = std::chrono::seconds(10)) const;

private:
    /// Owned path providing a stable first argument for every invocation.
    std::string executable_;
};
} // namespace protolens::tests
