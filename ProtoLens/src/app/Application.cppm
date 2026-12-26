// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Adapt process arguments and run the ProtoLens application.
 * @details The application owns command registration. Each synchronous
 * call has independent parsing, routing and execution state.
 */
export module protolens.application;

import std;
import protolens.analysis.engine;

/**
 * @brief Own the lifetime of one console application and its invocations.
 * @details The runtime owns argument text. The caller owns the streams.
 * Command definitions and CLI implementation types stay in the
 * implementation unit.
 */
export namespace protolens::application
{
/**
 * @brief Views of the user arguments in their original launcher order.
 * @invariant Only the view array is owned. Runtime strings remain
 * borrowed.
 */
class ProcessArguments final
{
public:
    /**
     * @brief Skip the program name while preserving argument boundaries.
     * @param argc Argument count supplied by the launcher.
     * @param argv Runtime-owned, null-terminated argument strings.
     * @pre The pair follows the contract of main and the text stays valid.
     * @validation Trusts launcher bounds. The parser checks argument syntax.
     * @post No character data has been copied or retokenized.
     */
    ProcessArguments(int argc, const char* const* argv);

    /**
     * @brief Borrow arguments excluding the executable name.
     * @validation None. Construction established the view boundaries.
     * @return A span valid while this array and the runtime text remain
     * stable.
     */
    [[nodiscard]] std::span<const std::string_view> View() const;

private:
    /// Ordered views into the launcher's character storage.
    std::vector<std::string_view> arguments_;
};

/**
 * @brief Coordinate one request at a time using the production command
 * set.
 * @invariant Streams outlive this object. Callers synchronize shared
 * streams. No arguments, flags or command nodes survive a call to Run.
 */
class Application final
{
public:
    /**
     * @brief Borrow the destinations for results and diagnostics.
     * @param[out] out Command results, help and version text.
     * @param[out] err Diagnostics and terminal execution failures.
     * @validation Run checks stream states when handling succeeds.
     */
    Application(std::ostream& out, std::ostream& err);

    /// Keep a single owner of the application lifecycle.
    Application(const Application&) = delete;
    /**
     * @brief Stream identities are fixed at construction.
     * @return Unavailable because assignment is deleted.
     */
    Application& operator=(const Application&) = delete;

    /**
     * @brief Parse and dispatch one invocation.
     * @param args Individual argument views excluding the program name.
     * @pre Keep the argument text stable until this call returns.
     * @validation ArgumentParser checks syntax. CommandChain checks routes and
     * delegates field validation to the selected command.
     * @retval 0 The request succeeded and both streams remain usable.
     * @retval 1 Execution, registration or output failed.
     * @retval 2 Unmatched or invalid input was silently discarded.
     * @failure No retry or rollback follows an action failure. Standard
     * exceptions are reported once. Other exceptions propagate.
     * @throws std::ios_base::failure If writing a caught error itself throws.
     * @sideeffects May write to either stream and execute one command.
     */
    [[nodiscard]] int Run(std::span<const std::string_view> args) const;

private:
    /// Borrowed destination for results.
    std::ostream& out_;
    /// Borrowed destination for diagnostics and terminal errors.
    std::ostream& err_;
    /// Commands share workers across calls without retaining any tasks.
    mutable std::optional<analysis::AnalysisEngine> engine_;
};
} // namespace protolens::application
