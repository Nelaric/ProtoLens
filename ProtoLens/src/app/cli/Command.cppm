// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Enforce read-only selection and terminal handling for CLI nodes.
 * @details A path mismatch can pass the instruction on. Binding and
 * execution can only discard or finish it.
 */
export module protolens.cli.command;

import std;
import protolens.analysis.engine;
export import protolens.core.result;
import protolens.cli.argument_parser;
import protolens.cli.parameters;

namespace protolens::cli
{
/// Stable numbers for failures after a command has accepted its input.
export enum class ErrorCode : std::uint16_t {
    /// Result stream failed.
    OutputFailed = 1,
    /// Message operation failed before a report was ready.
    MessageFailed = 2
};

/// A failed result write. The application owns the destination stream.
export struct OutputFailed
{
};
} // namespace protolens::cli

/// Encode the CLI failure without retaining stream state or references.
export namespace protolens
{
/// Codec for a write failure with no additional fields.
template <> struct ErrorTraits<cli::OutputFailed>
{
    /// Identity shared by result writers and the application reporter.
    static constexpr ErrorId Id{ErrorDomain::Cli, std::to_underlying(cli::ErrorCode::OutputFailed)};

    /**
     * @brief Represent a write failure with no payload.
     * @return Zero in every unused word.
     */
    static constexpr Error::Context Encode(cli::OutputFailed) noexcept
    {
        return {};
    }

    /**
     * @brief Recover the marker after the identity check.
     * @return A write failure independent of the original stream.
     */
    static constexpr cli::OutputFailed Decode(const Error::Context&) noexcept
    {
        return {};
    }
};
} // namespace protolens

namespace protolens::cli
{
/**
 * @brief A path or selector mismatch that permits another node to inspect
 * the same input.
 * @invariant No action has run and the next handler sees the original
 * token span.
 */
export struct Pass
{
};

/**
 * @brief A terminal rejection of an invalid or unclaimed instruction.
 * @invariant The chain stops silently. Any partially bound invocation
 * state is unusable.
 */
export struct Discarded
{
};

/**
 * @brief Terminal result of help, version display or an action that has
 * taken responsibility. The application can report the owned failure
 * after command-local fields expire. Both outcomes stop dispatch.
 */
export struct Handled
{
    /// Successful by default. The application reports a failure once.
    Result<void> result{};
};

/**
 * @brief Control flow returned by a handler to the chain. Only Pass
 * advances to the next handler. Handled and Discarded terminate dispatch
 * regardless of whether any text was written.
 */
export using CommandResult = std::variant<Pass, Discarded, Handled>;

/// The only valid outcomes after a node has accepted its request.
export using TerminalResult = std::variant<Discarded, Handled>;

/// Read-only view into one ParsedInstruction.
export using Tokens = std::span<const Token>;

/**
 * @brief Invocation-local options and borrowed application resources.
 * @invariant Dispatch one command at a time per engine slot. A derived
 * context copies the options and shares the streams and worker pool.
 */
export class CommandContext final
{
public:
    /**
     * @brief Start an invocation with default flags.
     * @param[out] out Destination for results and help.
     * @param[out] err Destination for optional diagnostics.
     * @param[in,out] engine Application-owned lazy worker pool.
     * @pre The streams and engine slot outlive this context and its copies.
     */
    CommandContext(std::ostream& out, std::ostream& err, std::optional<analysis::AnalysisEngine>& engine);

    /**
     * @brief Publish flags to a child scope without mutating this context.
     * @param options Validated global flags for this scope.
     * @assumes The binder has checked flag combinations.
     * @return A context borrowing the same application resources.
     */
    [[nodiscard]] CommandContext WithOptions(GlobalOptions options) const;

    /**
     * @brief Inspect the current flag state.
     * @return A read-only reference valid for this context's lifetime.
     */
    [[nodiscard]] const GlobalOptions& Options() const;

    /**
     * @brief Acquire the shared workers for a validated command.
     * @pre Call from the command's execution thread after binding. Join
     * all sessions before the command returns.
     * @assumes GlobalOptions validated any explicit worker count.
     * @return Borrowed engine valid until the end of this invocation.
     * @sideeffects Lazily start workers or replace a differently sized
     * idle pool. Propagate worker creation errors to the application.
     */
    [[nodiscard]] const analysis::AnalysisEngine& Engine() const;

    /**
     * @brief Access the result channel for the current invocation.
     * @return The caller-owned output stream.
     */
    [[nodiscard]] std::ostream& Output() const;

    /**
     * @brief Append a diagnostic line when enabled.
     * @param message Borrowed text without a trailing newline.
     * @param level Minimum verbosity. Quiet suppresses even level zero.
     * @validation Check quiet mode and the current verbosity count.
     * @failure A partial write can set stream state or throw.
     */
    void Log(std::string_view message, unsigned level = 1) const;

private:
    /// Bound flags by value. The caller never shares mutable flag state.
    GlobalOptions options_;
    /// Borrowed result channel.
    std::ostream& out_;
    /// Borrowed diagnostic channel. Terminal errors belong to the application.
    std::ostream& err_;
    /// The slot survives dispatch, even when options change between calls.
    std::optional<analysis::AnalysisEngine>& engine_;
};

/// Base handler that can construct a root command specification.
export class Command;

/**
 * @brief Immutable routing information and summary for one command.
 * @invariant Ordinary paths are nonempty. A selector name and its
 * predicate occur together. The chain checks identity across all nodes.
 */
export class CommandSpec final
{
public:
    /// Pure test on the borrowed suffix. False allows another node to try.
    using Predicate = std::function<bool(Tokens)>;

    /**
     * @brief Validate the path and resolve the effective priority.
     * @param path Individual words in matching order.
     * @param description Optional summary, independent of help formatting.
     * @param priority Optional override. Larger values run earlier.
     * @param selector Unique rule name within this path, empty by default.
     * @param matches Optional predicate whose captures outlive the node.
     * @validation CliName checks each word. Reserve the help and version
     * roots. Selector names and predicates must be provided together.
     * @throws std::invalid_argument For a malformed registration.
     */
    explicit CommandSpec(std::initializer_list<std::string_view> path, std::string description = {},
                         std::optional<int> priority = {}, std::string selector = {}, Predicate matches = {});

    /**
     * @brief Read the complete display name.
     * @return Joined words borrowed from this registration.
     */
    [[nodiscard]] std::string_view Name() const;

    /**
     * @brief Inspect the short description without rendering a help page.
     * @return Borrowed summary, empty if omitted at registration.
     */
    [[nodiscard]] std::string_view Description() const;

    /**
     * @brief Identify the optional additional routing condition.
     * @return A borrowed name, empty for an unconditional path.
     */
    [[nodiscard]] std::string_view Selector() const;

    /**
     * @brief Determine exact help path length.
     * @return The number of complete command words, zero for built-ins.
     */
    [[nodiscard]] std::size_t Depth() const;

    /**
     * @brief Inspect the sort key chosen at construction.
     * @return The explicit priority or the number of command words.
     */
    [[nodiscard]] int Priority() const;

    /**
     * @brief Match the full path, then test any selector.
     * @param request Tokens following the global options.
     * @validation Only exact Word tokens extend the path.
     * @return An engaged suffix, possibly empty, or no match. No tokens are
     * consumed from the caller on either outcome.
     */
    [[nodiscard]] std::optional<Tokens> MatchPath(Tokens request) const;

private:
    /// Only the base of a built-in node can create a pathless descriptor.
    friend class Command;
    /// Construct a root descriptor outside the application registration list.
    CommandSpec() = default;

    /// Owned words preserving argument boundaries.
    std::vector<CliName> path_;
    /// Path words joined once for registration and display.
    std::string name_;
    /// Owned human-readable summary, excluded from routing identity.
    std::string description_;
    /// Effective priority, independent of token spelling.
    int priority_ = 0;
    /// Distinguishes rules on the same path.
    std::string selector_;
    /// Evaluated on a view that cannot outlive dispatch.
    Predicate matches_;
};

/**
 * @brief Base of every responsibility-chain node.
 * @invariant The chain owns its nodes exclusively. A node cannot retain
 * argument views, bound fields or streams between requests.
 */
class Command
{
public:
    /// Destroy concrete fields and owned resources through the base pointer.
    virtual ~Command() = default;
    /// Nodes have unique identity within the registry.
    Command(const Command&) = delete;
    /**
     * @brief Replacing a node would invalidate the chain order.
     * @return Unavailable because assignment is deleted.
     */
    Command& operator=(const Command&) = delete;

    /**
     * @brief Borrow the immutable routing information.
     * @return A reference valid while the node is alive.
     */
    [[nodiscard]] const CommandSpec& Spec() const;

    /**
     * @brief Offer one request and forward it only on a mismatch.
     * @param request Original request suffix shared by all candidates.
     * @param context Accepted flags and streams for this invocation.
     * @validation Match owns selection. Only HandleMatched may bind or act.
     * @return Pass on mismatch, otherwise a terminal outcome.
     * @failure Binding rejection and action failure both stop the chain.
     * Exceptions propagate to the application without retry.
     */
    [[nodiscard]] CommandResult TryHandle(Tokens request, const CommandContext& context) const;

protected:
    /// Create a built-in handler with its own root matching rules.
    Command() = default;

    /**
     * @brief Adopt validated routing metadata for an ordinary node.
     * @param spec Owned path and selector.
     * @assumes Construction of the specification succeeded.
     */
    explicit Command(CommandSpec spec);

    /**
     * @brief Decide ownership without binding, consuming input or writing.
     * @param request Borrowed tokens following the global prefix.
     * @param context Read-only invocation flags.
     * @return No match, or the remaining span including an empty match.
     */
    [[nodiscard]] virtual std::optional<Tokens> Match(Tokens request, const CommandContext& context) const = 0;

    /**
     * @brief Process an accepted request exactly once.
     * @param suffix Remaining tokens returned by Match.
     * @param context Borrowed invocation state and streams.
     * @pre Match accepted this request.
     * @return Discarded for invalid input, otherwise Handled.
     * @failure There is no fallback to a lower priority node.
     */
    [[nodiscard]] virtual TerminalResult HandleMatched(Tokens suffix, const CommandContext& context) const = 0;

private:
    /// Fixed identity and ordering metadata for this node.
    const CommandSpec spec_;
};
} // namespace protolens::cli
