// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Value types for validated command spellings and global options.
 * @details Declaration errors abort registration. Input conflicts reject
 * only the current invocation.
 */
export module protolens.cli.parameters;

import std;

export namespace protolens::cli
{
/**
 * @brief Owned lowercase spelling shared by path words and field names.
 * @invariant Starts with a letter. Only letters, digits and single
 * internal hyphens are accepted.
 */
class CliName final
{
public:
    /**
     * @brief Validate and copy one unprefixed spelling.
     * @param name Candidate ASCII name.
     * @validation Checks the full name independently of the active locale.
     * @throws std::invalid_argument For an invalid name. No value escapes.
     */
    explicit CliName(std::string_view name);

    /**
     * @brief Read the validated spelling.
     * @assumes The name has not been moved from.
     * @return A view valid until the name is replaced or destroyed.
     */
    [[nodiscard]] std::string_view View() const;

private:
    /// Original validated spelling, owned independently of the declaration.
    std::string text_;
};

/**
 * @brief A validated long option and its optional single-letter alias.
 * @invariant Both spellings identify the same occurrence counter.
 */
class Option final
{
public:
    /**
     * @brief Declare the two spellings of one option.
     * @param name Unprefixed long spelling.
     * @param alias ASCII letter or zero for no short form.
     * @validation CliName checks the long form. Checks the alias here.
     * @throws std::invalid_argument If either spelling is invalid.
     */
    explicit Option(std::string_view name, char alias = 0);

    /**
     * @brief Read the long spelling used for exact lookup.
     * @return A borrowed view valid for the lifetime of the option.
     */
    [[nodiscard]] std::string_view Name() const;

    /**
     * @brief Read the case-sensitive short spelling.
     * @return The alias or zero if only the long form is defined.
     */
    [[nodiscard]] char Alias() const;

    /**
     * @brief Match one long name or one short letter.
     * @param name Candidate long spelling when alias is zero.
     * @param alias Candidate short letter, or zero for long lookup.
     * @validation Compares one spelling exactly, including case.
     * @return True for a matching spelling.
     */
    [[nodiscard]] bool Matches(std::string_view name, char alias) const;

private:
    /// Owned long spelling without the double dash.
    CliName name_;
    /// Zero means no alias. A present alias is always an ASCII letter.
    char alias_;
};

/// Inclusive bounds for defaults and user-supplied decimal integers.
struct IntegerRange
{
    int minimum = std::numeric_limits<int>::min(); ///< Inclusive lower bound.
    int maximum = std::numeric_limits<int>::max(); ///< Inclusive upper bound.

    /**
     * @brief Check a converted integer against both endpoints.
     * @param value Default or parsed value.
     * @validation An inverted range admits no value.
     * @return True for values in the closed interval.
     */
    [[nodiscard]] bool Contains(int value) const;

    /**
     * @brief Convert an entire decimal token within these bounds.
     * @param text Token spelling without its option prefix.
     * @validation Require a nonempty, complete int accepted by Contains.
     * @return Parsed value or no value on syntax, overflow or range errors.
     */
    [[nodiscard]] std::optional<int> Parse(std::string_view text) const;
};

/**
 * @brief Accumulated options across both sides of the command path.
 * @invariant Accepted requests never combine quiet with verbosity or help
 * with version. Discard the working copy after a rejected flag.
 */
class GlobalOptions final
{
public:
    /**
     * @brief Borrow the reserved option declarations.
     * @return A read-only table valid for the rest of the process.
     */
    [[nodiscard]] static std::span<const Option> Definitions();

    /**
     * @brief Apply a global switch to the current invocation.
     * @param alias Canonical short spelling from Definitions.
     * @param root Whether this option precedes the command path.
     * @validation Checks scope, recognized spelling and flag conflicts.
     * @return False rejects the request. True accepts the updated flags.
     * @failure Conflicting flags may have been set. Discard this copy.
     */
    [[nodiscard]] bool Apply(char alias, bool root);

    /**
     * @brief Bind the process-wide worker count for this invocation.
     * @param text Decimal value of either spelling of the threads option.
     * @validation Reject duplicates and delegate positive int conversion
     * to IntegerRange.
     * @return False on invalid input, leaving the previous value intact.
     */
    [[nodiscard]] bool SetThreadCount(std::string_view text);

    /**
     * @brief Read the selected worker count without creating a pool.
     * @return The explicit count or no value for the engine default.
     */
    [[nodiscard]] std::optional<int> ThreadCount() const noexcept;

    /**
     * @brief Read the accumulated diagnostic level.
     * @return The number of verbose occurrences across both binding phases.
     */
    [[nodiscard]] unsigned Verbosity() const;

    /**
     * @brief Read the diagnostic suppression flag.
     * @return True if optional messages must be suppressed.
     */
    [[nodiscard]] bool Quiet() const;

    /**
     * @brief Read the help request.
     * @return True when execution should stop after displaying help.
     */
    [[nodiscard]] bool Help() const;

    /**
     * @brief Read the root-only version request.
     * @return True when the version flag was present.
     */
    [[nodiscard]] bool Version() const;

private:
    /// One occurrence shared by both spellings and binding phases.
    std::optional<int> threadCount_;
    /// Verbosity count for this request only.
    unsigned verbosity_ = 0;
    /// Suppresses optional diagnostics, including level zero.
    bool quiet_ = false;
    /// Allows missing operands when all supplied arguments are valid.
    bool help_ = false;
    /// Requests version output without a command path.
    bool version_ = false;
};
} // namespace protolens::cli
