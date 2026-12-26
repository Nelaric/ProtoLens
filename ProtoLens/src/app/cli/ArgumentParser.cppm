// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Classify ProtoLens command-line arguments before routing or value
 * conversion.
 *
 * @details The launcher supplies argument boundaries. The parser preserves
 * those boundaries and spelling so every handler can inspect the same
 * input without copying argument text. Only a missing long option name is
 * rejected here. Bindings interpret option arity and value types once a
 * command has matched.
 */
export module protolens.cli.argument_parser;

import std;

/**
 * @brief Parse and dispatch a request to at most one ProtoLens action.
 *
 * @details The CLI owns lexical analysis, routing and option binding.
 * Commands declare their own constraints and receive typed values
 * synchronously. The application supplies argument storage and streams,
 * reports final errors and maps outcomes to process exit codes.
 */
namespace protolens::cli
{
/**
 * @brief Syntax known before command selection.
 * @invariant The first standalone double dash ends option recognition for
 * this instruction. A short group stays intact because a value-taking
 * option may own the rest of the group.
 */
export enum class TokenKind {
    /// Ordinary argument, including an empty string or a single dash.
    Word,
    /// Unsplit group or possible signed value, such as -ty or -5.
    ShortOptions,
    /// Long name with an optional value after the first equals sign.
    LongOption,
    /// The first standalone double dash, preserved as a boundary.
    Separator,
    /// Verbatim argument after the boundary, even another double dash.
    Literal
};

/**
 * @brief A borrowed view of a single argument and its syntactically
 * meaningful parts.
 * @invariant All populated views refer to the same original argument. Only
 * short groups and long options have a name. Only long options can have an
 * inline value.
 * @invalidates Releasing or relocating the backing characters invalidates
 * the views. Changing the characters can invalidate their classification.
 */
export struct Token
{
    /// Interpretation at this position, including separator state.
    TokenKind kind;
    /// Complete spelling with any prefix and value intact.
    std::string_view raw;
    /// Unprefixed option name or short group. Empty otherwise.
    std::string_view name{};
    /// Absent for --key, present but empty for --key=.
    std::optional<std::string_view> inlineValue{};
};

/// Lexical analyzer that constructs validated instructions.
export class ArgumentParser;

/**
 * @brief Immutable token sequence produced by one lexical pass.
 * @invariant Only the parser builds tokens. Text belongs to the caller.
 */
export class ParsedInstruction final
{
public:
    /**
     * @brief Borrow the ordered token sequence for synchronous dispatch.
     * @validation None. Parse has classified each argument once.
     * @return A read-only span valid while the instruction and text are
     * stable.
     */
    [[nodiscard]] std::span<const Token> Tokens() const;

private:
    /// Only the lexer can publish an instruction with verified token boundaries.
    friend class ArgumentParser;

    /**
     * @brief Adopt the complete token buffer.
     * @param tokens One view per original argument, in order.
     * @assumes ArgumentParser has completed its lexical checks.
     */
    explicit ParsedInstruction(std::vector<Token> tokens);

    /// Stable backing storage for all handler spans during dispatch.
    std::vector<Token> tokens_;
};

/**
 * @brief Classify one borrowed argument sequence without command
 * knowledge.
 * @invariant The caller keeps the view array valid until parsing finishes.
 */
class ArgumentParser final
{
public:
    /**
     * @brief Borrow launcher-delimited arguments for one lexical pass.
     * @param args Individual arguments excluding the executable.
     * @validation Defers all lexical checks to Parse.
     */
    explicit ArgumentParser(std::span<const std::string_view> args);

    /**
     * @brief Classify words, options, the separator and literal operands.
     * @pre Backing characters remain valid through all uses of the result.
     * @validation Rejects a missing long name before an equals sign.
     * ArgumentBinder checks option arity and values after selection.
     * @return One token per argument or std::nullopt for malformed syntax.
     * @failure No partial instruction escapes and no output is produced.
     */
    [[nodiscard]] std::optional<ParsedInstruction> Parse() const;

private:
    /// Borrowed input boundaries. No command state survives a lexical pass.
    std::span<const std::string_view> args_;
};
} // namespace protolens::cli
