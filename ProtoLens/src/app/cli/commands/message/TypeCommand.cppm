// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the message type operation to the shared CLI contract.
 */
export module protolens.cli.commands.message.type;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;

export namespace protolens::cli
{
/// Infer message types and their distinguishing fields.
class TypeCommand final : public TypedCommand<InferenceOptions>
{
public:
    /// Register the complete path and local help.
    TypeCommand();

private:
    /**
     * @brief Execute once after all options have been validated.
     * @param options Bound input, search limit and report destination.
     * @param context Borrowed streams and lazy shared engine.
     * @return Completion or the first execution or publication error.
     */
    Result<void> Execute(const InferenceOptions& options, const CommandContext& context) const override;
};
} // namespace protolens::cli
