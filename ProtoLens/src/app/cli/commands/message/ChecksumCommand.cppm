// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the message checksum operation to the shared CLI contract.
 */
export module protolens.cli.commands.message.checksum;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;

export namespace protolens::cli
{
/// Detect stored checksums and test their coverage.
class ChecksumCommand final : public TypedCommand<InferenceOptions>
{
public:
    /// Register the complete path and local help.
    ChecksumCommand();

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
