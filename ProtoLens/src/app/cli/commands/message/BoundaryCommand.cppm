// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the raw byte input and presentation of message boundary.
 */
export module protolens.cli.commands.message.boundary;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.commands.message.output;
import protolens.cli.typed_command;

export namespace protolens::cli
{
/// Detect message boundaries with the shared pool selected by global options.
class BoundaryCommand final : public TypedCommand<AnalysisOptions>
{
public:
    /// Register the boundary path, option schema and local help.
    BoundaryCommand();

private:
    /**
     * @brief Run the detector before publishing a complete report.
     * @param options Validated input and destination.
     * @param context Per-call engine and output stream.
     * @return Analysis or output result.
     */
    Result<void> Execute(const AnalysisOptions& options, const CommandContext& context) const override;
};
} // namespace protolens::cli
