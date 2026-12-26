// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the raw byte input and presentation of message boundary.
 */
export module protolens.cli.commands.message.boundary;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.parameters;
import protolens.cli.typed_command;

export namespace protolens::cli
{
/// Choose rendering independently of where a report is written.
enum class ReportFormat
{
    Automatic, ///< Based on destination.
    Text,      ///< Console preview.
    Json       ///< Structured evidence.
};

/// Options local to a single invocation of message boundary.
struct BoundaryOptions
{
    std::filesystem::path input;  ///< Binary stream file.
    std::filesystem::path output; ///< Empty or dash for stdout.
    int maxPeriod = 4096;         ///< Inclusive byte bound.
    /// Prefer JSON for file destinations and text for standard output.
    ReportFormat format = ReportFormat::Automatic;

    /**
     * @brief Declare operands and value conversions for message boundary.
     * @tparam TFields Declaration surface supplied by the schema.
     * @param fields Binder for this options type.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &BoundaryOptions::input);
        fields.Output(&BoundaryOptions::output);
        fields.Integer(Option("max-period"), &BoundaryOptions::maxPeriod, {.minimum = 2, .maximum = 65536});
        fields.Choice(Option("format"), &BoundaryOptions::format,
                      {{"auto", ReportFormat::Automatic}, {"text", ReportFormat::Text}, {"json", ReportFormat::Json}});
    }
};

/// Detect message boundaries with the shared pool selected by global options.
class BoundaryCommand final : public TypedCommand<BoundaryOptions>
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
    Result<void> Execute(const BoundaryOptions& options, const CommandContext& context) const override;
};
} // namespace protolens::cli
