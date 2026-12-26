// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind the raw byte input and presentation of inspect.
 */
export module protolens.cli.commands.inspect;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.parameters;
import protolens.cli.typed_command;

export namespace protolens::cli
{
/// Choose rendering independently of where a report is written.
enum class InspectFormat
{
    Automatic, ///< Based on destination.
    Text,      ///< Console preview.
    Json       ///< All tested periods.
};

/// Options local to a single invocation of inspect.
struct InspectOptions
{
    std::filesystem::path input;  ///< Binary stream file.
    std::filesystem::path output; ///< Empty or dash for stdout.
    int maxPeriod = 4096;         ///< Inclusive byte bound.
    /// Prefer JSON for file destinations and text for standard output.
    InspectFormat format = InspectFormat::Automatic;

    /**
     * @brief Declare operands and value conversions for inspect.
     * @tparam TFields Declaration surface supplied by the schema.
     * @param fields Binder for this options type.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &InspectOptions::input);
        fields.Output(&InspectOptions::output);
        fields.Integer(Option("max-period"), &InspectOptions::maxPeriod, {.minimum = 2, .maximum = 65536});
        fields.Choice(
            Option("format"), &InspectOptions::format,
            {{"auto", InspectFormat::Automatic}, {"text", InspectFormat::Text}, {"json", InspectFormat::Json}});
    }
};

/// Execute inspection with the shared pool selected by global options.
class InspectCommand final : public TypedCommand<InspectOptions>
{
public:
    /// Register the inspect path, option schema and local help.
    InspectCommand();

private:
    /**
     * @brief Run both scans before publishing a complete report.
     * @param options Validated input and destination.
     * @param context Per-call engine and output stream.
     * @return Analysis or output result.
     */
    Result<void> Execute(const InspectOptions& options, const CommandContext& context) const override;
};
} // namespace protolens::cli
