// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind common message options and publish a single report.
 */
export module protolens.cli.commands.message.output;

import std;
import protolens.core.result;
import protolens.cli.parameters;
import protolens.cli.command;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message;

export namespace protolens::cli
{
/// Choose rendering independently of where a report is written.
enum class MessageFormat
{
    Automatic, ///< Based on destination.
    Text,      ///< Console preview.
    Json,      ///< Structured evidence.
    Agent,     ///< Agent summary JSON.
    Lines      ///< Event JSON Lines.
};

/// Options local to a single invocation of a message analysis.
struct AnalysisOptions
{
    std::filesystem::path input;  ///< Binary stream file.
    std::filesystem::path output; ///< Empty or dash for stdout.
    int maxPeriod = 4096;         ///< Inclusive byte bound.
    bool explicitPeriod = false;  ///< User-supplied limit.
    /// Prefer JSON for file destinations and text for standard output.
    MessageFormat format = MessageFormat::Automatic;

    /**
     * @brief Declare operands and value conversions for one input stream.
     * @tparam TFields Declaration surface supplied by the schema.
     * @param fields Binder for this options type.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &AnalysisOptions::input);
        fields.Output(&AnalysisOptions::output);
        fields.Integer(Option("max-period"), &AnalysisOptions::maxPeriod, {.minimum = 2, .maximum = 65536},
                       &AnalysisOptions::explicitPeriod);
        fields.template Choice<MessageFormat>(
            Option("format"), &AnalysisOptions::format,
            {{"auto", MessageFormat::Automatic}, {"text", MessageFormat::Text}, {"json", MessageFormat::Json}});
    }

    /**
     * @brief Resolve the destination without touching the file system.
     * @return Empty for the standard output stream.
     */
    [[nodiscard]] std::filesystem::path Destination() const
    {
        return output == "-" ? std::filesystem::path{} : output;
    }

    /**
     * @brief Apply the same automatic format to all message commands.
     * @return True for explicit JSON or automatic file output.
     */
    [[nodiscard]] bool Json() const
    {
        return format == MessageFormat::Json || (format == MessageFormat::Automatic && !Destination().empty());
    }
};

/// Extra inputs supply capture labels and independent verification.
struct InferenceOptions : AnalysisOptions
{
    std::vector<std::filesystem::path> validate; ///< Additional files.
    std::filesystem::path context;               ///< Capture metadata.

    /**
     * @brief Extend the shared schema without changing boundary options.
     * @tparam TFields Declaration surface supplied by the schema.
     * @param fields Binder for classification options.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        AnalysisOptions::Describe(fields);
        fields.Files(Option("validate"), &InferenceOptions::validate);
        fields.File(Option("context"), &InferenceOptions::context);
    }

    /**
     * @brief Build a disposable request for the selected command.
     * @return Input paths in their original command-line order.
     */
    [[nodiscard]] analysis::message::MessageRequest Request() const;
};

/// The requested operation owns any downstream input failure.
enum class MessageOperation : std::uint32_t
{
    Boundary, ///< Infer boundaries.
    Type,     ///< Classify messages.
    Relation, ///< Relate messages.
    Periodic, ///< Detect schedules.
    Checksum  ///< Test integrity fields.
};

/// Retain the requested command while forwarding a known input error.
struct MessageFailure
{
    MessageOperation operation;                          ///< Requested operation.
    analysis::message::boundary::BoundaryFailure reason; ///< Input failure.
};

/// A formatter borrows its report only during publication.
using Render = std::function<void(std::ostream&)>;

/// Publish new files through the same exclusive path for all reports.
class MessageOutput final
{
public:
    /**
     * @brief Obtain UTF-8 bytes from an input basename.
     * @param path File name without directory information.
     * @return Owned UTF-8 representation.
     */
    [[nodiscard]] static std::string FileName(const std::filesystem::path& path);

    /**
     * @brief Encode a string for a JSON string literal.
     * @param name UTF-8 characters.
     * @return Escaped content without delimiters.
     */
    [[nodiscard]] static std::string Escape(std::string_view name);

    /**
     * @brief Invoke a writer exactly once after analysis succeeds.
     * @param out Destination when path is empty.
     * @param path Optional new file, never overwritten.
     * @param render Synchronous report formatter.
     * @return Success or the common output failure.
     * @sideeffects Write stdout or publish one complete file.
     */
    [[nodiscard]] static Result<void> Publish(std::ostream& out, const std::filesystem::path& path,
                                              const Render& render);

    /**
     * @brief Preserve unrelated task errors without changing their ID.
     * @param operation Requested CLI path.
     * @param error Originating execution error.
     * @return Input error with command context, or original error.
     */
    [[nodiscard]] static Error Context(MessageOperation operation, Error error);
};
} // namespace protolens::cli

export namespace protolens
{
/// Map a message operation and file failure into two inline words.
template <> struct ErrorTraits<cli::MessageFailure>
{
    /// CLI command and cause.
    static constexpr ErrorId Id{ErrorDomain::Cli, std::to_underlying(cli::ErrorCode::MessageFailed)};

    /**
     * @brief Encode command and failure without borrowing paths.
     * @param detail Terminal execution error.
     * @return Owned error context.
     */
    static constexpr Error::Context Encode(cli::MessageFailure detail) noexcept
    {
        return {std::to_underlying(detail.operation), std::to_underlying(detail.reason), 0};
    }

    /**
     * @brief Reconstruct the operation and reason.
     * @param words Context produced by Encode.
     * @return Original CLI message failure.
     */
    static constexpr cli::MessageFailure Decode(const Error::Context& words) noexcept
    {
        return {static_cast<cli::MessageOperation>(words[0]),
                static_cast<analysis::message::boundary::BoundaryFailure>(words[1])};
    }
};
} // namespace protolens
