// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Bind optional capture metadata to complete wire ranges.
 */
export module protolens.analysis.message.capture;

import std;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.rule;
export import protolens.core.result;
export import protolens.analysis.message.record;

/// Input sidecars and disjoint validation files for one analysis.
export namespace protolens::analysis::message
{
/// Fail closed when a supplied source cannot be used as declared.
struct CaptureFailure
{
    /// Input role and failure category.
    enum class Code : std::uint32_t
    {
        OpenContext,    ///< Unreadable sidecar.
        InvalidContext, ///< Invalid metadata.
        Overlap,        ///< Conflicting intervals.
        DuplicateFile,  ///< Reused physical file.
        OpenValidation, ///< Unreadable capture.
        ContextLimit    ///< Oversized metadata.
    };

    Code code;              ///< Failure category.
    std::uint32_t line = 0; ///< One-based JSONL line.
    std::uint32_t file = 0; ///< Validation file ID.
};

/// A capture range has one complete set of optional labels.
struct CaptureInterval
{
    ByteRange range{};      ///< Half-open wire range.
    RecordContext labels;   ///< Interned identifiers.
    std::uint32_t line = 0; ///< Originating line.
};

/// Immutable file and range indexes borrowed by analysis tasks.
class CaptureContext final
{
public:
    /**
     * @brief Check file identities and index non-overlapping JSONL records.
     * @param primary Original discovery file.
     * @param size Primary file size in bytes.
     * @param validation Additional independent files in argument order.
     * @param sidecar Optional metadata file.
     * @validation Check paths, byte bounds, field types and overlap.
     * @return Owned index or the failing file or line.
     */
    [[nodiscard]] static Result<CaptureContext> Open(const std::filesystem::path& primary, std::uint64_t size,
                                                     std::span<const std::filesystem::path> validation,
                                                     const std::filesystem::path& sidecar);

    /**
     * @brief Resolve metadata only for a fully contained message.
     * @param file Zero for primary, then command-line order.
     * @param range Original complete record.
     * @pre The file index is in the input catalog.
     * @return Capture labels or an unannotated record on a gap.
     */
    [[nodiscard]] RecordContext Find(std::uint32_t file, ByteRange range) const;

    /**
     * @brief Recheck input metadata before publication.
     * @return True if every extra input remains unchanged.
     */
    [[nodiscard]] bool Unchanged() const;

    std::vector<boundary::InputFile> validation;         ///< Validation snapshots.
    std::vector<std::string> names;                      ///< File basenames.
    std::vector<std::vector<CaptureInterval>> intervals; ///< Per-file index.
    std::vector<std::string> labels;                     ///< Interned names.

private:
    std::optional<boundary::InputFile> metadata_; ///< JSONL snapshot.
};
} // namespace protolens::analysis::message

export namespace protolens
{
/// Preserve file and line numbers across worker and CLI boundaries.
template <> struct ErrorTraits<analysis::message::CaptureFailure>
{
    /// One identity for capture input errors.
    static constexpr ErrorId Id{ErrorDomain::MessageCapture, 1};

    /**
     * @brief Encode an input error in fixed-size storage.
     * @param failure Failure with optional file and line numbers.
     * @return Owned context words.
     */
    static constexpr Error::Context Encode(analysis::message::CaptureFailure failure) noexcept
    {
        return {std::to_underlying(failure.code), failure.line, failure.file};
    }

    /**
     * @brief Reconstruct the capture error without borrowing input.
     * @param words Context from Encode.
     * @return Original error information.
     */
    static constexpr analysis::message::CaptureFailure Decode(const Error::Context& words) noexcept
    {
        return {static_cast<analysis::message::CaptureFailure::Code>(words[0]), words[1], words[2]};
    }
};
} // namespace protolens
