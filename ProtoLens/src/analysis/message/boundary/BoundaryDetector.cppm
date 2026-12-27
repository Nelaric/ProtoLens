// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Infer message boundaries in raw binary data.
 */
export module protolens.analysis.message.boundary;

import std;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
export import protolens.analysis.message.boundary.report;

export namespace protolens::analysis::message::boundary
{
/// A complete stream or an arbitrary slice with unknown end alignment.
struct BoundaryRequest
{
    std::filesystem::path input;    ///< Binary file.
    std::uint32_t maxPeriod = 4096; ///< Fixed period limit.
};

/// The same input metadata applies to discovery and subsequent replay.
struct FramedInput
{
    InputFile input;       ///< Original file metadata.
    BoundaryReport report; ///< Verified framing rules.
};

/// Coordinate independent inspections on a borrowed engine.
class BoundaryDetector final
{
public:
    /**
     * @brief Use the caller's worker pool for every scan.
     * @param engine Engine that outlives this object and all calls.
     */
    explicit BoundaryDetector(const AnalysisEngine& engine) : engine_(engine)
    {
    }

    /**
     * @brief Infer wire boundaries and nested structures in a binary file.
     * @param request Input path and maximum period in bytes.
     * @pre Call outside the engine's worker threads.
     * @validation Check the search bound and delegate reads to InputFile.
     * @return Owned observations or the originating input or task error.
     * @failure Join every submitted plan before releasing its workspace.
     */
    [[nodiscard]] Result<BoundaryReport> Run(const BoundaryRequest& request) const;

    /**
     * @brief Retain the original file metadata for downstream analysis.
     * @param request Input path and maximum period.
     * @pre Call outside the engine's worker threads.
     * @validation Check the period and delegate reads to InputFile.
     * @return Input and report together, or an input or execution error.
     */
    [[nodiscard]] Result<FramedInput> Inspect(const BoundaryRequest& request) const;

    /**
     * @brief Apply the same analysis to a caller-owned snapshot window.
     * @param request Original file name and validated period limit.
     * @param input Bounded input view owned through this call.
     * @pre Call outside the engine pool after validating the period.
     * @return Boundary report using local window coordinates.
     */
    [[nodiscard]] Result<BoundaryReport> InspectWindow(const BoundaryRequest& request, const InputFile& input) const;

private:
    /// AnalysisSession owns the tasks, each Run owns its borrowed data.
    const AnalysisEngine& engine_;
};
} // namespace protolens::analysis::message::boundary
