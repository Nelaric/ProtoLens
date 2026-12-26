// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Discover and verify fixed-length record hypotheses.
 */
export module protolens.analysis.inspect;

import std;
import protolens.analysis.engine;
export import protolens.analysis.inspect.report;

export namespace protolens::analysis::inspect
{
/// A complete stream or an arbitrary slice with unknown end alignment.
struct InspectRequest
{
    std::filesystem::path input;    ///< Binary file.
    std::uint32_t maxPeriod = 4096; ///< Inclusive byte limit.
};

/// Coordinate independent inspections on a borrowed engine.
class Inspector final
{
public:
    /**
     * @brief Use the caller's worker pool for both scans.
     * @param engine Engine that outlives this object and all calls.
     */
    explicit Inspector(const AnalysisEngine& engine) : engine_(engine)
    {
    }

    /**
     * @brief Infer periods and possible alignments in a binary file.
     * @param request Input path and maximum period in bytes.
     * @pre Call outside the engine's worker threads.
     * @validation Check the search bound and delegate reads to InputFile.
     * @return Owned observations or the originating input or task error.
     * @failure Join every submitted plan before releasing its workspace.
     */
    [[nodiscard]] Result<InspectionReport> Run(const InspectRequest& request) const;

private:
    /// AnalysisSession owns the tasks, each Run owns its borrowed data.
    const AnalysisEngine& engine_;
};
} // namespace protolens::analysis::inspect
