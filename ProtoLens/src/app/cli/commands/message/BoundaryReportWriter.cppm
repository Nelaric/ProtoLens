// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render an owned boundary report to a file or the caller.
 */
export module protolens.cli.commands.message.writer;

import std;
import protolens.core.result;
import protolens.analysis.message.boundary.report;

export namespace protolens::cli
{
/// Select a format and publish complete reports exclusively.
class BoundaryReportWriter final
{
public:
    /**
     * @brief Render once, publishing a file only if its name is free.
     * @param report Finished observations.
     * @param out Destination when path is empty.
     * @param path Optional new file name.
     * @param json Select structured output over the text preview.
     * @return Success or an output error.
     */
    [[nodiscard]] static Result<void> Write(const analysis::message::boundary::BoundaryReport& report,
                                            std::ostream& out, const std::filesystem::path& path, bool json);

private:
    /**
     * @brief Publish a fully written temporary at an unused path.
     * @param path Requested destination for the new file.
     * @param report Complete results, borrowed until publication.
     * @param json Use structured output.
     * @return Success or an output failure without replacing a file.
     */
    [[nodiscard]] static Result<void> WriteFile(const std::filesystem::path& path,
                                                const analysis::message::boundary::BoundaryReport& report, bool json);
};
} // namespace protolens::cli
