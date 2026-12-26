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
/**
 * @brief Render once, publishing a file only if its name is free.
 * @param report Finished observations.
 * @param out Destination when path is empty.
 * @param path Optional new file name.
 * @param json Select structured output over the text preview.
 * @return Success or an output error.
 */
[[nodiscard]] Result<void> WriteBoundaryReport(const analysis::message::boundary::BoundaryReport& report,
                                               std::ostream& out, const std::filesystem::path& path, bool json);
} // namespace protolens::cli
