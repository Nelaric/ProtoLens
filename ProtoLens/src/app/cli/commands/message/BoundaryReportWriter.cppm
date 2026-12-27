// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render an owned boundary report to a file or the caller.
 */
export module protolens.cli.commands.message.writer;

import std;
import protolens.core.result;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;

export namespace protolens::cli
{
/// Select a format and publish complete reports exclusively.
class BoundaryReportWriter final
{
public:
    /**
     * @brief Share the exact framing parameters between JSON reports.
     * @param out Destination inside an object, after any separator.
     * @param rule One complete interpretation.
     * @sideeffects Append JSON members without enclosing braces.
     */
    static void WriteRuleMembers(std::ostream& out, const analysis::message::boundary::FramingRule& rule);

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
};
} // namespace protolens::cli
