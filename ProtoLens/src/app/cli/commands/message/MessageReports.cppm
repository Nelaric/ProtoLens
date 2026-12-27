// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Format type and relationship evidence for CLI destinations.
 */
export module protolens.cli.commands.message.reports;

import std;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation.report;

export namespace protolens::cli
{
/// Render an owned type report without starting analysis.
class TypeReportWriter final
{
public:
    /**
     * @brief Write a bounded text preview or structured observations.
     * @param out Destination checked by MessageOutput after rendering.
     * @param report Complete observations for the command.
     * @param json True for the structured format.
     */
    static void Write(std::ostream& out, const analysis::message::type::TypeReport& report, bool json);
};

/// Render an owned relation report without starting analysis.
class RelationReportWriter final
{
public:
    /**
     * @brief Write a bounded text preview or structured observations.
     * @param out Destination checked by MessageOutput after rendering.
     * @param report Complete observations for the command.
     * @param json True for the structured format.
     */
    static void Write(std::ostream& out, const analysis::message::relation::RelationReport& report, bool json);
};
} // namespace protolens::cli
