// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Restricted field expressions and logical record windows for
 * targeted inference.
 */
export module protolens.analysis.message.type.selector;

import std;
export import protolens.analysis.message.type.report;

/**
 * @brief Selector parsing is deliberately independent of file names and
 * command parsing.
 */
export namespace protolens::analysis::message::type
{
/**
 * @brief Decode one scalar or two ordered, disjoint scalar selectors.
 * @param text Complete ASCII selector token.
 * @validation Reject unknown encodings, impossible masks, ranges and static
 * overlap.
 * @return Parsed expression or no value on malformed input.
 */
[[nodiscard]] std::optional<TypeRule> ParseSelector(std::string_view text);

/**
 * @brief Render a field in reversible command syntax.
 * @param field A scalar with valid anchor, encoding and mask.
 * @return Canonical selector token.
 */
[[nodiscard]] std::string Expression(Field field);

/**
 * @brief Enumerate scalar operands, including guards, prefixes and branch
 * alternatives.
 * @param rule Any supported frozen expression.
 * @return Unique operands in evaluation order.
 */
[[nodiscard]] std::vector<Field> Operands(const TypeRule& rule);

/**
 * @brief Normalize included and excluded logical intervals without rebasing
 * offsets.
 * @param region Optional inclusive start and exclusive endpoint separated by
 * a colon.
 * @param exclusions Any number of omitted subranges.
 * @validation Check each endpoint before subtracting the union of exclusions.
 * @return Sorted disjoint intervals, empty for unrestricted, or null on
 * invalid or empty selection.
 */
[[nodiscard]] std::optional<std::vector<ByteRange>> Regions(std::string_view region,
                                                            std::span<const std::string> exclusions);

/**
 * @brief Plan bounded logical observations with lookahead for multibyte
 * reads.
 * @param ranges Normalized allowed positions. Empty permits the whole record.
 * @param focus Optional requested selector, with priority over blind search.
 * @validation Check known selector footprints against intervals before
 * replay.
 * @return Planned columns or no value on a conflict.
 */
[[nodiscard]] std::optional<FieldWindow> ProjectFields(std::span<const ByteRange> ranges, const TypeRule* focus);
} // namespace protolens::analysis::message::type
