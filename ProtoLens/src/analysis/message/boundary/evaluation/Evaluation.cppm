// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Assess predictions and rank explanations of the same input.
 */
export module protolens.analysis.message.boundary.evaluation;

import std;
import protolens.analysis.message.boundary.report;

export namespace protolens::analysis::message::boundary
{
/**
 * @brief Assess a frozen predictor using only independent observations.
 * @param region Complete records and unresolved bytes.
 * @param evidence Field trials, aligned columns and shifted controls.
 * @return Evidence level without a probabilistic interpretation.
 */
[[nodiscard]] Support AssessLength(const FramingRegion& region, const LengthEvidence& evidence);

/**
 * @brief Add aligned periods, merge constant chains and order results.
 * @param[in,out] report Observations from both completed searches.
 * @pre All variable chains have already been compared exactly.
 */
void RankHypotheses(BoundaryReport& report);
} // namespace protolens::analysis::message::boundary
