// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Generate field-driven and structure-driven type proposals.
 */
export module protolens.analysis.message.type.proposals;

import std;
import protolens.analysis.message.boundary.hypothesis;
export import protolens.analysis.message.type.prediction;

/// Bounded models proposed without consulting the verification suffix.
export namespace protolens::analysis::message::type
{
/// Labels are deliberately absent from the structural clustering input.
struct ClusterTraining
{
    Clusters rule;                ///< Frozen prototypes.
    std::vector<Sources> sources; ///< Feature footprints.

    /**
     * @brief Compare partitions after removing shared cluster inputs.
     * @param rows Original probe messages.
     * @param labels Field-driven probe labels.
     * @param fields Known transitive dependencies.
     * @return Matched fraction, absent for a circular comparison.
     */
    [[nodiscard]] std::optional<double> Agreement(std::span<const MessageRecord> rows, const TrainingLabels& labels,
                                                  const FieldAnalysis& fields) const;
};

/**
 * @brief Select a stable family of layouts, allowing one cluster.
 * @param rows Probe observations.
 * @param columns Shape features without selector labels.
 * @param fields Physical source graph.
 * @param stop Cooperative cancellation between cluster counts.
 * @return Multi-cluster model only when separation survives resampling.
 */
[[nodiscard]] std::optional<ClusterTraining> ClusterLayouts(std::span<const MessageRecord> rows,
                                                            std::span<const FeatureColumn> columns,
                                                            const FieldAnalysis& fields, std::stop_token stop);

/**
 * @brief Visit scalar, conditional, joint and hierarchical expressions.
 * @param rows Probe rows in original order.
 * @param[in,out] search Receives exhausted proposal budgets.
 * @param stop Cooperative cancellation between proposal batches.
 * @param offer Synchronous consumer of borrowed candidate expressions.
 */
void Propose(std::span<const MessageRecord> rows, boundary::SearchSummary& search, std::stop_token stop,
             const std::function<void(const TypeRule&)>& offer);
} // namespace protolens::analysis::message::type
