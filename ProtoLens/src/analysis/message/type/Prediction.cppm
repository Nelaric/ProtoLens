// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Fit independent structure tests on discovery records only.
 */
export module protolens.analysis.message.type.prediction;

import std;
export import protolens.analysis.message.type.fields;

/// Reproducible predictions and paired controls for a type partition.
export namespace protolens::analysis::message::type
{
/// Per-class modes with a pooled or length-conditioned null model.
struct Predictor
{
    Target target;                                   ///< Frozen measurement.
    Sources inputs;                                  ///< Independent lineage.
    std::uint64_t background = 0;                    ///< Pooled mode.
    std::map<std::uint64_t, std::uint64_t> lengths;  ///< Conditional controls.
    bool wirePhase = false;                          ///< Phase in wire bytes.
    std::vector<std::uint64_t> phases;               ///< Coarser-frame modes.
    std::vector<std::uint64_t> modes;                ///< Per-class modes.
    std::vector<std::vector<std::uint64_t>> reduced; ///< Component ablations.
    std::uint64_t rules = ~0ull;                     ///< Applicable layouts.
    double gain = 0;                                 ///< Discovery gain.

    /**
     * @brief Choose the same-length mode when it has enough support.
     * @param row Message length and original phase.
     * @return Frozen comparison value.
     */
    [[nodiscard]] std::uint64_t Control(const MessageRecord& row) const;
};

/// Positions and canonical class labels for one training partition.
struct TrainingLabels
{
    std::vector<Selection> selections; ///< One per row.
    std::vector<std::uint8_t> labels;  ///< Zero means unassigned.
    std::uint64_t rules = ~0ull;       ///< Common framing bits.
    std::size_t applicable = 0;        ///< Rows in active branch.
    std::size_t classes = 0;           ///< Frozen vocabulary.
    bool wirePhase = false;            ///< Phase in wire bytes.
    std::uint32_t phasePeriod = 0;     ///< Independent stride.
    std::vector<Field> parts;          ///< Mask ablations.
    bool byLength = false;             ///< Length is an input.
};

/// Precomputed observations amortize screening many short-listed rules.
struct FeatureColumn
{
    Target target;                         ///< Feature expression.
    std::vector<Measurement> observations; ///< Zero rules if missing.
    Sources inputs;                        ///< Physical union.
    std::uint64_t rules = ~0ull;           ///< Applicable layouts.
    std::size_t distinct = 0;              ///< Observed cardinality.
    std::size_t available = 0;             ///< Known measurements.
};

/// Results from fitting one partition and all of its reduced variants.
struct Predictions
{
    std::vector<Predictor> targets;      ///< Independent tests.
    std::vector<ValidationCheck> checks; ///< Discovery diagnostics.
    std::optional<Ablation> ablation;    ///< Reduced training fits.
    double merit = 0;                    ///< Discovery rank bonus.
    bool dependent = false;              ///< Circular evidence.
};

/**
 * @brief Select potential independent features without using any labels.
 * @param rows Bounded discovery probe.
 * @param fields Unpruned fields and known dependencies.
 * @return Candidate measurements with at least two observed values.
 */
[[nodiscard]] std::vector<FeatureColumn> Features(std::span<const MessageRecord> rows, const FieldAnalysis& fields);

/**
 * @brief Rank disjoint features without accessing held-out data.
 * @param rows Probe records.
 * @param labels Assignments for exactly these rows.
 * @param columns Feature observations in the same order.
 * @param fields Field role and lineage analysis.
 * @return Non-overlapping candidates for a full discovery fit.
 */
[[nodiscard]] Predictions Screen(std::span<const MessageRecord> rows, const TrainingLabels& labels,
                                 std::span<const FeatureColumn> columns, const FieldAnalysis& fields);

/**
 * @brief Freeze target predictions, ablations and discovery checks.
 * @param rows Full retained discovery sample.
 * @param labels Frozen assignments for this sample.
 * @param proposal Probe nominations for the same selector.
 * @param rule Selector being tested.
 * @param fields Role and dependency graph for these rows.
 * @return Controls and modes for subsequent file-order replay.
 */
[[nodiscard]] Predictions FreezePredictions(std::span<const MessageRecord> rows, const TrainingLabels& labels,
                                            const Predictions& proposal, const TypeRule& rule,
                                            const FieldAnalysis& fields);
} // namespace protolens::analysis::message::type
