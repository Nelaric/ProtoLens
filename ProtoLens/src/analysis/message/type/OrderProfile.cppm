// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Describe full type sequences independently of prediction tests.
 */
export module protolens.analysis.message.type.order;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;

/// Segmented statistics for the type command and shared type reports.
export namespace protolens::analysis::message::type
{
/// Streaming order statistics for one frozen assignment sequence.
class OrderProfile final
{
public:
    /**
     * @brief Allocate one independent accumulator per known class.
     * @param classes Frozen vocabulary size.
     * @pre At most MessageBudget::Classes distinct labels.
     */
    explicit OrderProfile(std::size_t classes);
    /// Release counts after verification.
    ~OrderProfile();

    /**
     * @brief Record one original position or an explicit interruption.
     * @param row Original file, scope and ordinal.
     * @param label One-based class, or zero for an unknown record.
     * @pre Labels do not exceed the original class count.
     */
    void Observe(const MessageRecord& row, std::uint32_t label);

    /**
     * @brief Close the final run and publish descriptive statistics.
     * @param[in,out] result Partition with all classes in label order.
     * @pre The result has exactly the original number of classes.
     */
    void Finish(TypeHypothesis& result) &&;

private:
    /// Exclusive accumulator owned until the last observation.
    struct State;
    std::unique_ptr<State> state_; ///< Streaming counts.
};
} // namespace protolens::analysis::message::type
