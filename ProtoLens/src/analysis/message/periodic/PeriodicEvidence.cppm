// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Freeze and evaluate phase, occurrence and timestamp predictions.
 */
export module protolens.analysis.message.periodic.evidence;

import std;
export import protolens.analysis.message.record;
export import protolens.analysis.message.validation;
export import protolens.analysis.message.periodic.report;

export namespace protolens::analysis::message::periodic
{
/// Search bounds in records, independent of the raw byte period limit.
struct Budget
{
    static constexpr std::size_t Fields = 256;  ///< Full-column probes.
    static constexpr std::size_t Period = 1024; ///< Ordinal lag.
    static constexpr std::size_t Lags = 16;     ///< Lags per series.
    static constexpr std::size_t Lanes = 16;    ///< Interleaved lanes.
    static constexpr std::size_t Rules = 64;    ///< Frozen trials.
    static constexpr std::size_t Events = 16;   ///< IDs per field.
    static constexpr std::size_t Time = 16;     ///< Periods per ID.
    static constexpr std::size_t Raw = 16;      ///< Marker trials.
};

/// Unknowns occupy real positions. A break starts a new phase origin.
struct Point
{
    std::optional<std::uint64_t> value; ///< Observed selector.
    std::uint64_t index = 0;            ///< Within this sequence.
    std::uint64_t segment = 0;          ///< Continuous sequence.
    std::optional<std::uint64_t> time;  ///< Capture ns.
    std::uint64_t ordinal = 0;          ///< Original row.
    ByteRange raw{};                    ///< Complete record.
    ByteRange field{};                  ///< Raw selected bytes.
    std::uint64_t length = 0;           ///< Length control.
    std::uint32_t source = 0;           ///< Sender control.
    std::uint32_t direction = 0;        ///< Direction control.
    bool active = true;                 ///< Applicable branch.
    std::array<ByteRange, 3> inputs{};  ///< Selector components.
};

/// Positions advance across unknown symbols but never across file gaps.
class Cursor final
{
public:
    /**
     * @brief Advance one original position and optionally select a lane.
     * @param row Row with its real provenance.
     * @param rule Frozen selector or source filter.
     * @return Next sample, absent only outside an explicit lane.
     */
    [[nodiscard]] std::optional<Point> Next(const MessageRecord& row, const PeriodicRule& rule);

private:
    std::optional<SequenceKey> key_;        ///< Last sequence.
    std::uint64_t ordinal_ = 0;             ///< Last ordinal.
    std::uint64_t index_ = 0;               ///< Lane position.
    std::uint64_t segment_ = 0;             ///< Continuous segment.
    std::optional<std::uint64_t> lastTime_; ///< Clock direction.
};

/// A bounded streaming evaluator, one instance per trial and split.
class Meter final
{
public:
    /**
     * @brief Bind a frozen prediction to new observations.
     * @param rule Immutable expression borrowed until Finish.
     * @param controls Optional randomized control sample.
     * @param origin Optional prior time origin in this sequence.
     */
    Meter(const PeriodicRule& rule, ControlSample* controls = nullptr,
          std::optional<std::pair<std::uint64_t, std::uint64_t>> origin = {});

    /**
     * @brief Score an observation without changing the frozen model.
     * @param point Actual ordered position.
     * @param[in,out] finding Optional example collector.
     * @param validation True on the independent primary suffix.
     */
    void Observe(const Point& point, PeriodicHypothesis* finding = nullptr, bool validation = false);

    /**
     * @brief Close the last stratum and calculate rates.
     * @return Final counts including imperfect and unavailable checks.
     */
    [[nodiscard]] Metrics Finish() &&;

    /**
     * @brief Transfer an already established time reference across splits.
     * @return Segment and phase epoch, absent before a usable event.
     */
    [[nodiscard]] std::optional<std::pair<std::uint64_t, std::uint64_t>> Origin() const;

private:
    void Close();
    void Record(const Point& point, std::uint64_t expected, std::uint64_t actual);
    [[nodiscard]] std::optional<bool> Clock(const Point& point, bool event);

    const PeriodicRule& rule_;                                      ///< Frozen schedule.
    ControlSample* controls_;                                       ///< Null outside hold-out.
    Metrics stats_;                                                 ///< Aggregated counts.
    std::optional<std::uint64_t> segment_;                          ///< Current run.
    std::optional<std::pair<std::uint64_t, std::uint64_t>> origin_; ///< Clock seed.
    std::deque<std::optional<std::uint64_t>> recent_;               ///< Lag history.
    std::map<std::uint64_t, std::uint64_t> counts_;                 ///< Local histogram.
    std::vector<bool> phases_;                                      ///< Observed phases.
    std::uint64_t run_ = 0;                                         ///< Segment size.
    std::uint64_t pairs_ = 0;                                       ///< Local comparisons.
    std::uint64_t valid_ = 0;                                       ///< Local known values.
    std::uint64_t modal_ = 0;                                       ///< Weighted constants.
    double background_ = 0;                                         ///< Weighted chance.
    std::uint64_t stable_ = 0;                                      ///< Accurate cycles.
    std::uint64_t cycleHits_ = 0;                                   ///< Current cycle.
    std::uint64_t cycleKnown_ = 0;                                  ///< Comparable rows.
    std::optional<std::uint64_t> firstSlot_;                        ///< Time window start.
    std::optional<std::uint64_t> lastSlot_;                         ///< Time window end.
    std::optional<std::uint64_t> matchedSlot_;                      ///< Last matched slot.
    std::vector<double> residuals_;                                 ///< Bounded jitter.
    std::optional<double> firstError_;                              ///< Drift reference.
    std::uint64_t firstTime_ = 0;                                   ///< Origin time.
    double drift_ = 0;                                              ///< Residual change.
    double duration_ = 0;                                           ///< Observation span.
};

/**
 * @brief Compute chance-corrected lag agreement without filling gaps.
 * @param points Ordered values with segment IDs.
 * @param period Candidate lag in positions.
 * @return Equality counts and the pair-weighted marginal control.
 */
[[nodiscard]] Lag Agreement(std::span<const Point> points, std::size_t period);

/**
 * @brief Fit one repeating sequence and reduce its harmonics.
 * @param points Ordered discrete values.
 * @param[in,out] finding Receives phase modes and competitors.
 * @param scope Optional diagnostics for truncated proposals.
 * @return True if discovery has a repeatable short model.
 */
[[nodiscard]] bool FitCycle(std::span<const Point> points, PeriodicHypothesis& finding, SignalScope* scope = nullptr);

/**
 * @brief Test an individual identifier's independent recurrence.
 * @param points Original observations.
 * @param[in,out] finding Selector with a selected event value.
 * @return True for an event model with repeatable interarrival gaps.
 */
[[nodiscard]] bool FitOccurrence(std::span<const Point> points, PeriodicHypothesis& finding);

/**
 * @brief Estimate an event interval and jitter from capture clocks.
 * @param points Ordered timestamped records.
 * @param[in,out] finding Receives time period, epoch and tolerance.
 * @return True if the candidate has enough usable timed events.
 */
[[nodiscard]] bool FitClock(std::span<const Point> points, PeriodicHypothesis& finding);

/**
 * @brief Derive schedule support separately from identifier support.
 * @param[in,out] finding Finished prediction and controls.
 * @param upstream Framing cap for this view.
 */
void Assess(PeriodicHypothesis& finding, Support upstream);
} // namespace protolens::analysis::message::periodic
