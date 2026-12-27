// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Address known, non-framing bytes without losing wire coordinates.
 */
export module protolens.analysis.message.record;

import std;
export import protolens.analysis.message.boundary.rule;
export import protolens.analysis.message.boundary.hypothesis;

/// Shared observations for message classification and matching.
export namespace protolens::analysis::message
{
using boundary::ByteRange;
using boundary::Support;

/// Deterministic work limits, independent of executor width.
struct MessageBudget
{
    static constexpr std::size_t ContextScopes = 12;       ///< Metadata subsets.
    static constexpr std::size_t Groups = 3;               ///< Boundary groups.
    static constexpr std::size_t Samples = 4096;           ///< Discovery records.
    static constexpr std::size_t Bytes = 16 * 1024 * 1024; ///< Discovery storage.
    static constexpr std::size_t Classes = 64;             ///< Per partition.
    static constexpr std::size_t TypeRules = 32;           ///< Full type trials.
    static constexpr std::size_t Partitions = 3;           ///< For relationships.
    static constexpr std::size_t Keys = 64;                ///< Keys per scope.
    static constexpr std::size_t Distance = 32;            ///< In complete records.
    static constexpr std::size_t Sequence = 8;             ///< Types in a pattern.
    static constexpr std::size_t Targets = 8;              ///< Independent features.
    static constexpr std::size_t Permutations = 999;       ///< Randomized controls.
    static constexpr std::size_t ValidationRows = 512;     ///< Permutation sample.
    static constexpr std::size_t Examples = 3;             ///< Positive examples.
    static constexpr std::size_t Failures = 8;             ///< Negative examples.
    static constexpr std::size_t RepeatBytes = 1024;       ///< Inline comparison width.
    static constexpr std::size_t Prefix = 64;              ///< Logical head window.
    static constexpr std::size_t Tail = 8;                 ///< Logical tail window.
};

/**
 * @brief Keep early examples and at least one held-out example if seen.
 * @tparam TExample Observation with a validation flag.
 * @param[in,out] samples Owned display sample, in replay order.
 * @param validation Whether the current observation was held out.
 * @param limit Maximum number of retained entries.
 * @return A slot to fill immediately, or null when no sample is needed.
 * @invalidates A vector growth can invalidate earlier returned pointers.
 */
template <class TExample>
[[nodiscard]] TExample* ExampleSlot(std::vector<TExample>& samples, bool validation,
                                    std::size_t limit = MessageBudget::Examples)
{
    if (samples.size() < limit)
        return &samples.emplace_back();
    if (validation && !samples.empty() && !samples.back().validation)
        return &samples.back();
    return nullptr;
}

/// Final outcome, including successful but uninformative searches.
enum class MessageStatus
{
    InsufficientData, ///< Too few records.
    NoSignal,         ///< Uniform bytes.
    NoUsableBoundary, ///< No replayable cut.
    NoCandidate,      ///< All proposals rejected.
    LocalOnly,        ///< Partial region.
    Candidates        ///< At least one proposal.
};

/// Position bases in logical record coordinates.
enum class Anchor
{
    RecordStart,  ///< First byte.
    FieldEnd,     ///< After actual width.
    PayloadStart, ///< Known interior.
    RecordEnd     ///< One past last byte.
};

/// Encodings share the fixed integer decoder's byte order.
enum class Encoding
{
    UInt8,    ///< One byte.
    UInt16LE, ///< Two, little endian.
    UInt16BE, ///< Two, big endian.
    UInt32LE, ///< Four, little endian.
    UInt32BE, ///< Four, big endian.
    Uleb128   ///< Canonical, 32 bits.
};

/// A small, ordered field. A mask applies to a single octet only.
struct Field
{
    Anchor anchor = Anchor::RecordStart; ///< Logical base.
    int offset = 0;                      ///< Signed byte distance.
    Encoding encoding = Encoding::UInt8; ///< Unsigned representation.
    std::uint8_t mask = 255;             ///< Bits retained.

    /**
     * @brief Identify the wrap value of a full-width counter.
     * @return Maximum value, absent for masks and variable encodings.
     */
    [[nodiscard]] std::optional<std::uint32_t> CounterMaximum() const noexcept
    {
        if (mask != 255 || encoding == Encoding::Uleb128)
            return {};
        if (encoding == Encoding::UInt8)
            return 255;
        if (encoding == Encoding::UInt16LE || encoding == Encoding::UInt16BE)
            return 65535;
        return std::numeric_limits<std::uint32_t>::max();
    }

    /// Compare the entire expression, including its mask.
    auto operator<=>(const Field&) const = default;
};

/// Reasons a field cannot be used by a particular record.
enum class FieldState
{
    Known,      ///< Value is readable.
    Missing,    ///< Outside this record.
    Unknown,    ///< Opaque symbol.
    Structural, ///< Framing only.
    Invalid,    ///< Malformed encoding.
    Excluded,   ///< Outside active region.
    Unavailable ///< Not projected.
};

/// A logical value and the exact bytes that supplied it.
struct Reading
{
    FieldState state = FieldState::Missing; ///< Read outcome.
    std::uint32_t value = 0;                ///< Decoded value.
    std::uint32_t width = 0;                ///< Logical octets.
    ByteRange raw{};                        ///< Absolute wire span.
    std::uint64_t rules = 0;                ///< Applicable rule bits.
    std::uint64_t index = 0;                ///< Logical byte index.

    /**
     * @brief Test whether the value can participate in comparisons.
     * @return True only for a usable field.
     */
    explicit operator bool() const noexcept
    {
        return state == FieldState::Known;
    }

    /**
     * @brief Detect physical overlap even for different anchor choices.
     * @param other Another observation from this record.
     * @return True for intersecting wire ranges.
     */
    [[nodiscard]] bool Overlaps(const Reading& other) const noexcept
    {
        return raw.begin < other.raw.end && other.raw.begin < raw.end;
    }
};

/// A logical symbol in one of the two bounded feature windows.
struct Symbol
{
    std::uint64_t begin = 0; ///< Raw file offset.
    std::uint64_t rules = 0; ///< Non-structural rules.
    std::uint32_t width = 0; ///< Wire byte count.
    std::byte value{};       ///< Valid when known.
    bool known = false;      ///< Has a decoded value.
};

/**
 * @brief Immutable search plan. Ranges are half-open logical coordinates,
 * never file offsets.
 */
struct FieldWindow
{
    /// Disjoint included intervals. Empty means unrestricted.
    std::vector<ByteRange> ranges;
    /// Candidate positions in the selected area.
    std::vector<Field> starts;
    /// Additional source slots including decoder lookahead.
    std::vector<Field> extra;

    /**
     * @brief Check a single logical byte against the requested area.
     * @param index Absolute index within the original message.
     * @return True for an allowed position.
     */
    [[nodiscard]] bool Contains(std::uint64_t index) const noexcept;
};

/// An interior observation carried across physical and logical views.
struct ProjectedSymbol
{
    std::uint64_t index; ///< Logical offset.
    /// Stable provenance slot in the field window.
    std::size_t slot;
    /// Original wire location and framing mask.
    Symbol symbol;
};

/// Optional capture provenance. Zero means unavailable for each ID.
struct RecordContext
{
    std::uint32_t file = 0;                 ///< Zero for primary.
    std::uint32_t session = 0;              ///< Capture session.
    std::uint32_t source = 0;               ///< Sending endpoint.
    std::uint32_t direction = 0;            ///< Traffic direction.
    std::uint32_t protocol = 0;             ///< Protocol family.
    std::uint32_t region = 0;               ///< Explicit substream.
    std::optional<std::uint64_t> timestamp; ///< Unix nanoseconds.
};

/// Sequence membership, independent of changing senders and directions.
struct SequenceKey
{
    std::uint64_t parentBegin = 0; ///< Enclosing message.
    std::uint64_t parentEnd = 0;   ///< Exclusive endpoint.
    std::uint32_t file = 0;        ///< Input file index.
    std::uint32_t session = 0;     ///< Capture session.
    std::uint32_t protocol = 0;    ///< Protocol family.
    std::uint32_t region = 0;      ///< Explicit substream.

    /// Match every boundary of a sequence.
    auto operator<=>(const SequenceKey&) const = default;
};

/// A successful inner partition using a previously selected framing rule.
struct NestedObservation
{
    ByteRange raw;                       ///< Inner wire span.
    std::uint32_t count;                 ///< Complete children.
    std::uint64_t rules;                 ///< Applicable parent bits.
    std::optional<std::uint64_t> layout; ///< First four child sizes.
};

/// Parent-decoded bytes for a child with nonlinear wire coordinates.
struct LayerImage
{
    std::vector<std::byte> bytes;       ///< Before child unescaping.
    std::vector<std::uint32_t> cuts;    ///< Relative raw boundaries.
    std::vector<std::uint32_t> unknown; ///< Opaque positions.
};

/// Owned record features survive the block that contained the header.
struct MessageRecord
{
    std::uint64_t ordinal = 0;                 ///< One-based in scope.
    std::uint32_t sibling = 0;                 ///< One-based within parent.
    ByteRange raw{};                           ///< Absolute half-open span.
    ByteRange parent{};                        ///< Empty at root.
    std::uint64_t length = 0;                  ///< Logical bytes.
    std::uint32_t fieldWidth = 0;              ///< Actual length width.
    std::uint64_t overhead = 0;                ///< Extra escape bytes.
    std::uint32_t fieldEnd = 0;                ///< Zero if unavailable.
    std::optional<std::uint32_t> payloadStart; ///< Known interior.
    std::uint64_t fieldRules = 0;              ///< Same field end.
    std::uint64_t payloadRules = 0;            ///< Same payload start.
    std::uint64_t rules = 0;                   ///< Shared logical view.
    bool validation = false;                   ///< Held out from discovery.
    bool opaque = false;                       ///< Contains unknown bytes.
    /// Logical prefix followed by a non-overlapping suffix.
    std::array<Symbol, MessageBudget::Prefix + MessageBudget::Tail> symbols{};
    std::shared_ptr<const FieldWindow> window; ///< Additional scoped reads.
    /// Sorted sparse interior symbols.
    std::vector<ProjectedSymbol> projected;
    /// Limit selector and target reads after role analysis.
    bool restricted = false;
    std::vector<Symbol> interior;            ///< Extra payload window.
    std::vector<std::byte> wire;             ///< Small record or preview.
    std::vector<std::byte> logical;          ///< Complete small content.
    std::array<std::byte, 8> wireTail{};     ///< Long row filter.
    std::shared_ptr<const LayerImage> layer; ///< Nonlinear parent view.
    std::uint64_t bodyId = 0;                ///< Verified suffix identity.
    RecordContext context;                   ///< Capture labels.
    std::array<ByteRange, 4> checksums{};    ///< Confirmed output spans.
    /// Sequence-relative original ordinal for a phase-control action.
    std::optional<std::uint64_t> phase;
    std::optional<NestedObservation> nested; ///< Inner partition.

    /**
     * @brief Account for owned storage in each deterministic sample.
     * @return Record size plus the retained byte and position arrays.
     */
    [[nodiscard]] std::size_t RetainedBytes() const noexcept
    {
        const std::size_t extra =
            layer ? layer->bytes.size() + sizeof(std::uint32_t) * (layer->cuts.size() + layer->unknown.size()) : 0;
        return sizeof(MessageRecord) + wire.size() + logical.size() + interior.size() * sizeof(Symbol) +
               projected.size() * sizeof(ProjectedSymbol) + extra;
    }

    /**
     * @brief Identify the sequence used for adjacent observations.
     * @return File, parent, region, protocol and session identity.
     */
    [[nodiscard]] SequenceKey Sequence() const noexcept
    {
        return {parent.begin, parent.end, context.file, context.session, context.protocol, context.region};
    }

    /**
     * @brief Test adjacency without bridging removed records.
     * @param previous Earlier observation in the same logical view.
     * @return True for consecutive ordinals of one sequence.
     */
    [[nodiscard]] bool Follows(const MessageRecord& previous) const noexcept
    {
        return ordinal == previous.ordinal + 1 && Sequence() == previous.Sequence();
    }

    /**
     * @brief Read a scalar with bounds, knownness and role checks.
     * @param field Frozen expression in record coordinates.
     * @validation Reject absent anchors and invalid encodings locally.
     * @return Value and raw span, or the reason for exclusion.
     */
    [[nodiscard]] Reading Read(Field field) const noexcept;

    /**
     * @brief Map a logical byte to its retained observation.
     * @param offset Zero-based logical index.
     * @return Borrowed symbol, or null outside both windows.
     */
    [[nodiscard]] const Symbol* At(std::uint64_t offset) const noexcept;

    /**
     * @brief Format the first wire bytes independently of field values.
     * @return Up to 32 original bytes in hexadecimal.
     */
    [[nodiscard]] std::string Preview() const;
};

/// One set of cuts with a common interpretation of logical coordinates.
struct ScopeInfo
{
    std::size_t id = 0;                ///< Report-local scope.
    std::size_t boundaryId = 0;        ///< Ranked boundary group.
    std::vector<std::size_t> ruleIds;  ///< Local bit to rule ID.
    std::vector<std::size_t> path;     ///< Child indices, one-based.
    std::size_t parentId = 0;          ///< Zero for a root.
    std::size_t parentRule = 0;        ///< Justifies this interior.
    ByteRange range{};                 ///< Original region.
    std::uint64_t validationStart = 0; ///< First untrained byte.
    std::uint64_t records = 0;         ///< Complete observations.
    std::uint64_t validation = 0;      ///< Held-out observations.
    std::uint64_t sampled = 0;         ///< Discovery records.
    Support support = Support::Weak;   ///< Upstream strength.
    bool local = false;                ///< Partial coverage.
    bool periodic = false;             ///< Exact repeated input.
    std::uint32_t phasePeriod = 0;     ///< Phase-control period.
    bool wirePhase = false;            ///< Use byte coordinates.
    bool limited = false;              ///< Bounded nested replay.
    std::string dimension;             ///< Context subset.
    std::string category;              ///< Its external name.
};

/// One actionable question, with optional field locations and probe.
struct Question
{
    std::string kind;          ///< Stable explanation code.
    std::string suggestion;    ///< Discriminating sample.
    std::vector<Field> fields; ///< Relevant expressions.
};

/// Count trials without making a floating-point score the authority.
struct Prediction
{
    std::uint64_t eligible = 0;   ///< Comparable trials.
    std::uint64_t matched = 0;    ///< Successful predictions.
    std::uint64_t controls = 0;   ///< Background trials.
    std::uint64_t background = 0; ///< Background hits.

    /**
     * @brief Compare success fractions on their eligible populations.
     * @return Difference in rates, zero without a control.
     */
    [[nodiscard]] double Gain() const noexcept;
};

/**
 * @brief Divide nonnegative observation counts.
 * @param hits Number of successes.
 * @param trials Total opportunities.
 * @return Observed rate, zero without opportunities.
 */
[[nodiscard]] double Rate(std::uint64_t hits, std::uint64_t trials) noexcept;

/**
 * @brief Validate canonical UTF-8 without accepting surrogate values.
 * @param text Complete candidate token or context string.
 * @return True for a sequence of Unicode scalar values.
 */
[[nodiscard]] bool ValidUtf8(std::string_view text) noexcept;

/**
 * @brief Enumerate the bounded scalar positions used by both searches.
 * @param records Discovery rows from one interpretation.
 * @return Positions with at least one available anchor.
 */
[[nodiscard]] std::vector<Field> FieldPositions(std::span<const MessageRecord> records);
} // namespace protolens::analysis::message
