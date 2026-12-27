// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Share structured and console views of classification evidence.
 */
export module protolens.cli.commands.message.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.boundary.rule;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.writer;

/// Private presentation helpers shared by type and relation reports.
export namespace protolens::cli::evidence
{
/// Each object owns its comma state. Only fixed member names are literal.
class Json final
{
public:
    /**
     * @brief Begin a member list in an already opened object.
     * @param out Stream borrowed until this writer is destroyed.
     */
    explicit Json(std::ostream& out) : out_(out)
    {
    }

    /**
     * @brief Append a primitive, numeric range or escaped string member.
     * @tparam T JSON-compatible scalar or sequence.
     * @param name Fixed schema key.
     * @param value Member to encode.
     */
    template <typename T> void Put(std::string_view name, const T& value)
    {
        Key(name);
        if constexpr (std::convertible_to<const T&, std::string_view>)
            out_ << '"' << MessageOutput::Escape(value) << '"';
        else if constexpr (std::same_as<T, std::vector<std::string>> || std::same_as<T, std::vector<std::string_view>>)
        {
            out_ << '[';
            bool first = true;
            for (const std::string_view element : value)
            {
                if (!first)
                    out_ << ',';
                first = false;
                out_ << '"' << MessageOutput::Escape(element) << '"';
            }
            out_ << ']';
        }
        else
            std::print(out_, "{}", value);
    }

    /**
     * @brief Add the detailed rule members from the boundary writer.
     * @param rule Frozen framing expression.
     */
    void Framing(const analysis::message::boundary::FramingRule& rule)
    {
        if (!first_)
            out_ << ',';
        first_ = false;
        BoundaryReportWriter::WriteRuleMembers(out_, rule);
    }

    /**
     * @brief Mark a quantity unavailable instead of emitting a zero.
     * @param name Fixed schema key.
     */
    void Null(std::string_view name)
    {
        Key(name);
        out_ << "null";
    }

    /**
     * @brief Append an optional finite statistic.
     * @param name Fixed schema key.
     * @param value Computed statistic, absent when undefined.
     */
    void Number(std::string_view name, std::optional<double> value)
    {
        if (value && std::isfinite(*value))
            Put(name, *value);
        else
            Null(name);
    }

    /**
     * @brief Preserve full-width integer values, including Unix times.
     * @param name Fixed schema key.
     * @param value Optional unsigned observation.
     */
    void Integer(std::string_view name, std::optional<std::uint64_t> value)
    {
        if (value)
            Put(name, *value);
        else
            Null(name);
    }

    /**
     * @brief Encode both edges of a wire interval.
     * @param name Fixed schema key.
     * @param range Half-open interval.
     */
    void Range(std::string_view name, analysis::message::ByteRange range)
    {
        Key(name);
        std::print(out_, "[{},{}]", range.begin, range.end);
    }

    /**
     * @brief Append one nested object to the current member list.
     * @tparam TWrite Synchronous object writer.
     * @param name Fixed schema key.
     * @param write Invoked with a temporary child.
     */
    template <typename TWrite> void Object(std::string_view name, TWrite write)
    {
        Key(name);
        Nested(write);
    }

    /**
     * @brief Write an ordered list of JSON objects.
     * @tparam TRange Range of source objects.
     * @tparam TWrite Synchronous writer of one element.
     * @param name Fixed schema key.
     * @param values Ordered observations.
     * @param write Invoked with a temporary child and an element.
     */
    template <typename TRange, typename TWrite> void List(std::string_view name, TRange&& values, TWrite write)
    {
        Key(name);
        out_ << '[';
        bool first = true;
        for (const std::ranges::range_value_t<TRange>& value : values)
        {
            if (!first)
                out_ << ',';
            first = false;
            Nested([&](Json& item) { write(item, value); });
        }
        out_ << ']';
    }

    /**
     * @brief Delimit a complete JSON object on the current stream.
     * @tparam TWrite Synchronous member writer.
     * @param write Invoked with a temporary child.
     */
    template <typename TWrite> void Nested(TWrite write)
    {
        out_ << '{';
        Json child(out_);
        write(child);
        out_ << '}';
    }

private:
    /**
     * @brief Separate members and open a value position.
     * @param key Fixed schema key.
     */
    void Key(std::string_view key)
    {
        if (!first_)
            out_ << ',';
        first_ = false;
        out_ << '"' << key << "\":";
    }

    std::ostream& out_; ///< Borrowed destination.
    bool first_ = true; ///< No preceding comma.
};

/**
 * @brief Identify the complete selector family.
 * @param rule Frozen selector and its parameters.
 * @return Stable method name.
 */
[[nodiscard]] std::string_view Method(const analysis::message::type::TypeRule& rule);

/**
 * @brief Render a class code in its original selector notation.
 * @param rule Frozen selector and its parameters.
 * @param value Class value.
 * @return Display value.
 */
[[nodiscard]] std::string Value(const analysis::message::type::TypeRule& rule, std::uint64_t value);

/**
 * @brief Describe one scalar, including masks and byte order.
 * @param field Scalar reading expression.
 * @return Human-readable expression.
 */
[[nodiscard]] std::string Describe(const analysis::message::Field& field);

/**
 * @brief Render selector parameters for the console.
 * @param rule Frozen selector and its parameters.
 * @return Human-readable expression.
 */
[[nodiscard]] std::string Describe(const analysis::message::type::TypeRule& rule);

/**
 * @brief Describe the final statistical conclusion.
 * @param conclusion Evidence state.
 * @return Stable conclusion name.
 */
[[nodiscard]] std::string_view ConclusionCode(analysis::message::type::Conclusion conclusion);

/**
 * @brief Append field coordinates to an open object.
 * @param[in,out] object Open JSON member list.
 * @param field Scalar reading expression.
 */
void Position(Json& object, const analysis::message::Field& field);

/**
 * @brief Report predictions and exactly matched controls.
 * @param[in,out] object Open JSON member list.
 * @param p Matched trial counts.
 */
void Evidence(Json& object, const analysis::message::Prediction& p);

/**
 * @brief Serialize the frozen selector including its parameters.
 * @param[in,out] object Open JSON member list.
 * @param rule Frozen selector and its parameters.
 */
void Selector(Json& object, const analysis::message::type::TypeRule& rule);

/**
 * @brief Report penalties, ablations and field ancestry.
 * @param[in,out] object Open JSON member list.
 * @param rule Frozen selector and its parameters.
 */
void RuleTests(Json& object, const analysis::message::type::RuleEvidence& rule);

/**
 * @brief Add independent validation and permutation results.
 * @param[in,out] object Open JSON member list.
 * @param validation Held-out evidence.
 */
void StructuralTests(Json& object, const analysis::message::type::TypeValidation& validation);

/**
 * @brief Write one simultaneous permutation test with nullable rates.
 * @param[in,out] object Open JSON member list.
 * @param test Calibration result for the frozen rule.
 */
void Permutations(Json& object, const analysis::message::type::PermutationTest& test);

/**
 * @brief Write within-sequence and temporal statistics.
 * @param[in,out] object Open JSON member list.
 * @param order Segmented runs and returns.
 */
void Order(Json& object, const analysis::message::type::Recurrence& order);

/**
 * @brief Write transitions, comparisons and the conditional tree.
 * @param[in,out] object Open JSON member list.
 * @param hypothesis Completed type partition.
 */
void Partition(Json& object, const analysis::message::type::TypeHypothesis& hypothesis);

/**
 * @brief Describe role evidence, dependencies and decisions.
 * @param[in,out] object Open JSON member list.
 * @param diagnostics Scope-specific audit trail.
 */
void Audit(Json& object, const analysis::message::type::Diagnostics& diagnostics);

/**
 * @brief Write one deterministic field equation.
 * @param object Open JSON object.
 * @param edge Scope-local dependency with verification counts.
 */
void Equation(Json& object, const analysis::message::type::Dependency& edge);

/**
 * @brief Show the full field equation with any modulus.
 * @param edge Observed dependency.
 * @return Printable equation in the original coordinates.
 */
[[nodiscard]] std::string Formula(const analysis::message::type::Dependency& edge);

/**
 * @brief Write a single independent or excluded observation.
 * @param object Open JSON object.
 * @param target Logical measurement definition.
 */
void TargetDescription(Json& object, const analysis::message::type::Target& target);

/**
 * @brief Show the scope outcomes and selected decisions.
 * @param[in,out] out Borrowed console destination.
 * @param report Complete type findings.
 */
void AuditPreview(std::ostream& out, const analysis::message::type::TypeReport& report);

/**
 * @brief Show the structural, order and calibration results.
 * @param[in,out] out Borrowed console destination.
 * @param hypothesis Completed type partition.
 * @param compact Use the relationship summary view.
 */
void ValidationPreview(std::ostream& out, const analysis::message::type::TypeHypothesis& hypothesis, bool compact);

} // namespace protolens::cli::evidence
