// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Encode versioned, little-endian analysis records with bounded,
 * checked decoding.
 * @details Only value descriptors cross the file boundary. Rebind live
 * replay plans and rebuild query indexes after validation.
 */
module protolens.analysis.message.run;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.capture;
// This translation unit owns and destroys restored ReplayPlan vectors.
// Track their layout directly even if the run interface stays unchanged.
import protolens.analysis.message.replay;
import protolens.analysis.message.validation;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.type;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.prediction;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.relation.report;

namespace protolens::analysis::message
{
namespace
{
constexpr std::string_view magic = "PLRUN001";
constexpr std::string_view linkMagic = "PLRUNR01";
constexpr std::size_t maxSize = 256ull * 1024 * 1024;

/**
 * @brief Fingerprint input contents and detect accidental changes.
 */
struct Digest
{
    std::uint64_t first = 14695981039346656037ull;
    std::uint64_t second = 7809847782465536322ull;
    void Feed(std::string_view bytes)
    {
        for (const unsigned char next : bytes)
        {
            first = (first ^ next) * 1099511628211ull;
            second = std::rotl(second + next, 13) * 0x9e3779b185ebca87ull;
        }
    }
    std::string Text() const
    {
        return std::format("{:016x}{:016x}", first, second);
    }
};

std::string DigestOf(std::string_view bytes)
{
    Digest digest;
    digest.Feed(bytes);
    return digest.Text();
}

void Require(bool valid)
{
    if (!valid)
        throw RunFailure::Corrupt;
}

template <class T> T Initial()
{
    using namespace boundary;
    if constexpr (std::default_initializable<T>)
        return T{};
    else
    {
        constexpr std::array seed{std::byte{}};
        const BytePattern pattern(seed);
        if constexpr (std::same_as<T, BytePattern>)
            return pattern;
        else if constexpr (std::same_as<T, MarkerRule>)
            return MarkerRule{PrefixMarker{pattern}};
        else if constexpr (std::same_as<T, PairedMarker>)
            return PairedMarker{pattern, pattern};
        else if constexpr (std::same_as<T, DelimiterObservation>)
            return DelimiterObservation{{pattern}, {}, 0};
        else if constexpr (std::same_as<T, MarkerObservation>)
            return MarkerObservation{{PrefixMarker{pattern}}, {}, 0, 0};
        else
            return T{pattern};
    }
}

relation::Outcome Last(relation::Outcome)
{
    return relation::Outcome::Filtered;
}
relation::Kind Last(relation::Kind)
{
    return relation::Kind::Contains;
}
relation::Comparison Last(relation::Comparison)
{
    return relation::Comparison::SequenceIncrement;
}
relation::Cardinality Last(relation::Cardinality)
{
    return relation::Cardinality::ManyToMany;
}
relation::Repeat Last(relation::Repeat)
{
    return relation::Repeat::Structural;
}
boundary::RecordStatus Last(boundary::RecordStatus)
{
    return boundary::RecordStatus::LimitExceeded;
}
boundary::IntegerEncoding Last(boundary::IntegerEncoding)
{
    return boundary::IntegerEncoding::UInt32BE;
}
boundary::LengthOrigin Last(boundary::LengthOrigin)
{
    return boundary::LengthOrigin::FieldEnd;
}
boundary::BoundaryStatus Last(boundary::BoundaryStatus)
{
    return boundary::BoundaryStatus::Candidates;
}
boundary::EscapeMode Last(boundary::EscapeMode)
{
    return boundary::EscapeMode::Substitution;
}
boundary::PeriodEvidence Last(boundary::PeriodEvidence)
{
    return boundary::PeriodEvidence::Rejected;
}
boundary::LayoutBasis Last(boundary::LayoutBasis)
{
    return boundary::LayoutBasis::FixedSuffix;
}
boundary::Support Last(boundary::Support)
{
    return boundary::Support::Weak;
}
boundary::AmbiguityKind Last(boundary::AmbiguityKind)
{
    return boundary::AmbiguityKind::NestedStructure;
}
MessageStatus Last(MessageStatus)
{
    return MessageStatus::Candidates;
}
Anchor Last(Anchor)
{
    return Anchor::RecordEnd;
}
Encoding Last(Encoding)
{
    return Encoding::Uleb128;
}
type::Conclusion Last(type::Conclusion)
{
    return type::Conclusion::InsufficientData;
}
type::Role Last(type::Role)
{
    return type::Role::FramingPhase;
}
type::Operation Last(type::Operation)
{
    return type::Operation::RecordLength;
}
type::Dimension Last(type::Dimension)
{
    return type::Dimension::Constraint;
}
type::Skip Last(type::Skip)
{
    return type::Skip::Varint;
}
type::Assignment Last(type::Assignment)
{
    return type::Assignment::NotApplicable;
}
checksum::Domain Last(checksum::Domain)
{
    return checksum::Domain::Logical;
}
checksum::Storage Last(checksum::Storage)
{
    return checksum::Storage::AsciiHex;
}
checksum::Base Last(checksum::Base)
{
    return checksum::Base::ChecksumEnd;
}
checksum::Treatment Last(checksum::Treatment)
{
    return checksum::Treatment::IncludeResidue;
}
checksum::Test Last(checksum::Test)
{
    return checksum::Test::FieldPresent;
}
periodic::Axis Last(periodic::Axis)
{
    return periodic::Axis::Timestamp;
}
periodic::Kind Last(periodic::Kind)
{
    return periodic::Kind::HierarchicalCycle;
}

/**
 * @brief Explicit member order is the file schema. Use identical code for
 * saving and loading.
 */
template <bool reading> class Archive final
{
public:
    template <class T> using Item = std::conditional_t<reading, T, const T>;

    explicit Archive(std::string_view bytes = {}) : input_(bytes)
    {
    }

    template <class... T> void Row(T&... values)
    {
        (Visit(values), ...);
    }

    std::string Take()
    {
        return std::move(output_);
    }

    void Finish() const
    {
        Require(input_.empty());
    }

private:
    void Bytes(Item<char>* data, std::size_t count)
    {
        if constexpr (reading)
        {
            Require(count <= input_.size());
            if (count)
                std::memcpy(data, input_.data(), count);
            input_.remove_prefix(count);
        }
        else
        {
            if (count > maxSize - output_.size())
                throw RunFailure::Limit;
            output_.append(data, count);
        }
    }

    template <class T> void Scalar(T& value)
    {
        using U = std::remove_cv_t<T>;
        std::array<char, sizeof(U)> bytes{};
        if constexpr (!reading)
            bytes = std::bit_cast<decltype(bytes)>(value);
        if constexpr (std::endian::native == std::endian::big && !reading)
            std::ranges::reverse(bytes);
        Bytes(bytes.data(), bytes.size());
        if constexpr (reading)
        {
            if constexpr (std::endian::native == std::endian::big)
                std::ranges::reverse(bytes);
            value = std::bit_cast<U>(bytes);
            if constexpr (std::floating_point<U>)
                Require(std::isfinite(value));
        }
    }

    template <class T> std::size_t Count(const T& items, std::size_t elementSize)
    {
        std::uint64_t n = items.size();
        Scalar(n);
        if constexpr (reading)
        {
            Require(n <= input_.size() && n <= budget_ / elementSize);
            budget_ -= static_cast<std::size_t>(n) * elementSize;
        }
        return static_cast<std::size_t>(n);
    }

    template <std::size_t I = 0, class T> void SelectVariant(T& value, std::uint32_t index)
    {
        if constexpr (I == std::variant_size_v<T>)
            throw RunFailure::Corrupt;
        else if (I == index)
            value.template emplace<I>(Initial<std::variant_alternative_t<I, T>>());
        else
            SelectVariant<I + 1>(value, index);
    }

    template <class T> void Visit(T& value)
    {
        using U = std::remove_cv_t<T>;
        if constexpr (std::same_as<U, bool>)
        {
            std::uint8_t flag = value ? 1 : 0;
            Scalar(flag);
            Require(flag <= 1);
            if constexpr (reading)
                value = flag != 0;
        }
        else if constexpr (std::is_arithmetic_v<U> || std::same_as<U, std::byte>)
            Scalar(value);
        else if constexpr (std::is_enum_v<U>)
        {
            std::uint32_t code = static_cast<std::uint32_t>(value);
            Scalar(code);
            Require(code <= static_cast<std::uint32_t>(Last(U{})));
            if constexpr (reading)
                value = static_cast<U>(code);
        }
        else if constexpr (std::same_as<U, std::string>)
        {
            const std::size_t n = Count(value, 1);
            if constexpr (reading)
                value.resize(n);
            Bytes(value.data(), n);
        }
        else if constexpr (std::same_as<U, std::filesystem::path>)
        {
            const auto chars = value.u8string();
            std::string text(chars.begin(), chars.end());
            Visit(text);
            if constexpr (reading)
                value = std::filesystem::path(std::u8string(text.begin(), text.end()));
        }
        else if constexpr (std::same_as<U, boundary::BytePattern>)
        {
            std::uint32_t size = value.Size();
            Scalar(size);
            Require(size && size <= boundary::MaxPatternWidth);
            if constexpr (reading)
            {
                std::array<std::byte, boundary::MaxPatternWidth> bytes{};
                Bytes(reinterpret_cast<char*>(bytes.data()), size);
                value = boundary::BytePattern(std::span(bytes).first(size));
            }
            else
                Bytes(reinterpret_cast<const char*>(value.Bytes().data()), size);
        }
        else if constexpr (std::same_as<U, type::Sources>)
        {
            for (std::size_t base = 0; base < value.size(); base += 64)
            {
                std::uint64_t word = 0;
                if constexpr (!reading)
                    for (std::size_t bit = 0; bit < 64; ++bit)
                        word |= static_cast<std::uint64_t>(value[base + bit]) << bit;
                Scalar(word);
                if constexpr (reading)
                    for (std::size_t bit = 0; bit < 64; ++bit)
                        value[base + bit] = ((word >> bit) & 1) != 0;
            }
        }
        else if constexpr (requires { value.has_value(); })
        {
            bool present = value.has_value();
            Visit(present);
            if (present)
            {
                if constexpr (reading)
                    value.emplace(Initial<typename U::value_type>());
                Visit(*value);
            }
        }
        else if constexpr (requires { value.index(); })
        {
            auto index = static_cast<std::uint32_t>(value.index());
            Scalar(index);
            if constexpr (reading)
                SelectVariant(value, index);
            std::visit([&](auto& alternative) { Visit(alternative); }, value);
        }
        else if constexpr (requires { typename U::mapped_type; })
        {
            const auto n = Count(value, sizeof(typename U::value_type) + 4 * sizeof(void*));
            if constexpr (reading)
            {
                for (std::size_t i = 0; i < n; ++i)
                {
                    typename U::key_type key{};
                    typename U::mapped_type entry{};
                    Row(key, entry);
                    Require(value.emplace(std::move(key), std::move(entry)).second);
                }
            }
            else
                for (const auto& [key, entry] : value)
                    Row(key, entry);
        }
        else if constexpr (requires {
                               typename U::value_type;
                               value.capacity();
                           })
        {
            using Element = typename U::value_type;
            const auto n = Count(value, sizeof(Element));
            if constexpr (reading)
            {
                Require(depth_ < 32);
                ++depth_;
                value.reserve(n);
                for (std::size_t i = 0; i < n; ++i)
                {
                    auto& item = value.emplace_back(Initial<Element>());
                    Visit(item);
                }
                --depth_;
            }
            else
                for (auto& item : value)
                    Visit(item);
        }
        else if constexpr (requires { std::tuple_size<U>::value; })
        {
            for (auto& item : value)
                Visit(item);
        }
        else
            Members(value);
    }

    void Members(Item<boundary::FixedIntegerField>& x)
    {
        Row(x.offset, x.encoding);
    }
    void Members(Item<boundary::VarIntField>& x)
    {
        Row(x.offset);
    }
    void Members(Item<boundary::LengthFormula>& x)
    {
        Row(x.unit, x.bias, x.origin);
    }
    void Members(Item<boundary::ByteRange>& x)
    {
        Row(x.begin, x.end);
    }
    void Members(Item<boundary::FixedLengthRule>& x)
    {
        Row(x.length);
    }
    void Members(Item<boundary::DelimiterRule>& x)
    {
        Row(x.delimiter);
    }
    void Members(Item<boundary::PrefixMarker>& x)
    {
        Row(x.prefix);
    }
    void Members(Item<boundary::SuffixMarker>& x)
    {
        Row(x.suffix);
    }
    void Members(Item<boundary::PairedMarker>& x)
    {
        Row(x.prefix, x.suffix);
    }
    void Members(Item<boundary::MarkerRule>& x)
    {
        Row(x.layout);
    }
    void Members(Item<boundary::EscapeRule>& x)
    {
        Row(x.mode, x.prefix, x.codes);
    }
    void Members(Item<boundary::EscapedLengthRule>& x)
    {
        Row(x.base, x.escape, x.headerExtra, x.trailer);
    }
    void Members(Item<boundary::RegionScore>& x)
    {
        Row(x.range, x.matches, x.comparisons, x.equalityRate, x.backgroundRate, x.gain, x.supported);
    }
    void Members(Item<boundary::FixedRun>& x)
    {
        Row(x.phase, x.length, x.hex, x.count, x.offsets);
    }
    void Members(Item<boundary::RecordLayout>& x)
    {
        Row(x.basis, x.start, x.recordCount, x.prefix, x.suffix, x.preview);
    }
    void Members(Item<boundary::RegionLayouts>& x)
    {
        Row(x.range, x.fixedRuns, x.layouts);
    }
    void Members(Item<boundary::PeriodResult>& x)
    {
        Row(x.period, x.votes, x.evidence, x.global, x.segments, x.neighborRates, x.multipleOf, x.regions);
    }
    void Members(Item<boundary::FixedDiscovery>& x)
    {
        Row(x.maxPeriod, x.effectiveMax, x.exhaustive, x.truncated, x.status, x.periods);
    }
    void Members(Item<boundary::ColumnEvidence>& x)
    {
        Row(x.offset, x.observations, x.distinct, x.entropy, x.equalityRate, x.backgroundRate);
    }
    void Members(Item<boundary::ValidationEvidence>& x)
    {
        Row(x.votes, x.validationStart, x.validation, x.matches, x.controls, x.markerOffset, x.markerByte, x.highOctet,
            x.wideValidation, x.validationChanges, x.trials, x.controlTrials, x.stop, x.stopOffset, x.columns);
    }
    void Members(Item<boundary::FixedObservation>& x)
    {
        Row(x.rule, x.basis);
    }
    void Members(Item<boundary::LengthObservation>& x)
    {
        Row(x.rule, x.validation);
    }
    void Members(Item<boundary::VarIntObservation>& x)
    {
        Row(x.rule, x.validation, x.widths);
    }
    void Members(Item<boundary::DelimiterObservation>& x)
    {
        Row(x.rule, x.validation, x.empty);
    }
    void Members(Item<boundary::MarkerObservation>& x)
    {
        Row(x.rule, x.validation, x.conflicts, x.unmatched);
    }
    void Members(Item<boundary::EscapeStatistics>& x)
    {
        Row(x.overhead, x.changed, x.unchanged, x.rawMatches, x.corrected, x.improvements, x.variations,
            x.logicalLengths);
    }
    void Members(Item<boundary::EscapedLengthObservation>& x)
    {
        Row(x.rule, x.validation, x.widths, x.escapes);
    }
    void Members(Item<boundary::RuleObservation>& x)
    {
        Row(x.support, x.detail);
    }
    void Members(Item<boundary::RecordObservation>& x)
    {
        Row(x.range, x.preview);
    }
    void Members(Item<boundary::LengthStatistics>& x)
    {
        Row(x.minimum, x.maximum, x.total, x.count, x.distinct, x.capped);
    }
    void Members(Item<boundary::FramingRegion>& x)
    {
        Row(x.range, x.prefix, x.suffix, x.lengths, x.samples, x.records);
    }
    void Members(Item<boundary::Ambiguity>& x)
    {
        Row(x.kind, x.first, x.second, x.offset, x.probe, x.widths);
    }
    void Members(Item<boundary::PayloadLayout>& x)
    {
        Row(x.afterField, x.header, x.trailer);
    }
    void Members(Item<boundary::NestedExample>& x)
    {
        Row(x.parent, x.payload, x.records);
    }
    void Members(Item<boundary::NestedStructure>& x)
    {
        Row(x.parentRule, x.level, x.layout, x.rule, x.alternatives, x.controls, x.support, x.parents, x.matched,
            x.validation, x.confirmed, x.payloadBytes, x.lengths, x.counts, x.failures, x.examples, x.children);
    }
    void Members(Item<boundary::FramingHypothesis>& x)
    {
        Row(x.region, x.rules, x.ambiguities, x.nested);
    }
    void Members(Item<boundary::Counterexample>& x)
    {
        Row(x.rule, x.start, x.offset, x.reason);
    }
    void Members(Item<boundary::Divergence>& x)
    {
        Row(x.start, x.left, x.right, x.first, x.second);
    }
    void Members(Item<boundary::PatternObservation>& x)
    {
        Row(x.hex, x.count, x.offsets);
    }
    void Members(Item<boundary::SearchSummary>& x)
    {
        Row(x.status, x.tested, x.anchored, x.shortlisted, x.sampled, x.verified, x.rejected, x.limits);
    }
    void Members(Item<boundary::BoundaryReport>& x)
    {
        Row(x.name, x.sizeBytes, x.status, x.fixed, x.length, x.delimiter, x.marker, x.varint, x.escaped, x.nested,
            x.nestedBytes, x.sampleBytes, x.patternCount, x.repeatedUnit, x.patternsLimited, x.patterns,
            x.counterexamples, x.divergencesLimited, x.divergences, x.hypotheses);
    }
    void Members(Item<Field>& x)
    {
        Row(x.anchor, x.offset, x.encoding, x.mask);
    }
    void Members(Item<FieldWindow>& x)
    {
        Row(x.ranges, x.starts, x.extra);
    }
    void Members(Item<RecordContext>& x)
    {
        Row(x.file, x.session, x.source, x.direction, x.protocol, x.region, x.timestamp);
    }
    void Members(Item<ScopeInfo>& x)
    {
        Row(x.id, x.boundaryId, x.ruleIds, x.path, x.parentId, x.parentRule, x.range, x.validationStart, x.records,
            x.validation, x.sampled, x.support, x.local, x.periodic, x.phasePeriod, x.wirePhase, x.limited, x.dimension,
            x.category);
    }
    void Members(Item<Prediction>& x)
    {
        Row(x.eligible, x.matched, x.controls, x.background);
    }
    void Members(Item<Question>& x)
    {
        Row(x.kind, x.suggestion, x.fields);
    }
    void Members(Item<CaptureInterval>& x)
    {
        Row(x.range, x.labels, x.line);
    }
    void Members(Item<CaptureCheck>& x)
    {
        Row(x.file, x.ruleId, x.status, x.records, x.comparable, x.matched, x.novel, x.missing, x.notApplicable);
    }
    void Members(Item<SignalScope>& x)
    {
        Row(x.scopeId, x.conclusion, x.search, x.fit, x.confirmation, x.validation, x.timed, x.rejected);
    }
    void Members(Item<type::RoleEvidence>& x)
    {
        Row(x.field, x.role, x.confirmed, x.eligible, x.matches, x.step, x.wraps, x.basis, x.width);
    }
    void Members(Item<type::Dependency>& x)
    {
        Row(x.id, x.output, x.operation, x.input, x.other, x.constant, x.modulus, x.domain, x.eligible, x.matched,
            x.checks, x.hits, x.failures);
    }
    void Members(Item<type::Recurrence>& x)
    {
        Row(x.runs, x.segments, x.timedSegments, x.reappearances, x.meanRunLength, x.medianRunLength,
            x.maximumRunLength, x.recurrence, x.transitionRate, x.positionCorrelation, x.temporalCoverage, x.period,
            x.periodicity);
    }
    void Members(Item<type::Transition>& x)
    {
        Row(x.from, x.to, x.count, x.probability);
    }
    void Members(Item<type::Target>& x)
    {
        Row(x.dimension, x.field, x.width, x.parameter);
    }
    void Members(Item<type::Separation>& x)
    {
        Row(x.target, x.counts, x.separation, x.rawGain, x.informative);
    }
    void Members(Item<type::Ablation>& x)
    {
        Row(x.components, x.types, x.reducedGain, x.contribution, x.eligible, x.fullTypes, x.fullGain,
            x.incrementalGain, x.conclusive);
    }
    void Members(Item<type::Branch>& x)
    {
        Row(x.field, x.value, x.type, x.count, x.children);
    }
    void Members(Item<type::ValidationCheck>& x)
    {
        Row(x.kind, x.status, x.folds, x.passed, x.records, x.classified, x.prediction, x.file);
    }
    void Members(Item<type::PermutationTest>& x)
    {
        Row(x.trials, x.rows, x.comparisons, x.observed, x.mean, x.percentile, x.adjustedGain, x.pValue, x.adjustedP,
            x.significance);
    }
    void Members(Item<type::ComparisonCell>& x)
    {
        Row(x.type, x.known, x.missing, x.unknown, x.value, x.mask, x.entropy);
    }
    void Members(Item<type::ColumnComparison>& x)
    {
        Row(x.offset, x.inference, x.cells);
    }
    void Members(Item<type::CompositeRule>& x)
    {
        Row(x.major, x.minor);
    }
    void Members(Item<type::LengthGroup>&)
    {
    }
    void Members(Item<type::ShapeTerm>& x)
    {
        Row(x.field, x.expected);
    }
    void Members(Item<type::StructuralRule>& x)
    {
        Row(x.terms);
    }
    void Members(Item<type::ByteSequence>& x)
    {
        Row(x.start, x.width);
    }
    void Members(Item<type::StringToken>& x)
    {
        Row(x.start, x.tokens);
    }
    void Members(Item<type::EnumRange>& x)
    {
        Row(x.field, x.upper);
    }
    void Members(Item<type::ConditionalField>& x)
    {
        Row(x.guard, x.expected, x.present, x.alternate);
    }
    void Members(Item<type::VariableOffset>& x)
    {
        Row(x.prefix, x.skip, x.extra);
    }
    void Members(Item<type::Hierarchy>& x)
    {
        Row(x.major, x.minor, x.branches, x.leaf);
    }
    void Members(Item<type::Clusters>& x)
    {
        Row(x.features, x.medoids, x.radius, x.stability, x.separation, x.coherence);
    }
    void Members(Item<type::CandidateDecision>& x)
    {
        Row(x.stage, x.disposition, x.reason, x.count, x.examples, x.dependencies, x.ablations);
    }
    void Members(Item<type::SignalEvidence>& x)
    {
        Row(x.scopeTrial, x.family, x.method, x.conclusion, x.selector, x.identifier, x.period, x.axis, x.storage,
            x.comparable, x.matched, x.support, x.confirmed, x.reasons);
    }
    void Members(Item<type::Diagnostics>& x)
    {
        Row(x.scopeId, x.conclusion, x.roles, x.signals, x.dependencies, x.decisions, x.limits);
    }
    void Members(Item<type::RuleEvidence>& x)
    {
        Row(x.rule, x.trial, x.ruleIds, x.values, x.observations, x.distinct, x.entropy, x.dominantRate,
            x.singletonRate, x.repeatRate, x.monotonicRate, x.wraps, x.widths, x.wideValidation, x.support, x.roles,
            x.dependencies, x.reasons, x.penalty, x.ablation, x.external, x.clusterAgreement);
    }
    void Members(Item<type::TypeExample>& x)
    {
        Row(x.range, x.fields, x.preview, x.state, x.value, x.validation, x.witnessRange, x.expected, x.observed,
            x.ordinal, x.file, x.parent, x.target, x.label, x.parts, x.reason, x.operands);
    }
    void Members(Item<type::Feature>& x)
    {
        Row(x.field, x.value, x.mask, x.distinct, x.observations, x.rate, x.entropy);
    }
    void Members(Item<type::ChildDistribution>& x)
    {
        Row(x.scopeId, x.counts);
    }
    void Members(Item<type::MessageType>& x)
    {
        Row(x.id, x.value, x.count, x.validation, x.minimum, x.maximum, x.total, x.lengths, x.lengthsLimited, x.stable,
            x.variable, x.children, x.examples, x.support, x.order);
    }
    void Members(Item<type::TypeValidation>& x)
    {
        Row(x.witness, x.presence, x.records, x.applicable, x.classified, x.predictions, x.permutationRate,
            x.shiftedTrials, x.shiftedMatches, x.stableRegions, x.structural, x.independentTargets, x.independentRows,
            x.independentGain, x.rawGain, x.aggregate, x.permutation, x.checks);
    }
    void Members(Item<type::TypeHypothesis>& x)
    {
        Row(x.id, x.scopeId, x.rules, x.types, x.assignments, x.validation, x.partitionSupport, x.support, x.questions,
            x.failures, x.order, x.transitions, x.comparison, x.hierarchy, x.levelAmbiguous, x.selectorAmbiguous,
            x.implicit);
    }
    void Members(Item<type::TargetExclusion>& x)
    {
        Row(x.target, x.reason, x.path);
    }
    void Members(Item<type::Failures>& x)
    {
        Row(x.reasons, x.records, x.examples);
    }
    void Members(Item<type::SubtypeContribution>& x)
    {
        Row(x.support, x.records, x.comparison);
    }
    void Members(Item<type::RuleAudit>& x)
    {
        Row(x.id, x.scopeId, x.hypothesis, x.origin, x.parentHypothesis, x.comparisonRun, x.primaryFailures,
            x.classExamples, x.columnRoles, x.predictionRules, x.reducedHits, x.externalFailures, x.purpose,
            x.disposition, x.stage, x.rule, x.validation, x.order, x.assignments, x.excluded, x.failures, x.branches,
            x.phases);
    }
    void Members(Item<type::TypeReport>& x)
    {
        Row(x.boundary, x.status, x.search, x.scopes, x.hypotheses, x.conclusion, x.audits, x.diagnostics, x.files,
            x.contextRanges);
    }
    void Members(Item<type::Mark>& x)
    {
        Row(x.inputs, x.role, x.mask, x.confirmed, x.moving);
    }
    void Members(Item<type::FieldGraph>& x)
    {
        Row(x.parents, x.varying, x.marks, x.edges, x.active);
    }
    void Members(Item<type::Predictor>& x)
    {
        Row(x.target, x.inputs, x.background, x.lengths, x.wirePhase, x.phases, x.modes, x.reduced, x.rules, x.gain);
    }
    void Members(Item<type::TypeModel>& x)
    {
        Row(x.evidence, x.vocabulary, x.targets, x.checks, x.mask, x.family, x.excluded, x.purpose, x.origin,
            x.parentHypothesis, x.comparisonRun, x.exploratory, x.calibration, x.phaseControl, x.merit);
    }
    void Members(Item<checksum::Position>& x)
    {
        Row(x.base, x.offset);
    }
    void Members(Item<checksum::Interval>& x)
    {
        Row(x.begin, x.end);
    }
    void Members(Item<checksum::Condition>& x)
    {
        Row(x.test, x.guard, x.value, x.upper);
    }
    void Members(Item<checksum::ChecksumRule>& x)
    {
        Row(x.profile, x.bit, x.storage, x.domain, x.location, x.coverage, x.second, x.treatment, x.condition);
    }
    void Members(Item<checksum::ChecksumExample>& x)
    {
        Row(x.record, x.storage, x.coverage, x.observed, x.expected, x.residue, x.validation, x.reason);
    }
    void Members(Item<checksum::Counts>& x)
    {
        Row(x.records, x.applicable, x.notApplicable, x.missing, x.unknown, x.comparable, x.matched, x.distinct,
            x.distinctOutputs, x.novel, x.novelMatched, x.conflicts, x.limited);
    }
    void Members(Item<checksum::Alternative>& x)
    {
        Row(x.rule, x.reason, x.differences, x.failures, x.first);
    }
    void Members(Item<checksum::Rival>& x)
    {
        Row(x.basis, x.offset, x.operation, x.constant, x.confirmed, x.compared, x.matched);
    }
    void Members(Item<checksum::ChecksumHypothesis>& x)
    {
        Row(x.scopeTrial, x.id, x.scopeId, x.ruleIds, x.rule, x.discovery, x.confirmation, x.validation, x.knownInputs,
            x.external, x.examples, x.failures, x.coveredChecks, x.controls, x.independentGain, x.copyDisplacements,
            x.alternatives, x.reasons, x.permutation, x.background, x.randomRate, x.varyingInputs, x.match,
            x.conclusion, x.constraint, x.algorithm, x.coverage, x.storage, x.support, x.locationAmbiguous,
            x.coverageAmbiguous, x.algorithmAmbiguous, x.confirmed);
    }
    void Members(Item<periodic::Lag>& x)
    {
        Row(x.period, x.pairs, x.equal, x.background, x.gain, x.normalized);
    }
    void Members(Item<periodic::Phase>& x)
    {
        Row(x.value, x.hits, x.known);
    }
    void Members(Item<periodic::PeriodicExample>& x)
    {
        Row(x.record, x.field, x.ordinal, x.phase, x.timestamp, x.expected, x.actual, x.validation, x.reason, x.inputs);
    }
    void Members(Item<periodic::Events>& x)
    {
        Row(x.observed, x.slots, x.matched, x.missed, x.extras, x.duplicates, x.warmup, x.precision, x.recall, x.f1,
            x.median, x.p95, x.maximum, x.drift);
    }
    void Members(Item<periodic::Metrics>& x)
    {
        Row(x.records, x.segments, x.cycles, x.known, x.matched, x.comparable, x.resets, x.missing, x.inactive,
            x.consecutive, x.unchanged, x.phaseCoverage, x.stability, x.constant, x.gain, x.independentGain, x.lag,
            x.events);
    }
    void Members(Item<periodic::PeriodicRule>& x)
    {
        Row(x.axis, x.kind, x.selector, x.identifier, x.period, x.phases, x.marker, x.phase, x.tolerance, x.resolution,
            x.source, x.direction, x.step, x.modulus, x.stride, x.bit);
    }
    void Members(Item<periodic::PeriodicHypothesis>& x)
    {
        Row(x.scopeTrial, x.id, x.scopeId, x.ruleIds, x.rule, x.discovery, x.confirmation, x.validation, x.external,
            x.alternatives, x.harmonics, x.subperiods, x.examples, x.failures, x.permutation, x.reasons, x.sourceLabel,
            x.directionLabel, x.role, x.conclusion, x.purity, x.entropy, x.conditionalEntropy, x.explained,
            x.sourceControl, x.lengthControl, x.periodicity, x.identifier, x.support, x.confirmed);
    }
    void Members(Item<SignalReview>& x)
    {
        Row(x.reference, x.method, x.status, x.period, x.records, x.comparable, x.matched, x.eventScore, x.storage,
            x.coverage, x.failures);
    }
    void Members(Item<ScopeCache>& x)
    {
        Row(x.strengths, x.parents, x.models, x.graph, x.checksumSearch, x.periodicSearch, x.nominees, x.protection,
            x.checksums, x.periods, x.searched, x.review, x.priorGain, x.originalPeriod, x.active, x.primaryReused,
            x.graphReused, x.signalsReused);
    }
    void Members(Item<SequenceKey>& x)
    {
        Row(x.parentBegin, x.parentEnd, x.file, x.session, x.protocol, x.region);
    }
    void Members(Item<relation::CorrelationKey>& x)
    {
        Row(x.source, x.target, x.comparison, x.delta, x.rules);
    }
    void Members(Item<relation::Progression>& x)
    {
        Row(x.intercept, x.step, x.mask);
    }
    void Members(Item<relation::Schedule>& x)
    {
        Row(x.phases, x.sourceKeys, x.targetKeys, x.secondarySource, x.secondaryTarget, x.period, x.phase,
            x.nanoseconds, x.epoch, x.tolerance, x.counters, x.sequence);
    }
    void Members(Item<relation::EndpointGuard>& x)
    {
        Row(x.field, x.value, x.absent, x.direction, x.categories, x.period, x.phase);
    }
    void Members(Item<relation::RelationRule>& x)
    {
        Row(x.kind, x.trial, x.source, x.target, x.window, x.key, x.sequence, x.repeat, x.counter, x.periodic,
            x.schedule, x.secondary, x.fixedDistance, x.cut, x.sourceCondition, x.targetCondition);
    }
    void Members(Item<relation::Endpoint>& x)
    {
        Row(x.ordinal, x.parent, x.context, x.label, x.secondField, x.second);
    }
    void Members(Item<relation::Contender>& x)
    {
        Row(x.ordinal, x.raw, x.reason, x.value);
    }
    void Members(Item<relation::Decision>& x)
    {
        Row(x.ordinal, x.target, x.targets, x.segment, x.validation, x.unique, x.file, x.state, x.sourceClass,
            x.targetClass);
    }
    void Members(Item<relation::Stratum>& x)
    {
        Row(x.eligible, x.matched, x.unique, x.controls, x.background, x.pairedBackground);
    }
    void Members(Item<relation::Timings>& x)
    {
        Row(x.same, x.opposite, x.unknown, x.missing, x.negative, x.comparable, x.minimum, x.maximum, x.sample);
    }
    void Members(Item<relation::RelationExample>& x)
    {
        Row(x.source, x.target, x.sourceField, x.targetField, x.distance, x.value, x.other, x.reason, x.validation,
            x.from, x.to, x.competitors, x.unique);
    }
    void Members(Item<relation::RelationEvidence>& x)
    {
        Row(x.prediction, x.scheduled, x.counter, x.sameOrigins, x.edgeCount, x.eligibleTargets, x.orphanTargets,
            x.unknownTargets, x.incompleteTargets, x.notApplicable, x.conditionHits, x.controlOnlyHits, x.reasons,
            x.strata, x.timing, x.checksumPairs, x.checksumEqual, x.unique, x.ambiguous, x.unmatched, x.incomplete,
            x.unknown, x.multipleSources, x.multipleTargets, x.distinct, x.distinctLimited, x.distances, x.counts);
    }
    void Members(Item<relation::Significance>& x)
    {
        Row(x.trials, x.rows, x.family, x.familyKey, x.observed, x.mean, x.percentile, x.gain, x.p, x.adjusted,
            x.reason);
    }
    void Members(Item<relation::External>& x)
    {
        Row(x.file, x.framing, x.types, x.status, x.stats, x.examples, x.failures, x.orphans, x.decisions, x.limited);
    }
    void Members(Item<relation::Contrast>& x)
    {
        Row(x.kind, x.window, x.common, x.same, x.different, x.left, x.right, x.leftEligible, x.rightEligible,
            x.leftEdges, x.rightEdges, x.broken, x.identical, x.hitChange, x.ambiguityChange, x.newlyMissed,
            x.newlyOrphaned, x.limited, x.disagreements, x.totals);
    }
    void Members(Item<relation::Relationship>& x)
    {
        Row(x.id, x.scopeId, x.typeId, x.parentTypeId, x.keyRelationId, x.rule, x.discovery, x.validation,
            x.cardinality, x.localSupport, x.support, x.examples, x.failures, x.questions, x.origin, x.purpose,
            x.rejection, x.decisions, x.limited, x.external, x.contrasts, x.orphans, x.significance, x.upstreamRule);
    }
    void Members(Item<relation::Findings>& x)
    {
        Row(x.sourceRun, x.sourceType, x.typeRun, x.mode, x.action, x.primaryReplayed, x.generated, x.parentScope,
            x.targeted, x.reused, x.rejections, x.status, x.search, x.relationships);
    }
    void Members(Item<RunState>& x)
    {
        Row(x.id, x.parent, x.operation, x.source, x.action, x.history, x.fingerprints, x.seenInputs, x.labels,
            x.intervals, x.scopes, x.window, x.scope, x.maxPeriod, x.phase, x.boundaryReused, x.adaptive, x.appended);
    }
    void Members(Item<boundary::LengthFieldRule>& x)
    {
        Row(x.field, x.formula);
    }
    void Members(Item<boundary::VarIntRule>& x)
    {
        Row(x.field, x.formula);
    }

    std::string_view input_;
    std::string output_;
    std::size_t budget_ = 2 * maxSize;
    unsigned depth_ = 0;
};

template <class... T> std::string Encode(const T&... values)
{
    Archive<false> writer;
    writer.Row(values...);
    return writer.Take();
}

void Check(const boundary::FramingRule& rule)
{
    using namespace boundary;
    if (const auto* fixed = std::get_if<FixedLengthRule>(&rule))
        Require(fixed->length > 0);
    const auto field = [](const auto& value) { Require(value.field.offset <= MaxOffset && value.formula.unit); };
    if (const auto* scalar = std::get_if<LengthFieldRule>(&rule))
        field(*scalar);
    if (const auto* variable = std::get_if<VarIntRule>(&rule))
        field(*variable);
    if (const auto* escaped = std::get_if<EscapedLengthRule>(&rule))
    {
        std::visit(field, escaped->base);
        Require(escaped->headerExtra <= 1024 && escaped->escape.codes.size() <= 256);
    }
}

void Check(const type::TypeRule& rule)
{
    if (const auto* shape = std::get_if<type::StructuralRule>(&rule))
        Require(shape->terms.size() <= 3);
    if (const auto* bins = std::get_if<type::EnumRange>(&rule))
        Require(std::ranges::is_sorted(bins->upper));
    for (const Field& f : type::Operands(rule))
        Require(f.mask && f.offset > std::numeric_limits<int>::min() + 128 &&
                f.offset < std::numeric_limits<int>::max() - 64);
    if (const auto* cluster = std::get_if<type::Clusters>(&rule))
        for (const auto& row : cluster->medoids)
            Require(row.size() == cluster->features.size());
}

void Check(const type::RuleEvidence& evidence)
{
    Check(evidence.rule);
    if (evidence.ablation)
    {
        const auto& a = *evidence.ablation;
        Require(!a.components.empty() && a.components.size() <= 3 && a.components.size() == a.reducedGain.size() &&
                a.components.size() == a.contribution.size() && a.components.size() == a.types.size());
    }
}

void Check(const ScopeInfo& info, const ScopeCache& data)
{
    Require(!info.ruleIds.empty() && info.ruleIds.size() <= 64 && data.strengths.size() == info.ruleIds.size());
    Require(data.models.size() <= MessageBudget::TypeRules && data.graph.edges.size() <= 384);
    Require(data.originalPeriod <= 65536 && info.phasePeriod <= 65536);
    for (const ByteRange range : data.parents)
        Require(range.begin < range.end && range.Size() <= 1024 * 1024);
    for (std::size_t i = 0; i < data.models.size(); ++i)
    {
        const type::TypeModel& model = data.models[i];
        const auto n = model.vocabulary.size();
        Check(model.evidence);
        Require(n && n <= MessageBudget::Classes && n == model.evidence.values.size() &&
                model.evidence.trial == i + 1 && model.ValidationRule() < info.ruleIds.size() &&
                model.targets.size() <= MessageBudget::Targets && model.phaseControl <= 4096);
        for (const auto& [code, label] : model.vocabulary)
            Require(label && label <= n && model.evidence.values[label - 1] == code);
        for (const auto& p : model.targets)
        {
            Require(p.modes.size() == n && p.target.width <= 32 &&
                    p.target.field.offset < std::numeric_limits<int>::max() - 64 &&
                    p.target.field.offset > std::numeric_limits<int>::min() + 64);
            if (p.target.dimension == type::Dimension::Variable)
                Require(p.target.parameter < 32);
            if (model.evidence.ablation)
                Require(p.reduced.size() == model.evidence.ablation->reducedGain.size());
            for (const auto& reduced : p.reduced)
                Require(reduced.size() == n);
        }
    }
    const auto checksumRule = [&](const checksum::ChecksumRule& rule)
    { Require(rule.bit < info.ruleIds.size() && rule.profile < checksum::Profiles().size()); };
    Require(data.periods.size() <= 128 && data.checksums.size() <= 64 && data.protection.size() <= 64);
    Require(data.nominees.size() <= 64 &&
            std::ranges::count(data.protection, true, &checksum::ChecksumHypothesis::confirmed) <= 4);
    for (const auto& rule : data.nominees)
        checksumRule(rule);
    for (const auto* checks : {&data.protection, &data.checksums})
        for (const auto& h : *checks)
        {
            checksumRule(h.rule);
            Require(!h.ruleIds.empty());
            Require(h.knownInputs.size() <= MessageBudget::Samples && std::ranges::is_sorted(h.knownInputs));
            for (const auto& alt : h.alternatives)
                checksumRule(alt.rule);
        }
    for (const auto& h : data.periods)
    {
        Check(h.rule.selector);
        Require(h.rule.bit < info.ruleIds.size() && h.rule.period && h.rule.stride && !h.ruleIds.empty() &&
                h.rule.step != std::numeric_limits<std::int64_t>::min());
        if (h.rule.axis == periodic::Axis::RecordOrdinal)
            Require(h.rule.period <= 4096 && (h.rule.identifier || h.rule.phases.size() == h.rule.period));
        else
            Require(h.rule.axis == periodic::Axis::Timestamp);
    }
}

void CheckLinks(const AnalysisRun& run)
{
    const auto& report = run.report;
    const auto& findings = *run.relations;
    Require(findings.relationships.size() <= report.scopes.size() * 384 &&
            findings.parentScope <= report.scopes.size());
    const auto validateStats = [](const relation::RelationEvidence& data, bool pair, bool key)
    {
        const auto& p = data.prediction;
        Require(p.matched <= p.eligible && p.background <= p.controls && data.timing.sample.size() <= 1024);
        Require(data.distinct <= 4096 && data.orphanTargets <= data.eligibleTargets);
        if (key)
            Require(data.unique <= p.eligible && data.ambiguous <= p.eligible - data.unique &&
                    data.unmatched == p.eligible - data.unique - data.ambiguous &&
                    p.matched == data.unique + (pair ? 0 : data.ambiguous));
    };
    std::size_t index = 0;
    for (const auto& item : findings.relationships)
    {
        const auto& rule = item.rule;
        const bool pair = rule.kind == relation::Kind::Pair;
        const bool key = pair || rule.kind == relation::Kind::FieldMatch;
        Require(item.id == ++index && item.scopeId && item.scopeId <= report.scopes.size() &&
                run.state.scopes[item.scopeId - 1].active);
        const auto& scope = report.scopes[item.scopeId - 1];
        Require(rule.cut < scope.ruleIds.size() && rule.window <= MessageBudget::Distance &&
                ((rule.kind == relation::Kind::Contains) == !rule.window));
        Require(rule.schedule.counters.empty() || (key && rule.schedule.counters.size() == (rule.secondary ? 4u : 2u)));
        Require(key == rule.key.has_value() && (!rule.secondary || key));
        if (pair)
        {
            Require(item.keyRelationId && item.keyRelationId < index);
            const auto& base = findings.relationships.at(item.keyRelationId - 1);
            auto other = rule;
            other.kind = relation::Kind::FieldMatch;
            Require(item.scopeId == base.scopeId && item.typeId == base.typeId && Encode(base.rule) == Encode(other));
        }
        else
            Require(!item.keyRelationId);
        Require(item.typeId <= report.hypotheses.size() && item.parentTypeId <= report.hypotheses.size());
        Require((rule.trial != 0) == (item.typeId != 0));
        if (item.typeId)
        {
            const auto& t = report.hypotheses[item.typeId - 1];
            Require(t.scopeId == item.scopeId && rule.target && rule.target <= t.types.size() && item.upstreamRule &&
                    item.upstreamRule <= report.audits.size());
            const auto& a = report.audits[item.upstreamRule - 1];
            Require(a.hypothesis == item.typeId && a.rule.trial == rule.trial);
            if (rule.kind != relation::Kind::Contains)
                Require(rule.source && rule.source <= t.types.size());
            for (auto id : rule.sequence)
                Require(id && id <= t.types.size());
        }
        else
            Require(!item.upstreamRule && !rule.target && (!rule.source || item.parentTypeId));
        if (item.parentTypeId)
        {
            const auto& t = report.hypotheses[item.parentTypeId - 1];
            Require(rule.kind == relation::Kind::Contains && t.scopeId == scope.parentId && rule.source &&
                    rule.source <= t.types.size());
        }
        if (rule.kind == relation::Kind::Sequence)
            Require(rule.sequence.size() == rule.window + 1 && rule.sequence.size() <= MessageBudget::Sequence &&
                    rule.window >= 2);
        if (rule.kind == relation::Kind::Repeat && rule.repeat == relation::Repeat::Structural)
            Require(rule.counter && rule.counter->anchor == Anchor::RecordStart && rule.counter->offset >= 0);
        for (const auto* term : {&rule.key, &rule.secondary})
            if (*term)
            {
                const auto& k = **term;
                Check(type::TypeRule{k.source});
                Check(type::TypeRule{k.target});
                Require(k.delta >= -4294967295ll && k.delta <= 4294967295ll);
            }
        for (const auto* g : {&rule.sourceCondition, &rule.targetCondition})
        {
            if (g->field)
                Check(type::TypeRule{*g->field});
            Require(g->categories.size() <= MessageBudget::Classes);
            for (auto category : g->categories)
                Require(item.typeId && category && category <= report.hypotheses[item.typeId - 1].types.size());
            Require(!g->period || (g->period <= 65536 && g->phase < g->period));
        }
        validateStats(item.discovery, pair, key);
        validateStats(item.validation, pair, key);
        const auto decisions = [](const auto& entries, std::size_t f)
        {
            Require(entries.size() <= 2048);
            std::uint64_t last = 0;
            for (const auto& d : entries)
            {
                Require(d.file == f && d.ordinal >= last &&
                        d.segment <= std::numeric_limits<std::uint64_t>::max() - 64);
                last = d.ordinal;
            }
        };
        decisions(item.decisions, 0);
        std::size_t previous = 1;
        for (const auto& x : item.external)
        {
            Require(x.file > previous && x.file <= report.files.size());
            previous = x.file;
            validateStats(x.stats, pair, key);
            decisions(x.decisions, x.file - 1);
        }
    }
}

void Check(const AnalysisRun& run)
{
    const auto& state = run.state;
    const auto& report = run.report;
    const auto count = report.scopes.size();
    Require(state.id.size() == 36 && state.id.starts_with("run_") && state.scope <= count && state.phase <= 4096);
    Require(state.maxPeriod >= 2 && state.maxPeriod <= 65536 && state.window.extra.size() <= 128);
    Require(state.scopes.size() == count && report.diagnostics.size() == count && count <= 128);
    Require(state.window.starts.size() <= 48 && type::ProjectFields(state.window.ranges, nullptr).has_value());
    Require(report.audits.size() <= count * MessageBudget::TypeRules &&
            report.hypotheses.size() <= report.audits.size());
    Require(!report.files.empty() && report.files.size() == state.fingerprints.size() &&
            report.files.size() == state.intervals.size() && report.files.size() == report.contextRanges.size());
    std::set<std::string_view> seen;
    for (const auto& identity : state.seenInputs)
        Require(identity.size() == 32 && seen.insert(identity).second);
    for (const auto& identity : state.fingerprints)
        Require(seen.contains(identity));
    for (const auto& entries : state.intervals)
    {
        std::uint64_t previous = 0;
        for (const auto& entry : entries)
        {
            const auto& c = entry.labels;
            Require(previous <= entry.range.begin && entry.range.begin < entry.range.end);
            for (const auto key : {c.session, c.source, c.direction, c.protocol, c.region})
                Require(!key || key < state.labels.size());
            previous = entry.range.end;
        }
    }
    for (std::size_t i = 0; i < count; ++i)
    {
        const auto& s = report.scopes[i];
        Require(s.id == i + 1 && s.boundaryId && s.boundaryId <= report.boundary.hypotheses.size() &&
                s.parentId < s.id && s.range.begin <= s.range.end && s.range.end <= report.boundary.sizeBytes);
        Require(s.validation <= s.records && (!s.parentId || !s.path.empty()) &&
                state.scopes[i].active ==
                    (!state.scope || state.scope == s.id || (run.relations && run.relations->parentScope == s.id)));
        const auto& group = report.boundary.hypotheses[s.boundaryId - 1];
        Require(!group.rules.empty() && group.region.range.end <= report.boundary.sizeBytes &&
                group.region.prefix.end <= group.region.suffix.begin &&
                group.region.suffix.begin <= group.region.range.end);
        for (const auto& observation : group.rules)
            Check(observation.Rule());
        Check(s, state.scopes[i]);
        const auto& d = report.diagnostics[i];
        for (const auto& edge : d.dependencies)
        {
            Require(edge.operation == type::Operation::RecordLength || edge.input.has_value());
            if (edge.operation == type::Operation::Shift)
                Require(edge.constant >= 0 && edge.constant < 64);
        }
    }
    for (std::size_t i = 0; i < report.audits.size(); ++i)
    {
        const auto& audit = report.audits[i];
        Require(audit.id == i + 1 && audit.scopeId && audit.scopeId <= count &&
                audit.hypothesis <= report.hypotheses.size() &&
                audit.rule.trial <= state.scopes[audit.scopeId - 1].models.size());
        Check(audit.rule);
        Require(state.scopes[audit.scopeId - 1].active);
        if (audit.rule.trial)
        {
            const auto& frozen = state.scopes[audit.scopeId - 1].models[audit.rule.trial - 1].evidence;
            Require(audit.rule.values == frozen.values && Encode(audit.rule.rule) == Encode(frozen.rule) &&
                    audit.rule.ablation.has_value() == frozen.ablation.has_value());
        }
        for (const auto& sample : audit.failures.examples)
            Require(sample.file < report.files.size() && sample.expected.has_value() == sample.observed.has_value());
        if (audit.hypothesis)
        {
            const auto& parent = report.hypotheses.at(audit.hypothesis - 1);
            Require(audit.rule.trial && parent.scopeId == audit.scopeId && state.scopes[audit.scopeId - 1].active &&
                    audit.rule.values.size() == parent.types.size() &&
                    audit.classExamples.size() == parent.types.size() &&
                    audit.columnRoles.size() == parent.comparison.size());
            if (audit.rule.ablation)
                Require(audit.reducedHits.size() == audit.rule.ablation->components.size());
        }
    }
    for (std::size_t i = 0; i < report.hypotheses.size(); ++i)
    {
        const auto& h = report.hypotheses[i];
        Require(h.id == i + 1 && h.scopeId && h.scopeId <= count && !h.rules.empty() && !h.types.empty());
        for (const auto& rule : h.rules)
        {
            Check(rule);
            Require(rule.trial && rule.trial <= state.scopes[h.scopeId - 1].models.size() &&
                    rule.values.size() == h.types.size());
            Require(std::ranges::any_of(
                report.audits, [&](const auto& audit)
                { return audit.scopeId == h.scopeId && audit.hypothesis == h.id && audit.rule.trial == rule.trial; }));
        }
    }
    CaptureContext empty;
    const auto plans = RestorePlans(state, report, empty);
    for (const auto& plan : plans)
        for (const auto& rule : plan.rules)
            Check(rule);
}

} // namespace

Result<std::string> Fingerprint(const boundary::InputFile& input)
{
    Digest digest;
    std::vector<std::byte> bytes;
    for (std::uint64_t position = 0; position < input.Size(); position += bytes.size())
    {
        bytes.resize(std::min<std::uint64_t>(input.Size() - position, 1024 * 1024));
        const auto status = input.ReadAt(position, bytes);
        if (!status)
            return std::unexpected(status.error());
        digest.Feed({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    }
    if (!input.Unchanged())
        return std::unexpected(Error::From(boundary::BoundaryFailure::Changed));
    return digest.Text();
}

std::string RunIdentity(const AnalysisRun& run)
{
    const auto& state = run.state;
    // Bind each short ID to the actual retained selector and partition.
    // Presentation order, output destination and worker count are absent.
    Digest digest;
    digest.Feed(Encode(std::string(magic), state.parent, state.operation, state.source, state.action, state.history,
                       state.fingerprints, state.seenInputs, state.labels, state.intervals, state.window, state.scope,
                       state.maxPeriod, state.phase));
    for (const auto& audit : run.report.audits)
        digest.Feed(Encode(audit.id, audit.scopeId, audit.hypothesis, audit.rule.rule, audit.rule.values,
                           audit.disposition, audit.assignments));
    if (run.relations)
    {
        const auto& f = *run.relations;
        digest.Feed(Encode(std::string(linkMagic), f.typeRun, f.sourceRun, f.sourceType, f.mode, f.parentScope));
        for (const auto& link : f.relationships)
            digest.Feed(
                Encode(link.id, link.origin, link.scopeId, link.upstreamRule, link.typeId, link.rule, link.purpose));
    }
    return "run_" + digest.Text();
}

std::string RuleIdentity(const type::TypeRule& rule, const ScopeInfo& scope, const boundary::FramingHypothesis& group)
{
    std::vector<boundary::FramingRule> framing;
    for (const auto& observation : group.rules)
        framing.push_back(observation.Rule());
    Digest digest;
    digest.Feed(Encode(scope.dimension, scope.category, scope.path, scope.ruleIds, framing, rule));
    const auto* level = &group.nested;
    for (const auto index : scope.path)
    {
        const auto& child = level->at(index - 1);
        digest.Feed(Encode(child.parentRule, child.layout, child.rule, child.alternatives));
        level = &child.children;
    }
    return "rule_" + digest.Text();
}

std::string RelationIdentity(const AnalysisRun& run, const relation::Relationship& link)
{
    const auto& scope = run.report.scopes.at(link.scopeId - 1);
    const auto& group = run.report.boundary.hypotheses.at(scope.boundaryId - 1);
    Digest digest;
    auto spec = link.rule;
    spec.trial = spec.cut = spec.fixedDistance = 0;
    spec.schedule = {};
    spec.periodic = false;
    if (spec.key)
        spec.key->rules = 0;
    if (spec.secondary)
        spec.secondary->rules = 0;
    digest.Feed(Encode(spec, scope.range, scope.dimension, scope.category, scope.path, scope.ruleIds));
    for (const auto& observation : group.rules)
        digest.Feed(Encode(observation.Rule()));
    if (link.upstreamRule)
    {
        const auto& rule = run.report.audits.at(link.upstreamRule - 1).rule;
        digest.Feed(RuleIdentity(rule.rule, scope, group));
        digest.Feed(Encode(rule.values));
    }
    if (link.parentTypeId)
    {
        const auto& outer = run.report.hypotheses.at(link.parentTypeId - 1).rules.front();
        digest.Feed(Encode(outer.rule, outer.values));
    }
    return "link_" + digest.Text();
}

void WriteRun(std::ostream& out, const AnalysisRun& run)
{
    try
    {
        const std::string report = run.relations ? Encode(run.report, *run.relations) : Encode(run.report);
        const std::string state = Encode(run.state);
        Require(report.size() + state.size() + 64 <= maxSize);
        const auto header = Encode(static_cast<std::uint64_t>(report.size()), static_cast<std::uint64_t>(state.size()));
        Digest checksum;
        for (const std::string* section : {&header, &report, &state})
            checksum.Feed(*section);
        out << (run.relations ? linkMagic : magic) << header << report << state << checksum.Text();
    }
    catch (RunFailure)
    {
        out.setstate(std::ios::failbit);
    }
}

Result<AnalysisRun> ReadRun(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file)
        return std::unexpected(Error::From(RunFailure::Open));
    try
    {
        const std::streamoff length = file.tellg();
        Require(length >= 56 && static_cast<std::uint64_t>(length) <= maxSize);
        std::string bytes(static_cast<std::size_t>(length), '\0');
        file.seekg(0);
        Require(static_cast<bool>(file.read(bytes.data(), length)));
        std::string_view data = bytes;
        Require(data.starts_with("PLRUN"));
        const bool relations = data.starts_with(linkMagic);
        if (!relations && !data.starts_with(magic))
            throw RunFailure::Version;
        data.remove_prefix(magic.size());
        Require(DigestOf(data.substr(0, data.size() - 32)) == data.substr(data.size() - 32));
        data.remove_suffix(32);
        Archive<true> header(data.substr(0, 16));
        std::uint64_t reportSize = 0, stateSize = 0;
        header.Row(reportSize, stateSize);
        data.remove_prefix(16);
        Require(reportSize <= data.size() && stateSize == data.size() - reportSize);
        AnalysisRun run;
        Archive<true> report(data.substr(0, reportSize)), state(data.substr(reportSize));
        report.Row(run.report);
        if (relations)
            report.Row(run.relations.emplace());
        report.Finish();
        state.Row(run.state);
        state.Finish();
        Check(run);
        if (run.relations)
            CheckLinks(run);
        Require(run.state.id == RunIdentity(run));
        IndexRun(run);
        return run;
    }
    catch (RunFailure failure)
    {
        return std::unexpected(Error::From(failure));
    }
    catch (const std::exception&)
    {
        return std::unexpected(Error::From(RunFailure::Corrupt));
    }
}
} // namespace protolens::analysis::message
