// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Coordinate discovery, exact comparison and evidence assessment.
 */
module protolens.analysis.message.boundary.framing;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed;
import protolens.analysis.message.boundary.discovery;
import protolens.analysis.message.boundary.verification;
import protolens.analysis.message.boundary.evaluation;
import protolens.analysis.message.boundary.scope;
import protolens.analysis.message.boundary.length.discovery;

namespace protolens::analysis::message::boundary
{
Result<void> FramingAnalysis::Analyze(BoundaryReport& report, std::uint32_t maxPeriod) const
{
    Result<FixedDiscovery> fixed = FixedLengthDetector{}.Detect(engine_, input_, maxPeriod);
    if (!fixed)
    {
        return std::unexpected(fixed.error());
    }
    report.fixed = std::move(*fixed);
    if (report.fixed.status == BoundaryStatus::NoSignal)
    {
        for (SearchSummary* family :
             {&report.length, &report.varint, &report.delimiter, &report.marker, &report.escaped})
        {
            family->status = BoundaryStatus::NoSignal;
        }
    }
    else
    {
        const Result<std::vector<FrozenCandidate>> candidates = CandidateDiscovery{}.Discover(engine_, input_, report);
        if (!candidates)
        {
            return std::unexpected(candidates.error());
        }
        const Result<void> verified = BoundaryVerifier(engine_, input_).Verify(*candidates, report);
        if (!verified)
        {
            return verified;
        }
    }
    HypothesisEvaluator{}.Evaluate(report);
    return {};
}
namespace
{
// A rule has to restart correctly on independent parents. Use the first
// training interiors for inexpensive rejection before scoring the suffix.
class ChildSearch final
{
public:
    ChildSearch(const AnalysisScope& scope, std::uint32_t maxPeriod, SearchSummary& summary)
        : scope_(scope), maxPeriod_(maxPeriod), summary_(summary)
    {
        for (const PayloadSample& sample : scope.samples)
        {
            if (!sample.validation)
            {
                training_.push_back(&sample.view);
            }
        }
    }

    std::optional<NestedStructure> Run()
    {
        if (training_.size() < 2)
        {
            return {};
        }
        const std::span<const std::byte> bytes = training_.front()->Bytes();
        if (bytes.size() < 2 || bytes.size() > 1024 * 1024)
        {
            if (bytes.size() > 1024 * 1024)
                summary_.Limit("NESTED_SAMPLE");
            return {};
        }
        // Give each family its own bounded work even for dense interiors
        // with thousands of one-byte children per attempted partition.
        NominateFields(bytes);
        probes_ = 0;
        NominatePatterns(bytes);
        probes_ = 0;
        NominatePeriods(bytes);
        probes_ = 0;
        NominateEscapes(bytes);
        if (shortlisted_.empty())
        {
            return {};
        }
        std::ranges::stable_sort(shortlisted_, std::greater{}, &Nomination::score);
        summary_.sampled += shortlisted_.size();
        std::optional<NestedStructure> best;
        for (const Nomination& nomination : shortlisted_ | std::views::take(16))
        {
            ++summary_.verified;
            std::optional<NestedStructure> result = Verify(nomination.rule);
            if (!result)
            {
                ++summary_.rejected;
                continue;
            }
            if (!best || result->support < best->support ||
                (result->support == best->support && result->matched > best->matched))
            {
                best = std::move(result);
            }
            else if (best->alternatives.size() < 4 && result->matched == best->matched &&
                     result->lengths.count == best->lengths.count && Equivalent(best->rule, result->rule))
            {
                best->alternatives.push_back(result->rule);
            }
        }
        if (shortlisted_.size() > 16)
            summary_.Limit("CHILD_VERIFICATION");
        return best;
    }

private:
    struct Nomination
    {
        FramingRule rule;
        int score;
    };

    bool Probe(const PayloadView& view, const FramingRule& rule)
    {
        if (probes_ >= 262144)
        {
            summary_.Limit("CHILD_PROBES");
            return false;
        }
        const RecordStatus status = view.Partition(rule, records_);
        probes_ += 1 + records_.size();
        if (status == RecordStatus::LimitExceeded)
        {
            summary_.Limit("CHILD_RECORDS");
        }
        return status == RecordStatus::Complete;
    }

    void Offer(const FramingRule& rule, int priority)
    {
        ++summary_.tested;
        if (!Probe(*training_[0], rule))
        {
            return;
        }
        // One clean training example is not enough. The frozen formula
        // must also explain at least one other complete parent.
        unsigned matches = 1;
        bool wide = std::ranges::any_of(records_, [](const CompletedRecord& r) { return r.width > 1; });
        bool corrected = std::ranges::any_of(records_, [](const CompletedRecord& r) { return r.overhead != 0; });
        const std::size_t n = std::min<std::size_t>(training_.size(), 8);
        for (std::size_t i = 1; i < n; ++i)
        {
            if (Probe(*training_[i], rule))
            {
                ++matches;
                wide |= std::ranges::any_of(records_, [](const CompletedRecord& r) { return r.width > 1; });
                corrected |= std::ranges::any_of(records_, [](const CompletedRecord& r) { return r.overhead != 0; });
            }
        }
        if (matches < 2 || matches * 4 < n * 3 || (std::holds_alternative<EscapedLengthRule>(rule) && !corrected))
        {
            return;
        }
        if (std::holds_alternative<VarIntRule>(rule))
        {
            priority += wide ? 12 : -12;
        }
        ++summary_.shortlisted;
        shortlisted_.push_back({rule, priority + static_cast<int>(matches) * 100});
        if (shortlisted_.size() >= 64)
        {
            summary_.Limit("CHILD_SHORTLIST");
            std::ranges::stable_sort(shortlisted_, std::greater{}, &Nomination::score);
            shortlisted_.resize(32);
        }
    }

    template <typename TField> void Fields(std::span<const std::byte> bytes, TField field)
    {
        const DecodedField first = field.Decode(bytes, bytes.size());
        if (first.status != RecordStatus::Complete || first.value > bytes.size())
        {
            return;
        }
        constexpr bool variable = std::same_as<TField, VarIntField>;
        const std::uint32_t header = field.offset + first.width;
        for (const std::uint32_t unit : LengthUnits)
        {
            const std::uint64_t scaled = static_cast<std::uint64_t>(first.value) * unit;
            if (scaled >= bytes.size())
            {
                break;
            }
            for (std::uint32_t bias = 0; bias <= MaxBias && scaled + bias < bytes.size(); ++bias)
            {
                const int priority = 48 - static_cast<int>(field.offset + unit + bias / 4);
                if (scaled + bias >= header)
                {
                    Offer(EncodedLengthRule<TField>{field, {unit, bias}},
                          priority + ((bias == header || bias == 0) ? 12 : 0));
                }
                if constexpr (variable)
                {
                    if (scaled + bias + header < bytes.size())
                    {
                        Offer(VarIntRule{field, {unit, bias, LengthOrigin::FieldEnd}}, priority + (bias == 0 ? 14 : 0));
                    }
                }
            }
        }
    }

    void NominateFields(std::span<const std::byte> bytes)
    {
        for (std::uint32_t offset = 0; offset <= MaxOffset && 2 * (offset + 1) <= bytes.size(); ++offset)
        {
            for (const IntegerEncoding encoding : Encodings)
            {
                Fields(bytes, FixedIntegerField{offset, encoding});
            }
            Fields(bytes, VarIntField{offset});
        }
    }

    void NominatePatterns(std::span<const std::byte> bytes)
    {
        // With exact parent boundaries the last and first structural
        // sequences are known, even if only two children are present.
        for (std::uint32_t width = 1; width <= MaxPatternWidth && width * 2 <= bytes.size(); ++width)
        {
            const BytePattern head(bytes.first(width));
            if (std::ranges::contains_subrange(bytes.subspan(width), head.Bytes()))
            {
                Offer(MarkerRule{PrefixMarker{head}}, 25 + width);
            }
            const BytePattern tail(bytes.last(width));
            if (!std::ranges::contains_subrange(bytes.first(bytes.size() - width), tail.Bytes()))
            {
                continue;
            }
            Offer(DelimiterRule{tail}, 26 + width);
            Offer(MarkerRule{SuffixMarker{tail}}, 25 + width);
            for (std::uint32_t h = 1; h <= MaxPatternWidth && 2 * (h + width) <= bytes.size(); ++h)
            {
                Offer(MarkerRule{PairedMarker{BytePattern(bytes.first(h)), tail}}, 28 + width + h);
            }
        }
    }

    void NominatePeriods(std::span<const std::byte> bytes)
    {
        for (std::uint32_t d = 2; d <= std::min<std::size_t>(maxPeriod_, bytes.size() / 2); ++d)
        {
            if (bytes.size() % d || bytes.size() / d > 4096)
            {
                continue;
            }
            bool fixed = false;
            bool varied = false;
            for (std::uint32_t col = 0; col < std::min(d, 32u); ++col)
            {
                bool stable = true;
                for (const PayloadView* view : training_ | std::views::take(8))
                {
                    if (view->Bytes().size() % d)
                    {
                        stable = false;
                        break;
                    }
                    for (std::size_t pos = col; pos < view->Bytes().size(); pos += d)
                    {
                        if (!view->Known({pos, pos + 1}) || view->Bytes()[pos] != bytes[col])
                        {
                            stable = false;
                            break;
                        }
                    }
                }
                fixed |= stable;
                varied |= !stable;
            }
            if (fixed && varied)
            {
                Offer(FixedLengthRule{d}, 38);
            }
        }
    }

    void NominateEscapes(std::span<const std::byte> bytes)
    {
        // Restart after each parent. Build follower histograms only from
        // training data, excluding any boundary between two interiors.
        std::map<std::byte, std::set<std::byte>> followers;
        std::array<unsigned, 256> totals{};
        for (const PayloadView* view : training_ | std::views::take(8))
        {
            const std::span<const std::byte> data = view->Bytes();
            for (std::size_t i = 1; i < std::min<std::size_t>(data.size(), 4096); ++i)
            {
                if (view->Known({i - 1, i + 1}))
                {
                    followers[data[i - 1]].insert(data[i]);
                    ++totals[std::to_integer<unsigned>(data[i - 1])];
                }
            }
        }
        std::size_t tried = 0;
        for (const auto& [key, codes] : followers)
        {
            if (codes.size() > 8 || totals[std::to_integer<unsigned>(key)] < 2)
            {
                continue;
            }
            if (++tried > 16)
            {
                summary_.Limit("CHILD_ESCAPE_POLICIES");
                break;
            }
            const EscapeRule policy{codes.size() == 1 && key == *codes.begin() ? EscapeMode::Doubled
                                                                               : EscapeMode::Substitution,
                                    key,
                                    {codes.begin(), codes.end()}};
            for (std::uint32_t offset = 0; offset < 8 && 2 * (offset + 1) < bytes.size(); ++offset)
            {
                for (const IntegerEncoding encoding : Encodings)
                {
                    const LengthFieldRule length{{offset, encoding}, {1, offset + FixedIntegerField::Width(encoding)}};
                    Offer(EscapedLengthRule{length, policy, 0, {}}, 54 - offset);
                }
                Offer(EscapedLengthRule{VarIntRule{{offset}, {1, 0, LengthOrigin::FieldEnd}}, policy, 0, {}},
                      53 - offset);
            }
        }
    }

    bool Equivalent(const FramingRule& a, const FramingRule& b)
    {
        std::vector<CompletedRecord> other;
        for (const PayloadSample& sample : scope_.samples)
        {
            const RecordStatus left = sample.view.Partition(a, records_);
            const RecordStatus right = sample.view.Partition(b, other);
            if (left != right || records_.size() != other.size())
            {
                return false;
            }
            for (std::size_t i = 0; i < records_.size(); ++i)
            {
                if (records_[i].range.end != other[i].range.end)
                {
                    return false;
                }
            }
        }
        return true;
    }

    std::optional<NestedStructure> Verify(const FramingRule& rule)
    {
        NestedStructure result;
        result.rule = rule;
        result.level = scope_.depth;
        result.parents = scope_.samples.size();
        result.payloadBytes = scope_.bytes;
        LengthStatistics& stats = result.lengths;
        std::set<std::uint64_t> sizes;
        bool corrected = false;
        bool wide = false;
        for (const PayloadSample& sample : scope_.samples)
        {
            const PayloadView& view = sample.view;
            const ByteRange payload = view.ToRawRange({0, view.Bytes().size()});
            if (sample.validation)
            {
                ++result.validation;
                result.controls += view.Partition(rule, records_, 1) == RecordStatus::Complete;
            }
            const RecordStatus status = view.Partition(rule, records_);
            if (status != RecordStatus::Complete)
            {
                if (status == RecordStatus::LimitExceeded)
                    summary_.Limit("CHILD_RECORDS");
                if (result.failures.size() < 4)
                {
                    result.failures.push_back(payload);
                }
                continue;
            }
            ++result.matched;
            result.confirmed += sample.validation;
            ++result.counts[static_cast<std::uint32_t>(records_.size())];
            NestedExample example{sample.parent, payload, {}};
            for (const CompletedRecord& child : records_)
            {
                const ByteRange raw = view.ToRawRange(child.range);
                const std::uint64_t size = raw.Size();
                stats.minimum = stats.count ? std::min(stats.minimum, size) : size;
                stats.maximum = std::max(stats.maximum, size);
                stats.total += size;
                ++stats.count;
                corrected |= child.overhead > 0;
                wide |= child.width > 1;
                if (sizes.size() < 256)
                    sizes.insert(size);
                else
                    stats.capped |= !sizes.contains(size);
                if (result.examples.size() < 3 && example.records.size() < 8)
                {
                    example.records.push_back(raw);
                }
            }
            if (result.examples.size() < 3)
            {
                result.examples.push_back(std::move(example));
            }
        }
        stats.distinct = static_cast<std::uint32_t>(sizes.size());
        if (result.matched < 2 || result.matched * 4 < result.parents * 3 ||
            (std::holds_alternative<EscapedLengthRule>(rule) && !corrected) ||
            (std::holds_alternative<VarIntRule>(rule) && !wide))
        {
            return {};
        }
        if (result.validation >= 4 && result.confirmed * 5 >= result.validation * 4 &&
            result.confirmed * 4 >= result.controls * 4 + result.validation)
        {
            result.support = result.validation >= 12 && result.confirmed * 20 >= result.validation * 19 &&
                                     2 * result.confirmed >= 2 * result.controls + result.validation
                                 ? Support::Strong
                                 : Support::Supported;
        }
        return result;
    }

    const AnalysisScope& scope_;
    const std::uint32_t maxPeriod_;
    SearchSummary& summary_;
    std::vector<const PayloadView*> training_;
    std::vector<CompletedRecord> records_;
    std::vector<Nomination> shortlisted_;
    std::size_t probes_ = 0;
};
} // namespace

std::optional<NestedStructure> FramingAnalysis::Analyze(const AnalysisScope& scope, std::uint32_t maxPeriod,
                                                        SearchSummary& summary) const
{
    return ChildSearch(scope, maxPeriod, summary).Run();
}
} // namespace protolens::analysis::message::boundary
