// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Replay parent interiors and compose wire coordinates at each depth.
 */
module protolens.analysis.message.boundary.nested;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.framing;
import protolens.analysis.message.boundary.scope;

namespace protolens::analysis::message::boundary
{
namespace
{
// A fixed adjustment alone does not identify a header. Explore both
// ends and retain the parent rule that justified each interior.
class LayoutInference final
{
public:
    static std::vector<PayloadLayout> Infer(const FramingRule& rule)
    {
        if (const EscapedLengthRule* escaped = std::get_if<EscapedLengthRule>(&rule))
        {
            return {{true, escaped->headerExtra, escaped->trailer ? escaped->trailer->Size() : 0}};
        }
        if (const MarkerRule* marker = std::get_if<MarkerRule>(&rule))
        {
            return {{false, marker->Prefix() ? marker->Prefix()->Size() : 0,
                     marker->Suffix() ? marker->Suffix()->Size() : 0}};
        }
        if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
        {
            return {{false, 0, delimiter->delimiter.Size()}};
        }
        if (std::holds_alternative<FixedLengthRule>(rule))
        {
            return {{false, 0, 0}, {false, 1, 0}, {false, 2, 0}, {false, 0, 1}, {false, 0, 2}, {false, 4, 0}};
        }
        const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule);
        const LengthFormula& formula = field ? field->formula : std::get<VarIntRule>(rule).formula;
        const std::uint32_t minimum = field ? field->field.offset + FixedIntegerField::Width(field->field.encoding)
                                            : std::get<VarIntRule>(rule).field.offset + 1;
        const std::int64_t extra = formula.bias - (formula.origin == LengthOrigin::RecordStart ? minimum : 0);
        std::vector<PayloadLayout> layouts{{true, 0, 0}};
        if (extra > 0 && extra <= 64)
        {
            const std::uint32_t skip = static_cast<std::uint32_t>(extra);
            layouts.push_back({true, skip, 0});
            layouts.push_back({true, 0, skip});
            for (std::uint32_t tail = 1; tail < std::min(5u, skip); ++tail)
            {
                layouts.push_back({true, skip - tail, tail});
            }
        }
        return layouts;
    }

    static std::optional<PayloadView> Open(const PayloadView& source, ByteRange record, const FramingRule& rule,
                                           PayloadLayout layout)
    {
        const EscapedLengthRule* stuffed = std::get_if<EscapedLengthRule>(&rule);
        std::uint64_t fieldEnd = 0;
        if (layout.afterField)
        {
            const std::span<const std::byte> bytes = source.Bytes().subspan(record.begin, record.Size());
            if (stuffed)
            {
                const RecordMeasure measured = stuffed->MeasureLogical(bytes, record.Size());
                if (measured.status != RecordStatus::Complete)
                    return {};
                fieldEnd = stuffed->Offset() + measured.width;
            }
            else if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule))
            {
                fieldEnd = field->field.offset + FixedIntegerField::Width(field->field.encoding);
            }
            else
            {
                const VarIntField& variable = std::get<VarIntRule>(rule).field;
                const DecodedField decoded = variable.Decode(bytes, record.Size());
                if (decoded.status != RecordStatus::Complete)
                    return {};
                fieldEnd = variable.offset + decoded.width;
            }
        }
        const std::optional<ByteRange> range = layout.Resolve(record, fieldEnd);
        if (!range || range->Size() < 2)
        {
            return {};
        }
        return source.Slice(*range, stuffed ? &stuffed->escape : nullptr);
    }
};

// Re-read bounded windows only. The public three-record preview never
// determines which parents participate in training and validation.
class ParentSampler final
{
public:
    ParentSampler(const InputFile& input, AnalysisBudget& budget, SearchSummary& summary)
        : input_(input), budget_(budget), summary_(summary)
    {
    }

    Result<AnalysisScope> Collect(const FramingRegion& region, const FramingRule& rule, PayloadLayout layout,
                                  std::uint64_t validationStart)
    {
        AnalysisScope scope{1, {}};
        const std::vector<ByteRange> spans = SampleSpans(region, validationStart);
        if (spans.size() < region.lengths.count)
        {
            summary_.Limit("PARENT_SAMPLE");
        }
        for (const ByteRange record : spans)
        {
            if (record.Size() > 1024 * 1024 || !budget_.TryConsumeNestedBytes(record.Size()))
            {
                summary_.Limit("NESTED_BYTES");
                continue;
            }
            if (record.begin < base_ || record.end > base_ + buffer_.size())
            {
                base_ = record.begin;
                buffer_.resize(
                    std::min<std::uint64_t>(input_.Size() - base_, std::max<std::uint64_t>(65536, record.Size())));
                const Result<void> read = input_.ReadAt(base_, buffer_);
                if (!read)
                    return std::unexpected(read.error());
            }
            const std::span<const std::byte> raw = std::span(buffer_).subspan(record.begin - base_, record.Size());
            const PayloadView source({raw.begin(), raw.end()}, record.begin);
            std::optional<PayloadView> view = LayoutInference::Open(source, {0, record.Size()}, rule, layout);
            if (view)
            {
                if (!scope.Add(record, std::move(*view), record.begin >= validationStart))
                {
                    summary_.Limit("PARENT_SAMPLE");
                }
            }
        }
        return scope;
    }

private:
    static std::vector<ByteRange> SampleSpans(const FramingRegion& region, std::uint64_t validationStart)
    {
        if (!region.samples.empty() || region.lengths.minimum != region.lengths.maximum)
        {
            return region.samples;
        }
        const std::uint64_t stride = region.lengths.minimum;
        std::vector<ByteRange> spans;
        std::size_t training = 0;
        for (std::uint64_t i = 0; i < region.lengths.count && spans.size() < AnalysisBudget::Samples; ++i)
        {
            const std::uint64_t begin = region.prefix.end + i * stride;
            if (begin < validationStart)
            {
                if (training == AnalysisBudget::Samples / 2)
                {
                    i = (validationStart - region.prefix.end - 1) / stride;
                    continue;
                }
                ++training;
            }
            spans.push_back({begin, begin + stride});
        }
        return spans;
    }
    const InputFile& input_;
    AnalysisBudget& budget_;
    SearchSummary& summary_;
    std::uint64_t base_ = 0;
    std::vector<std::byte> buffer_;
};

class InteriorSearch final
{
public:
    InteriorSearch(const FramingAnalysis& analysis, std::uint32_t maxPeriod, SearchSummary& summary,
                   AnalysisBudget& budget)
        : analysis_(analysis), maxPeriod_(maxPeriod), summary_(summary), budget_(budget)
    {
    }

    void Descend(const AnalysisScope& parents, NestedStructure& child)
    {
        if (parents.depth >= AnalysisBudget::Depth || deeper_ >= AnalysisBudget::Parents)
        {
            summary_.Limit("NESTED_DEPTH");
            return;
        }
        ++deeper_;
        for (const PayloadLayout& layout : LayoutInference::Infer(child.rule))
        {
            AnalysisScope inner{parents.depth + 1, {}};
            std::vector<CompletedRecord> records;
            for (const PayloadSample& parent : parents.samples)
            {
                if (parent.view.Partition(child.rule, records) != RecordStatus::Complete)
                {
                    continue;
                }
                for (const CompletedRecord& record : records)
                {
                    const ByteRange raw = parent.view.ToRawRange(record.range);
                    if (raw.Size() >= parent.parent.Size() || !budget_.TryConsumeNestedBytes(raw.Size()))
                    {
                        summary_.Limit("NESTED_BYTES");
                        break;
                    }
                    std::optional<PayloadView> view =
                        LayoutInference::Open(parent.view, record.range, child.rule, layout);
                    if (view && !inner.Add(raw, std::move(*view), parent.validation))
                    {
                        summary_.Limit("PARENT_SAMPLE");
                        break;
                    }
                }
                if (inner.samples.size() >= AnalysisBudget::Samples)
                {
                    break;
                }
            }
            std::optional<NestedStructure> result = analysis_.Analyze(inner, maxPeriod_, summary_);
            if (result)
            {
                result->layout = layout;
                result->parentRule = 1;
                result->support = std::max(result->support, child.support);
                child.children.push_back(std::move(*result));
                summary_.Limit("NESTED_DEPTH");
                break;
            }
        }
    }

private:
    const FramingAnalysis& analysis_;
    std::uint32_t maxPeriod_;
    SearchSummary& summary_;
    AnalysisBudget& budget_;
    std::size_t deeper_ = 0;
};
} // namespace

NestedAnalyzer::NestedAnalyzer(const InputFile& input, const FramingAnalysis& analysis, std::uint32_t maxPeriod)
    : input_(input), analysis_(analysis), maxPeriod_(maxPeriod)
{
}

Result<void> NestedAnalyzer::Analyze(BoundaryReport& report)
{
    SearchSummary& summary = report.nested;
    if (report.hypotheses.empty())
    {
        return {};
    }
    ParentSampler sampler(input_, budget_, summary);
    InteriorSearch inner(analysis_, maxPeriod_, summary, budget_);
    summary.status = BoundaryStatus::NoCandidate;
    if (report.hypotheses.size() > AnalysisBudget::Parents)
    {
        summary.Limit("PARENT_HYPOTHESES");
    }
    for (FramingHypothesis& group : report.hypotheses | std::views::take(AnalysisBudget::Parents))
    {
        std::size_t layouts = 0;
        for (std::size_t i = 0; i < group.rules.size(); ++i)
        {
            const RuleObservation& observation = group.rules[i];
            const FramingRule rule = observation.Rule();
            const std::uint64_t split =
                observation.Validation() ? observation.Validation()->validationStart : report.sampleBytes;
            for (const PayloadLayout& layout : LayoutInference::Infer(rule))
            {
                if (++layouts > 12)
                {
                    summary.Limit("PAYLOAD_LAYOUTS");
                    break;
                }
                Result<AnalysisScope> scope = sampler.Collect(group.region, rule, layout, split);
                if (!scope)
                {
                    return std::unexpected(scope.error());
                }
                std::optional<NestedStructure> result = analysis_.Analyze(*scope, maxPeriod_, summary);
                if (!result)
                {
                    continue;
                }
                result->parentRule = i + 1;
                result->layout = layout;
                result->support = std::max(result->support, observation.support);
                inner.Descend(*scope, *result);
                group.nested.push_back(std::move(*result));
                summary.status = BoundaryStatus::Candidates;
            }
            if (layouts > 12)
            {
                break;
            }
        }
    }
    report.nestedBytes = budget_.Used();
    return {};
}
} // namespace protolens::analysis::message::boundary
