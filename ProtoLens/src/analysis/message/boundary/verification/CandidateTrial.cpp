// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Commit ends on their owning blocks and score held-out bytes.
 */
module protolens.analysis.message.boundary.trial;

import std;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.cursor;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.candidate;
import protolens.analysis.message.boundary.comparison;
import protolens.utils.math;

namespace protolens::analysis::message::boundary
{
namespace
{
class TrialCriteria final
{
public:
    static SearchSummary& Family(BoundaryReport& report, const FramingRule& rule)
    {
        if (std::holds_alternative<DelimiterRule>(rule))
            return report.delimiter;
        if (std::holds_alternative<MarkerRule>(rule))
            return report.marker;
        if (std::holds_alternative<VarIntRule>(rule))
            return report.varint;
        if (std::holds_alternative<EscapedLengthRule>(rule))
            return report.escaped;
        return report.length;
    }

    static bool Headerless(const LengthCursor& parser)
    {
        return std::visit(
            [](const auto& rule)
            {
                if (rule.field.offset)
                {
                    return false;
                }
                if constexpr (std::same_as<std::remove_cvref_t<decltype(rule)>, LengthFieldRule>)
                {
                    return rule.formula.bias == 0 || rule.formula.bias == FixedIntegerField::Width(rule.field.encoding);
                }
                else
                {
                    return rule.formula.bias == 0;
                }
            },
            parser.rule);
    }
};
} // namespace

void RecordHeader::Capture(const BlockView& block, std::uint64_t start)
{
    const std::span<const std::byte> available = block.At(start);
    count = static_cast<std::uint32_t>(std::min(bytes.size(), available.size()));
    std::ranges::copy(available.first(count), bytes.begin());
    if (start > block.begin)
    {
        left = block.At(start - 1).front();
    }
    else
    {
        left.reset();
    }
}

EvidenceAccumulator::EvidenceAccumulator(const FrozenCandidate& candidate, std::uint64_t trainingEnd)
{
    validation.votes = candidate.votes;
    validation.validationStart = std::max(candidate.trainedThrough, trainingEnd);
    validation.stopOffset = candidate.start;
    if (candidate.feature)
    {
        validation.markerOffset = candidate.feature->first;
        validation.markerByte = std::to_integer<std::uint8_t>(candidate.feature->second);
    }
}

void EvidenceAccumulator::Observe(const FramingRule& rule, const CompletedRecord& record, const RecordHeader& header,
                                  std::uint64_t ordinal, bool plainHit)
{
    const std::uint64_t length = record.range.Size();
    if (record.width)
    {
        ++widths[record.width - 1];
        if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&rule))
        {
            validation.highOctet |= std::to_integer<unsigned>(header.bytes[field->field.offset]) >= 128;
        }
    }
    if (const DelimiterRule* delimiter = std::get_if<DelimiterRule>(&rule))
    {
        empty_ += length == delimiter->delimiter.Size();
    }
    const bool stuffed = std::holds_alternative<EscapedLengthRule>(rule);
    if (stuffed)
    {
        escapes.overhead += record.overhead;
        escapes.changed += record.overhead != 0;
        escapes.unchanged += record.overhead == 0;
        if (ordinal < 3)
        {
            escapes.logicalLengths.push_back(length - record.overhead);
        }
    }
    if (ordinal < 2048)
    {
        for (std::uint32_t col = 0; col < std::min<std::uint64_t>(values_.size(), length); ++col)
        {
            if (SampleChain::Independent(rule, record, col))
            {
                values_[col].push_back(header.bytes[col]);
            }
        }
    }

    ValidationEvidence& e = validation;
    if (ordinal && record.range.begin >= e.validationStart)
    {
        e.validationChanges += e.validation && length != previousSize_;
        e.wideValidation += record.width > 1;
        escapes.variations += e.validation && record.overhead != previousCost_;
        ++e.validation;
        if (e.markerOffset)
        {
            const std::uint32_t col = *e.markerOffset;
            const std::byte value = static_cast<std::byte>(*e.markerByte);
            ++e.trials;
            if (col < header.count && SampleChain::Independent(rule, record, col))
            {
                const bool hit = header.bytes[col] == value;
                e.matches += hit;
                if (stuffed)
                {
                    escapes.rawMatches += plainHit;
                    escapes.corrected += hit;
                    escapes.improvements += previousCost_ && !plainHit && hit;
                }
                if (col || header.left)
                {
                    ++e.controlTrials;
                    e.controls += (col ? header.bytes[col - 1] : *header.left) == value;
                }
                if (col + 1 < header.count)
                {
                    ++e.controlTrials;
                    e.controls += header.bytes[col + 1] == value;
                }
            }
        }
    }
    previousSize_ = length;
    previousCost_ = record.overhead;
}

RuleObservation EvidenceAccumulator::Finish(const RecordCursor& cursor, double background)
{
    for (std::uint32_t col = 0; col < values_.size(); ++col)
    {
        const std::vector<std::byte>& values = values_[col];
        if (values.empty())
        {
            continue;
        }
        std::array<unsigned, 256> counts{};
        std::uint64_t pairs = 0;
        for (const std::byte value : values)
        {
            pairs += counts[std::to_integer<unsigned>(value)]++;
        }
        const std::uint32_t distinct = static_cast<std::uint32_t>(256 - std::ranges::count(counts, 0u));
        const double equal = values.size() < 2 ? 0.0
                                               : 2.0 * static_cast<double>(pairs) /
                                                     static_cast<double>(values.size() * (values.size() - 1));
        validation.columns.push_back(
            {col, values.size(), distinct, utils::math::ShannonEntropy(values), equal, background});
    }
    if (const LengthCursor* length = cursor.As<LengthCursor>())
    {
        if (const LengthFieldRule* field = std::get_if<LengthFieldRule>(&length->rule))
        {
            return {Support::Weak, LengthObservation{*field, std::move(validation)}};
        }
        return {Support::Weak, VarIntObservation{std::get<VarIntRule>(length->rule), std::move(validation), widths}};
    }
    if (const DelimiterCursor* delimiter = cursor.As<DelimiterCursor>())
    {
        return {Support::Weak, DelimiterObservation{delimiter->rule, std::move(validation), empty_}};
    }
    if (const MarkerCursor* marker = cursor.As<MarkerCursor>())
    {
        const std::uint64_t unmatched = validation.stop == RecordStatus::Truncated;
        return {Support::Weak, MarkerObservation{marker->rule, std::move(validation), marker->conflicts, unmatched}};
    }
    if (const FixedLengthCursor* fixed = cursor.As<FixedLengthCursor>())
    {
        return {Support::Weak, FixedObservation{fixed->rule, LayoutBasis::FixedPrefix}};
    }
    return {Support::Weak, EscapedLengthObservation{cursor.As<EscapedLengthCursor>()->rule, std::move(validation),
                                                    widths, std::move(escapes)}};
}

CandidateTrial::CandidateTrial(const FrozenCandidate& candidate, std::uint64_t size, std::uint64_t trainingEnd)
    : region{{0, size}, {0, candidate.start}, {size, size}, {}, {}, {}}, candidate_(candidate), cursor_(candidate.rule),
      evidence_(candidate, trainingEnd), next_(candidate.start)
{
}

bool CandidateTrial::Active() const noexcept
{
    return next_ < region.range.end && evidence_.validation.stop == RecordStatus::Complete;
}

void CandidateTrial::Commit(const CompletedRecord& record, CutBatch& cuts)
{
    LengthStatistics& stats = region.lengths;
    const std::uint64_t length = record.range.Size();
    if (stats.count && length != stats.minimum && !firstChange_)
    {
        firstChange_ = record.range;
    }
    if (stats.count < 3)
    {
        region.records.push_back(
            {record.range, WireBytes::Hex(std::span(header_.bytes).first(std::min<std::uint64_t>(32, length)))});
    }
    // Reserve space for independent parents even when the training
    // prefix alone contains millions of very small messages.
    // A parent straddling the split is training-only for the child rule.
    if (record.range.begin < evidence_.validation.validationStart && trainedSamples_ < AnalysisBudget::Samples / 2)
    {
        ++trainedSamples_;
        region.samples.push_back(record.range);
    }
    else if (record.range.begin >= evidence_.validation.validationStart &&
             region.samples.size() < AnalysisBudget::Samples)
    {
        region.samples.push_back(record.range);
    }
    evidence_.Observe(candidate_.rule, record, header_, stats.count, rawMatch_);
    rawMatch_ = nextRawMatch_;
    nextRawMatch_ = false;
    if (!stats.capped)
    {
        if (sizes_.size() < 256)
        {
            sizes_.insert(length);
            stats.distinct = static_cast<std::uint32_t>(sizes_.size());
        }
        else
        {
            stats.capped = !sizes_.contains(length);
        }
    }
    stats.minimum = stats.count ? std::min(stats.minimum, length) : length;
    stats.maximum = std::max(stats.maximum, length);
    ++stats.count;
    stats.total += length;
    next_ = record.range.end;
    cuts.Add(next_);
}

bool CandidateTrial::Consume(const BlockView& block, CutBatch& cuts, std::stop_token stop)
{
    const std::uint64_t coreBegin = region.range.begin + consumed_;
    cuts.Reset({coreBegin, block.end}, next_);
    consumed_ = block.end;
    while (Active() && next_ < block.end)
    {
        if ((region.lengths.count & 4095) == 0 && stop.stop_requested())
        {
            return false;
        }
        if (!pending_)
        {
            if (next_ >= coreBegin)
            {
                header_.Capture(block, next_);
            }
            const RecordStep step = cursor_.Advance(block, next_);
            // Measure the uncorrected control at the original formula's
            // end while those bytes are still in the current block.
            if (const EscapedLengthCursor* parser = cursor_.As<EscapedLengthCursor>(); parser && candidate_.feature)
            {
                const CompletedRecord* completed = std::get_if<CompletedRecord>(&step);
                if (completed || parser->measure)
                {
                    const std::uint64_t plain =
                        completed ? completed->range.end - completed->overhead : next_ + parser->measure->length;
                    const auto [col, value] = *candidate_.feature;
                    if (plain >= block.begin && (completed || plain <= block.end) && block.At(plain).size() > col)
                    {
                        nextRawMatch_ = block.At(plain)[col] == value;
                    }
                }
            }
            if (const CompletedRecord* record = std::get_if<CompletedRecord>(&step))
            {
                pending_ = *record;
            }
            else
            {
                const RecordStatus status = RecordCursor::Status(step);
                if (status != RecordStatus::NeedMoreData)
                {
                    evidence_.validation.stop = status;
                }
                break;
            }
        }
        if (pending_->range.end > block.end)
        {
            break;
        }
        Commit(*pending_, cuts);
        pending_.reset();
    }
    region.suffix.begin = next_;
    evidence_.validation.stopOffset = next_;
    return true;
}

std::optional<RuleObservation> CandidateTrial::Finish(double background, BoundaryReport& report)
{
    SearchSummary& discovery = TrialCriteria::Family(report, candidate_.rule);
    ++discovery.verified;
    const LengthStatistics& stats = region.lengths;
    const RecordStatus stop = evidence_.validation.stop;
    const bool invalid = stop != RecordStatus::Complete && stop != RecordStatus::Truncated;
    const bool aligned = candidate_.feature.has_value() || candidate_.votes > 0;
    const bool clean = next_ == report.sizeBytes;
    const LengthCursor* length = cursor_.As<LengthCursor>();
    const MarkerCursor* marker = cursor_.As<MarkerCursor>();
    const bool headOnly = marker && !marker->rule.Suffix();
    const bool unconfirmed =
        length && !aligned && !clean && !(candidate_.start == 0 && TrialCriteria::Headerless(*length)) &&
        (stats.count < 6 || region.suffix.Size() > stats.maximum || stats.minimum == stats.maximum);
    // A still-single-octet shadow is a question for the UINT8 rule,
    // not an additional independent observation of this partition.
    const bool shadow =
        length && std::holds_alternative<VarIntRule>(length->rule) && evidence_.widths[0] == stats.count;
    const bool noCost = cursor_.As<EscapedLengthCursor>() && !evidence_.escapes.changed;
    if (invalid || stats.count < (headOnly ? 2u : 3u) || unconfirmed || shadow || noCost)
    {
        ++discovery.rejected;
        if (invalid || stop == RecordStatus::Truncated)
        {
            report.counterexamples.push_back({candidate_.rule, candidate_.start, next_, stop});
        }
        return {};
    }
    if (stats.total >= report.sizeBytes - report.sizeBytes / 2)
    {
        discovery.status = BoundaryStatus::Candidates;
    }
    else if (discovery.status != BoundaryStatus::Candidates)
    {
        discovery.status = BoundaryStatus::LocalOnly;
    }
    CompareFixed(report);
    return evidence_.Finish(cursor_, background);
}
void CandidateTrial::CompareFixed(BoundaryReport& report) const
{
    if (!firstChange_)
        return;
    const std::uint64_t stride = region.records.front().range.Size();
    if (stride > report.sizeBytes - firstChange_->begin)
        return;
    for (const PeriodResult& period : report.fixed.periods)
    {
        if (period.period != stride)
            continue;
        for (const RegionLayouts& alignments : period.regions)
        {
            if (alignments.range.begin != region.range.begin || alignments.range.end != region.range.end)
                continue;
            if (std::ranges::contains(alignments.layouts, candidate_.start, &RecordLayout::start))
            {
                report.divergences.push_back({firstChange_->begin, firstChange_->begin + stride, firstChange_->end,
                                              FixedLengthRule{period.period}, candidate_.rule});
                return;
            }
        }
    }
}
} // namespace protolens::analysis::message::boundary
