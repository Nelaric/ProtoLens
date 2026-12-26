// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Build each graph after its inputs are known and own all slots
 * until their last consumers finish.
 */
module protolens.analysis.inspect;

import std;
import protolens.core.result;
import protolens.analysis.engine;
import protolens.analysis.inspect.report;
import protolens.analysis.inspect.input;
import protolens.analysis.inspect.layout;
import protolens.analysis.inspect.statistics;
import protolens.analysis.inspect.discovery;
import protolens.analysis.inspect.compare;
import protolens.analysis.inspect.verification;

namespace protolens::analysis::inspect
{
namespace
{
// Budget enough independent readers to feed the pool even when the
// second scan has just one distance batch. Limit live blocks to 128 MiB.
std::size_t SlotCount(std::uint64_t blocks, std::size_t workers, std::size_t readers)
{
    const std::size_t slots = 1 + (workers - 1) / readers;
    return std::min<std::size_t>({blocks, slots, 32});
}

// A session retains every task object. Limit graph size independently
// of the buffer budget and leave a full set of slots for final reduction.
template <class TBuilder>
Result<void> RunWindows(const AnalysisEngine& engine, std::uint64_t blocks, std::size_t slots, TBuilder build)
{
    constexpr std::uint64_t Window = 1024;
    for (std::uint64_t begin = 0; begin < blocks;)
    {
        const std::uint64_t end = blocks - begin < Window + slots ? blocks : begin + Window;
        AnalysisSession session = engine.Submit(build(ByteRange{begin, end}));
        const Result<void> result = std::move(session).Get();
        if (!result)
        {
            return result;
        }
        begin = end;
    }
    return {};
}

std::string Hex(std::span<const std::byte> bytes)
{
    constexpr std::string_view Digits = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(bytes.size() * 3);
    for (const std::byte byte : bytes)
    {
        if (!hex.empty())
        {
            hex.push_back(' ');
        }
        const unsigned value = std::to_integer<unsigned>(byte);
        hex.push_back(Digits[value >> 4]);
        hex.push_back(Digits[value & 15]);
    }
    return hex;
}

// The first full record starts less than one period into the range.
// Four periods cover any fixed run and all three preview records.
Result<void> FillPreview(const InputFile& input, RegionLayouts& region, std::uint32_t period)
{
    if (region.fixedRuns.empty())
    {
        return {};
    }
    std::vector<std::byte> data(std::min<std::uint64_t>(region.range.Size(), 4 * period));
    const Result<void> read = input.ReadAt(region.range.begin, data);
    if (!read)
    {
        return read;
    }
    const std::span<const std::byte> bytes(data);
    for (FixedRun& run : region.fixedRuns)
    {
        run.hex = Hex(bytes.subspan(run.offsets.front() - region.range.begin, run.length));
    }
    for (RecordLayout& layout : region.layouts)
    {
        const std::uint64_t limit = layout.basis == LayoutBasis::FixedPrefix ? 3 : 2;
        for (std::uint64_t i = 0; i < std::min(limit, layout.recordCount); ++i)
        {
            const std::uint64_t offset = layout.start - region.range.begin + i * period;
            layout.preview.push_back(Hex(bytes.subspan(offset, std::min(32u, period))));
        }
    }
    return {};
}

void Rank(std::vector<PeriodResult>& periods)
{
    std::ranges::sort(periods,
                      [](const PeriodResult& left, const PeriodResult& right)
                      {
                          if (left.evidence != right.evidence)
                          {
                              return left.evidence < right.evidence;
                          }
                          if (left.global.gain != right.global.gain)
                          {
                              return left.global.gain > right.global.gain;
                          }
                          return left.period < right.period;
                      });

    // Tolerance is not transitive. Group harmonics after the strict sort.
    std::vector<std::size_t> roots(periods.size());
    for (std::size_t i = 0; i < periods.size(); ++i)
    {
        PeriodResult& current = periods[i];
        roots[i] = i;
        for (std::size_t j = 0; j < periods.size(); ++j)
        {
            const PeriodResult& shorter = periods[j];
            if (shorter.evidence == PeriodEvidence::Rejected || shorter.period >= current.period ||
                current.period % shorter.period != 0)
            {
                continue;
            }
            if (!current.multipleOf || shorter.period < *current.multipleOf)
            {
                current.multipleOf = shorter.period;
            }
            if (shorter.evidence == current.evidence && shorter.period < periods[roots[i]].period &&
                std::abs(shorter.global.gain - current.global.gain) <= 0.02)
            {
                roots[i] = j;
            }
        }
    }
    std::vector<std::size_t> order(periods.size());
    std::iota(order.begin(), order.end(), 0);
    for (std::size_t& root : roots)
    {
        while (roots[root] != root)
        {
            root = roots[root];
        }
    }
    std::ranges::sort(order, [&](std::size_t a, std::size_t b)
                      { return std::tie(roots[a], periods[a].period) < std::tie(roots[b], periods[b].period); });
    std::vector<PeriodResult> ranked;
    ranked.reserve(order.size());
    for (const std::size_t index : order)
    {
        ranked.push_back(std::move(periods[index]));
    }
    periods = std::move(ranked);
}

Result<void> AssembleReport(const InputFile& input, const VerificationPlan& batches,
                            const std::array<GapHistogram, 3>& gaps, VerificationWorkspace& workspace,
                            InspectionReport& report)
{
    std::map<std::uint32_t, double> rates;
    for (std::size_t b = 0; b < batches.size(); ++b)
    {
        for (std::size_t i = 0; i < batches[b].size(); ++i)
        {
            const RegionStats& stats = workspace.slots.front().batches[b].distances[i].global;
            rates[batches[b][i].distance] = static_cast<double>(stats.matches) / static_cast<double>(stats.comparisons);
        }
    }
    for (PeriodResult& result : workspace.periods)
    {
        const std::uint32_t d = result.period;
        for (std::size_t i = 0; i < gaps.size(); ++i)
        {
            result.votes[i] = gaps[i].votes[d];
        }
        if (d > 2)
        {
            result.neighborRates[0] = rates.at(d - 1);
        }
        if (d < report.effectiveMax)
        {
            result.neighborRates[1] = rates.at(d + 1);
        }
        if (result.evidence == PeriodEvidence::Rejected)
        {
            result.regions.clear();
        }
        else if (result.evidence == PeriodEvidence::Local)
        {
            if (report.status == InspectionStatus::NoCandidate)
            {
                report.status = InspectionStatus::LocalOnly;
            }
            std::vector<RegionLayouts> supported;
            for (std::size_t i = 0; i < result.segments.size(); ++i)
            {
                if (result.segments[i].supported)
                {
                    supported.push_back(std::move(result.regions[i + 1]));
                }
            }
            result.regions = std::move(supported);
        }
        else
        {
            report.status = InspectionStatus::Candidates;
            result.regions.resize(1);
        }
        for (RegionLayouts& region : result.regions)
        {
            const Result<void> preview = FillPreview(input, region, d);
            if (!preview)
            {
                return preview;
            }
        }
    }
    report.periods = std::move(workspace.periods);
    Rank(report.periods);
    return {};
}
} // namespace

Result<InspectionReport> Inspector::Run(const InspectRequest& request) const
{
    if (request.maxPeriod < 2 || request.maxPeriod > 65536)
    {
        return std::unexpected(Error::From(InspectionFailure::InvalidPeriod));
    }
    const Result<InputFile> input = InputFile::Open(request.input);
    if (!input)
    {
        return std::unexpected(input.error());
    }
    InspectionReport report{};
    report.name = request.input.filename();
    report.sizeBytes = input->Size();
    report.maxPeriod = request.maxPeriod;
    report.effectiveMax = static_cast<std::uint32_t>(std::min<std::uint64_t>(report.maxPeriod, report.sizeBytes / 3));
    report.status = InspectionStatus::InsufficientData;
    if (report.effectiveMax < 2)
    {
        return report;
    }

    const ScanLayout layout(report.sizeBytes, report.effectiveMax);
    DiscoveryWorkspace discovery(SlotCount(layout.BlockCount(), engine_.ThreadCount(), 4));
    const Result<void> scanned = RunWindows(engine_, layout.BlockCount(), discovery.size(), [&](ByteRange blocks)
                                            { return BuildDiscoveryPlan(*input, layout, blocks, discovery); });
    if (!scanned)
    {
        return std::unexpected(scanned.error());
    }
    if (!input->Unchanged())
    {
        return std::unexpected(Error::From(InspectionFailure::Changed));
    }

    DiscoverySlot totals = std::move(discovery.front());
    discovery.clear();
    totals.buffer = {};
    if (totals.frequencies.IsConstant())
    {
        report.status = InspectionStatus::NoSignal;
        return report;
    }

    const Candidates candidates = SelectCandidates(totals.gaps);
    report.status = InspectionStatus::NoCandidate;
    report.truncated = candidates.truncated;
    report.exhaustive = candidates.periods.size() == layout.maxPeriod - 1;
    if (candidates.periods.empty())
    {
        return report;
    }

    const VerificationPlan batches = BuildVerificationBatches(layout, candidates.periods);
    VerificationWorkspace verification;
    verification.slots.resize(
        SlotCount(layout.BlockCount(), engine_.ThreadCount(), std::min<std::size_t>(4, batches.size())));
    verification.periods.resize(candidates.periods.size());
    const Result<void> verified = RunWindows(
        engine_, layout.BlockCount(), verification.slots.size(), [&](ByteRange blocks)
        { return BuildVerificationPlan(*input, layout, blocks, batches, totals.frequencies, verification); });
    if (!verified)
    {
        return std::unexpected(verified.error());
    }
    const Result<void> assembled = AssembleReport(*input, batches, totals.gaps, verification, report);
    if (!assembled)
    {
        return std::unexpected(assembled.error());
    }
    if (!input->Unchanged())
    {
        return std::unexpected(Error::From(InspectionFailure::Changed));
    }
    return report;
}
} // namespace protolens::analysis::inspect
