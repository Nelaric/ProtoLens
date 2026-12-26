// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Score marker arrangements independently of full verification.
 */
module protolens.analysis.message.boundary.pattern.detectors;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.pattern;
import protolens.analysis.message.boundary.candidate;
import protolens.core.task;

namespace protolens::analysis::message::boundary
{
namespace
{
class MarkerNominations final
{
public:
    static void Offer(CandidateSet& set, DiscoverySample sample, std::uint64_t start, const FramingRule& rule,
                      int priority)
    {
        const SampleChain chain = SampleChain::Probe(sample, start, rule, 256 * 1024);
        const MarkerRule* marker = std::get_if<MarkerRule>(&rule);
        const bool headOnly = marker && !marker->Suffix();
        if (chain.count < (headOnly ? 2u : 3u) || chain.stop == RecordStatus::MarkerMismatch)
        {
            return;
        }
        const std::uint64_t end = chain.Cuts().back();
        // A constant byte immediately after a consumed key can simply
        // extend that key. Do not use it to validate a shifted partition.
        std::optional<Feature> feature = chain.feature;
        if (feature && ((marker && marker->Prefix() && feature->first == marker->Prefix()->Size()) ||
                        (start != 0 && feature->first == 0)))
        {
            feature.reset();
        }
        const int score = priority + (start == 0 ? 22 : 0) + (end == sample.size ? 48 : 0) + (feature ? 30 : 0) +
                          (chain.varied ? 12 : 0) + static_cast<int>(std::min(8u, chain.count));
        set.Offer({start, rule, 0, feature}, score, chain.Cuts());
    }

    static void Terminate(CandidateSet& set, DiscoverySample sample, const PatternStatistics& item,
                          SearchSummary& summary, bool suffix)
    {
        const FramingRule rule =
            suffix ? FramingRule{MarkerRule{SuffixMarker{item.pattern}}} : FramingRule{DelimiterRule{item.pattern}};
        ++summary.tested;
        Offer(set, sample, 0, rule, item.score);
        if (item.count >= 4)
        {
            ++summary.tested;
            Offer(set, sample, item.positions.front() + item.pattern.Size(), rule, item.score);
        }
    }

    // A paired candidate needs evidence of adjacent tail-to-head transitions.
    // Inspect actual neighbours instead of taking a Cartesian product.
    static void Pair(CandidateSet& set, DiscoverySample sample, const PatternIndex& patterns,
                     const PatternStatistics& head, SearchSummary& summary)
    {
        std::map<BytePattern, unsigned> tails;
        for (const std::uint32_t position : std::span(head.positions).subspan(1))
        {
            for (std::uint32_t width = 1; width <= std::min(MaxPatternWidth, position); ++width)
            {
                ++tails[BytePattern(sample.bytes.subspan(position - width, width))];
            }
        }
        for (const auto& [tail, votes] : tails)
        {
            if (votes < 2)
            {
                continue;
            }
            const PatternStatistics* found = patterns.Find(tail);
            if (!found)
            {
                continue;
            }
            if (summary.anchored >= 128)
            {
                summary.Limit("MARKER_PAIRS");
                return;
            }
            ++summary.anchored;
            const int alignment = (head.positions.front() == 0 ? 20 : 0) + (found->atEnd ? 24 : 0);
            Offer(set, sample, head.positions.front(), MarkerRule{PairedMarker{head.pattern, tail}},
                  (head.score + found->score) / 2 + alignment + static_cast<int>(std::min(votes, 8u)));
        }
    }
};
} // namespace

Result<std::vector<FrozenCandidate>> DelimiterDetector::Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                                 SearchSummary& summary, std::stop_token stop) const
{
    CandidateSet set(AnalysisBudget::Delimiters, summary);
    for (const PatternStatistics& item : patterns.Patterns())
    {
        if (stop.stop_requested())
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        MarkerNominations::Terminate(set, sample, item, summary, false);
    }
    return std::move(set).Freeze();
}

Result<std::vector<FrozenCandidate>> MarkerDetector::Discover(DiscoverySample sample, const PatternIndex& patterns,
                                                              SearchSummary& summary, std::stop_token stop) const
{
    // Keep all three roles in contention, including shared terminators.
    std::array<SearchSummary, 3> parts{};
    CandidateSet prefixes(5, parts[0]);
    CandidateSet suffixes(5, parts[1]);
    CandidateSet pairs(AnalysisBudget::Markers - 10, parts[2]);
    for (const PatternStatistics& item : patterns.Patterns())
    {
        if (stop.stop_requested())
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        ++summary.tested;
        MarkerNominations::Offer(prefixes, sample, item.positions.front(), MarkerRule{PrefixMarker{item.pattern}},
                                 item.score);
        MarkerNominations::Terminate(suffixes, sample, item, summary, true);
        MarkerNominations::Pair(pairs, sample, patterns, item, summary);
    }
    summary.status = BoundaryStatus::NoCandidate;
    std::vector<FrozenCandidate> result;
    for (CandidateSet* set : {&prefixes, &suffixes, &pairs})
    {
        std::vector<FrozenCandidate> candidates = std::move(*set).Freeze();
        result.insert(result.end(), std::make_move_iterator(candidates.begin()),
                      std::make_move_iterator(candidates.end()));
    }
    for (const SearchSummary& part : parts)
    {
        summary.shortlisted += part.shortlisted;
        summary.sampled += part.sampled;
        for (const std::string& limit : part.limits)
        {
            summary.Limit(limit);
        }
    }
    return result;
}
} // namespace protolens::analysis::message::boundary
