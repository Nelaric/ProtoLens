// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Compare actual gaps with logical sizes and replay corrections.
 */
module protolens.analysis.message.boundary.escaped;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.pattern;
import protolens.analysis.message.boundary.candidate;
import protolens.core.task;
import protolens.analysis.message.boundary.length.discovery;

namespace protolens::analysis::message::boundary
{
namespace
{
constexpr std::size_t PolicyLimit = 32;
constexpr std::uint64_t TrialLimit = 32768;
constexpr std::uint64_t ScanBudget = 64 * 1024 * 1024;

struct Anchor
{
    std::uint64_t start;
    std::uint32_t offset;
    std::optional<BytePattern> trailer;
    std::vector<std::uint64_t> ends;
};

struct EscapeSearch
{
    // A repeated follower is a possible substitution even when the same
    // prefix occurs in an unescaped header. No original value is inferred.
    static std::vector<EscapeRule> FindEscapeSequences(DiscoverySample sample, const PatternIndex& patterns,
                                                       SearchSummary& summary)
    {
        std::vector<std::array<std::uint32_t, 256>> pairs(256);
        std::array<std::uint32_t, 256> counts{};
        for (std::size_t i = 1; i < sample.bytes.size(); ++i)
        {
            const unsigned prefix = std::to_integer<unsigned>(sample.bytes[i - 1]);
            ++counts[prefix];
            ++pairs[prefix][std::to_integer<unsigned>(sample.bytes[i])];
        }
        std::vector<std::pair<int, EscapeRule>> ranked;
        const unsigned largest = *std::ranges::max_element(counts);
        for (unsigned prefix = 0; prefix < 256; ++prefix)
        {
            if (counts[prefix] < 2)
            {
                continue;
            }
            const std::byte key = static_cast<std::byte>(prefix);
            std::vector<std::byte> codes;
            unsigned covered = 0;
            for (unsigned i = 0; i < 256; ++i)
            {
                if (pairs[prefix][i] >= 2)
                {
                    codes.push_back(static_cast<std::byte>(i));
                    covered += pairs[prefix][i];
                }
            }
            const int rank = static_cast<int>(std::bit_width(counts[prefix])) +
                             static_cast<int>((codes.size() <= 8 ? 60ull : 20ull) * covered / counts[prefix]);
            if (pairs[prefix][prefix] >= 2)
            {
                ranked.push_back({rank + 6, {EscapeMode::Doubled, key, {}}});
            }
            if (!codes.empty() && codes.size() <= 8 && (codes.size() != 1 || codes.front() != key))
            {
                ranked.push_back({rank + 5, {EscapeMode::Substitution, key, codes}});
            }
            // High-frequency leaders with diverse followers may have no
            // repeated pair. Preserve them separately from substitution keys.
            const unsigned distinct = static_cast<unsigned>(256 - std::ranges::count(pairs[prefix], 0u));
            const bool frequent = counts[prefix] * 2 >= largest;
            if (codes.size() <= 8 || frequent || patterns.Find(BytePattern(std::span(&key, 1))))
            {
                const int general =
                    frequent && distinct >= 8 ? 42 + static_cast<int>(std::bit_width(counts[prefix])) : rank;
                ranked.push_back({general, {EscapeMode::Prefix, key, {}}});
            }
        }
        std::ranges::sort(ranked, [](const auto& a, const auto& b)
                          { return a.first != b.first ? a.first > b.first : a.second < b.second; });
        std::vector<EscapeRule> rules;
        if (ranked.size() > PolicyLimit)
        {
            summary.Limit("ESCAPE_POLICIES");
        }
        for (auto& [rank, rule] : ranked | std::views::take(PolicyLimit))
        {
            rules.push_back(std::move(rule));
        }
        return rules;
    }

    static std::vector<Anchor> Anchors(DiscoverySample sample, std::span<const FrozenCandidate> hints)
    {
        std::vector<Anchor> anchors;
        for (const FrozenCandidate& candidate : hints)
        {
            const MarkerRule* marker = std::get_if<MarkerRule>(&candidate.rule);
            if (!marker && !std::holds_alternative<DelimiterRule>(candidate.rule))
            {
                continue;
            }
            const BytePattern* tail = marker ? marker->Suffix() : &std::get<DelimiterRule>(candidate.rule).delimiter;
            const std::uint32_t offset = marker && marker->Prefix() ? marker->Prefix()->Size() : 0;
            const SampleChain chain = SampleChain::Probe(sample, candidate.start, candidate.rule, sample.bytes.size());
            if (chain.count < 2)
            {
                continue;
            }
            anchors.push_back({candidate.start,
                               offset,
                               tail ? std::optional{*tail} : std::nullopt,
                               {chain.Cuts().begin(), chain.Cuts().end()}});
        }
        std::ranges::stable_sort(anchors,
                                 [](const Anchor& a, const Anchor& b)
                                 {
                                     const auto order = [](const Anchor& x)
                                     { return std::tuple{x.start != 0, !x.trailer, !x.offset}; };
                                     return order(a) < order(b);
                                 });
        return anchors;
    }

    DiscoverySample sample;
    SearchSummary& summary;
    CandidateSet& set;
    std::stop_token stop;
    std::uint64_t scanned = 0;

    bool Limited() const
    {
        return scanned >= ScanBudget || summary.tested + summary.anchored >= TrialLimit || stop.stop_requested();
    }

    void Probe(std::uint64_t start, const EscapedLengthRule& rule, bool anchored)
    {
        if (Limited())
        {
            return;
        }
        ++(anchored ? summary.anchored : summary.tested);
        const SampleChain chain = SampleChain::Probe(sample, start, rule, 32768);
        scanned += chain.count ? chain.Cuts().back() - start : 32;
        if (chain.count < 3 || !chain.corrections || !chain.costChanges ||
            (chain.stop != RecordStatus::Complete && chain.stop != RecordStatus::NeedMoreData &&
             chain.stop != RecordStatus::Truncated))
        {
            return;
        }
        const std::uint64_t last = chain.Cuts().back();
        const bool dynamic = std::holds_alternative<VarIntRule>(rule.base);
        if (dynamic && chain.widths == 2)
        {
            return;
        }
        const LengthFormula formula = std::visit([](const auto& r) { return r.formula; }, rule.base);
        const std::uint32_t tail = rule.trailer ? rule.trailer->Size() : 0;
        const std::int64_t minimumHeader =
            dynamic ? 0 : rule.Offset() + FixedIntegerField::Width(std::get<LengthFieldRule>(rule.base).field.encoding);
        const bool exactLayout = formula.bias == minimumHeader + tail + rule.headerExtra;
        const std::int64_t score = (exactLayout ? 45 : 0) + (last == sample.size ? 220 : 0) + (start == 0 ? 65 : 0) +
                                   (chain.feature ? 120 : 0) + (dynamic && std::popcount(chain.widths) > 1 ? 24 : 0) +
                                   chain.count * 9 + chain.costChanges * 4 + (formula.unit == 1 ? 20 : 0) +
                                   (anchored ? 50 : 0) + (rule.Offset() == 0 ? 38 : 0) + (rule.trailer ? 10 : 0) +
                                   tail * 3 - static_cast<std::int64_t>(rule.Offset()) - std::abs(formula.bias) -
                                   (rule.escape.mode == EscapeMode::Prefix ? 3 : 0);
        set.Offer({start, rule, anchored ? chain.count : 0, chain.feature}, score, chain.Cuts());
    }

    // Estimate the fixed adjustment on independent raw gaps. A second
    // gap must agree before paying for a full short-chain replay.
    template <typename TField> void Fit(const Anchor& anchor, TField field, const EscapeRule& escape)
    {
        constexpr bool variable = std::same_as<TField, VarIntField>;
        const std::uint32_t tail = anchor.trailer ? anchor.trailer->Size() : 0;
        std::array<std::int64_t, 3> biases{};
        bool changed = false;
        bool wide = false;
        std::uint64_t firstCost = 0;
        std::uint64_t start = anchor.start;
        std::size_t count = 0;
        for (const std::uint64_t end : anchor.ends | std::views::take(6))
        {
            if (end - start <= tail || end - start > 32768)
            {
                return;
            }
            const DecodedField value = field.Decode(sample.bytes.subspan(start), end - start - tail);
            if (value.status != RecordStatus::Complete || value.value > end - start + MaxBias)
            {
                return;
            }
            wide |= value.width > 1;
            const std::uint32_t header = field.offset + value.width;
            const std::span<const std::byte> bytes = sample.bytes.subspan(start + header, end - tail - start - header);
            scanned += bytes.size();
            std::uint64_t cost = 0;
            for (std::size_t i = 0; i < bytes.size(); ++i)
            {
                if (bytes[i] == escape.prefix)
                {
                    const EscapeStep step = escape.DecodePair(bytes.subspan(i));
                    if (step.status != RecordStatus::Complete)
                    {
                        return;
                    }
                    ++cost;
                    ++i;
                }
            }
            if (count == 0)
            {
                firstCost = cost;
            }
            changed |= cost != firstCost;
            for (std::size_t i = 0; i < LengthUnits.size(); ++i)
            {
                const std::int64_t bias = static_cast<std::int64_t>(end - start - cost) - (variable ? header : 0) -
                                          static_cast<std::int64_t>(LengthUnits[i]) * value.value;
                if (count == 0)
                {
                    biases[i] = bias;
                }
                else if (bias != biases[i])
                {
                    biases[i] = std::numeric_limits<std::int64_t>::min();
                }
            }
            ++count;
            start = end;
        }
        if (!changed || (variable && !wide))
        {
            return;
        }
        for (std::size_t i = 0; i < LengthUnits.size(); ++i)
        {
            if (biases[i] != std::numeric_limits<std::int64_t>::min())
            {
                const LengthFormula formula{LengthUnits[i], biases[i],
                                            variable ? LengthOrigin::FieldEnd : LengthOrigin::RecordStart};
                const EncodedLengthRule<TField> base{field, formula};
                // Constant final payload bytes can extend a true trailer.
                // Also try the suffix implied by a payload-relative size.
                std::int64_t extra = formula.bias;
                if constexpr (!variable)
                {
                    extra -= field.offset + FixedIntegerField::Width(field.encoding);
                }
                if (extra >= 0 && extra < tail)
                {
                    const std::optional<BytePattern> suffix =
                        extra
                            ? std::optional{BytePattern(anchor.trailer->Bytes().last(static_cast<std::size_t>(extra)))}
                            : std::nullopt;
                    Probe(anchor.start, {base, escape, 0, suffix}, true);
                }
                if (extra > tail && extra - tail <= MaxBias)
                {
                    Probe(anchor.start, {base, escape, static_cast<std::uint32_t>(extra - tail), anchor.trailer}, true);
                }
                Probe(anchor.start, {base, escape, 0, anchor.trailer}, true);
            }
        }
    }

    void Fit(const Anchor& anchor, std::uint32_t offset, const EscapeRule& policy)
    {
        for (const IntegerEncoding encoding : Encodings)
        {
            Fit(anchor, FixedIntegerField{offset, encoding}, policy);
        }
        Fit(anchor, VarIntField{offset}, policy);
    }
};
} // namespace

Result<std::vector<FrozenCandidate>> EscapedLengthDetector::Discover(DiscoverySample sample,
                                                                     const PatternIndex& patterns,
                                                                     std::span<const FrozenCandidate> hints,
                                                                     SearchSummary& summary, std::stop_token stop) const
{
    CandidateSet set(AnalysisBudget::Escapes, summary);
    const std::vector<EscapeRule> policies = EscapeSearch::FindEscapeSequences(sample, patterns, summary);
    const std::vector<Anchor> anchors = EscapeSearch::Anchors(sample, hints);
    EscapeSearch search{sample, summary, set, stop};

    // Always try a bare field and the first header positions even if
    // stuffing in record zero prevented any uncorrected nomination.
    for (std::uint32_t offset = 0; offset <= MaxOffset && !search.Limited(); ++offset)
    {
        for (const EscapeRule& policy : policies)
        {
            for (const IntegerEncoding encoding : Encodings)
            {
                const std::int64_t header = offset + FixedIntegerField::Width(encoding);
                search.Probe(0, {LengthFieldRule{{offset, encoding}, {1, header}}, policy, 0, {}}, false);
                search.Probe(0, {LengthFieldRule{{offset, encoding}, {1, 0}}, policy, 0, {}}, false);
            }
            search.Probe(0, {VarIntRule{{offset}, {1, 0, LengthOrigin::FieldEnd}}, policy, 0, {}}, false);
            search.Probe(0, {VarIntRule{{offset}, {1, 0}}, policy, 0, {}}, false);
        }
        if (offset == 2)
        {
            for (const Anchor& anchor : anchors)
            {
                for (const EscapeRule& policy : policies)
                {
                    if (search.Limited())
                    {
                        break;
                    }
                    search.Fit(anchor, anchor.offset, policy);
                }
            }
        }
    }
    for (std::uint32_t offset = 0; offset <= MaxOffset && !search.Limited(); ++offset)
    {
        for (const Anchor& anchor : anchors)
        {
            if (anchor.offset == offset)
            {
                continue;
            }
            for (const EscapeRule& policy : policies)
            {
                if (search.Limited())
                {
                    break;
                }
                search.Fit(anchor, offset, policy);
            }
        }
    }
    if (stop.stop_requested())
    {
        return std::unexpected(Error::From(TaskCancelled{}));
    }
    if (search.Limited())
    {
        summary.Limit("ESCAPE_PROBES");
    }
    return std::move(set).Freeze();
}
} // namespace protolens::analysis::message::boundary
