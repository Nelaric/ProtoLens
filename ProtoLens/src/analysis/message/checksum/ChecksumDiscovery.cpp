// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Screen fixed profiles with diverse probes and independent guards.
 */
module protolens.analysis.message.checksum;

import std;
import protolens.core.task;
import protolens.analysis.message.replay;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.coverage;

namespace protolens::analysis::message::checksum
{
namespace
{
using Rows = std::span<const MessageRecord>;

struct Probe
{
    const MessageRecord& row;
    CoverageReader reader;
};

std::vector<Probe> Sample(Rows fit, const ReplayPlan& plan, const boundary::InputFile* input, std::stop_token stop)
{
    // Spread the first eight probes across the entire training prefix.
    // A consecutive prefix can consist entirely of one protocol phase.
    std::vector<Probe> probes;
    std::set<std::size_t> taken;
    const std::size_t count = std::min(Budget::Probe, fit.size());
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t bucket = i * 13 % count;
        const std::size_t begin = bucket * fit.size() / count;
        const std::size_t end = (bucket + 1) * fit.size() / count;
        // Jitter the sample inside each stratum. Sampling every sixth
        // message, for example, would hide the opposite parity entirely.
        std::size_t index = begin + ((i * 17 + i / 3) % (end - begin));
        while (taken.contains(index))
            index = (index + 1) % fit.size();
        taken.insert(index);
        probes.push_back({fit[index], CoverageReader(fit[index], plan.rules, input, stop)});
    }
    return probes;
}

struct Layout
{
    bool trailer = false;
    bool field = false;
    bool payload = false;
    bool variable = false;
    std::size_t maximum = 0;
};

Layout Describe(Rows fit, const ReplayPlan& plan, std::size_t bit)
{
    Layout layout;
    if (bit < plan.rules.size())
    {
        const boundary::FramingRule& framing = plan.rules[bit];
        const boundary::MarkerRule* marker = std::get_if<boundary::MarkerRule>(&framing);
        const boundary::EscapedLengthRule* escaped = std::get_if<boundary::EscapedLengthRule>(&framing);
        layout.trailer = std::holds_alternative<boundary::DelimiterRule>(framing) || (marker && marker->Suffix()) ||
                         (escaped && escaped->trailer);
    }
    for (const MessageRecord& row : fit)
    {
        layout.maximum = std::max<std::size_t>(layout.maximum, row.raw.Size());
        layout.variable |= row.length != fit.front().length;
        layout.field |= (row.fieldRules & (1ull << bit)) != 0;
        layout.payload |= (row.payloadRules & (1ull << bit)) != 0;
    }
    return layout;
}

std::vector<Position> Locations(Layout layout, int width, SignalScope& scope)
{
    std::vector<Position> result;
    const auto add = [&](Base base, int offset)
    {
        if (base == Base::RecordStart && static_cast<unsigned>(offset + width) > layout.maximum)
            return;
        if (base == Base::RecordEnd && static_cast<unsigned>(-offset) > layout.maximum)
            return;
        if (result.size() < Budget::Locations)
            result.push_back({base, offset});
        else
            scope.search.Limit("CHECKSUM_LOCATIONS");
    };
    for (int gap = 0; gap <= 8; ++gap)
    {
        if (layout.trailer)
            add(Base::TrailerStart, -width - gap);
        add(Base::RecordEnd, -width - gap);
        if (layout.field)
            add(Base::FieldEnd, gap);
        if (layout.payload)
            add(Base::PayloadStart, gap);
        add(Base::RecordStart, gap);
    }
    for (int offset = 9; offset < 32; ++offset)
        add(Base::RecordStart, offset);
    return result;
}

struct Template
{
    Interval range;
    Treatment treatment = Treatment::Exclude;
    std::optional<Interval> second;
};

std::vector<Template> Templates(Layout layout, Position location, const Profile& p, Storage storage)
{
    std::vector<Template> result;
    const Position end{Base::RecordEnd};
    const Position check{Base::ChecksumStart};
    const Position after{Base::ChecksumEnd};
    const Position interior{layout.trailer ? Base::PayloadEnd : Base::RecordEnd};
    const bool last = (location.base == Base::RecordEnd || location.base == Base::TrailerStart) &&
                      location.offset == -static_cast<int>(p.width * (storage == Storage::AsciiHex ? 2 : 1));
    const auto add = [&](Position first)
    {
        result.push_back({{first, end}});
        if (layout.trailer)
            result.push_back({{first, interior}});
        if (!last)
            result.push_back({{first, check}});
        result.push_back({{first, end}, Treatment::ZeroFill});
        if (layout.trailer)
            result.push_back({{first, interior}, Treatment::ZeroFill});
        if (p.residue && storage != Storage::AsciiHex && (p.width == 1 || (storage == Storage::Little) == p.reflected))
            result.push_back({{first, after}, Treatment::IncludeResidue});
    };
    add({});
    if (layout.field)
    {
        add({Base::FieldEnd});
        add({Base::FieldStart});
    }
    if (layout.payload)
        add({Base::PayloadStart});
    if (!last)
    {
        result.push_back({{after, end}});
        if (layout.trailer)
            result.push_back({{after, interior}});
    }
    if (layout.field)
    {
        result.push_back({{{}, {Base::FieldEnd}}});
        result.push_back({{{}, {Base::FieldStart}}, Treatment::Exclude, Interval{{Base::FieldEnd}, interior}});
    }
    if (layout.payload)
        result.push_back({{{}, {Base::PayloadStart}}});
    for (int offset = 1; offset <= 8 && static_cast<unsigned>(offset) < layout.maximum; ++offset)
    {
        result.push_back({{{Base::RecordStart, offset}, check}});
        if (!last || layout.trailer)
            result.push_back({{{Base::RecordStart, offset}, interior}});
    }
    return result;
}

std::optional<Condition> Guard(const std::vector<Probe>& probes, std::span<const Comparison> samples,
                               const ChecksumRule& rule)
{
    const auto fits = [&](const Condition& condition)
    {
        std::size_t yes = 0;
        std::size_t no = 0;
        std::size_t failures = 0;
        for (std::size_t i = 0; i < samples.size(); ++i)
        {
            const MessageRecord& row = probes[i].row;
            bool active = true;
            if (condition.test == Test::LengthRange)
                active = row.length >= condition.value && row.length <= condition.upper;
            else
            {
                const Reading reading = row.Read(condition.guard);
                if ((!reading && !(condition.test == Test::FieldPresent && reading.state == FieldState::Missing)) ||
                    (reading && (!(reading.rules & (1ull << rule.bit)) ||
                                 (reading.raw.begin < samples[i].raw.end && reading.raw.end > samples[i].raw.begin))))
                    return false;
                switch (condition.test)
                {
                case Test::Equal:
                    active = reading.value == condition.value;
                    break;
                case Test::NotEqual:
                    active = reading.value != condition.value;
                    break;
                case Test::MaskSet:
                    active = (reading.value & condition.value) == condition.value;
                    break;
                case Test::MaskClear:
                    active = (reading.value & condition.value) == 0;
                    break;
                default:
                    active = static_cast<bool>(reading);
                }
            }
            if (active)
                ++yes;
            else
                ++no;
            failures += active != (samples[i].state == Outcome::Match);
            if (failures > 1)
                return false;
        }
        return yes >= 4 && no >= 3 && failures * 16 <= samples.size();
    };
    for (int offset = 0; offset < 16; ++offset)
    {
        const Field field{Anchor::RecordStart, offset};
        std::set<std::uint32_t> values;
        for (const Probe& probe : probes)
            if (const Reading reading = probe.row.Read(field))
                values.insert(reading.value);
        if (values.empty())
            continue;
        const Condition present{Test::FieldPresent, field};
        if (fits(present))
            return present;
        if (values.size() > 1 && values.size() <= 8)
            for (const unsigned value : values)
                for (Test test : {Test::Equal, Test::NotEqual})
                {
                    const Condition condition{test, field, value};
                    if (fits(condition))
                        return condition;
                }
        for (unsigned mask = 1; mask < 256; mask <<= 1)
            for (Test test : {Test::MaskSet, Test::MaskClear})
            {
                const Condition condition{test, field, mask};
                if (fits(condition))
                    return condition;
            }
    }
    std::uint64_t low = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t high = 0;
    for (std::size_t i = 0; i < samples.size(); ++i)
        if (samples[i].state == Outcome::Match)
        {
            low = std::min(low, probes[i].row.length);
            high = std::max(high, probes[i].row.length);
        }
    for (const Condition& condition : {Condition{Test::LengthRange, {}, low, high},
                                       Condition{Test::LengthRange, {}, low, std::numeric_limits<std::uint64_t>::max()},
                                       Condition{Test::LengthRange, {}, 0, high}})
        if (fits(condition))
            return condition;
    return {};
}

struct Candidate
{
    ChecksumRule rule;
    std::size_t hits;
    std::size_t distinct;
    std::size_t errors;
    std::uint64_t physical;
};

class Search final
{
public:
    Search(std::vector<Probe> probes, SignalScope& scope, std::stop_token stop)
        : probes_(std::move(probes)), scope_(scope), stop_(stop)
    {
    }

    Result<void> Try(ChecksumRule rule, std::span<const Comparison> storage)
    {
        ++scope_.search.tested;
        std::array<Comparison, Budget::Probe> samples{};
        std::size_t hits = 0;
        std::size_t available = 0;
        std::uint64_t physical = 0;
        std::set<std::uint32_t> values;
        for (std::size_t i = 0; i < probes_.size(); ++i)
        {
            Probe& probe = probes_[i];
            const Result<Comparison> compared = probe.reader.EvaluateStored(rule, storage[i]);
            if (!compared)
                return std::unexpected(compared.error());
            samples[i] = *compared;
            work_ += compared->bytes;
            available += compared->Comparable();
            if (compared->state == Outcome::Match)
            {
                if (!hits++)
                    physical = compared->raw.begin - probe.row.raw.begin;
                values.insert(compared->stored);
            }
            if ((i == 3 && !hits) || (i == 7 && hits < 2) || (i == 15 && hits < 3))
            {
                ++scope_.rejected["PROBE_MISMATCH"];
                return {};
            }
        }
        if (hits < 4 || values.size() < 2)
        {
            ++scope_.rejected[hits < 4 ? "INSUFFICIENT_MATCHES" : "CONSTANT_OUTPUT"];
            return {};
        }
        std::size_t errors = available - hits;
        if (hits * 10 < probes_.size() * 9)
        {
            const std::optional<Condition> condition = Guard(probes_, std::span(samples).first(probes_.size()), rule);
            if (!condition)
            {
                ++scope_.rejected["UNEXPLAINED_MISMATCH"];
                return {};
            }
            rule.condition = *condition;
            errors = 0;
        }
        ++scope_.search.shortlisted;
        if (candidates_.size() < 4096)
            candidates_.push_back({rule, hits, values.size(), errors, physical});
        else
            scope_.search.Limit("CHECKSUM_SHORTLIST");
        return {};
    }

    Result<bool> Scan(Layout layout, std::size_t bit, std::span<const Domain> domains)
    {
        std::array<std::vector<Position>, 9> positions;
        for (int width : {1, 2, 4, 8})
            if (static_cast<std::size_t>(width) < layout.maximum)
                positions[width] = Locations(layout, width, scope_);
        for (std::size_t gap = 0; gap < Budget::Locations; ++gap)
        {
            for (unsigned bytes : {1u, 2u, 4u})
            {
                for (Storage storage : {Storage::Big, Storage::Little, Storage::AsciiHex})
                {
                    const unsigned width = storage == Storage::AsciiHex ? 2 * bytes : bytes;
                    if ((bytes == 1 && storage == Storage::Little) || gap >= positions[width].size())
                        continue;
                    for (Domain domain : domains)
                    {
                        if (stop_.stop_requested())
                            return std::unexpected(Error::From(TaskCancelled{}));
                        // The first three profiles are SUM8/16/32. Select
                        // by width so table order never changes decoding.
                        const auto profiles = Profiles();
                        const std::size_t first =
                            std::ranges::find(profiles, bytes, &Profile::width) - profiles.begin();
                        ChecksumRule rule{first, bit, storage, domain, positions[width][gap]};
                        std::array<Comparison, Budget::Probe> readings{};
                        std::optional<std::uint32_t> initial;
                        bool varying = false;
                        std::size_t readable = 0;
                        for (std::size_t i = 0; i < probes_.size(); ++i)
                        {
                            const Result<Comparison> value = probes_[i].reader.ReadStorage(rule);
                            if (!value)
                                return std::unexpected(value.error());
                            readings[i] = *value;
                            if (value->state != Outcome::Readable)
                                continue;
                            if (!initial)
                                initial = value->stored;
                            varying |= value->stored != *initial;
                            ++readable;
                        }
                        ++scope_.search.anchored;
                        if (!varying || readable < 4)
                        {
                            ++scope_.rejected[readable < 4 ? "UNREADABLE_STORAGE" : "CONSTANT_OUTPUT"];
                            continue;
                        }
                        for (std::size_t index = first; index < profiles.size(); ++index)
                        {
                            const Profile& profile = profiles[index];
                            if (profile.width != bytes)
                                continue;
                            rule.profile = index;
                            const std::vector<Template> templates = Templates(layout, rule.location, profile, storage);
                            if (templates.size() > Budget::Templates)
                                scope_.search.Limit("CHECKSUM_TEMPLATES");
                            for (const Template& shape : templates | std::views::take(Budget::Templates))
                            {
                                if (work_ >= Budget::Work)
                                {
                                    scope_.search.Limit("CHECKSUM_BYTE_WORK");
                                    return false;
                                }
                                rule.coverage = shape.range;
                                rule.treatment = shape.treatment;
                                rule.second = shape.second;
                                const Result<void> tested = Try(rule, readings);
                                if (!tested)
                                    return std::unexpected(tested.error());
                            }
                        }
                    }
                }
            }
        }
        return true;
    }

    std::vector<ChecksumRule> Freeze()
    {
        std::ranges::stable_sort(candidates_, {},
                                 [](const Candidate& c)
                                 {
                                     return std::tuple{c.errors, c.rule.condition.test != Test::Always,
                                                       Budget::Probe - c.hits, Budget::Probe - c.distinct,
                                                       c.rule.treatment != Treatment::Exclude};
                                 });
        std::vector<ChecksumRule> result;
        using Location = std::tuple<std::size_t, std::uint64_t, unsigned, std::size_t>;
        std::set<Location> selected;
        // Spend one trial on each physical alternative before aliases.
        for (const Candidate& c : candidates_)
        {
            if (result.size() == Budget::Rules)
                break;
            if (selected.emplace(c.rule.bit, c.physical, c.rule.Width(), c.rule.profile).second)
                result.push_back(c.rule);
        }
        for (const Candidate& c : candidates_)
        {
            if (result.size() == Budget::Rules)
                break;
            if (!std::ranges::contains(result, c.rule))
                result.push_back(c.rule);
        }
        if (candidates_.size() > result.size())
            scope_.search.Limit("CHECKSUM_VERIFICATION");
        return result;
    }

private:
    std::vector<Probe> probes_;
    SignalScope& scope_;
    std::stop_token stop_;
    std::uint64_t work_ = 0;
    std::vector<Candidate> candidates_;
};
} // namespace

Result<std::vector<ChecksumRule>> Nominate(const ReplayPlan& plan, Rows fit, const boundary::InputFile* input,
                                           SignalScope& scope, std::stop_token stop)
{
    if (fit.size() < 6)
        return std::vector<ChecksumRule>{};
    Search search(Sample(fit, plan, input, stop), scope, stop);
    std::vector<Domain> domains{Domain::Wire};
    bool escapedParent = false;
    if (!plan.path.empty() && plan.group)
    {
        const std::size_t parent = plan.path.front()->parentRule;
        escapedParent = std::holds_alternative<boundary::EscapedLengthRule>(plan.group->rules.at(parent - 1).Rule());
        for (const boundary::NestedStructure* child : plan.path | std::views::take(plan.path.size() - 1))
            escapedParent |= std::holds_alternative<boundary::EscapedLengthRule>(child->rule);
    }
    if (escapedParent || std::ranges::any_of(fit, [](const MessageRecord& row) { return row.layer != nullptr; }))
        domains.push_back(Domain::LayerWire);
    if (domains.size() > 1 ||
        (!plan.rules.empty() && std::holds_alternative<boundary::EscapedLengthRule>(plan.rules.front())) ||
        std::ranges::any_of(fit, [](const MessageRecord& row) { return row.overhead || row.opaque; }))
        domains.push_back(Domain::Logical);
    std::set<std::tuple<bool, bool, bool, unsigned>> layouts;
    for (std::size_t bit = 0; bit < std::max<std::size_t>(1, plan.rules.size()); ++bit)
    {
        const Layout layout = Describe(fit, plan, bit);
        unsigned suffix = 0;
        if (layout.trailer)
        {
            const boundary::FramingRule& framing = plan.rules[bit];
            if (const auto* marker = std::get_if<boundary::MarkerRule>(&framing))
                suffix = marker->Suffix()->Size();
            else if (const auto* delim = std::get_if<boundary::DelimiterRule>(&framing))
                suffix = delim->delimiter.Size();
            else
                suffix = std::get<boundary::EscapedLengthRule>(framing).trailer->Size();
        }
        if (!layouts.emplace(layout.field, layout.payload, layout.trailer, suffix).second)
            continue;
        const Result<bool> scanned = search.Scan(layout, bit, domains);
        if (!scanned)
            return std::unexpected(scanned.error());
        if (!*scanned)
            break;
    }
    return search.Freeze();
}
} // namespace protolens::analysis::message::checksum
