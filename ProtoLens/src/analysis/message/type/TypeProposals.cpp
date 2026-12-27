// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Generate bounded positional, lexical and conditional codes.
 */
module protolens.analysis.message.type.proposals;

import std;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::analysis::message::type
{
namespace
{
using Rows = std::span<const MessageRecord>;
using Offer = std::function<void(const TypeRule&)>;
constexpr std::uint32_t Absent = 256;

/// Unmasked observations for one physically distinct byte.
struct Unit
{
    Field field;
    std::vector<std::uint32_t> values;
    std::map<unsigned, unsigned> frequencies;
    std::size_t available = 0;
    std::uint32_t mode = 0;
    bool optional = false;
};

Unit Read(Rows rows, Field position)
{
    Unit unit{};
    unit.field = position;
    unsigned best = 0;
    for (const MessageRecord& row : rows)
    {
        const Reading reading = row.Read(position);
        unit.values.push_back(reading ? reading.value : Absent);
        unit.optional |= reading.state == FieldState::Missing;
        if (!reading)
            continue;
        ++unit.available;
        const unsigned n = ++unit.frequencies[reading.value];
        if (n > best)
        {
            best = n;
            unit.mode = reading.value;
        }
    }
    return unit;
}

void Ranges(Rows rows, Field field, const Offer& offer)
{
    std::set<std::uint32_t> distinct;
    for (const MessageRecord& row : rows)
    {
        const Reading reading = row.Read(field);
        if (reading)
            distinct.insert(reading.value);
    }
    if (distinct.size() < 4)
        return;
    std::vector<std::uint32_t> values(distinct.begin(), distinct.end());
    std::vector<std::uint32_t> gaps;
    for (std::size_t i = 1; i < values.size(); ++i)
        gaps.push_back(values[i] - values[i - 1]);
    std::vector<std::uint32_t> sorted = gaps;
    std::ranges::sort(sorted);
    // A large interval gap can coexist with small holes in a sparse
    // enumeration. Avoid splitting a family at each missing code.
    const std::uint64_t minimum = std::max<std::uint64_t>(3ull * sorted[sorted.size() / 2], (sorted.back() + 3ull) / 4);
    EnumRange bins{field, {}};
    for (std::size_t i = 0; i < gaps.size(); ++i)
        if (gaps[i] >= minimum)
            bins.upper.push_back(values[i] + gaps[i] / 2);
    if (!bins.upper.empty() && bins.upper.size() < 8)
        offer(bins);
}

void Masks(const Unit& unit, const Offer& offer)
{
    unsigned varying = 0;
    for (const auto& [value, count] : unit.frequencies)
        varying |= value ^ unit.mode;
    Field field = unit.field;
    for (unsigned mask : {240u, 15u, 128u})
    {
        if (mask & varying)
        {
            field.mask = static_cast<std::uint8_t>(mask);
            offer(field);
        }
    }
    for (unsigned pattern = 1; pattern < 255; ++pattern)
    {
        if (!(pattern & varying))
            continue;
        const unsigned shifted = pattern >> std::countr_zero(pattern);
        const bool contiguous = (shifted & (shifted + 1)) == 0;
        if (pattern == 15 || pattern == 240 || pattern == 128)
            continue;
        const bool usual = pattern == 127 || pattern == 224 || pattern == 192 || pattern == 248;
        if (!contiguous && std::popcount(pattern) > 3 && pattern != varying)
            continue;
        if (!usual && (pattern & varying) != pattern)
            continue;
        field.mask = static_cast<std::uint8_t>(pattern);
        offer(field);
    }
}

void Tokens(Rows rows, const Unit& unit, const Offer& offer)
{
    const Field start = unit.field;
    if (start.anchor == Anchor::RecordEnd)
        return;
    StringToken dictionary{start, {}};
    std::size_t readable = 0;
    bool variable = false;
    for (const MessageRecord& row : rows)
    {
        const std::optional<std::string> value = Token(row, start);
        if (!value)
            continue;
        ++readable;
        if (dictionary.tokens.empty() || !std::ranges::contains(dictionary.tokens, *value))
        {
            variable |= !dictionary.tokens.empty() && dictionary.tokens.front().size() != value->size();
            dictionary.tokens.push_back(*value);
            if (dictionary.tokens.size() > MessageBudget::Classes)
                break;
        }
    }
    if (dictionary.tokens.size() >= 2 && dictionary.tokens.size() <= MessageBudget::Classes &&
        readable * 5 >= rows.size() * 3)
    {
        offer(dictionary);
        if (variable)
            offer(VariableOffset{start, Skip::Token});
    }
}

void Scalars(Rows rows, const Unit& unit, bool alias, const Offer& offer)
{
    if (unit.available * 5 < rows.size() * 3)
        return;
    Field field = unit.field;
    offer(field);
    for (Encoding encoding :
         {Encoding::UInt16LE, Encoding::UInt16BE, Encoding::UInt32LE, Encoding::UInt32BE, Encoding::Uleb128})
    {
        field.encoding = encoding;
        offer(field);
    }
    if (alias || rows.size() < 4)
        return;
    Tokens(rows, unit, offer);
    if (unit.frequencies.size() > 1)
    {
        Masks(unit, offer);
        Ranges(rows, unit.field, offer);
        if (unit.field.offset >= 0 && unit.field.offset < 16)
        {
            Ranges(rows, {unit.field.anchor, unit.field.offset, Encoding::UInt16BE}, offer);
            Ranges(rows, {unit.field.anchor, unit.field.offset, Encoding::UInt16LE}, offer);
            if (unit.frequencies.begin()->first < 32 && unit.frequencies.rbegin()->first < 64)
                for (int extra : {0, 1})
                    offer(VariableOffset{unit.field, Skip::Length, extra});
            if (unit.frequencies.begin()->first < 128 && unit.frequencies.rbegin()->first >= 128)
                offer(VariableOffset{unit.field, Skip::Varint});
        }
    }
    if (unit.field.anchor == Anchor::RecordEnd)
        return;
    for (unsigned width = 2; width <= 8; ++width)
    {
        if (std::ranges::none_of(rows,
                                 [&](const MessageRecord& row) { return row.length >= width + unit.field.offset; }))
            break;
        offer(ByteSequence{unit.field, width});
    }
}

/**
 * @brief A branch-specific selector must repeat within the branch. A selector
 * that is absent elsewhere is still a useful conditional expression.
 */
const Unit* BranchField(std::span<const Unit> units, const Unit& guard, unsigned value)
{
    const Unit* best = nullptr;
    double bestScore = 0;
    for (const Unit& unit : units)
    {
        if (unit.field == guard.field || unit.frequencies.size() < 2)
            continue;
        std::set<unsigned> inside;
        std::set<unsigned> outside;
        std::size_t known = 0;
        std::size_t total = 0;
        std::size_t absent = 0;
        for (std::size_t i = 0; i < guard.values.size(); ++i)
        {
            if (guard.values[i] != value)
            {
                if (unit.values[i] != Absent)
                    outside.insert(unit.values[i]);
                else
                    ++absent;
                continue;
            }
            ++total;
            if (unit.values[i] != Absent)
            {
                inside.insert(unit.values[i]);
                ++known;
            }
        }
        if (inside.size() < 2 || inside.size() > 12 || known < 2 * inside.size() || known != total)
            continue;
        const double score = 10 - std::log2(static_cast<double>(inside.size())) +
                             (outside.size() == 1 || outside.size() > 12 || absent ? 12 : 0);
        if (score > bestScore)
        {
            best = &unit;
            bestScore = score;
        }
    }
    return best;
}

void Conditional(std::span<const Unit> units, const Unit& guard, const Offer& offer)
{
    if (guard.frequencies.size() < 2 || guard.frequencies.size() > 8)
        return;
    std::map<unsigned, Field> branches;
    for (const auto& [value, frequency] : guard.frequencies)
    {
        if (frequency < 4)
            continue;
        const Unit* branch = BranchField(units, guard, value);
        if (!branch)
            continue;
        branches.emplace(value, branch->field);
        if (branch->optional && branch->available == frequency)
            offer(ConditionalField{guard.field, value, branch->field, {}});
    }
    if (branches.size() < 2 || branches.size() != guard.frequencies.size())
        return;
    const auto& [value, first] = *branches.begin();
    if (std::ranges::all_of(branches, [&](const auto& item) { return item.second == first; }))
        return;
    if (branches.size() == 2)
        offer(ConditionalField{guard.field, value, first, branches.rbegin()->second});
    offer(Hierarchy{guard.field, first, branches, {}});
}

void Joint(std::span<const Unit> units, boundary::SearchSummary& search, const Offer& offer)
{
    std::vector<const Unit*> inputs;
    for (const Unit& unit : units)
    {
        if (unit.optional)
            offer(StructuralRule{{ShapeTerm{unit.field, {}}}});
        if (unit.frequencies.size() < 2 || unit.frequencies.size() > 16 || unit.available * 5 < unit.values.size() * 4)
            continue;
        if (inputs.size() == 16)
        {
            search.Limit("JOINT_COLUMNS");
            continue;
        }
        inputs.push_back(&unit);
        if (unit.frequencies.size() > 2)
            offer(StructuralRule{{ShapeTerm{unit.field, unit.mode}}});
        if (unit.field.mask == 255)
            Conditional(units, unit, offer);
    }
    for (std::size_t i = 0; i < inputs.size(); ++i)
    {
        const Unit& a = *inputs[i];
        for (std::size_t j = i + 1; j < inputs.size(); ++j)
        {
            const Unit& b = *inputs[j];
            if (a.field.anchor == b.field.anchor && a.field.offset == b.field.offset)
                continue;
            std::map<unsigned, std::set<unsigned>> branches;
            std::map<unsigned, std::set<unsigned>> reverse;
            std::map<std::pair<unsigned, unsigned>, unsigned> pairs;
            for (std::size_t k = 0; k < a.values.size(); ++k)
            {
                if (a.values[k] == Absent || b.values[k] == Absent)
                    continue;
                branches[a.values[k]].insert(b.values[k]);
                reverse[b.values[k]].insert(a.values[k]);
                ++pairs[{a.values[k], b.values[k]}];
            }
            if (pairs.size() * 2 > a.values.size() || pairs.size() > MessageBudget::Classes)
                continue;
            offer(CompositeRule{a.field, b.field});
            if (a.field.mask != 255 || b.field.mask != 255)
                continue;
            const auto split = [](const auto& entry) { return entry.second.size() >= 2; };
            const auto left = std::ranges::count_if(branches, split);
            const auto right = std::ranges::count_if(reverse, split);
            if (std::max(left, right) < 2 ||
                std::ranges::any_of(pairs, [](const auto& pair) { return pair.second < 2; }))
                continue;
            // Prefer the direction with more distinct refinements if the
            // reverse has only a single split. Cartesian grids remain open.
            const bool invert = left < 2 && right >= 2;
            const Field major = invert ? b.field : a.field;
            const Field minor = invert ? a.field : b.field;
            offer(Hierarchy{major, minor, {}, {}});
            if (j >= 6)
                continue;
            for (std::size_t n = j + 1; n < std::min<std::size_t>(inputs.size(), 6); ++n)
            {
                const Unit& c = *inputs[n];
                if (c.field.mask != 255)
                    continue;
                std::map<std::tuple<unsigned, unsigned, unsigned>, unsigned> leaves;
                for (std::size_t k = 0; k < a.values.size(); ++k)
                    if (a.values[k] != Absent && b.values[k] != Absent && c.values[k] != Absent)
                        ++leaves[{a.values[k], b.values[k], c.values[k]}];
                if (leaves.size() > pairs.size() && leaves.size() <= MessageBudget::Classes &&
                    std::ranges::all_of(leaves, [](const auto& leaf) { return leaf.second >= 2; }))
                    offer(Hierarchy{major, minor, {}, c.field});
            }
        }
    }
}
} // namespace

void Propose(Rows rows, boundary::SearchSummary& search, std::stop_token stop, const Offer& offer)
{
    if (!rows.empty() && !rows.front().restricted)
        offer(LengthGroup{});
    std::vector<Unit> units;
    std::vector<Unit> parts;
    std::vector<std::vector<std::uint64_t>> coordinates;
    for (const Field& field : FieldPositions(rows))
    {
        if (stop.stop_requested())
            return;
        std::vector<std::uint64_t> offsets;
        for (const MessageRecord& row : rows)
        {
            const Reading part = row.Read(field);
            offsets.push_back(part ? part.index + 1 : 0);
        }
        const bool alias = std::ranges::contains(coordinates, offsets);
        Unit unit = Read(rows, field);
        Scalars(rows, unit, alias, offer);
        if (alias)
            continue;
        coordinates.push_back(std::move(offsets));
        if (unit.frequencies.size() > 1 || unit.optional)
        {
            if (unit.frequencies.size() > 4)
            {
                for (const unsigned mask : {15u, 240u})
                {
                    Field part = field;
                    part.mask = static_cast<std::uint8_t>(mask);
                    Unit projected = Read(rows, part);
                    if (projected.frequencies.size() >= 2 && projected.frequencies.size() < unit.frequencies.size())
                        parts.push_back(std::move(projected));
                }
            }
            units.push_back(std::move(unit));
        }
    }
    if (rows.size() >= 8 && !stop.stop_requested())
    {
        units.append_range(std::move(parts));
        Joint(units, search, offer);
    }
}
} // namespace protolens::analysis::message::type
