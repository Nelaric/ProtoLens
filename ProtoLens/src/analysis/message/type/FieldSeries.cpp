// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Find counters, clocks, size fields and aggregate check bytes.
 */
module protolens.analysis.message.type.series;

import std;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::type
{
std::optional<std::uint64_t> Extent(const MessageRecord& row, std::string_view domain)
{
    if (domain == "WIRE")
        return row.raw.Size();
    if (domain == "LOGICAL")
        return row.length;
    if (domain == "BODY" && row.fieldEnd && row.length >= row.fieldEnd)
        return row.length - row.fieldEnd;
    if (domain == "PAYLOAD" && row.payloadStart && row.length >= *row.payloadStart)
        return row.length - *row.payloadStart;
    return {};
}

namespace
{
using Rows = std::span<const MessageRecord>;

bool Little(Encoding encoding)
{
    return encoding == Encoding::UInt16LE || encoding == Encoding::UInt32LE;
}

std::uint32_t Width(Encoding encoding)
{
    return encoding == Encoding::UInt8 ? 1 : encoding <= Encoding::UInt16BE ? 2 : 4;
}

FieldSeries Collect(Rows rows, Field field)
{
    FieldSeries stream{};
    stream.field = field;
    stream.width = Width(field.encoding);
    stream.rules = ~0ull;
    stream.values.resize(rows.size());
    stream.available.resize(rows.size());
    std::unordered_set<std::uint32_t> distinct;
    std::uint32_t first = 0;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        const Reading reading = rows[i].Read(field);
        if (!reading)
            continue;
        stream.rules &= reading.rules;
        stream.values[i] = reading.value;
        stream.available[i] = 1;
        if (!stream.known++)
            first = reading.value;
        stream.variation |= first ^ reading.value;
        distinct.insert(reading.value);
        stream.inputs |= Inputs(rows[i], reading);
    }
    stream.distinct = distinct.size();
    if (stream.width == 1)
        stream.changing = stream.inputs;
    else if (stream.variation)
    {
        for (std::uint32_t j = 0; j < stream.width; ++j)
        {
            const unsigned shift = 8 * (Little(field.encoding) ? j : stream.width - 1 - j);
            if (!(stream.variation & (255u << shift)))
                continue;
            const Field part{field.anchor, field.offset + static_cast<int>(j)};
            for (std::size_t i = 0; i < rows.size(); ++i)
                if (stream.available[i])
                    stream.changing |= Inputs(rows[i], rows[i].Read(part));
        }
    }
    return stream;
}

/// Signed shortest modular distance, including descending counters.
std::int64_t Difference(std::uint64_t current, std::uint64_t previous, std::uint64_t modulus)
{
    const std::uint64_t delta = (current + modulus - previous) % modulus;
    return static_cast<std::int64_t>(delta) - (delta > modulus / 2 ? static_cast<std::int64_t>(modulus) : 0);
}

std::optional<RoleEvidence> Sequence(Rows rows, const FieldSeries& stream, unsigned mask)
{
    const std::uint64_t modulus = static_cast<std::uint64_t>(mask) + 1;
    std::map<std::int64_t, std::uint64_t> histogram;
    std::uint64_t adjacent = 0;
    std::uint64_t positive = 0;
    std::uint64_t negative = 0;
    std::uint64_t wraps = 0;
    std::uint64_t repeats = 0;
    std::uint64_t shortSteps = 0;
    std::set<unsigned> distinct;
    for (std::size_t i = 1; i < rows.size(); ++i)
    {
        if (!stream.available[i] || !stream.available[i - 1] || !rows[i].Follows(rows[i - 1]))
            continue;
        const unsigned a = stream.values[i - 1] & mask;
        const unsigned b = stream.values[i] & mask;
        distinct.insert(a);
        distinct.insert(b);
        ++adjacent;
        const std::int64_t delta = Difference(b, a, modulus);
        if (!delta)
        {
            ++repeats;
            continue;
        }
        ++histogram[delta];
        shortSteps += std::abs(delta) <= 255;
        positive += delta > 0;
        negative += delta < 0;
        wraps += (delta > 0 && a > b) || (delta < 0 && a < b);
    }
    const std::uint64_t changes = adjacent - repeats;
    if (changes < 7 || distinct.size() < 6)
        return {};
    const auto& [step, matching] =
        *std::ranges::max_element(histogram, {}, [](const auto& item) { return item.second; });
    const std::uint64_t directed = std::max(positive, negative);
    const bool regular = Rate(matching, changes) >= 0.9;
    const bool ordered = Rate(directed, changes) >= 0.94 && wraps * 4 <= changes;
    if ((!regular && !ordered) || repeats > changes * 8)
        return {};
    const bool confirmed =
        changes >= 15 && distinct.size() >= 8 &&
        ((regular && matching * 50 >= changes * 49 && changes * 3 >= adjacent) ||
         (ordered && directed == changes && shortSteps * 20 >= changes * 19 && distinct.size() * 2 >= stream.known));
    Field field = stream.field;
    if (stream.width == 1)
        field.mask = static_cast<std::uint8_t>(mask);
    return RoleEvidence{
        field, regular ? Role::Counter : Role::Sequence,    confirmed,   changes, regular ? matching : directed, step,
        wraps, regular ? "MODULAR_STEP" : "ORDERED_DELTAS", stream.width};
}

/**
 * @brief Some counters advance once per request/response cycle. Require exact
 * agreement in every contiguous lane and many distinct values, so an
 * alternating pair of type codes cannot qualify as an interleaved clock.
 */
std::optional<RoleEvidence> Interleaved(Rows rows, const FieldSeries& stream, unsigned mask)
{
    if (rows.size() < 32 || stream.width != 1 || stream.distinct < 12)
        return {};
    for (std::size_t lag = 2; lag <= 8; ++lag)
    {
        std::optional<std::int64_t> step;
        std::size_t compared = 0;
        std::size_t wraps = 0;
        std::size_t run = 0;
        std::set<unsigned> values;
        bool exact = true;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            if (!i || !rows[i].Follows(rows[i - 1]) || !stream.available[i - 1])
                run = 0;
            if (!stream.available[i] || run++ < lag)
                continue;
            const unsigned a = stream.values[i - lag] & mask;
            const unsigned b = stream.values[i] & mask;
            const std::int64_t difference = Difference(b, a, mask + 1);
            if (!difference || std::abs(difference) > 8 || (step && *step != difference))
            {
                exact = false;
                break;
            }
            ++compared;
            values.insert(b);
            wraps += (difference > 0 && b < a) || (difference < 0 && b > a);
            step = difference;
        }
        if (exact && step && compared >= 24 && values.size() >= 12)
        {
            Field field = stream.field;
            field.mask = static_cast<std::uint8_t>(mask);
            return RoleEvidence{field,    Role::Counter, true,  compared,
                                compared, *step,         wraps, std::format("INTERLEAVED_STEP_{}", lag)};
        }
    }
    return {};
}

std::optional<RoleEvidence> Clock(Rows rows, const FieldSeries& stream, bool wide, Sources& inputs)
{
    if (stream.width != 4)
        return {};
    Field next = stream.field;
    next.offset += 4;
    std::uint64_t near = 0;
    std::uint64_t timed = 0;
    std::uint64_t known = 0;
    std::uint64_t pairs = 0;
    std::uint64_t changes = 0;
    std::uint64_t last = 0;
    std::uint64_t scale = 0;
    bool previous = false;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (!stream.available[i])
        {
            previous = false;
            continue;
        }
        std::uint64_t value = stream.values[i];
        if (wide)
        {
            const Reading part = rows[i].Read(next);
            if (!part || !(part.rules & stream.rules))
                return {};
            inputs |= Inputs(rows[i], part);
            value =
                Little(stream.field.encoding) ? (std::uint64_t{part.value} << 32) | value : (value << 32) | part.value;
        }
        if (!scale)
            scale = value >= 900000000000000000ull ? 1
                    : value >= 900000000000000ull  ? 1000
                    : value >= 900000000000ull     ? 1000000
                                                   : 1000000000;
        // Plausible Unix times are weak evidence. Only agreement with
        // independent capture time can confirm a timestamp.
        if (value < 946684800000000000ull / scale || value > 4102444800000000000ull / scale)
            return {};
        const std::uint64_t ns = value * scale;
        if (previous && rows[i].Follows(rows[i - 1]))
        {
            ++pairs;
            if (ns < last || ns - last > 86400000000000ull)
                return {};
            changes += ns != last;
        }
        if (rows[i].context.timestamp)
        {
            const std::uint64_t stamp = *rows[i].context.timestamp;
            ++timed;
            near += std::max(ns, stamp) - std::min(ns, stamp) <= 2000000000ull;
        }
        ++known;
        previous = true;
        last = ns;
    }
    if (known < 8 || (changes < 2 && timed < 8))
        return {};
    const std::string basis = scale == 1         ? "UNIX_NS"
                              : scale == 1000    ? "UNIX_US"
                              : scale == 1000000 ? "UNIX_MS"
                                                 : "UNIX_S";
    return RoleEvidence{
        stream.field, Role::Timestamp, timed >= 8 && near == timed, timed ? timed : pairs, timed ? near : pairs, 0, 0,
        basis,        wide ? 8u : 4u};
}

std::optional<RoleEvidence> Identity(Rows rows, const FieldSeries& stream, bool session)
{
    std::map<unsigned, std::pair<std::uint32_t, std::size_t>> groups;
    std::set<std::uint32_t> unique;
    std::uint64_t covered = 0;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        const unsigned id = session ? rows[i].context.session : rows[i].context.source;
        if (!id || !stream.available[i])
            continue;
        std::pair<std::uint32_t, std::size_t>& group = groups[id];
        if (!group.second)
        {
            group.first = stream.values[i];
            if (!unique.insert(group.first).second)
                return {};
        }
        if (group.first != stream.values[i])
            return {};
        ++group.second;
        ++covered;
    }
    if (groups.size() < 2 || covered < 8 ||
        std::ranges::any_of(groups, [](const auto& group) { return group.second.second < 2; }))
        return {};
    return RoleEvidence{stream.field,
                        session ? Role::SessionId : Role::EndpointId,
                        covered == stream.known && groups.size() >= 3 && covered >= 16,
                        covered,
                        covered,
                        0,
                        0,
                        session ? "SESSION" : "SOURCE",
                        stream.width};
}

std::optional<Dependency> Length(Rows rows, const FieldSeries& stream)
{
    for (std::string_view basis : {"LOGICAL", "WIRE", "BODY", "PAYLOAD"})
    {
        std::optional<std::int64_t> adjustment;
        bool exact = true;
        for (std::size_t i = 0; i < rows.size(); ++i)
        {
            if (!stream.available[i])
                continue;
            const std::optional<std::uint64_t> extent = Extent(rows[i], basis);
            if (!extent || !std::in_range<std::int64_t>(*extent))
            {
                exact = false;
                break;
            }
            const std::int64_t delta = static_cast<std::int64_t>(stream.values[i]) - static_cast<std::int64_t>(*extent);
            if (adjustment && *adjustment != delta)
            {
                exact = false;
                break;
            }
            adjustment = delta;
        }
        if (exact && adjustment)
        {
            Dependency equation{};
            equation.output = stream.field;
            equation.operation = Operation::RecordLength;
            equation.constant = *adjustment;
            equation.domain = basis;
            equation.eligible = equation.matched = stream.known;
            return equation;
        }
    }
    return {};
}

/// Try only explicitly enumerated, non-cryptographic wire checks.
std::optional<RoleEvidence> CheckBytes(Rows rows, const FieldSeries& stream)
{
    if (stream.distinct < 6 || stream.known < 12)
        return {};
    std::array<bool, 5> candidates{true, true, true, true, true};
    std::uint64_t checked = 0;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        const MessageRecord& row = rows[i];
        if (!stream.available[i] || row.opaque || row.length > MessageBudget::RepeatBytes ||
            row.length < stream.width + 2)
            continue;
        const Reading reading = row.Read(stream.field);
        std::uint32_t sum = 0;
        std::uint32_t folded = 0;
        std::uint32_t crc16 = 0xffff;
        std::uint32_t crc32 = 0xffffffff;
        for (std::size_t j = 0; j < row.length; ++j)
        {
            if (j >= reading.index && j - reading.index < stream.width)
                continue;
            const Symbol* symbol = row.At(j);
            if (row.logical.size() != row.length && (!symbol || !symbol->known))
                return {};
            const unsigned byte =
                std::to_integer<unsigned>(row.logical.size() == row.length ? row.logical[j] : symbol->value);
            sum += byte;
            folded ^= byte;
            if (stream.width == 2)
            {
                crc16 ^= byte << 8;
                for (int bit = 0; bit < 8; ++bit)
                    crc16 = (crc16 & 0x8000) ? (crc16 << 1) ^ 0x1021 : crc16 << 1;
            }
            else if (stream.width == 4)
            {
                crc32 ^= byte;
                for (int bit = 0; bit < 8; ++bit)
                    crc32 = (crc32 & 1) ? (crc32 >> 1) ^ 0xedb88320 : crc32 >> 1;
            }
        }
        const std::uint32_t expected = stream.values[i];
        const std::uint32_t mask = *stream.field.CounterMaximum();
        candidates[0] &= (sum & mask) == expected;
        candidates[1] &= ((0u - sum) & mask) == expected;
        candidates[2] &= stream.width == 1 && folded == expected;
        candidates[3] &= stream.width == 2 && (crc16 & 0xffff) == expected;
        candidates[4] &= stream.width == 4 && ~crc32 == expected;
        if (std::ranges::none_of(candidates, std::identity{}))
            return {};
        ++checked;
    }
    if (checked < 12 || checked * 5 < stream.known * 4)
        return {};
    constexpr std::array names{"SUM", "NEGATIVE_SUM", "XOR", "CRC16_CCITT_FALSE", "CRC32_IEEE"};
    const std::size_t index = std::ranges::find(candidates, true) - candidates.begin();
    return RoleEvidence{stream.field, Role::Checksum, checked >= 16 && stream.distinct >= 8, checked, checked, 0, 0,
                        names[index], stream.width};
}

void Inspect(Rows rows, const FieldSeries& stream, FieldInventory& inventory, Diagnostics& report)
{
    const auto mark = [&](RoleEvidence observation, Sources sources)
    {
        inventory.marks.push_back({sources, observation.role, observation.field.mask, observation.confirmed,
                                   stream.inputs.count() > stream.width});
        report.roles.push_back(std::move(observation));
    };
    if (stream.width == 4)
    {
        for (const bool wide : {false, true})
        {
            Sources inputs = stream.changing;
            if (const std::optional<RoleEvidence> clock = Clock(rows, stream, wide, inputs))
                mark(*clock, inputs);
        }
    }
    if (stream.distinct < 2 || stream.known < 8)
        return;
    if (const std::optional<Dependency> length = Length(rows, stream))
    {
        Dependency& edge = report.dependencies.emplace_back(*length);
        edge.id = report.dependencies.size();
        mark({stream.field, Role::Length, stream.distinct >= 3 && stream.known >= 16 && std::abs(edge.constant) <= 4096,
              stream.known, stream.known, edge.constant, 0, edge.domain, stream.width},
             stream.changing);
    }
    if (const std::optional<RoleEvidence> check = CheckBytes(rows, stream))
        mark(*check, stream.changing);
    if (stream.width > 1 && stream.changing.count() == 1)
        return;
    for (const bool session : {true, false})
        if (const std::optional<RoleEvidence> identity = Identity(rows, stream, session))
            mark(*identity, stream.changing);
    if (const std::optional<RoleEvidence> step = Sequence(rows, stream, *stream.field.CounterMaximum()))
    {
        // In a wider word a byte that changes only between sessions
        // contributes no evidence of advancement within a sequence.
        Sources advancing;
        for (std::size_t i = 1; i < rows.size(); ++i)
        {
            if (!rows[i].Follows(rows[i - 1]) || !stream.available[i] || !stream.available[i - 1])
                continue;
            // A mismatching transition may touch other fields in this
            // window. Only the measured step can establish a projection.
            if (step->role == Role::Counter && Difference(stream.values[i], stream.values[i - 1],
                                                          std::uint64_t{1} << (stream.width * 8)) != step->step)
                continue;
            for (std::uint32_t j = 0; j < stream.width; ++j)
            {
                const unsigned shift = 8 * (Little(stream.field.encoding) ? j : stream.width - 1 - j);
                if (((stream.values[i] ^ stream.values[i - 1]) >> shift) & 255)
                    advancing |=
                        Inputs(rows[i], rows[i].Read({stream.field.anchor, stream.field.offset + static_cast<int>(j)}));
            }
        }
        mark(*step, advancing);
    }
    else if (stream.width == 1)
    {
        // A changing opcode in the high bits must survive a low counter.
        for (unsigned mask : {255u, 127u, 63u, 31u, 15u, 7u})
        {
            if (const std::optional<RoleEvidence> lane = Interleaved(rows, stream, mask))
            {
                mark(*lane, stream.changing);
                break;
            }
            const std::optional<RoleEvidence> projection = Sequence(rows, stream, mask);
            if (projection && projection->role == Role::Counter && projection->confirmed &&
                (projection->wraps || projection->eligible >= mask))
            {
                mark(*projection, stream.changing);
                break;
            }
        }
    }
    if (stream.width != 1 || stream.known < 24 || stream.distinct < 16)
        return;
    std::array<unsigned, 256> histogram{};
    for (std::size_t i = 0; i < rows.size(); ++i)
        if (stream.available[i])
            ++histogram[stream.values[i]];
    double entropy = 0;
    for (unsigned n : histogram)
    {
        if (n)
        {
            const double p = Rate(n, stream.known);
            entropy -= p * std::log2(p);
        }
    }
    if (entropy >= 0.88 * std::log2(static_cast<double>(std::min<std::size_t>(stream.known, 256))))
        mark({stream.field, Role::HighEntropy, false, stream.known, stream.distinct, 0, 0, "BYTE_ENTROPY"},
             stream.changing);
}
} // namespace

FieldInventory InspectFields(std::span<const MessageRecord> rows, Diagnostics& diagnostics, std::stop_token stop)
{
    FieldInventory inventory;
    if (rows.empty())
        return inventory;
    std::vector<std::vector<std::uint64_t>> coordinates;
    for (Field field : FieldPositions(rows))
    {
        if (stop.stop_requested())
            break;
        std::vector<std::uint64_t> positions;
        positions.reserve(rows.size());
        for (const MessageRecord& row : rows)
        {
            const Reading reading = row.Read(field);
            positions.push_back(reading ? reading.index + 1 : 0);
        }
        if (std::ranges::contains(coordinates, positions))
            continue;
        coordinates.push_back(std::move(positions));
        for (Encoding encoding :
             {Encoding::UInt8, Encoding::UInt16BE, Encoding::UInt16LE, Encoding::UInt32BE, Encoding::UInt32LE})
        {
            field.encoding = encoding;
            if (field.anchor == Anchor::RecordEnd && -field.offset < static_cast<int>(Width(encoding)))
                continue;
            FieldSeries stream = Collect(rows, field);
            if (!stream.rules || stream.known < std::min<std::size_t>(rows.size(), 8))
                continue;
            if (stream.width == 1)
            {
                for (std::size_t i = 0; i < stream.inputs.size(); ++i)
                    if (stream.inputs[i])
                        inventory.varying[i] |= static_cast<std::uint8_t>(stream.variation);
            }
            Inspect(rows, stream, inventory, diagnostics);
            if (stream.distinct > 1 && stream.known >= 8)
                inventory.series.push_back(std::move(stream));
        }
    }
    return inventory;
}
} // namespace protolens::analysis::message::type
