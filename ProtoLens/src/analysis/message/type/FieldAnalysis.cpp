// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Detect exact field equations and propagate their input lineage.
 */
module protolens.analysis.message.type.fields;

import std;
import protolens.analysis.message.checksum;
import protolens.analysis.message.type.series;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message::type
{
namespace
{
using Rows = std::span<const MessageRecord>;
using Column = FieldSeries;

std::uint64_t Apply(Operation op, std::uint64_t a, std::uint64_t b)
{
    switch (op)
    {
    case Operation::Equal:
        return a;
    case Operation::Add:
    case Operation::RecordLength:
        return a + b;
    case Operation::Multiply:
        return a * b;
    case Operation::Xor:
        return a ^ b;
    case Operation::Mask:
        return a & b;
    case Operation::Shift:
        return a >> b;
    default:
        return 0;
    }
}

bool Disjoint(const Column& a, const Column& b)
{
    return (a.rules & b.rules) && (a.inputs & b.inputs).none();
}

/// Fit literal operations without searching an unbounded constant space.
std::optional<Dependency> Unary(const Column& a, const Column& b, Rows rows)
{
    if (!Disjoint(a, b))
        return {};
    const std::uint64_t modulus = std::uint64_t{1} << (a.width * 8);
    const std::uint64_t maximum = modulus - 1;
    std::int64_t difference = 0;
    std::uint64_t exclusive = 0;
    std::uint64_t mask = 0;
    std::uint64_t cleared = 0;
    std::optional<std::uint64_t> factor;
    std::optional<unsigned> shift;
    bool add = true;
    bool product = true;
    bool bitwise = true;
    bool intersection = true;
    bool shifted = true;
    bool deltas = true;
    bool wrapped = false;
    bool multiplied = false;
    std::size_t pairs = 0;
    std::size_t changes = 0;
    std::size_t adjacent = 0;
    std::size_t moving = 0;
    std::uint32_t first = 0;
    for (std::size_t i = 0; i < rows.size(); ++i)
    {
        if (!a.available[i] || !b.available[i])
            continue;
        const std::uint64_t x = a.values[i];
        const std::uint64_t y = b.values[i];
        const std::int64_t delta = static_cast<std::int64_t>(x) - static_cast<std::int64_t>(y);
        if (!pairs++)
        {
            difference = delta;
            exclusive = x ^ y;
            first = a.values[i];
        }
        changes += x != first;
        add &=
            a.width == b.width ? (static_cast<std::uint64_t>(delta - difference) & maximum) == 0 : delta == difference;
        wrapped |= delta != difference;
        bitwise &= (x ^ y) == exclusive;
        intersection &= (x & y) == x;
        mask |= x;
        cleared |= y & ~x;
        intersection &= !(mask & cleared);
        if (shifted && x)
        {
            if (x >= y)
                shifted = false;
            else if (!shift)
                shift = static_cast<unsigned>(std::bit_width(y) - std::bit_width(x));
        }
        if (shift)
            shifted &= (y >> *shift) == x;
        if (product && y && !factor && !(x % y))
            factor = x / y;
        if (!y && x)
            product = false;
        if (factor)
        {
            const std::uint64_t value = y * *factor;
            product &= (value & maximum) == x && *factor > 1;
            multiplied |= value > maximum;
        }
        else if (y && x % y)
            product = false;
        if (i && a.available[i - 1] && b.available[i - 1] && rows[i].Follows(rows[i - 1]))
        {
            ++adjacent;
            moving += x != a.values[i - 1];
            deltas &= delta == static_cast<std::int64_t>(a.values[i - 1]) - b.values[i - 1];
        }
        if (!add && !product && !bitwise && !intersection && !shifted && !deltas)
            return {};
    }
    if (pairs < 8 || !changes || pairs * 5 < std::min(a.known, b.known) * 3)
        return {};
    Dependency edge{};
    edge.output = a.field;
    edge.input = b.field;
    edge.eligible = edge.matched = pairs;
    if (add)
    {
        edge.operation = difference ? Operation::Add : Operation::Equal;
        edge.constant = difference;
        if (wrapped)
        {
            edge.modulus = modulus;
            edge.constant = static_cast<std::int64_t>(static_cast<std::uint64_t>(difference) & maximum);
        }
    }
    else if (bitwise)
    {
        edge.operation = Operation::Xor;
        edge.constant = static_cast<std::int64_t>(exclusive);
    }
    else if (product && factor)
    {
        edge.operation = Operation::Multiply;
        edge.constant = static_cast<std::int64_t>(*factor);
        edge.modulus = multiplied ? modulus : 0;
    }
    else if (intersection)
    {
        edge.operation = Operation::Mask;
        edge.constant = static_cast<std::int64_t>(mask);
    }
    else if (shifted && shift && *shift)
    {
        // Leading zero outputs can precede the first nonzero exemplar.
        for (std::size_t i = 0; i < rows.size(); ++i)
            if (a.available[i] && b.available[i] && a.values[i] != (b.values[i] >> *shift))
                return {};
        edge.operation = Operation::Shift;
        edge.constant = *shift;
    }
    else if (deltas && adjacent >= 7 && moving >= 4 && adjacent * 2 >= pairs)
    {
        edge.operation = Operation::Delta;
        edge.eligible = edge.matched = adjacent;
    }
    else
        return {};
    return edge;
}

/**
 * @brief Verify full signatures after an inexpensive
 * prefix lookup. Equal signature hashes alone never establish a relation.
 */
std::optional<Dependency> Binary(const Column& a, const Column& b, const Column& c, Operation op)
{
    if (!Disjoint(a, b) || !Disjoint(a, c) || !(a.rules & b.rules & c.rules))
        return {};
    const std::uint64_t modulus = std::uint64_t{1} << (8 * a.width);
    bool wrapped = false;
    std::uint64_t pairs = 0;
    for (std::size_t i = 0; i < a.values.size(); ++i)
    {
        if (!a.available[i] || !b.available[i] || !c.available[i])
            continue;
        const std::uint64_t value = Apply(op, b.values[i], c.values[i]);
        if ((value & (modulus - 1)) != a.values[i])
            return {};
        wrapped |= value >= modulus;
        ++pairs;
    }
    if (pairs < 12 || pairs * 5 < a.values.size() * 4)
        return {};
    Dependency edge{};
    edge.output = a.field;
    edge.input = b.field;
    edge.other = c.field;
    edge.operation = op;
    edge.modulus = wrapped ? modulus : 0;
    edge.eligible = edge.matched = pairs;
    return edge;
}

using Fingerprint = std::array<std::uint32_t, 4>;

template <class TRead> Fingerprint Key(std::size_t count, std::uint64_t maximum, TRead read)
{
    Fingerprint key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<std::uint32_t>(read(i * (count - 1) / (key.size() - 1)) & maximum);
    return key;
}

void Joint(std::span<const Column* const> columns, std::vector<Dependency>& results, boundary::SearchSummary& search,
           std::stop_token stop)
{
    std::size_t budget = 16 * 1024 * 1024;
    for (std::uint32_t width : {1u, 2u, 4u})
    {
        const std::uint64_t maximum = (std::uint64_t{1} << (width * 8)) - 1;
        std::map<Fingerprint, std::vector<const Column*>> index;
        std::vector<const Column*> inputs;
        for (const Column* column : columns)
        {
            if (column->width > width || column->known != column->values.size() ||
                column->changing.count() < column->width)
                continue;
            inputs.push_back(column);
            if (column->width == width)
                index[Key(column->known, maximum, [&](std::size_t i) { return column->values[i]; })].push_back(column);
        }
        if (index.empty())
            continue;
        for (std::size_t i = 0; i < inputs.size(); ++i)
        {
            if (stop.stop_requested())
                return;
            const Column& b = *inputs[i];
            for (const Column* third : std::span(inputs).subspan(i + 1))
            {
                const Column& c = *third;
                if (!Disjoint(b, c))
                    continue;
                for (Operation op : {Operation::Add, Operation::Multiply, Operation::Xor})
                {
                    const Fingerprint key =
                        Key(b.known, maximum, [&](std::size_t k) { return Apply(op, b.values[k], c.values[k]); });
                    const auto match = index.find(key);
                    if (match == index.end())
                        continue;
                    for (const Column* output : match->second)
                    {
                        // XOR can be rewritten with any output. Choose a
                        // single direction to avoid linking the operands.
                        if (op == Operation::Xor && output->field < std::max(b.field, c.field))
                            continue;
                        if (budget < output->known)
                        {
                            search.Limit("DEPENDENCY_VERIFICATION");
                            return;
                        }
                        budget -= output->known;
                        if (const std::optional<Dependency> edge = Binary(*output, b, c, op))
                            results.push_back(*edge);
                    }
                }
            }
        }
    }
}

/**
 * @brief Re-evaluate frozen expressions on a new record, including modular
 * overflow only when it was explicitly present during fitting.
 */
std::optional<bool> Check(const Dependency& edge, const MessageRecord& row, const MessageRecord* previous)
{
    const Reading output = row.Read(edge.output);
    if (!output)
        return {};
    std::uint64_t left = 0;
    std::uint64_t right = static_cast<std::uint64_t>(edge.constant);
    if (edge.operation == Operation::RecordLength)
    {
        const std::optional<std::uint64_t> extent = Extent(row, edge.domain);
        if (!extent)
            return {};
        left = *extent;
    }
    else
    {
        const Reading input = row.Read(*edge.input);
        if (!input || input.Overlaps(output) || !(input.rules & output.rules))
            return {};
        left = input.value;
        if (edge.other)
        {
            const Reading other = row.Read(*edge.other);
            if (!other || other.Overlaps(input) || other.Overlaps(output) ||
                !(input.rules & other.rules & output.rules))
                return {};
            right = other.value;
        }
        if (edge.operation == Operation::Delta)
        {
            if (!previous || !row.Follows(*previous))
                return {};
            const Reading before = previous->Read(edge.output);
            const Reading prior = previous->Read(*edge.input);
            if (!before || !prior)
                return {};
            return static_cast<std::int64_t>(output.value) - before.value ==
                   static_cast<std::int64_t>(input.value) - prior.value;
        }
    }
    const std::uint64_t expected = Apply(edge.operation, left, right);
    return output.value == (edge.modulus ? expected % edge.modulus : expected);
}

Sources ParentInputs(const Column& stream, const Dependency& edge, Rows rows)
{
    if (edge.operation != Operation::Mask && edge.operation != Operation::Shift)
        return stream.changing;
    const std::uint32_t retained =
        edge.operation == Operation::Mask ? static_cast<std::uint32_t>(edge.constant) : ~0u << edge.constant;
    Sources inputs;
    const bool little = stream.field.encoding == Encoding::UInt16LE || stream.field.encoding == Encoding::UInt32LE;
    for (std::uint32_t j = 0; j < stream.width; ++j)
    {
        const unsigned shift = 8 * (little ? j : stream.width - 1 - j);
        if (!(stream.variation & retained & (255u << shift)))
            continue;
        const Field part{stream.field.anchor, stream.field.offset + static_cast<int>(j)};
        for (std::size_t i = 0; i < rows.size(); ++i)
            if (stream.available[i])
                inputs |= Inputs(rows[i], rows[i].Read(part));
    }
    return inputs;
}
} // namespace

FieldAnalysis::FieldAnalysis(Rows rows, Diagnostics& diagnostics, boundary::SearchSummary& search, std::stop_token stop,
                             const checksum::ChecksumDetector* checks)
{
    FieldInventory inventory = InspectFields(rows, diagnostics, stop);
    graph_.marks = std::move(inventory.marks);
    graph_.varying = inventory.varying;
    Checks(rows, diagnostics, checks, stop);
    graph_.varying[SizeSource] = graph_.varying[ChildSource] = 255;
    std::map<Field, const Column*> lookup;
    std::vector<const Column*> columns;
    for (const Column& stream : inventory.series)
    {
        lookup.emplace(stream.field, &stream);
        columns.push_back(&stream);
    }
    std::ranges::stable_sort(columns, {}, [](const Column* stream)
                             { return std::tuple{stream->width, stream->changing.count() < stream->width}; });
    constexpr std::size_t maxColumns = 192;
    constexpr std::size_t maxEdges = 384;
    if (columns.size() > maxColumns)
    {
        columns.resize(maxColumns);
        search.Limit("DEPENDENCY_COLUMNS");
    }
    for (std::size_t i = 0; i < columns.size(); ++i)
    {
        if (stop.stop_requested())
            return;
        const Column& a = *columns[i];
        for (const Column* other : std::span(columns).subspan(i + 1))
        {
            const Column& b = *other;
            if (!Disjoint(a, b))
                continue;
            // Prefer a positive literal for copies with a constant offset.
            // A projection or product is directional, so try both ways.
            const bool forward = a.values.front() >= b.values.front();
            std::optional<Dependency> edge = forward ? Unary(a, b, rows) : Unary(b, a, rows);
            if (!edge)
                edge = forward ? Unary(b, a, rows) : Unary(a, b, rows);
            if (edge)
                diagnostics.dependencies.push_back(std::move(*edge));
        }
    }
    Joint(columns, diagnostics.dependencies, search, stop);
    // Prioritize full, varying words over padded aliases. Only the
    // diagnostic list is capped. All equations still suppress leakage.
    const auto rank = [&](const Dependency& edge)
    {
        const Column& output = *lookup.at(edge.output);
        const bool padded = output.changing.count() < output.width;
        return std::tuple{padded, !edge.other && output.width == 4, edge.operation == Operation::Mask, edge.output};
    };
    std::ranges::stable_sort(diagnostics.dependencies, {}, rank);
    std::set<Field> derived;
    std::size_t id = 0;
    for (Dependency& edge : diagnostics.dependencies)
    {
        edge.id = ++id;
        const Column& output = *lookup.at(edge.output);
        Sources sources;
        if (edge.input)
            sources = ParentInputs(*lookup.at(*edge.input), edge, rows);
        else
            sources.set(SizeSource);
        if (edge.other)
            sources |= lookup.at(*edge.other)->changing;
        if (id <= maxEdges)
            graph_.edges.push_back(sources | output.changing);
        if (edge.input && derived.insert(edge.output).second)
        {
            diagnostics.roles.push_back({edge.output, Role::DerivedField, false, edge.eligible, edge.matched,
                                         edge.constant, 0, "FIELD_EQUATION", output.width});
            graph_.marks.push_back(
                {output.changing, Role::DerivedField, 255, false, output.inputs.count() > output.width});
        }
        for (std::size_t j = 0; j < graph_.parents.size(); ++j)
        {
            if (output.changing[j])
                graph_.parents[j] |= sources;
        }
        graph_.active |= output.changing;
    }
    if (diagnostics.dependencies.size() > maxEdges)
    {
        diagnostics.dependencies.resize(maxEdges);
        search.Limit("DEPENDENCY_EXAMPLES");
    }
    for (std::size_t i = 0; i < graph_.parents.size(); ++i)
        if (graph_.active[i])
            for (Sources& ancestors : graph_.parents)
                if (ancestors[i])
                    ancestors |= graph_.parents[i];
}

Sources FieldAnalysis::Origins(Sources direct) const noexcept
{
    Sources result = direct;
    direct &= graph_.active;
    for (std::size_t i = 0; direct.any(); ++i)
    {
        if (!direct[i])
            continue;
        result |= graph_.parents[i];
        direct.reset(i);
    }
    return result;
}

bool FieldAnalysis::Dependent(Sources left, Sources right) const noexcept
{
    return (Origins(left) & Origins(right)).any();
}

std::uint8_t FieldAnalysis::CounterBits(Sources inputs) const noexcept
{
    std::uint8_t bits = 0;
    inputs.reset(SizeSource);
    for (const Mark& mark : graph_.marks)
        if (mark.confirmed && mark.role == Role::Counter && mark.inputs == inputs && mark.mask != 255)
            bits |= mark.mask;
    return bits;
}

bool FieldAnalysis::Excluded(Sources inputs, std::uint8_t mask) const noexcept
{
    const Sources all = Origins(inputs);
    for (const Mark& mark : graph_.marks)
    {
        if (!mark.confirmed || (all & mark.inputs).none() || (mark.moving && inputs != mark.inputs))
            continue;
        if (mark.mask == 255 || (mask & mark.mask))
            return true;
    }
    return false;
}

bool FieldAnalysis::Confirmed(Sources inputs, Role role, std::uint8_t mask) const noexcept
{
    const Sources all = Origins(inputs);
    inputs.reset(SizeSource);
    return std::ranges::any_of(graph_.marks,
                               [&](const Mark& mark)
                               {
                                   return mark.confirmed && mark.role == role && (mark.inputs & all).any() &&
                                          (!mark.moving || inputs == mark.inputs) && (mark.mask & mask);
                               });
}

bool FieldAnalysis::Annotate(RuleEvidence& evidence, Sources inputs) const
{
    const Field* scalar = std::get_if<Field>(&evidence.rule);
    const unsigned mask = scalar ? scalar->mask : 255;
    const Sources origins = Origins(inputs);
    const auto add = [&](Role role)
    {
        if (std::ranges::contains(evidence.roles, role))
            return;
        evidence.roles.push_back(role);
        if (role == Role::PeriodicIdentifier || role == Role::InterleavedId || role == Role::ChecksumConstraint)
            return;
        evidence.penalty += role == Role::HighEntropy || role == Role::DerivedField || role == Role::SlotId ||
                                    role == Role::FramingPhase
                                ? 6
                                : 18;
    };
    Sources confirmed;
    for (const Mark& mark : graph_.marks)
    {
        Sources physical = inputs;
        physical.reset(SizeSource);
        if ((origins & mark.inputs).none() || !(mask & mark.mask) || (mark.moving && physical != mark.inputs))
            continue;
        const bool projected = (mark.role == Role::Counter || mark.role == Role::Sequence) &&
                               (mask != 255 || inputs != mark.inputs || !scalar);
        add(projected ? Role::CounterProjection : mark.role);
        if (mark.confirmed && (mask & ~mark.mask) == 0)
            confirmed |= mark.inputs;
        if (mark.confirmed && projected && (inputs & mark.inputs).none())
            for (std::size_t i = 0; i < graph_.parents.size(); ++i)
                if (physical[i] && (graph_.parents[i] & mark.inputs).any())
                    confirmed.set(i);
    }
    for (std::size_t i = 0; i < graph_.edges.size() && evidence.dependencies.size() < 16; ++i)
        if ((inputs & graph_.edges[i]).any())
            evidence.dependencies.push_back(i + 1);
    Sources changing = inputs;
    for (std::size_t i = 0; i < graph_.varying.size(); ++i)
        if (!(graph_.varying[i] & mask))
            changing.reset(i);
    return changing.any() && (changing & ~confirmed).none() && !inputs[SizeSource] && !inputs[ChildSource];
}

void DependencyVerifier::Observe(const MessageRecord& row)
{
    if (dependencies_.empty())
        return;
    for (Dependency& edge : dependencies_)
    {
        const std::optional<bool> match = Check(edge, row, previous_ ? &*previous_ : nullptr);
        if (!match)
            continue;
        ++edge.checks;
        edge.hits += *match;
        if (!*match && edge.failures.size() < MessageBudget::Failures)
            edge.failures.push_back(row.raw);
    }
    if (std::ranges::any_of(dependencies_, [](const Dependency& edge) { return edge.operation == Operation::Delta; }))
        previous_ = row;
}
} // namespace protolens::analysis::message::type
