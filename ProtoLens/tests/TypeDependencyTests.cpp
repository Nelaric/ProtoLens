// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify unpruned roles and direct and transitive exclusions.
 */
import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.fields;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::type;
using Rows = std::vector<MessageRecord>;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed on line {}", where.function_name(), where.line()));
}

MessageRecord& Append(Rows& rows, const std::vector<unsigned>& values)
{
    MessageRecord& row = rows.emplace_back();
    row.ordinal = rows.size();
    row.validation = rows.size() > 128;
    row.length = values.size();
    row.raw = {128 * row.ordinal, 128 * row.ordinal + values.size()};
    row.rules = 1;
    for (unsigned byte : values)
    {
        const std::size_t i = row.wire.size();
        row.symbols.at(i) = {row.raw.begin + i, 1, 1, static_cast<std::byte>(byte), true};
        row.wire.push_back(static_cast<std::byte>(byte));
    }
    return row;
}

Field At(int offset, Encoding encoding = Encoding::UInt8, std::uint8_t mask = 255)
{
    return {Anchor::RecordStart, offset, encoding, mask};
}

void CounterExample()
{
    Rows rows;
    for (unsigned b = 0; b < 4096; ++b)
    {
        const unsigned a = b + 13470;
        std::vector<unsigned> bytes(32);
        bytes[4] = a >> 8;
        bytes[5] = a & 255;
        bytes[28] = b >> 8;
        bytes[29] = b & 255;
        Append(rows, bytes).validation = b >= 3072;
    }
    Diagnostics report;
    boundary::SearchSummary search;
    const FieldAnalysis analysis(std::span(rows).first(3072), report, search, {});
    const Field a = At(4, Encoding::UInt16BE);
    const Field b = At(28, Encoding::UInt16BE);
    const auto derived = std::ranges::find_if(
        report.dependencies, [&](const Dependency& edge)
        { return edge.output == a && edge.input == b && edge.operation == Operation::Add && edge.constant == 13470; });
    Check(derived != report.dependencies.end() && !derived->modulus && derived->matched == 3072);
    Check(std::ranges::any_of(
        report.roles, [&](const RoleEvidence& role)
        { return role.field == b && role.role == Role::Counter && role.confirmed && role.step == 1; }));
    const Field left = At(5, Encoding::UInt8, 240);
    const Field right = At(29, Encoding::UInt8, 240);
    const Selection x = Select(left, rows.front());
    const Selection y = Select(right, rows.front());
    Check(!x.Uses(rows.front().Read(right)) && analysis.Dependent(x.inputs, y.inputs));
    RuleEvidence selector{};
    selector.rule = left;
    Check(analysis.Annotate(selector, x.inputs));
    Check(std::ranges::contains(selector.roles, Role::CounterProjection));
    DependencyVerifier verifier(report.dependencies);
    unsigned naive = 0;
    for (const MessageRecord& row : std::span(rows).subspan(3072))
    {
        verifier.Observe(row);
        naive += ((row.Read(right).value + 160) & 255) == row.Read(left).value;
    }
    Check(naive == 896 && derived->hits == 1024 && derived->checks == 1024);
    rows.back().symbols[5].value ^= std::byte{1};
    verifier.Observe(rows.back());
    Check(derived->hits == 1024 && derived->checks == 1025 && derived->failures.size() == 1);
    Check(derived->failures.front().begin == rows.back().raw.begin);
}

void Equations()
{
    for (Operation op : {Operation::Equal, Operation::Add, Operation::Multiply, Operation::Xor, Operation::Mask,
                         Operation::Shift, Operation::Delta})
    {
        Rows rows;
        for (unsigned i = 0; i < 100; ++i)
        {
            const unsigned b = (i * 17) % 61;
            unsigned a = b;
            switch (op)
            {
            case Operation::Add:
                a = b + 17;
                break;
            case Operation::Multiply:
                a = b * 3;
                break;
            case Operation::Xor:
                a = b ^ 22;
                break;
            case Operation::Mask:
                a = b & 29;
                break;
            case Operation::Shift:
                a = b >> 2;
                break;
            case Operation::Delta:
                a = b + (i < 50 ? 10 : 20);
                break;
            default:
                break;
            }
            Append(rows, {a, b}).context.session = i < 50 ? 1 : 2;
        }
        Diagnostics report;
        boundary::SearchSummary search;
        const FieldAnalysis analysis(rows, report, search, {});
        Check(std::ranges::any_of(report.dependencies, [&](const Dependency& edge) { return edge.operation == op; }));
        Check(analysis.Dependent(Sources{}.set(0), Sources{}.set(1)));
        DependencyVerifier verifier(report.dependencies);
        for (const MessageRecord& row : rows)
            verifier.Observe(row);
        for (const Dependency& edge : report.dependencies)
            Check(edge.hits == edge.checks && edge.checks == (op == Operation::Delta ? 98 : 100));
    }
    for (Operation op : {Operation::Add, Operation::Multiply, Operation::Xor})
    {
        Rows rows;
        for (unsigned i = 0; i < 256; ++i)
        {
            const unsigned b = i & 15;
            const unsigned c = i >> 4;
            const unsigned a = op == Operation::Add ? b + c : op == Operation::Multiply ? b * c : b ^ c;
            Append(rows, {b, c, a});
        }
        Diagnostics report;
        boundary::SearchSummary search;
        const FieldAnalysis analysis(rows, report, search, {});
        Check(std::ranges::any_of(report.dependencies, [&](const Dependency& edge)
                                  { return edge.operation == op && edge.other && edge.output == At(2); }));
        Check(analysis.Dependent(Sources{}.set(0), Sources{}.set(2)));
        Check(analysis.Dependent(Sources{}.set(1), Sources{}.set(2)));
        Check(!analysis.Dependent(Sources{}.set(0), Sources{}.set(1)));
    }
}

void AlternativeRoles()
{
    Rows rows;
    std::mt19937 random{423};
    for (unsigned i = 0; i < 128; ++i)
    {
        const unsigned sec = 1700000000u + i;
        const unsigned size = 12 + i % 5;
        std::vector<unsigned> bytes{
            sec >> 24,  (sec >> 16) & 255,           (sec >> 8) & 255, sec & 255,      (i / 32) + 10,
            i % 4 + 30, (random() & 224) | (i & 31), size - 2,         random() & 255, random() & 255};
        bytes.resize(size - 1);
        bytes.push_back(std::accumulate(bytes.begin(), bytes.end(), 0u) & 255);
        MessageRecord& row = Append(rows, bytes);
        row.context.session = i / 32 + 1;
        row.context.source = i % 4 + 1;
        row.context.timestamp = static_cast<std::uint64_t>(sec) * 1000000000;
    }
    Diagnostics report;
    boundary::SearchSummary search;
    const FieldAnalysis analysis(rows, report, search, {});
    for (Role role : {Role::Timestamp, Role::SessionId, Role::EndpointId, Role::Length, Role::Checksum,
                      Role::HighEntropy, Role::Counter})
        Check(std::ranges::any_of(report.roles,
                                  [&](const RoleEvidence& evidence) {
                                      return evidence.role == role && (evidence.confirmed || role == Role::HighEntropy);
                                  }));
    Check(analysis.Dependent(Sources{}.set(7), Sources{}.set(SizeSource)));
    Check(!analysis.Excluded(Sources{}.set(6), 224));
    Check(analysis.Excluded(Sources{}.set(6), 31));
    for (MessageRecord& row : rows)
        row.ordinal *= 10;
    Diagnostics gapped;
    const FieldAnalysis sampled(rows, gapped, search, {});
    Check(std::ranges::none_of(gapped.roles, [](const RoleEvidence& role)
                               { return role.role == Role::Counter || role.role == Role::Sequence; }));
}
} // namespace

/// Run the deterministic regression suite.
int main()
try
{
    CounterExample();
    Equations();
    AlternativeRoles();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
