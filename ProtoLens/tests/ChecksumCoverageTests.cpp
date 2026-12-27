// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify absolute ranges, active guards, unknowns and long inputs.
 */
import std;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.record;
import protolens.analysis.message.checksum.coverage;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::boundary;
using namespace protolens::analysis::message::checksum;

void Check(bool ok, std::source_location where = std::source_location::current())
{
    if (!ok)
        throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
}

std::size_t Index(std::string_view name)
{
    return std::ranges::find(Profiles(), name, &Profile::name) - Profiles().begin();
}

MessageRecord Row(std::initializer_list<unsigned> bytes)
{
    MessageRecord row;
    row.length = bytes.size();
    row.raw = {100, 100 + bytes.size()};
    row.rules = 1;
    for (unsigned n : bytes)
    {
        const std::size_t i = row.wire.size();
        row.wire.push_back(static_cast<std::byte>(n));
        row.symbols[i] = {100 + i, 1, 1, row.wire.back(), true};
    }
    return row;
}

void Domains()
{
    MessageRecord row = Row({3, 0x10, 0x7d, 0x7d, 0x20, 0xad, 13, 10});
    row.overhead = 1;
    row.length = 7;
    row.payloadStart = row.fieldEnd = row.fieldWidth = 1;
    row.payloadRules = row.fieldRules = 1;
    constexpr std::array trailer{std::byte{13}, std::byte{10}};
    std::vector<FramingRule> rules{EscapedLengthRule{LengthFieldRule{{0, IntegerEncoding::UInt8}, {1, 4}},
                                                     {EscapeMode::Doubled, std::byte{125}, {}},
                                                     0,
                                                     BytePattern(trailer)}};
    CoverageReader reader(row, rules);
    ChecksumRule rule;
    rule.location = {Base::TrailerStart, -1};
    rule.coverage = {{Base::FieldEnd}, {Base::PayloadEnd}};
    rule.domain = Domain::Logical;
    const Comparison logical = reader.Evaluate(rule).value();
    Check(logical.state == Outcome::Match && logical.computed == 0xad);
    Check(logical.raw.begin == 105 && logical.raw.end == 106);
    Check(logical.parts[0].begin == 101 && logical.parts[0].end == 105 && logical.bytes == 3);
    rule.domain = Domain::Wire;
    const Comparison wire = reader.Evaluate(rule).value();
    Check(wire.state == Outcome::Mismatch && wire.computed == 0x2a && wire.bytes == 4);

    row.opaque = true;
    std::get<EscapedLengthRule>(rules.front()).escape.mode = EscapeMode::Prefix;
    CoverageReader opaque(row, rules);
    rule.domain = Domain::Logical;
    Check(opaque.Evaluate(rule)->state == Outcome::Unknown);
    rule.coverage.begin = {Base::PayloadStart, 2};
    Check(opaque.Evaluate(rule)->computed == 0x20);

    MessageRecord child = Row({0x7d, 0x7d, 0x20, 0x9d});
    child.layer =
        std::make_shared<LayerImage>(LayerImage{{std::byte{125}, std::byte{32}, std::byte{157}}, {0, 2, 3, 4}, {}});
    child.length = 3;
    child.overhead = 1;
    CoverageReader inner(child, {});
    rule = {};
    rule.domain = Domain::LayerWire;
    const Comparison result = inner.Evaluate(rule).value();
    Check(result.state == Outcome::Match && result.raw.begin == 103 && result.parts[0].end == 103);
    rule.domain = Domain::Wire;
    Check(inner.Evaluate(rule)->state == Outcome::Mismatch);
}

void Expressions()
{
    MessageRecord row = Row({0x80, 1, 1, 2, 0xff, 3, 4, '0', 'A'});
    row.fieldEnd = row.fieldWidth = 2;
    row.fieldRules = 1;
    CoverageReader reader(row, {});
    ChecksumRule rule;
    rule.storage = Storage::AsciiHex;
    rule.location = {Base::RecordEnd, -2};
    rule.coverage = {{Base::FieldEnd}, {Base::FieldEnd, 2}};
    rule.second = Interval{{Base::FieldEnd, 3}, {Base::ChecksumStart}};
    Check(reader.Evaluate(rule)->state == Outcome::Match);
    rule.second->begin.offset = 1;
    Check(reader.Evaluate(rule)->state == Outcome::Invalid);
    rule.second->begin.offset = 3;
    rule.condition = {Test::MaskSet, {Anchor::FieldEnd}, 2};
    Check(reader.Evaluate(rule)->state == Outcome::NotApplicable);
    rule.condition.test = Test::MaskClear;
    Check(reader.Evaluate(rule)->state == Outcome::Match);
    rule.location.offset = -1;
    Check(reader.Evaluate(rule)->state == Outcome::Missing);
    rule.location.offset = -2;
    rule.condition = {Test::Equal, {Anchor::RecordEnd, -1}, 'A'};
    Check(reader.Evaluate(rule)->state == Outcome::Invalid);

    rule = {};
    rule.profile = Index("CRC-8/SMBUS");
    row = Row({1, 2, 0, 4, 5});
    rule.location = {Base::RecordStart, 2};
    Accumulator sum(Profiles()[rule.profile]);
    sum.Update(row.wire);
    row.wire[2] = static_cast<std::byte>(sum.Finish());
    CoverageReader interior(row, {});
    rule.treatment = Treatment::ZeroFill;
    Check(interior.Evaluate(rule)->state == Outcome::Match);
    rule.treatment = Treatment::Exclude;
    Check(interior.Evaluate(rule)->state == Outcome::Mismatch);

    row = Row({'1', '2', '3', '4', '5', '6', '7', '8', '9', 0x26, 0x39, 0xf4, 0xcb});
    rule.profile = Index("CRC-32/ISO-HDLC");
    rule.storage = Storage::Little;
    rule.location = {Base::RecordEnd, -4};
    rule.treatment = Treatment::IncludeResidue;
    const Comparison included = CoverageReader(row, {}).Evaluate(rule).value();
    Check(included.state == Outcome::Match && included.residue == 0xdebb20e3);
}

void Large()
{
    struct Fixture
    {
        std::filesystem::path path =
            std::filesystem::temp_directory_path() / std::format("checksum-{}.bin", std::random_device{}());
        ~Fixture()
        {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    } fixture;
    for (const std::size_t size : {1025u, 1048591u})
    {
        std::vector<std::byte> bytes(size, std::byte{1});
        bytes.back() = static_cast<std::byte>((size - 1) & 255);
        std::ofstream output(fixture.path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), size);
        output.close();
        Check(output.good());
        const InputFile file = InputFile::Open(fixture.path).value();
        MessageRecord row;
        row.rules = 1;
        row.raw = {0, size};
        row.length = size;
        row.wire.assign(bytes.begin(), bytes.begin() + 32);
        const ChecksumRule rule;
        const Comparison check = CoverageReader(row, {}, &file).Evaluate(rule).value();
        Check(check.state == Outcome::Match && check.bytes == size - 1);
        std::stop_source cancel;
        cancel.request_stop();
        Check(!CoverageReader(row, {}, &file, cancel.get_token()).Evaluate(rule));
    }
}
} // namespace

/// Verify checksum range resolution on in-memory and streaming sources.
int main()
try
{
    Domains();
    Expressions();
    Large();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
