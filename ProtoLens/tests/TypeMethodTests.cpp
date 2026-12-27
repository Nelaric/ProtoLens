// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise all field and independent structure proposal families.
 */
import std;
import protolens.analysis.message.type.proposals;
import protolens.analysis.message.type.prediction;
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

std::vector<TypeRule> Proposals(const Rows& rows)
{
    std::vector<TypeRule> proposals;
    boundary::SearchSummary search{};
    Propose(rows, search, {}, [&](const TypeRule& rule) { proposals.push_back(rule); });
    return proposals;
}

template <class T> bool Has(const std::vector<TypeRule>& proposals)
{
    return std::ranges::any_of(proposals, [](const TypeRule& rule) { return std::holds_alternative<T>(rule); });
}

void Lexical()
{
    Rows rows;
    for (unsigned i = 0; i < 96; ++i)
    {
        const std::string method = i % 3 == 0 ? "GET" : i % 3 == 1 ? "POST" : "LOGIN";
        std::vector<unsigned> bytes(method.begin(), method.end());
        bytes.push_back(32);
        bytes.push_back(1 + i % 2);
        Append(rows, bytes);
    }
    const std::vector<TypeRule> rules = Proposals(rows);
    Check(Has<StringToken>(rules) && Has<ByteSequence>(rules));
    const auto token = std::ranges::find_if(rules,
                                            [](const TypeRule& rule)
                                            {
                                                const StringToken* value = std::get_if<StringToken>(&rule);
                                                return value && value->start == Field{} && value->tokens.size() == 3;
                                            });
    Check(token != rules.end());
    const auto skip =
        std::ranges::find_if(rules,
                             [](const TypeRule& rule)
                             {
                                 const VariableOffset* offset = std::get_if<VariableOffset>(&rule);
                                 return offset && offset->prefix == Field{} && offset->skip == Skip::Token;
                             });
    Check(skip != rules.end());
    Check(Select(*token, rows[0]).value == 1 && Select(*token, rows[2]).value == 3);
    Check(Select(*skip, rows[0]).value == 1 && Select(*skip, rows[1]).value == 2);
    const MessageRecord& newer = Append(rows, {'P', 'U', 'T', 32, 1});
    Check(Select(*token, newer).state == Assignment::UnseenValue);
    const MessageRecord& utf8 = Append(rows, {0xe7, 0x99, 0xbb, 0xe5, 0xbd, 0x95, 32, 9});
    Check(Token(utf8, {}).value() == "\xe7\x99\xbb\xe5\xbd\x95");
    Check(!Token(Append(rows, {0xc0, 0x81, 32, 2}), {}));
    Check(!ValidUtf8("\xed\xa0\x80") && !ValidUtf8("\xf4\x90\x80\x80"));
    const MessageRecord& exact = Append(rows, {0, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd});
    const Selection selected = Select(ByteSequence{{}, 8}, exact);
    Check(selected.state == Assignment::Assigned && selected.value == 0x001234567890abcdull);
    Check(selected.width == 8 && selected.Uses(exact.Read({Anchor::RecordStart, 7})));
}

void Encoded()
{
    Rows rows;
    std::mt19937 random{913};
    for (unsigned i = 0; i < 128; ++i)
    {
        const unsigned a = (i >> 1) % 2;
        const unsigned b = i % 2;
        const unsigned flags = (random() & 0x7e) | b | (a << 7);
        const unsigned range = (i % 8) + (a ? 90 : 10);
        Append(rows, {flags, range, a, b, random() & 255});
    }
    const std::vector<TypeRule> rules = Proposals(rows);
    Check(Has<LengthGroup>(rules) && Has<CompositeRule>(rules) && Has<StructuralRule>(rules) && Has<Hierarchy>(rules));
    for (Encoding encoding : {Encoding::UInt8, Encoding::UInt16LE, Encoding::UInt16BE, Encoding::UInt32LE,
                              Encoding::UInt32BE, Encoding::Uleb128})
        Check(std::ranges::any_of(rules,
                                  [&](const TypeRule& rule)
                                  {
                                      const Field* field = std::get_if<Field>(&rule);
                                      return field && field->encoding == encoding && field->mask == 255;
                                  }));
    for (unsigned mask : {0xe0u, 0x81u})
        Check(std::ranges::any_of(rules,
                                  [&](const TypeRule& rule)
                                  {
                                      const Field* field = std::get_if<Field>(&rule);
                                      return field && field->mask == mask && field->offset == 0;
                                  }));
    const auto bins = std::ranges::find_if(rules,
                                           [](const TypeRule& rule)
                                           {
                                               const EnumRange* value = std::get_if<EnumRange>(&rule);
                                               return value && value->field == Field{Anchor::RecordStart, 1};
                                           });
    Check(bins != rules.end());
    Check(Select(*bins, rows.at(0)).value == 0 && Select(*bins, rows.at(2)).value == 1);
    const Hierarchy tree{{Anchor::RecordStart, 2}, {Anchor::RecordStart, 3}, {}, Field{Anchor::RecordStart, 4}};
    const Selection leaf = Select(tree, rows.at(3));
    Check(leaf.parts[0] == 1 && leaf.parts[1] == 1 && leaf.inputs.count() == 3);
}

void Conditional()
{
    Rows rows;
    std::mt19937 random{741};
    for (unsigned i = 0; i < 128; ++i)
    {
        const unsigned code = i % 3 + 1;
        if (i % 2)
            Append(rows, {1, code, random() & 255, 42});
        else
            Append(rows, {2, random() & 255, code, 42});
    }
    const std::vector<TypeRule> candidates = Proposals(rows);
    const auto gate = std::ranges::find_if(candidates,
                                           [](const TypeRule& rule)
                                           {
                                               const ConditionalField* test = std::get_if<ConditionalField>(&rule);
                                               return test && test->guard == Field{} && test->alternate &&
                                                      test->present.offset == 1 && test->alternate->offset == 2;
                                           });
    Check(gate != candidates.end());
    Check(Select(*gate, rows[0]).value == 1 && Select(*gate, rows[1]).value == 2);
    Check(Select(*gate, rows[0]).Uses(rows[0].Read({})));
    const auto branch = std::ranges::find_if(candidates,
                                             [](const TypeRule& rule)
                                             {
                                                 const Hierarchy* tree = std::get_if<Hierarchy>(&rule);
                                                 return tree && tree->major == Field{} && tree->branches.size() == 2;
                                             });
    Check(branch != candidates.end());
    rows.clear();
    for (unsigned i = 0; i < 128; ++i)
    {
        if (i % 2)
            Append(rows, {1, 99, i % 3 + 1});
        else
            Append(rows, {0, 99});
    }
    const std::vector<TypeRule> optional = Proposals(rows);
    Check(std::ranges::any_of(optional,
                              [&](const TypeRule& rule)
                              {
                                  const ConditionalField* test = std::get_if<ConditionalField>(&rule);
                                  return test && !test->alternate &&
                                         Select(rule, rows[0]).state == Assignment::NotApplicable &&
                                         Select(rule, rows[1]).value == 2;
                              }));
    const MessageRecord& shortRow = Append(rows, {1, 0, 49});
    const VariableOffset offset{{}, Skip::Length};
    Check(Select(offset, shortRow).value == 49 && Select(offset, shortRow).inputs.count() == 2);
    Check(Select(offset, Append(rows, {3, 4, 5})).state == Assignment::MissingField);
    const VariableOffset variable{{}, Skip::Varint};
    Check(Select(variable, Append(rows, {128, 1, 55})).value == 55);
    Check(Select(variable, Append(rows, {7, 41})).value == 41);
}

void StructuralPath()
{
    Rows rows;
    for (unsigned i = 0; i < 128; ++i)
    {
        if (i % 2)
            Append(rows, {'x', ':', 'A', '|', '7', '4', '5', '9', 'A', 'A', 'A', 'A'});
        else
            Append(rows, {0, 0, 1, 2, 255, 29, 128, 255});
        MessageRecord& row = rows.back();
        row.nested = NestedObservation{{row.raw.begin + 4, row.raw.end}, 2 + (i % 2), 1};
    }
    boundary::SearchSummary search;
    Diagnostics diagnostics;
    const FieldAnalysis fields(rows, diagnostics, search, {});
    const std::vector<FeatureColumn> columns = Features(rows, fields);
    for (const Dimension axis : {Dimension::Length, Dimension::Stable, Dimension::Variable, Dimension::Optional,
                                 Dimension::Layout, Dimension::Payload, Dimension::Nested, Dimension::Constraint})
        Check(
            std::ranges::any_of(columns, [&](const FeatureColumn& column) { return column.target.dimension == axis; }));
    const std::optional<ClusterTraining> clusters = ClusterLayouts(rows, columns, fields, {});
    Check(clusters && clusters->rule.medoids.size() == 2 && clusters->rule.stability == 1);
    const TypeRule frozen = clusters->rule;
    const Selection first = Select(frozen, rows.front());
    Check(first.state == Assignment::Assigned && first.value != Select(frozen, rows[1]).value);
    for (const Target& feature : clusters->rule.features)
        Check(first.Uses(Measure(rows[0], feature).value()));
    MessageRecord outlier = rows[1];
    outlier.length = 24;
    outlier.nested->count = 7;
    Check(Select(frozen, outlier).state != Assignment::Assigned);
    rows.assign(64, rows.front());
    Diagnostics constant;
    const FieldAnalysis noSignal(rows, constant, search, {});
    Check(!ClusterLayouts(rows, Features(rows, noSignal), noSignal, {}));
}
} // namespace

/// Run the deterministic regression suite.
int main()
try
{
    Lexical();
    Encoded();
    Conditional();
    StructuralPath();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
