// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify selector ambiguity, negative controls and frozen labels.
 */
import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;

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

void Append(Rows& rows, std::initializer_list<unsigned> values)
{
    MessageRecord row{};
    row.ordinal = rows.size() + 1;
    row.validation = rows.size() >= 128;
    row.length = values.size();
    row.raw = {16 * rows.size(), 16 * rows.size() + values.size()};
    row.rules = 1;
    for (unsigned byte : values)
    {
        const std::size_t i = row.wire.size();
        row.symbols[i] = {row.raw.begin + i, 1, 1, static_cast<std::byte>(byte), true};
        row.wire.push_back(static_cast<std::byte>(byte));
    }
    rows.push_back(std::move(row));
}

std::vector<TypeHypothesis> Analyze(const Rows& rows, Support support = Support::Strong)
{
    ReplayPlan plan{};
    plan.info.id = 1;
    plan.info.ruleIds = {1};
    plan.info.support = support;
    plan.strengths = {support};
    boundary::SearchSummary summary{};
    const std::vector<TypeModel> models = Discover(plan, std::span(rows).first(128), summary, {});
    Check(models.size() <= MessageBudget::TypeRules);
    TypeVerifier verifier(plan, models);
    for (const MessageRecord& row : rows)
        verifier.Observe(row);
    std::vector<TypeHypothesis> results = std::move(verifier).Finish(summary);
    for (const TypeHypothesis& h : results)
    {
        Check(std::accumulate(h.assignments.begin(), h.assignments.end(), 0ull) == rows.size());
        Check(h.validation.records == rows.size() - 128);
        Check(h.support >= support);
        Check(!h.rules.empty() && h.types.size() >= 2);
        for (const RuleEvidence& evidence : h.rules)
            Check(evidence.values.size() == h.types.size());
    }
    return results;
}

bool Has(const TypeHypothesis& h, const Field& wanted)
{
    return std::ranges::any_of(h.rules,
                               [&](const RuleEvidence& evidence)
                               {
                                   const Field* field = std::get_if<Field>(&evidence.rule);
                                   return field && *field == wanted;
                               });
}

void Encodings()
{
    Rows rows;
    Append(rows, {0x80, 0x01, 0x12, 0x34, 0x56, 0x78});
    MessageRecord& row = rows.front();
    Check(row.Read({Anchor::RecordStart, 0, Encoding::Uleb128}).value == 128);
    Check(row.Read({Anchor::RecordStart, 2, Encoding::UInt32BE}).value == 0x12345678);
    Check(row.Read({Anchor::RecordEnd, -4, Encoding::UInt32LE}).value == 0x78563412);
    Check(row.Read({Anchor::RecordEnd, -2, Encoding::UInt16LE}).value == 0x7856);
    Check(row.Read({Anchor::RecordStart, 1, Encoding::UInt16BE}).value == 0x0112);
    Check(row.Read({Anchor::RecordEnd, -7}).state == FieldState::Missing);
    Check(!row.Read({Anchor::RecordStart, -1}) && !row.Read({Anchor::RecordEnd, 0}));
    row.symbols[1].value = std::byte{};
    Check(row.Read({Anchor::RecordStart, 0, Encoding::Uleb128}).state == FieldState::Invalid);
    row.symbols[1].known = false;
    Check(row.Read({Anchor::RecordStart, 0, Encoding::UInt16LE}).state == FieldState::Unknown);
    row.symbols[1].known = true;
    row.symbols[2].rules = 0;
    Check(row.Read({Anchor::RecordStart, 1, Encoding::UInt16BE}).state == FieldState::Structural);
    Check(Select(CompositeRule{{Anchor::RecordStart, 3}, {Anchor::RecordEnd, -3}}, row).state ==
          Assignment::Unclassified);
}

void Equivalent()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
        Append(rows, {i % 2 ? 0x90u : 0x10u, 0u, i % 2 ? 0x41u : 0xb3u, i});
    const std::vector<TypeHypothesis> groups = Analyze(rows);
    Check(!groups.empty());
    const TypeHypothesis& h = groups.front();
    // One independent target can support the split, but cannot establish
    // the stronger two-source claim.
    Check(h.partitionSupport == Support::Supported && h.support == Support::Supported);
    Check(h.validation.independentTargets == 1 && h.validation.permutation.adjustedP.value_or(1) <= 0.05);
    Check(Has(h, {Anchor::RecordStart, 0}));
    Check(Has(h, {Anchor::RecordStart, 0, Encoding::UInt8, 0x80}));
    Check(Has(h, {Anchor::RecordStart, 0, Encoding::UInt16LE}));
    Check(Has(h, {Anchor::RecordStart, 0, Encoding::UInt16BE}));
    Check(h.assignments[0] == 256 && h.types.size() == 2);
    Check(h.validation.predictions.Gain() == 0.5);
    Check(h.validation.permutationRate == 0.5 && h.validation.shiftedTrials > 0);
    Check(Analyze(rows, Support::Weak).front().support == Support::Weak);
    rows.clear();
    for (unsigned i = 0; i < 256; ++i)
        Append(rows, {i % 2 ? 0x90u : 0x10u, 0u, i % 2 ? 0x41u : 0xb3u, i, i % 2 ? 0x67u : 0x2au});
    const std::vector<TypeHypothesis> corroborated = Analyze(rows);
    Check(!corroborated.empty() && corroborated.front().support == Support::Strong);
    Check(corroborated.front().validation.independentTargets >= 2);
}

void Variable()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
    {
        const bool wide = i % 3 == 0;
        const unsigned code = (i / 3) % 2 ? 2 : 1;
        if (wide)
            Append(rows, {128, 1, code, i, code + 90});
        else
            Append(rows, {4, code, i, code + 90});
        MessageRecord& row = rows.back();
        row.fieldEnd = wide ? 2 : 1;
        row.fieldRules = 1;
        row.symbols[0].rules = 0;
        if (wide)
            row.symbols[1].rules = 0;
    }
    const std::vector<TypeHypothesis> groups = Analyze(rows);
    Check(std::ranges::any_of(groups,
                              [](const TypeHypothesis& h)
                              {
                                  // The final byte is an exact copy plus 90, so it is not a witness.
                                  return Has(h, {Anchor::FieldEnd, 0}) && h.types.size() == 2 &&
                                         h.partitionSupport == Support::Weak;
                              }));
    rows.clear();
    for (unsigned i = 0; i < 256; ++i)
    {
        if (i % 2)
            Append(rows, {128, 1, i, 16});
        else
            Append(rows, {1, i, 0, 144});
    }
    const std::vector<TypeHypothesis> variable = Analyze(rows);
    Check(std::ranges::any_of(variable, [](const TypeHypothesis& h)
                              { return Has(h, {Anchor::RecordStart, 0, Encoding::Uleb128}) && h.types.size() == 2; }));
}

void Frozen()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
        Append(rows, {i % 2 ? 1u : 2u, 0, i % 2 ? 17u : 34u, i});
    rows[128].symbols[0].value = std::byte{3};
    rows[129].symbols[0].known = false;
    rows[130].length = 0;
    rows[131].symbols[1].value = std::byte{1};
    const std::vector<TypeHypothesis> groups = Analyze(rows);
    const std::vector<TypeHypothesis>::const_iterator found =
        std::ranges::find_if(groups, [](const TypeHypothesis& h) { return Has(h, {Anchor::RecordStart, 0}); });
    Check(found != groups.end() && found->types.size() == 2);
    Check(found->assignments[std::to_underlying(Assignment::UnseenValue)] == 1);
    Check(found->assignments[std::to_underlying(Assignment::UnknownValue)] == 1);
    Check(found->assignments[std::to_underlying(Assignment::MissingField)] == 1);
    Check(!Has(*found, {Anchor::RecordStart, 0, Encoding::UInt16LE}));
}

void Structures()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
    {
        const unsigned a = i % 2;
        const unsigned b = (i / 2) % 2;
        Append(rows, {a, 91, b, static_cast<unsigned>(20 + 3 * a + b), i});
    }
    const std::vector<TypeHypothesis> joint = Analyze(rows);
    Check(std::ranges::any_of(joint,
                              [](const TypeHypothesis& h)
                              {
                                  return h.types.size() == 4 &&
                                         std::ranges::any_of(h.rules, [](const RuleEvidence& e)
                                                             { return std::holds_alternative<CompositeRule>(e.rule); });
                              }));
    rows.clear();
    for (unsigned i = 0; i < 256; ++i)
    {
        if (i % 2)
            Append(rows, {42, 42, 42, 42, 42});
        else
            Append(rows, {42, 42, 42});
    }
    const std::vector<TypeHypothesis> lengths = Analyze(rows);
    Check(std::ranges::any_of(lengths,
                              [](const TypeHypothesis& h)
                              {
                                  return h.support == Support::Weak &&
                                         std::ranges::any_of(h.rules, [](const RuleEvidence& e)
                                                             { return std::holds_alternative<LengthGroup>(e.rule); });
                              }));
    Check(std::ranges::any_of(lengths,
                              [](const TypeHypothesis& h)
                              {
                                  return std::ranges::any_of(h.rules,
                                                             [](const RuleEvidence& e) {
                                                                 return std::holds_alternative<StructuralRule>(e.rule);
                                                             });
                              }));
}

void NegativeControls()
{
    std::mt19937 random{735};
    for (unsigned mode : {0, 1, 2, 3})
    {
        Rows rows;
        for (unsigned i = 0; i < 256; ++i)
        {
            if (!mode)
                Append(rows, {42, 42, 42, 42});
            else if (mode == 1)
                Append(rows, {42, i, 42, 42});
            else if (mode == 2)
                Append(rows, {random() % 256, random() % 256, random() % 256, random() % 256});
            else
                Append(rows, {i % 2, 123, 23, 42});
        }
        const std::vector<TypeHypothesis> groups = Analyze(rows);
        if (!mode)
            Check(groups.empty());
        Check(std::ranges::all_of(groups, [](const TypeHypothesis& h) { return h.support == Support::Weak; }));
    }
}
} // namespace

/// Exercise the model boundary without relying on framing discovery.
int main()
try
{
    Encodings();
    Equivalent();
    Variable();
    Frozen();
    Structures();
    NegativeControls();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
