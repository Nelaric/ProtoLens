// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check competing keys, observation windows and disjoint parents.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.relation.report;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::relation;
using Rows = std::vector<MessageRecord>;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed on line {}", where.function_name(), where.line()));
}

MessageRecord Row(std::size_t index, std::initializer_list<unsigned> values, bool validation = false)
{
    MessageRecord row{};
    row.ordinal = index + 1;
    row.length = values.size();
    row.raw = {index * 8, index * 8 + row.length};
    row.rules = 1;
    row.validation = validation;
    for (const unsigned byte : values)
    {
        const std::size_t i = row.wire.size();
        row.symbols[i] = {row.raw.begin + i, 1, 1, static_cast<std::byte>(byte), true};
        row.wire.push_back(static_cast<std::byte>(byte));
    }
    row.logical = row.wire;
    return row;
}

type::TypeModel Model()
{
    type::TypeModel model{};
    model.mask = 1;
    model.vocabulary = {{16, 1}, {144, 2}};
    model.evidence.rule = Field{Anchor::RecordStart, 0};
    model.evidence.trial = 1;
    model.evidence.ruleIds = {1};
    model.targets.emplace_back();
    return model;
}

std::vector<Relationship> Analyze(const Rows& rows, const type::TypeModel* model, bool parent = false)
{
    ScopeInfo info{};
    info.id = parent ? 2 : 1;
    info.parentId = parent ? 1 : 0;
    info.support = Support::Strong;
    boundary::SearchSummary summary;
    const std::size_t n = std::ranges::find(rows, true, &MessageRecord::validation) - rows.begin();
    const MessageRecord outer = Row(0, {16, 3});
    RelationDetector detector(info, model ? std::span(model, 1) : std::span<const type::TypeModel>{},
                              parent ? model : nullptr, std::span(rows).first(n), summary, {});
    for (const MessageRecord& row : rows)
        detector.Observe(row, parent ? &outer : nullptr);
    return std::move(detector).Finish(summary);
}

const Relationship& Find(const std::vector<Relationship>& results, Kind kind, Field a, Field b,
                         Comparison comparison = Comparison::ByteEqual)
{
    const std::vector<Relationship>::const_iterator found =
        std::ranges::find_if(results,
                             [&](const Relationship& result)
                             {
                                 const RelationRule& rule = result.rule;
                                 return rule.kind == kind && rule.source == 1 && rule.target == 2 && rule.key &&
                                        rule.key->source == a && rule.key->target == b &&
                                        rule.key->comparison == comparison;
                             });
    if (found == results.end())
        throw std::runtime_error(std::format("Missing kind {} comparison {} at offsets {} and {}",
                                             std::to_underlying(kind), std::to_underlying(comparison), a.offset,
                                             b.offset));
    return *found;
}

void Interleaved()
{
    const type::TypeModel model = Model();
    for (bool collisions : {false, true})
    {
        Rows rows;
        for (unsigned group = 0; group < 128; ++group)
        {
            const unsigned a = 2 * group;
            const unsigned b = a + !collisions;
            for (const auto& [type, key] :
                 std::array{std::pair{16u, a}, std::pair{16u, b}, std::pair{144u, b}, std::pair{144u, a}})
                rows.push_back(Row(rows.size(), {type, key}, group >= 96));
        }
        const std::vector<Relationship> results = Analyze(rows, &model);
        const Field key{Anchor::RecordStart, 1};
        const Relationship& match = Find(results, Kind::FieldMatch, key, key);
        const RelationEvidence& e = match.validation;
        Check(e.prediction.matched == e.prediction.eligible && e.prediction.eligible >= 60);
        Check(e.prediction.controls == e.prediction.eligible && !e.prediction.background);
        if (collisions)
        {
            Check(!e.unique && e.ambiguous == e.prediction.eligible && e.multipleSources);
            Check(std::ranges::none_of(results,
                                       [&](const Relationship& result)
                                       {
                                           const RelationRule& r = result.rule;
                                           return r.kind == Kind::Pair && r.source == 1 && r.target == 2 &&
                                                  r.key->source == key && r.key->target == key;
                                       }));
        }
        else
        {
            const Relationship& pairs = Find(results, Kind::Pair, key, key);
            Check(match.rule.window == 4 && e.unique == 60 && e.ambiguous == 0 && e.incomplete == 4);
            Check(pairs.support == Support::Supported && pairs.cardinality == Cardinality::OneToOne);
            Check(pairs.examples.at(0).distance == 3 && pairs.examples.at(1).distance == 1);
            Check(pairs.examples[0].sourceField.begin == 1 && pairs.examples[0].targetField.begin == 25);
            Check(e.distances.at(1) == 30 && e.distances.at(3) == 30);
        }
    }
}

void Transforms()
{
    const type::TypeModel model = Model();
    Rows rows;
    for (unsigned i = 0; i < 96; ++i)
    {
        rows.push_back(Row(rows.size(), {16, 20 + i, 5 + i, i + 20}, i >= 48));
        rows.push_back(Row(rows.size(), {144, i + 21, 5 + i, 20 + i}, i >= 48));
    }
    const std::vector<Relationship> results = Analyze(rows, &model);
    const Field a{Anchor::RecordStart, 1, Encoding::UInt16LE};
    const Field b{Anchor::RecordStart, 2, Encoding::UInt16BE};
    const Relationship& key = Find(results, Kind::FieldMatch, a, b, Comparison::IntegerEqual);
    Check(key.validation.unique >= 45);
    const Field start{Anchor::RecordStart, 1};
    Check(Find(results, Kind::FieldMatch, start, start, Comparison::SequenceIncrement).rule.key->delta == 1);
    const LabeledRows labeled(rows, &model);
    Check(!labeled.Key(0, {Anchor::RecordStart, 0}));
}

void CompetingKeys()
{
    const type::TypeModel model = Model();
    Rows rows;
    for (unsigned i = 0; i < 96; ++i)
    {
        rows.push_back(Row(rows.size(), {16, i}, i >= 48));
        rows.push_back(Row(rows.size(), {144, i + 128}, i >= 48));
    }
    const std::vector<Relationship> results = Analyze(rows, &model);
    const Field field{Anchor::RecordStart, 1};
    const Field masked{Anchor::RecordStart, 1, Encoding::UInt8, 127};
    const Relationship& fixed = Find(results, Kind::Pair, field, field, Comparison::ConstantDelta);
    const Relationship& stripped = Find(results, Kind::Pair, masked, masked, Comparison::MaskedEqual);
    Check(fixed.rule.key->delta == 128 && fixed.validation.unique == stripped.validation.unique);
    Check(std::ranges::contains(stripped.questions, std::string{"MULTIPLE_KEYS"}, &Question::kind));
    rows.back().symbols[1].value = std::byte{95};
    const std::vector<Relationship> changed = Analyze(rows, &model);
    const Relationship& divergent = Find(changed, Kind::Pair, field, field, Comparison::ConstantDelta);
    Check(divergent.validation.unique + 1 == stripped.validation.unique);
    Check(!std::ranges::contains(divergent.questions, std::string{"MULTIPLE_KEYS"}, &Question::kind));
}

void Cardinalities()
{
    const type::TypeModel model = Model();
    const Field key{Anchor::RecordStart, 1};
    for (bool multiple : {false, true})
    {
        Rows rows;
        for (unsigned i = 0; i < 64; ++i)
        {
            rows.push_back(Row(rows.size(), {16, i}, i >= 32));
            rows.push_back(Row(rows.size(), {multiple ? 144u : 16u, i}, i >= 32));
            rows.push_back(Row(rows.size(), {144, i}, i >= 32));
        }
        const std::vector<Relationship> results = Analyze(rows, &model);
        const Relationship& match = Find(results, Kind::FieldMatch, key, key);
        Check(match.cardinality == (multiple ? Cardinality::OneToMany : Cardinality::ManyToOne));
        Check(match.validation.ambiguous == match.validation.prediction.eligible && match.validation.unique == 0);
    }

    Rows rows{Row(0, {16, 1}), Row(1, {16, 2}), Row(2, {144, 1}), Row(3, {144, 2})};
    rows[1].symbols[1].known = false;
    LabeledRows data(rows, &model);
    Trial trial{};
    RelationRule& rule = trial.result.rule;
    rule.kind = Kind::FieldMatch;
    rule.source = 1;
    rule.target = 2;
    rule.window = 2;
    rule.key = CorrelationKey{key, key, Comparison::ByteEqual, 0, 1};
    MatchKeys({data, 0, rows.size(), false}, trial);
    Check(trial.result.discovery.ambiguous == 1 && !trial.result.discovery.unique);
}

void OrderedPatterns()
{
    type::TypeModel model = Model();
    model.vocabulary.emplace(33, 3);
    model.vocabulary.emplace(34, 4);
    Rows rows;
    for (unsigned i = 0; i < 40; ++i)
        for (unsigned code : {16u, 33u, 144u, 34u, 34u, 34u, 34u, 34u, 34u, 34u})
            rows.push_back(Row(rows.size(), {code}, i >= 20));
    const std::vector<Relationship> results = Analyze(rows, &model);
    for (Kind kind : {Kind::Next, Kind::Follow, Kind::CoOccurrence, Kind::Sequence})
    {
        Check(std::ranges::any_of(results,
                                  [&](const Relationship& r)
                                  {
                                      if (r.rule.kind != kind || r.validation.prediction.matched < 16)
                                          return false;
                                      if (kind == Kind::Sequence)
                                          return r.rule.sequence.size() >= 3 && r.rule.sequence.size() <= 8;
                                      return r.rule.source == 1 && r.rule.target == (kind == Kind::Next ? 3u : 2u) &&
                                             r.rule.window == (kind == Kind::Next ? 1u : 2u);
                                  }));
    }
}

void UntypedAndWrap()
{
    const Field byte{Anchor::RecordStart, 0};
    const Field word{Anchor::RecordStart, 0, Encoding::UInt16LE};
    const CorrelationKey increment{byte, byte, Comparison::SequenceIncrement, 1, 1};
    const CorrelationKey incrementWord{word, word, Comparison::SequenceIncrement, 1, 1};
    const CorrelationKey extend{byte, word, Comparison::SequenceIncrement, 1, 1};
    Check(increment.Expected(255) == 0 && incrementWord.Expected(65535) == 0);
    Check(extend.Expected(255) == 256 && incrementWord.Expected(255) == 256);

    Rows rows;
    for (unsigned i = 0; i < 96; ++i)
    {
        const unsigned key = (i * 17) % 251;
        rows.push_back(Row(rows.size(), {key}, i >= 48));
        rows.push_back(Row(rows.size(), {key}, i >= 48));
    }
    const std::vector<Relationship> untyped = Analyze(rows, nullptr);
    Check(std::ranges::any_of(untyped,
                              [](const Relationship& r)
                              {
                                  return r.rule.kind == Kind::Pair && !r.rule.trial &&
                                         r.rule.key->comparison == Comparison::ByteEqual && r.validation.unique >= 46;
                              }));

    rows.clear();
    for (unsigned i = 0; i < 256; ++i)
        rows.push_back(Row(i, {(i + 64) % 256}, i >= 128));
    const std::vector<Relationship> counters = Analyze(rows, nullptr);
    Check(std::ranges::any_of(counters,
                              [](const Relationship& r)
                              {
                                  return r.rule.key && r.rule.key->comparison == Comparison::SequenceIncrement &&
                                         r.validation.prediction.matched == 126 && !r.validation.unmatched;
                              }));
}

void SequenceControls()
{
    const type::TypeModel model = Model();
    Rows rows;
    for (unsigned i = 0; i < 101; ++i)
        rows.push_back(Row(i, {i % 10 == 0 && i < 100 ? 16u : 144u}));
    LabeledRows data(rows, &model);
    Trial next{};
    next.result.rule.source = 1;
    next.result.rule.target = 2;
    ObserveOrder({data, 0, rows.size(), true}, next);
    const Prediction& p = next.result.validation.prediction;
    Check(p.eligible == 10 && p.matched == 10 && p.controls == 90 && p.background == 81);
    Check(std::abs(p.Gain() - 0.1) < 1e-12);

    rows = {Row(0, {16}), Row(1, {42}), Row(2, {144}), Row(3, {16}), Row(4, {144}), Row(5, {16}), Row(6, {144})};
    rows[3].parent = rows[4].parent = {20, 40};
    rows[5].parent = rows[6].parent = {40, 60};
    const std::vector<Relationship> results = Analyze(rows, &model, true);
    for (const Relationship& result : results)
        if (result.rule.kind == Kind::Next)
            Check(result.rule.source == 1 && result.rule.target == 2 && result.discovery.prediction.matched == 2);
    Check(std::ranges::any_of(results, [](const Relationship& result) { return result.rule.kind == Kind::Contains; }));
}

void ScheduledKeys()
{
    type::TypeModel model = Model();
    const Field cyclic{Anchor::RecordStart, 1};
    const Field transaction{Anchor::RecordStart, 2};
    periodic::PeriodicHypothesis schedule;
    schedule.confirmed = true;
    schedule.rule.selector = cyclic;
    schedule.rule.period = 22;
    for (unsigned k = 0; k < 22; ++k)
        schedule.rule.phases.push_back({k / 2, 8, 8});
    Rows rows;
    for (unsigned i = 0; i < 512; ++i)
        rows.push_back(Row(i, {i % 2 ? 144u : 16u, (i / 2) % 11, i / 2}, i >= 384));
    ScopeInfo info;
    info.support = Support::Strong;
    boundary::SearchSummary summary;
    RelationDetector detector(info, std::span(&model, 1), nullptr, std::span(rows).first(384), summary, {},
                              std::span(&schedule, 1));
    for (const MessageRecord& row : rows)
        detector.Observe(row, nullptr);
    const std::vector<Relationship> results = std::move(detector).Finish(summary);
    for (Kind kind : {Kind::FieldMatch, Kind::Pair})
    {
        const Relationship& slot = Find(results, kind, cyclic, cyclic);
        Check(slot.rule.periodic && slot.validation.prediction.matched > 60);
        Check(slot.validation.IndependentGain() == 0 && slot.support == Support::Weak);
        const Relationship& independent = Find(results, kind, transaction, transaction);
        Check(!independent.rule.periodic && independent.validation.IndependentGain() > 0.9);
        Check(independent.support != Support::Weak);
    }
}

void Repeats()
{
    Rows rows;
    for (unsigned i = 0; i < 128; ++i)
        rows.push_back(Row(i, {17, i, 18}, i >= 64));
    const std::vector<Relationship> results = Analyze(rows, nullptr);
    Check(std::ranges::any_of(results,
                              [](const Relationship& r)
                              {
                                  return r.rule.kind == Kind::Repeat && r.rule.repeat == Repeat::Structural &&
                                         r.validation.prediction.matched == 63;
                              }));
    rows.clear();
    for (unsigned i = 0; i < 2400; ++i)
        rows.push_back(Row(i, {19, i % 2}, i >= 128));
    const std::vector<Relationship> repeated = Analyze(rows, nullptr);
    Check(std::ranges::any_of(repeated,
                              [](const Relationship& r)
                              {
                                  return r.rule.kind == Kind::Repeat && r.rule.repeat == Repeat::Exact &&
                                         r.validation.prediction.matched == 2270 && r.validation.incomplete == 2;
                              }));
}
} // namespace

/// Check record order and association models independently of framing.
int main()
try
{
    Interleaved();
    Transforms();
    CompetingKeys();
    Cardinalities();
    OrderedPatterns();
    UntypedAndWrap();
    SequenceControls();
    ScheduledKeys();
    Repeats();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
