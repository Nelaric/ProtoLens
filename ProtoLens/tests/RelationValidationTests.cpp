// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise exact edge decisions, controlled pairings and frozen tests.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::relation;
using Rows = std::vector<MessageRecord>;
constexpr Field key{Anchor::RecordStart, 1}, component{Anchor::RecordStart, 3};
void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed on line {}", where.function_name(), where.line()));
}

void Add(Rows& rows, unsigned label, unsigned value, unsigned sub = 0, bool held = true)
{
    auto& row = rows.emplace_back();
    row.ordinal = rows.size();
    row.raw = {(row.ordinal - 1) * 4, row.ordinal * 4};
    row.rules = 1;
    row.validation = held;
    row.length = 4;
    row.context.direction = label;
    row.context.source = label;
    row.context.timestamp = 1000 * row.ordinal;
    for (auto byte : {label, value, 77u, sub})
    {
        const auto i = row.wire.size();
        row.symbols[i] = {row.raw.begin + i, 1, 1, static_cast<std::byte>(byte), true};
        row.wire.push_back(static_cast<std::byte>(byte));
    }
    row.logical = row.wire;
}

type::TypeModel Model()
{
    type::TypeModel model;
    model.mask = model.evidence.trial = model.family = 1;
    model.evidence.rule = Field{};
    model.evidence.ruleIds = {1};
    model.vocabulary = {{1, 1}, {2, 2}, {3, 3}};
    model.targets.emplace_back();
    return model;
}

RelationRule Key(bool composite = false, unsigned w = 4)
{
    RelationRule rule{};
    rule.kind = Kind::Pair;
    rule.source = 1;
    rule.target = 2;
    rule.window = w;
    rule.key = CorrelationKey{key, key, Comparison::ByteEqual, 0, 1};
    if (composite)
        rule.secondary = CorrelationKey{component, component, Comparison::ByteEqual, 0, 1};
    return rule;
}

std::vector<Relationship> Evaluate(const Rows& rows, RelationRule rule, bool windows = false)
{
    auto model = Model();
    ScopeInfo info{};
    info.id = 1;
    info.support = Support::Strong;
    boundary::SearchSummary summary;
    const auto n = std::ranges::find(rows, true, &MessageRecord::validation) - rows.begin();
    Request req;
    req.selector = rule;
    req.typed = true;
    req.windows = windows;
    req.trace.limit = 512;
    const std::array<std::string, 4> labels{"", "out", "in", "other"};
    RelationDetector detector(info, std::span(&model, 1), nullptr, std::span(rows).first(n), summary, {}, {}, &req,
                              labels);
    for (const auto& row : rows)
        detector.Observe(row, nullptr);
    return std::move(detector).Finish(summary);
}

const Relationship& Focus(const std::vector<Relationship>& entries, std::string_view purpose = "REQUESTED")
{
    const auto found = std::ranges::find_if(entries, [&](const Relationship& link)
                                            { return link.purpose == purpose && link.rule.kind == Kind::Pair; });
    Check(found != entries.end());
    return *found;
}

void Competition()
{
    Rows rows;
    for (unsigned i = 0; i < 4; ++i)
        Add(rows, 3, 0);
    Add(rows, 1, 10, 1);
    Add(rows, 1, 11, 2);
    Add(rows, 2, 11, 2);
    Add(rows, 2, 10, 1);
    Add(rows, 1, 12, 3);
    Add(rows, 1, 12, 4);
    Add(rows, 2, 12, 4);
    Add(rows, 1, 13, 5);
    Add(rows, 2, 13, 6);
    Add(rows, 2, 13, 5);
    for (unsigned i = 0; i < 4; ++i)
        Add(rows, 3, 0);
    auto single = Evaluate(rows, Key());
    const auto& pair = Focus(single);
    const auto& v = pair.validation;
    Check(single.size() == 2 && single.front().rule.kind == Kind::FieldMatch);
    Check(single.front().validation.prediction.matched == 5 && v.prediction.eligible == 5 && v.edgeCount == 6);
    Check(v.unique == 2 && v.ambiguous == 3 && v.multipleSources == 2 && v.multipleTargets == 1);
    Check(v.orphanTargets == 0 && v.eligibleTargets == 5 && v.prediction.matched == 2);
    Check(v.timing.opposite == 2 && v.timing.minimum == 1000 && v.timing.maximum == 3000);
    Check(pair.failures.front().reason == "MULTIPLE_SOURCES" &&
          pair.failures.front().competitors.front().ordinal == 10);
    auto composite = Evaluate(rows, Key(true));
    const auto& full = Focus(composite);
    Check(full.validation.unique == 4 && !full.validation.ambiguous && full.validation.unmatched == 1);
    Check(full.validation.orphanTargets == 1 && full.orphans.front().to.ordinal == 13);
    const auto contrast = Compare(full, Focus(composite, "CONTROL_A"), true);
    Check(contrast.common == 5 && contrast.same == 2 && contrast.left == 2 && contrast.ambiguityChange == 3);
    Check(contrast.hitChange == -1 && contrast.newlyMissed == 1 && contrast.newlyOrphaned == 1);
    Check(Compare(pair, Focus(composite, "CONTROL_A")).kind == "EQUIVALENT_DECISIONS");
    auto guarded = Key();
    guarded.sourceCondition.field = component;
    guarded.sourceCondition.value = 4;
    guarded.targetCondition.direction = "in";
    const auto gated = Evaluate(rows, guarded);
    Check(Focus(gated).validation.unique == 1 && Focus(gated).validation.notApplicable == 4);
    Check(Focus(gated).validation.conditionHits == 4);
    rows[9].symbols[1].known = false;
    const auto unknown = Evaluate(rows, Key());
    Check(Focus(unknown).validation.unknown == 1 && Focus(unknown).validation.reasons.contains("UNKNOWN_COMPETITOR"));
    for (std::size_t i = 6; i < rows.size(); ++i)
        rows[i].context.session = 1;
    const auto split = Evaluate(rows, Key());
    Check(Focus(split).validation.unique == 0 && Focus(split).validation.incomplete >= 2);
}

void NullCompetition()
{
    std::vector<TestRow> rows(8);
    for (std::size_t i = 0; i < 4; ++i)
    {
        rows[i].sourceKnown = rows[i + 4].targetKnown = true;
        rows[i].sourceMask = rows[i + 4].targetMask = 1;
        rows[i].value = rows[i + 4].target = i;
    }
    std::vector<Neighbours> grid;
    BuildGrid(rows, 4, false, grid);
    Check(std::ranges::count_if(grid, &Neighbours::unique) == 4);
    for (std::size_t i = 0; i < 4; ++i)
        rows[i].value = rows[i + 4].target = 0;
    BuildGrid(rows, 4, false, grid);
    Check(std::ranges::count_if(grid, &Neighbours::unique) == 0);
    Check(grid[0].outgoing && std::popcount(grid[4].incoming) == 4);
    rows[1].sourceKnown = false;
    rows[1].unknownSource = true;
    BuildGrid(rows, 4, false, grid);
    Check(grid[4].opaqueSource && !grid[0].unique);
}

void Trends()
{
    Rows rows;
    for (unsigned i = 0; i < 384; ++i)
        Add(rows, i % 2 + 1, static_cast<unsigned char>(i + 14), 0, i >= 256);
    auto rule = Key(false, 1);
    rule.key->delta = 1;
    rule.key->comparison = Comparison::ConstantDelta;
    auto result = Evaluate(rows, rule);
    const auto& coincident = Focus(result);
    Check(coincident.rule.schedule.counters.size() == 2 && coincident.validation.counter.eligible > 50);
    Check(coincident.validation.prediction.matched > 50 && coincident.validation.IndependentGain() == 0);
    Check(coincident.support == Support::Weak);
    for (auto& row : rows)
        row.symbols[1].value = std::byte{12};
    const auto degenerate = Evaluate(rows, Key(false, 1));
    Check(!Focus(degenerate).significance.p && Focus(degenerate).significance.reason == "DEGENERATE_PERMUTATION");
}

void Composite()
{
    Rows rows;
    for (unsigned group = 0; group < 64; ++group)
    {
        for (unsigned j = 0; j < 8; ++j)
        {
            const auto value = j < 4 ? j : 7 - j;
            Add(rows, j < 4 ? 1 : 2, 2 * group + value / 2, 2 * group + value % 2, group >= 40);
        }
    }
    auto result = Evaluate(rows, Key(true, 8));
    const auto& full = Focus(result);
    Check(full.validation.unique > 64 && !full.validation.ambiguous);
    for (const auto purpose : {"CONTROL_A", "CONTROL_B"})
    {
        const auto& scalar = Focus(result, purpose);
        Check(!scalar.validation.unique && scalar.validation.ambiguous > 64);
    }
    Check(full.significance.trials == 999 && full.significance.adjusted && *full.significance.adjusted <= 0.05);
    const auto again = Evaluate(rows, Key(true, 8));
    Check(Focus(again).significance.adjusted == full.significance.adjusted);
    Check(Focus(again).significance.mean == full.significance.mean);
    const auto windows = Evaluate(rows, Key(false, 8), true);
    Check(std::ranges::count(windows, std::string("WINDOW"), &Relationship::purpose) == 10);
    auto model = Model();
    const LabeledRows sample(std::span(rows).first(320), &model);
    boundary::SearchSummary stats;
    auto discovered = DiscoverKeys(sample, 64, stats, {});
    Check(std::ranges::any_of(discovered, [](const RelationRule& spec)
                              { return spec.source == 1 && spec.target == 2 && spec.secondary.has_value(); }));
}
} // namespace

/**
 * @brief Check small exact denominators and independently scored controls.
 */
int main()
try
{
    Competition();
    NullCompetition();
    Trends();
    Composite();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
