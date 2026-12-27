// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Test graph projections, family conflicts and bounded transaction
 * paths.
 */
import std;
import protolens.analysis.message.run;
import protolens.cli.commands.message.reports;
import protolens.analysis.message.record;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::relation;

void Check(bool condition, std::source_location where = std::source_location::current())
{
    if (!condition)
        throw std::runtime_error(std::format("Graph assertion at line {}", where.line()));
}

// The indexer consumes measured outcomes only. This deliberately removes
// parser ranking and scheduling from the graph shape tests.
AnalysisRun Fixture()
{
    AnalysisRun run;
    run.state.scopes.emplace_back().active = true;
    run.report.boundary.hypotheses.emplace_back();
    run.report.diagnostics.emplace_back();
    auto& scope = run.report.scopes.emplace_back();
    scope.id = scope.boundaryId = 1;
    scope.validation = 1000;
    auto& t = run.report.hypotheses.emplace_back();
    t.id = t.scopeId = 1;
    t.types.resize(4);
    run.relations.emplace().mode = "DISCOVER";
    return run;
}

Relationship& Link(AnalysisRun& run, std::uint32_t a, std::uint32_t b)
{
    auto& entries = run.relations->relationships;
    auto& l = entries.emplace_back();
    l.id = entries.size();
    l.typeId = l.scopeId = 1;
    l.purpose = "DISCOVERED";
    l.rule.kind = Kind::FieldMatch;
    l.rule.source = a;
    l.rule.target = b;
    l.rule.window = 8;
    l.rule.key = CorrelationKey{{Anchor::RecordStart, 4}, {Anchor::RecordStart, 6}, Comparison::ByteEqual, 0, 1};
    return l;
}

void Edge(Relationship& link, std::uint64_t from, std::uint64_t to, bool unique = true, std::uint64_t segment = 1)
{
    auto& d = link.decisions.emplace_back();
    d.ordinal = from;
    d.target = to;
    d.targets = to ? 1ull << (to - from - 1) : 0;
    d.unique = unique && to;
    d.state = !to ? Outcome::Missed : unique ? Outcome::Matched : Outcome::Ambiguous;
    d.segment = segment;
    d.validation = true;
    d.sourceClass = link.rule.source;
    d.targetClass = link.rule.target;
    auto& data = link.validation;
    ++data.prediction.eligible;
    data.prediction.matched += to != 0;
    data.ambiguous += to && !unique;
    data.unique += d.unique;
    data.unmatched += !to;
}

void Paths()
{
    auto run = Fixture();
    auto& a = Link(run, 1, 2);
    Edge(a, 1, 3);
    Edge(a, 10, 11, false);
    a.decisions.back().targets = 3;
    Edge(a, 20, 0);
    Edge(a, 30, 31);
    auto& b = Link(run, 2, 3);
    Edge(b, 3, 6);
    Edge(b, 31, 32, true, 31);
    auto& c = Link(run, 4, 2);
    Edge(c, 14, 17, false);
    Edge(c, 15, 17, false);
    IndexRun(run);
    const auto& paths = run.relations->transactions;
    auto stages = std::ranges::find(paths, "MULTI_STAGE", &Transaction::pattern);
    Check(stages != paths.end() && stages->records == std::vector<std::uint64_t>{1, 3, 6});
    Check(stages->classes == std::vector<std::uint32_t>{1, 2, 3} && stages->links == std::vector<std::size_t>{1, 2});
    Check(std::ranges::count(paths, "MULTI_STAGE", &Transaction::pattern) == 1);
    for (auto pattern : {"ONE_TO_MANY", "MANY_TO_ONE", "PARTIAL_TRANSACTION", "ONE_TO_ONE"})
        Check(std::ranges::contains(paths, std::string(pattern), &Transaction::pattern));
    for (const auto& t : paths)
        if (t.pattern == "MANY_TO_ONE" || t.pattern == "ONE_TO_MANY")
            Check(t.status == "AMBIGUOUS" && t.records.size() == 3 && t.support == Support::Weak);
}

void Equivalence()
{
    auto run = Fixture();
    for (unsigned i = 0; i < 2; ++i)
    {
        auto& link = Link(run, 1, 2);
        link.rule.key->source.offset += i;
        Edge(link, 3, 4);
        Edge(link, 10, 14);
    }
    IndexRun(run);
    auto& f = *run.relations;
    Check(f.groups.size() == 1 && f.groups[0].decision == "EQUIVALENT_DECISIONS");
    Check(f.relationships[1].disposition == "EQUIVALENT");
    for (auto& l : f.relationships)
    {
        auto& sample = l.external.emplace_back();
        sample.file = 2;
        sample.framing = "PASSED";
        sample.status = "INSUFFICIENT_DATA";
        Decision d = l.decisions[0];
        d.file = 1;
        if (l.id == 2)
        {
            d.target = 5;
            d.targets = 2;
        }
        sample.decisions.push_back(d);
    }
    IndexRun(run);
    Check(f.groups[0].decision == "CONFLICTING_PAIRS");
    Check(std::ranges::contains(f.facts[0], std::string("EQUIVALENCE_BROKEN"), &EvidenceItem::code));
    const auto diff = Compare(f.relationships[0], f.relationships[1]);
    Check(diff.broken && diff.common == 3 && diff.same == 2 && diff.different == 1 && diff.disagreements.size() == 2);
    f.relationships[0].limited = true;
    Check(Compare(f.relationships[0], f.relationships[1]).kind == "INSUFFICIENT_COMPARISON");
}

void SmallOverlappingSamples()
{
    auto run = Fixture();
    for (std::size_t id = 1; id <= 3; ++id)
    {
        if (id > 1)
        {
            run.state.scopes.emplace_back().active = true;
            run.report.diagnostics.emplace_back();
            const auto scope = run.report.scopes.front();
            run.report.scopes.push_back(scope);
            run.report.scopes.back().id = id;
        }
        auto& link = Link(run, 1, 2);
        link.scopeId = id;
        Edge(link, 1, 2);
        Edge(link, 5, 6);
        link.validation.prediction.controls = 2;
    }
    IndexRun(run);
    Check(run.relations->conclusion == "INSUFFICIENT_DATA");
    Check(run.relations->groups.size() == 3);
    protolens::cli::AssociationQuery query;
    query.view = "SUMMARY";
    query.json = query.compact = true;
    std::ostringstream out;
    protolens::cli::RelationReportWriter::Write(out, run, query);
    Check(out.str().contains(R"("max_comparable_opportunities":2)"));
    Check(out.str().contains(R"("shared_observation_ids":["L002","L003"])"));
    Check(out.str().contains(R"("relations_omitted":2)"));
    Check(out.str().contains("COLLECT_MORE_SAMPLES"));
    // A changed assignment in the same raw cut must remain visible.
    run.relations->relationships.back().decisions.back().target = 7;
    IndexRun(run);
    std::ostringstream changed;
    protolens::cli::RelationReportWriter::Write(changed, run, query);
    Check(changed.str().contains(R"("relations_omitted":1)"));
}

void Topology()
{
    type::TypeHypothesis h;
    h.types.resize(5);
    for (auto& item : h.types)
        item.count = 6;
    h.transitions = {{1, 2, 4, 1}, {2, 3, 3, 1}, {3, 2, 2, 0.5}, {3, 4, 2, 0.5}};
    const auto nodes = DescribeFlow(h);
    Check(nodes.size() == 5 && nodes[0].starts == 6 && nodes[0].ends == 2 && !nodes[0].cyclic);
    Check(nodes[1].cyclic && nodes[2].cyclic && nodes[1].component == 2 && nodes[2].component == 2);
    Check(nodes[1].incoming == 2 && nodes[2].outgoing == 2);
    Check(nodes[3].ends == 6 && !nodes[3].cyclic && nodes[3].component == 4);
    Check(!nodes[4].outgoing && !nodes[4].incoming && nodes[4].ends == 6);
}

void Budget()
{
    auto run = Fixture();
    auto& link = Link(run, 1, 2);
    for (unsigned i = 0; i < 700; ++i)
        Edge(link, 3 * i + 1, 3 * i + 2);
    IndexRun(run);
    Check(run.relations->transactionLimit && run.relations->transactions.size() == 512);
    const auto id = run.state.id;
    IndexRun(run);
    Check(run.state.id == id && run.relations->transactions.size() == 512);
}
} // namespace

/**
 * @brief Run deterministic graph invariants independently of input discovery.
 */
int main()
try
{
    Paths();
    Equivalence();
    SmallOverlappingSamples();
    Topology();
    Budget();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
