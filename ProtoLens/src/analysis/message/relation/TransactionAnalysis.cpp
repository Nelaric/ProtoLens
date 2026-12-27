// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Summarize bounded paths without resolving competing edges greedily.
 */
module protolens.analysis.message.run;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary.rule;

namespace protolens::analysis::message
{
namespace
{
using namespace relation;

struct Vertex
{
    std::uint32_t category = 0;
    std::map<std::uint64_t, std::size_t> next, prior;
    bool uncertain = false;
    std::size_t missing = 0;
};

using Sequence = std::tuple<std::size_t, std::size_t, std::uint32_t, bool, std::uint64_t>;
using Vertices = std::map<std::uint64_t, Vertex>;
constexpr std::size_t MaxPaths = 512;
constexpr std::size_t MaxStages = 8;
constexpr std::size_t MaxEdges = 16384;

class Paths final
{
public:
    explicit Paths(Findings& f) : report_(f)
    {
    }

    void Add(const Relationship& link, std::span<const Decision> entries)
    {
        if (link.limited)
            report_.transactionLimit = true; // Preserve the extent of the available index.
        for (const auto& d : entries)
        {
            if (total_ >= MaxEdges)
            {
                report_.transactionLimit = true;
                return;
            }
            if (d.state != Outcome::Matched && d.state != Outcome::Ambiguous && d.state != Outcome::Missed)
                continue;
            auto& graph = graphs_[{link.scopeId, link.typeId, d.file, d.validation, d.segment}];
            auto& node = graph[d.ordinal];
            node.category = d.sourceClass ? d.sourceClass : link.rule.source;
            if (d.state == Outcome::Missed)
            {
                if (!node.missing)
                    ++total_;
                node.missing = link.id;
                continue;
            }
            node.uncertain |= !d.unique && link.rule.key.has_value();
            auto bits = d.targets;
            do
            {
                const auto target = bits ? d.ordinal + std::countr_zero(bits) + 1 : d.target;
                if (bits)
                    bits &= bits - 1;
                if (target <= d.ordinal)
                    continue;
                if (total_ >= MaxEdges)
                {
                    report_.transactionLimit = true;
                    return;
                }
                auto& to = graph[target];
                to.category = target == d.target && d.targetClass ? d.targetClass : link.rule.target;
                if (node.next.emplace(target, link.id).second)
                {
                    to.prior.emplace(d.ordinal, link.id);
                    ++total_;
                }
                to.uncertain |= d.state == Outcome::Ambiguous;
            } while (bits);
        }
    }

    void Finish()
    {
        // Give every graph an opportunity before filling spare slots with
        // early one-to-one paths. Keep witness and holdout paths separate.
        for (int pass = 0; pass < 2; ++pass)
            for (auto& [seq, graph] : graphs_)
                for (const auto& [number, v] : graph)
                {
                    if (report_.transactions.size() >= MaxPaths)
                    {
                        report_.transactionLimit = true;
                        return;
                    }
                    if (v.prior.size() > 1)
                    {
                        if (!pass)
                            Fan(seq, graph, number, v.prior, true);
                        if (report_.transactions.size() >= MaxPaths)
                        {
                            report_.transactionLimit = true;
                            return;
                        }
                    }
                    if (v.next.size() > 1)
                    {
                        if (!pass)
                            Fan(seq, graph, number, v.next, false);
                        continue;
                    }
                    if (v.next.empty())
                    {
                        if (pass && v.missing && v.prior.empty())
                        {
                            auto& t = Start(seq, "PARTIAL_TRANSACTION", "PARTIAL");
                            Append(t, graph, number, v.missing);
                        }
                        continue;
                    }
                    const auto to = v.next.begin()->first;
                    if (graph.at(to).prior.size() > 1)
                        continue;
                    if (v.prior.size() == 1)
                    {
                        const auto parent = v.prior.begin()->first;
                        if (graph.at(parent).next.size() == 1)
                            continue;
                    }
                    const bool chained = !graph.at(to).next.empty();
                    if (chained != (!pass))
                        continue;
                    auto& t = Start(seq, chained ? "MULTI_STAGE" : "ONE_TO_ONE", "COMPLETE");
                    Append(t, graph, number, 0);
                    auto current = number;
                    while (graph.at(current).next.size() == 1)
                    {
                        const auto [next, edge] = *graph.at(current).next.begin();
                        if (graph.at(next).prior.size() > 1)
                        {
                            t.status = "AMBIGUOUS";
                            break;
                        }
                        if (t.records.size() == MaxStages)
                        {
                            report_.transactionLimit = true;
                            t.status = "PARTIAL";
                            break;
                        }
                        Append(t, graph, next, edge);
                        current = next;
                    }
                    if (graph.at(current).next.size() > 1)
                        t.status = "AMBIGUOUS";
                    if (t.status == "COMPLETE" && report_.relationships[t.links.front() - 1].rule.kind == Kind::Repeat)
                        t.pattern = "REPEATED_ATTEMPT";
                }
    }

private:
    Transaction& Start(const Sequence& seq, std::string_view pattern, std::string_view status)
    {
        Transaction& t = report_.transactions.emplace_back();
        t.scope = std::get<0>(seq);
        t.type = std::get<1>(seq);
        t.file = std::get<2>(seq);
        t.validation = std::get<3>(seq);
        t.support = Support::Strong;
        t.pattern = pattern;
        t.status = status;
        return t;
    }

    void Append(Transaction& t, const Vertices& graph, std::uint64_t ordinal, std::size_t id)
    {
        t.records.push_back(ordinal);
        t.classes.push_back(graph.at(ordinal).category);
        if (graph.at(ordinal).uncertain)
            t.status = "AMBIGUOUS";
        if (id)
        {
            t.links.push_back(id);
            t.support = std::max(t.support, report_.relationships.at(id - 1).support);
        }
    }
    void Fan(const Sequence& seq, const Vertices& graph, std::uint64_t center,
             const std::map<std::uint64_t, std::size_t>& edges, bool incoming)
    {
        if (report_.transactions.size() >= MaxPaths)
        {
            report_.transactionLimit = true;
            return;
        }
        auto& t = Start(seq, incoming ? "FAN_IN" : "FAN_OUT", "AMBIGUOUS");
        if (!incoming)
            Append(t, graph, center, 0);
        for (const auto& [ordinal, id] : edges)
        {
            if (t.records.size() + (incoming ? 1 : 0) >= MaxStages)
            {
                report_.transactionLimit = true;
                break;
            }
            Append(t, graph, ordinal, id);
        }
        if (incoming)
            Append(t, graph, center, 0);
        if (std::ranges::all_of(t.links, [&](auto id) { return id == t.links.front(); }))
            t.pattern = incoming ? "MANY_TO_ONE" : "ONE_TO_MANY";
    }

    Findings& report_;
    std::map<Sequence, Vertices> graphs_;
    std::size_t total_ = 0;
};
} // namespace

void BuildTransactions(relation::Findings& findings)
{
    Paths paths(findings);
    for (const auto& group : findings.groups)
    {
        const auto& main = findings.relationships.at(group.representative - 1);
        if ((!main.rule.key && main.rule.kind != Kind::Repeat) || main.disposition == "REJECTED" ||
            main.purpose == "CONTROL_A" || main.purpose == "CONTROL_B" || main.purpose == "WINDOW")
            continue;
        for (const auto id : group.members)
        {
            const auto& link = findings.relationships[id - 1];
            if (id != main.id && (group.decision != "CONFLICTING_PAIRS" || link.rule.kind != main.rule.kind ||
                                  link.support != main.support || link.purpose != main.purpose))
                continue;
            if (link.rule.key && link.rule.key->comparison == Comparison::SequenceIncrement)
                continue;
            paths.Add(link, link.decisions);
            for (const auto& x : link.external)
                if (x.framing == "PASSED")
                    paths.Add(link, x.decisions);
        }
    }
    paths.Finish();
}
} // namespace protolens::analysis::message
