// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Find loops and observed segment ends in a local class vocabulary.
 */
module protolens.analysis.message.relation;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;

namespace protolens::analysis::message::relation
{
std::vector<FlowNode> DescribeFlow(const type::TypeHypothesis& partition)
{
    const auto n = partition.types.size();
    if (n > MessageBudget::Classes)
        return {};
    std::vector<FlowNode> nodes(n);
    using Adjacency = std::bitset<MessageBudget::Classes>;
    std::vector<Adjacency> forward(n), reverse(n);
    for (std::size_t i = 0; i < n; ++i)
    {
        auto& node = nodes[i];
        node.category = node.component = static_cast<std::uint32_t>(i + 1);
        node.starts = node.ends = partition.types[i].count;
    }
    for (const auto& edge : partition.transitions)
    {
        if (!edge.from || !edge.to || edge.from > n || edge.to > n || !edge.count)
            continue;
        const auto a = edge.from - 1, b = edge.to - 1;
        forward[a].set(b);
        reverse[b].set(a);
        nodes[a].ends -= std::min(nodes[a].ends, edge.count);
        nodes[b].starts -= std::min(nodes[b].starts, edge.count);
    }
    // Through any intermediate vertex, reachability can be propagated in
    // one machine word. Do not introduce reflexive edges into the input.
    auto reachable = forward;
    for (std::size_t k = 0; k < n; ++k)
        for (auto& targets : reachable)
            if (targets.test(k))
                targets |= reachable[k];
    for (std::size_t i = 0; i < n; ++i)
    {
        auto& node = nodes[i];
        node.incoming = reverse[i].count();
        node.outgoing = forward[i].count();
        node.cyclic = reachable[i].test(i);
        for (std::size_t j = 0; j < i; ++j)
            if (reachable[i].test(j) && reachable[j].test(i))
            {
                node.component = nodes[j].component;
                break;
            }
    }
    return nodes;
}
} // namespace protolens::analysis::message::relation
