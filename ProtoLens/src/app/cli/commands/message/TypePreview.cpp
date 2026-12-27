// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Give the most useful evidence a bounded console preview.
 */
module protolens.cli.commands.message.evidence;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;

namespace protolens::cli::evidence
{
using namespace analysis::message;
using namespace analysis::message::type;

namespace
{
std::string Fraction(std::optional<double> value)
{
    return value ? std::format("{:.3f}", *value) : "n/a";
}

} // namespace

std::string Formula(const Dependency& edge)
{
    std::string output = Describe(edge.output);
    std::string input = edge.input ? Describe(*edge.input) : edge.domain + " length";
    if (edge.operation == Operation::Delta)
        return std::format("delta({}) = delta({})", output, input);
    std::string expression = std::format("{} = {}", output, input);
    if (edge.operation != Operation::Equal)
    {
        constexpr std::array operators{"", "+", "*", "XOR", "&", ">>", "", "+"};
        expression += std::format(" {} {}", operators[std::to_underlying(edge.operation)],
                                  edge.other ? Describe(*edge.other) : std::to_string(edge.constant));
    }
    if (edge.modulus)
        expression += std::format(" (mod {})", edge.modulus);
    return expression;
}

namespace
{
void Tree(std::ostream& out, const std::vector<Branch>& branches, std::size_t level)
{
    if (branches.empty())
        return;
    const std::string margin(4 + level * 4, ' ');
    std::println(out, "{}{}  {}", margin, level ? "Subtype" : "Major type", Describe(branches.front().field));
    for (const Branch& node : branches | std::views::take(8))
    {
        std::println(out, "{}  {:02X}  {}  {}", margin, node.value, node.count,
                     node.type ? std::format("T{}", node.type) : "");
        Tree(out, node.children, level + 1);
    }
}

void Ablate(std::ostream& out, const Ablation& test)
{
    std::println(out, "  Component ablation  {} matched records  {}", test.eligible,
                 test.conclusive ? "paired comparison" : "inconclusive");
    std::println(out, "    Full rule  {} types  gain {:+.2f}%  incremental {:+.2f}%", test.fullTypes,
                 100 * test.fullGain, 100 * test.incrementalGain);
    for (std::size_t i = 0; i < test.components.size(); ++i)
        std::println(out, "    Without {}  {} types  gain {:+.2f}%  contribution {:+.2f}%",
                     Describe(test.components[i]), test.types[i], 100 * test.reducedGain[i],
                     100 * test.contribution[i]);
}

std::string Display(const ComparisonCell& cell)
{
    if (!cell.known)
        return cell.unknown ? "?" : "-";
    if (cell.mask == 255)
        return std::format("{:02X}{}", cell.value, cell.missing || cell.unknown ? "*" : "");
    if (cell.mask)
        return std::format("{:02X}/{:02X}", cell.value & cell.mask, cell.mask);
    return "var";
}

void Compare(std::ostream& out, const TypeHypothesis& h)
{
    if (h.comparison.empty())
        return;
    std::println(out, "  Type comparison  (value/mask, var, - missing, ? unknown, * partial)");
    std::print(out, "    Offset");
    for (const MessageType& category : h.types | std::views::take(8))
        std::print(out, " {:>6}", std::format("T{}", category.id));
    std::println(out, "  Inference");
    for (const ColumnComparison& column : h.comparison)
    {
        std::print(out, "    +{:<5}", column.offset);
        for (const ComparisonCell& cell : column.cells | std::views::take(8))
            std::print(out, " {:>6}", Display(cell));
        std::println(out, "  {}", column.inference);
    }
}

void AuditScope(std::ostream& out, const Diagnostics& diagnostics)
{
    if (!diagnostics.roles.empty())
    {
        std::println(out, "\nField roles  scope {}", diagnostics.scopeId);
        for (const RoleEvidence& role : diagnostics.roles | std::views::take(12))
            std::println(out, "  {:36}  {:20}  {}  {}/{}  {}", Describe(role.field), RoleCode(role.role), role.basis,
                         role.matches, role.eligible, role.confirmed ? "confirmed" : "possible");
    }
    if (!diagnostics.dependencies.empty())
    {
        std::println(out, "\nField dependencies  scope {}", diagnostics.scopeId);
        for (const Dependency& edge : diagnostics.dependencies | std::views::take(12))
            std::println(out, "  #{:<3} {}  fit {}/{}  held out {}/{}", edge.id, Formula(edge), edge.matched,
                         edge.eligible, edge.hits, edge.checks);
    }
    if (diagnostics.decisions.empty())
        return;
    std::println(out, "\nRejected candidates and limitations  scope {}", diagnostics.scopeId);
    for (const CandidateDecision& decision : diagnostics.decisions)
    {
        if (decision.disposition == "ACCEPTED" || decision.disposition == "EQUIVALENT" ||
            decision.disposition == "DEPRIORITIZED" || decision.examples.empty())
            continue;
        std::println(out, "  {:<16}  {:<28} {:>6}  {}", decision.disposition, decision.reason, decision.count,
                     Describe(decision.examples.front()));
        if (decision.reason == "UNNECESSARY_COMPOSITE" && !decision.ablations.empty())
            Ablate(out, decision.ablations.front());
    }
    std::println(out, "  Counts are per reason. See --format=json for examples and dependency IDs.");
}
} // namespace

void AuditPreview(std::ostream& out, const TypeReport& report)
{
    for (const ScopeInfo& scope : report.scopes | std::views::take(16))
    {
        if (scope.id > report.diagnostics.size())
            continue;
        const Diagnostics& diagnostics = report.diagnostics.at(scope.id - 1);
        std::println(out, "  Scope {}  {}  {}  {} {}", scope.id, ConclusionCode(diagnostics.conclusion),
                     scope.path.empty() ? "outer" : "inner", scope.dimension, scope.category);
    }
    if (!report.diagnostics.empty())
    {
        const std::size_t lead = report.hypotheses.empty() ? 1 : report.hypotheses.front().scopeId;
        const Diagnostics& details = report.diagnostics.at(lead - 1);
        AuditScope(out, details);
        if (!details.signals.empty())
        {
            std::println(out, "\n  Periodic and checksum evidence");
            for (const SignalEvidence& signal : details.signals | std::views::take(8))
            {
                std::print(out, "    {}  {}  {}  {}/{}", signal.family, signal.method, signal.conclusion,
                           signal.matched, signal.comparable);
                if (signal.selector)
                    std::print(out, "  {}  period {} {}", Describe(*signal.selector), signal.period, signal.axis);
                if (signal.storage.Size())
                    std::print(out, "  sample [{}, {})  {}", signal.storage.begin, signal.storage.end,
                               signal.confirmed ? "excluded at discovery" : "retained");
                out << '\n';
            }
        }
    }
}

void ValidationPreview(std::ostream& out, const TypeHypothesis& h, bool compact)
{
    const TypeValidation& v = h.validation;
    const PermutationTest& test = v.permutation;
    const RuleEvidence& first = h.rules.front();
    if (h.selectorAmbiguous)
        std::println(out, "  Equivalent selector encodings remain unresolved.");
    if (!first.roles.empty())
    {
        std::print(out, "  Roles");
        for (Role role : first.roles)
            std::print(out, "  {}", RoleCode(role));
        out << '\n';
    }
    if (!first.reasons.empty())
        std::println(out, "  Reasons  {}", first.reasons);
    std::println(out, "  Independent targets {}  records {}  gain {:+.2f}%  adjusted p {}  {}", v.independentTargets,
                 v.independentRows, 100 * v.independentGain, Fraction(test.adjustedP), test.significance);
    if (compact)
        return;
    if (first.clusterAgreement)
        std::println(out, "  Independent cluster agreement {:.3f}", *first.clusterAgreement);
    std::println(out, "  Structural validation\n    Dimension         Separation    Eligible     Gain   Target");
    constexpr std::array axes{"Length", "Stable field", "Variable field", "Optional field",
                              "Layout", "Payload",      "Nested",         "Value constraint"};
    for (const Separation& feature : v.structural)
    {
        const Dimension axis = feature.target.dimension;
        std::println(out, "    {:17} {:>9}  {:10}  {:>7.2f}%   {}", axes[std::to_underlying(axis)],
                     Fraction(feature.separation), feature.counts.eligible, 100 * feature.counts.Gain(),
                     axis == Dimension::Length || axis == Dimension::Nested ? "-" : Describe(feature.target.field));
    }
    std::println(out, "  Permutation trials {}  rows {}  simultaneous tests {}", test.trials, test.rows,
                 test.comparisons);
    std::println(out, "  Permutation mean {}  percentile {}  adjusted gain {}  p {}", Fraction(test.mean),
                 Fraction(test.percentile), Fraction(test.adjustedGain), Fraction(test.pValue));
    for (const ValidationCheck& check : v.checks)
        std::println(out, "    {:18} {:20} {:>3}/{} folds  {}/{} classified  {}", check.kind, check.status,
                     check.passed, check.folds, check.classified, check.records, check.file);
    const Recurrence& order = h.order;
    std::println(out, "  Recurrence {}  runs {}  reappearances {}  transition rate {}", Fraction(order.recurrence),
                 order.runs, order.reappearances, Fraction(order.transitionRate));
    std::println(out, "  Run length  mean {:.2f}  median {:.2f}  maximum {}", order.meanRunLength,
                 order.medianRunLength, order.maximumRunLength);
    std::println(out, "  Position correlation {}  temporal coverage {}  lag {}  agreement {:.3f}",
                 Fraction(order.positionCorrelation), Fraction(order.temporalCoverage), order.period,
                 order.periodicity);
    for (const RuleEvidence& rule : h.rules)
    {
        if (rule.ablation)
        {
            Ablate(out, *rule.ablation);
            break;
        }
    }
    if (h.levelAmbiguous)
        std::println(out, "  Hierarchy direction unresolved. Both field orders describe the observed grid.");
    Tree(out, h.hierarchy, 0);
    Compare(out, h);
    if (!h.transitions.empty())
    {
        std::println(out, "  Type transitions\n    From   To       Count  Probability");
        for (const Transition& transition : h.transitions | std::views::take(16))
            std::println(out, "    T{:<5} T{:<4} {:>8}  {:10.2f}%", transition.from, transition.to, transition.count,
                         100 * transition.probability);
    }
}
} // namespace protolens::cli::evidence
