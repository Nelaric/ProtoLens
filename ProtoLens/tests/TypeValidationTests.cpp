// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify held-out structure tests, order and model selection.
 */
import std;
import protolens.analysis.message.type.order;
import protolens.analysis.message.type.proposals;
import protolens.analysis.message.type.prediction;
import protolens.analysis.message.type.permutation;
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

struct Report
{
    std::vector<TypeHypothesis> hypotheses;
    Diagnostics diagnostics;
};

Report Analyze(const Rows& rows, std::size_t train = 128, std::uint32_t phase = 0)
{
    ReplayPlan plan{};
    plan.info.id = 1;
    plan.info.ruleIds = {1};
    plan.info.support = Support::Strong;
    plan.strengths = {Support::Strong};
    plan.info.records = rows.size();
    plan.info.validation = rows.size() - train;
    plan.info.phasePeriod = phase;
    boundary::SearchSummary search{};
    Report report{};
    const std::vector<TypeModel> models = Discover(plan, std::span(rows).first(train), search, {}, &report.diagnostics);
    TypeVerifier verifier(plan, models, &report.diagnostics);
    for (const MessageRecord& row : rows)
        verifier.Observe(row);
    report.hypotheses = std::move(verifier).Finish(search);
    report.diagnostics.conclusion = Conclude(report.hypotheses, plan.info);
    return report;
}

void OrderStatistics()
{
    const auto track = [](std::string_view sequence, bool split)
    {
        OrderProfile tracker(3);
        MessageRecord row{};
        for (char value : sequence)
        {
            ++row.ordinal;
            if (split && row.ordinal == 4)
                ++row.context.session;
            if (split && row.ordinal == 8)
                ++row.parent.begin;
            tracker.Observe(row, value == '?' ? 0 : value - 'A' + 1);
        }
        TypeHypothesis result{};
        result.types.resize(3);
        std::move(tracker).Finish(result);
        return result;
    };
    const TypeHypothesis repeated = track("ABACBABCAB", false);
    const Recurrence& a = repeated.order;
    Check(a.runs == 10 && a.recurrence == 1 && a.transitionRate == 1);
    Check(a.reappearances == 7 && a.meanRunLength == 1 && a.maximumRunLength == 1);
    Check(std::abs(*a.positionCorrelation - 0.04545454545) < 0.00001);
    const TypeHypothesis phases = track("AAAABBBBCCCC", false);
    const Recurrence& b = phases.order;
    Check(b.runs == 3 && b.recurrence == 0 && b.reappearances == 0 && b.medianRunLength == 4);
    Check(std::abs(*b.transitionRate - 2.0 / 11) < 0.000001);
    Check(std::abs(*b.positionCorrelation - 0.895104895) < 0.000001);
    Check(b.temporalCoverage < a.temporalCoverage);
    const TypeHypothesis gaps = track("ABCABC?BAB", true);
    Check(gaps.order.segments == 3 && gaps.order.reappearances == 1);
    Check(std::accumulate(gaps.transitions.begin(), gaps.transitions.end(), 0ull,
                          [](std::uint64_t n, const Transition& t) { return n + t.count; }) == 6);
    for (unsigned label : {1, 2, 3})
    {
        double sum = 0;
        for (const Transition& edge : repeated.transitions)
            if (edge.from == label)
                sum += edge.probability;
        Check(std::abs(sum - 1.0) < 1e-10);
    }
}

void CaptureTime()
{
    for (const bool valid : {true, false})
    {
        OrderProfile tracker(2);
        MessageRecord row{};
        for (unsigned i = 0; i < 16; ++i)
        {
            row.ordinal = i + 1;
            row.context.timestamp = i < 8 ? i : 1000000000000ull + i;
            if (!valid && i == 12)
                row.context.timestamp = 0;
            tracker.Observe(row, i % 2 + 1);
        }
        TypeHypothesis result{};
        result.types.resize(2);
        std::move(tracker).Finish(result);
        Check(result.order.timedSegments == static_cast<std::uint64_t>(valid));
        Check(result.order.temporalCoverage == (valid ? 0.25 : 1.0));
        Check(result.order.runs == 16 && result.order.transitionRate == 1);
    }
}

void Degenerate()
{
    for (unsigned count : {10u, 100u})
    {
        ReplayPlan plan{};
        plan.info.ruleIds = {1};
        plan.info.support = Support::Strong;
        plan.strengths = {Support::Strong};
        TypeModel model{};
        model.mask = 1;
        model.evidence.trial = 1;
        model.evidence.rule = Field{};
        model.evidence.values = {1, 2};
        model.vocabulary = {{1, 1}, {2, 2}};
        Predictor& predictor = model.targets.emplace_back();
        predictor.target = {Dimension::Stable, {Anchor::RecordStart, 1}};
        predictor.modes = {77, 77};
        predictor.background = 77;
        boundary::SearchSummary search{};
        TypeVerifier verifier(plan, std::span(&model, 1));
        Rows rows;
        for (unsigned i = 0; i < count; ++i)
        {
            MessageRecord& row = Append(rows, {1 + i % 2, 77});
            row.validation = true;
            verifier.Observe(row);
        }
        const std::vector<TypeHypothesis> groups = std::move(verifier).Finish(search);
        const TypeHypothesis& h = groups.at(0);
        Check(h.validation.predictions.matched == count && h.validation.permutationRate == 1);
        Check(h.support == Support::Weak && !h.validation.independentTargets && !h.validation.independentGain);
        Check(!h.validation.structural.at(0).separation && !h.validation.permutation.adjustedP);
        Check(h.validation.permutation.significance == "NOT_ESTABLISHED");
        Check(std::ranges::contains(h.rules.front().reasons, "DEGENERATE_BASELINE"));
    }
}

void Ablations()
{
    Rows rows;
    std::mt19937 random{91};
    for (unsigned i = 0; i < 256; ++i)
    {
        const unsigned a = 1 + i % 3;
        const unsigned b = 1 + (i / 3) % 2;
        const unsigned combined = 2 * (a - 1) + b - 1;
        constexpr std::array payload{12u, 75u, 39u, 117u, 2u, 208u};
        Append(rows, {a, b, random() & 255, payload[combined]});
    }
    const Report report = Analyze(rows);
    const auto found = std::ranges::find_if(report.hypotheses, [](const TypeHypothesis& h)
                                            { return h.types.size() == 6 && !h.hierarchy.empty(); });
    Check(found != report.hypotheses.end());
    Check(found->levelAmbiguous && found->hierarchy.size() == 3);
    for (const Branch& major : found->hierarchy)
        Check(major.children.size() == 2 && !major.type && major.children.front().type);
    Check(std::ranges::any_of(found->rules,
                              [](const RuleEvidence& rule)
                              {
                                  return rule.ablation && rule.ablation->conclusive && rule.ablation->fullTypes == 6 &&
                                         rule.ablation->incrementalGain > 0.2 && rule.ablation->eligible == 128;
                              }));
    rows.clear();
    for (unsigned i = 0; i < 256; ++i)
    {
        const unsigned a = 1 + i % 3;
        const unsigned b = 1 + (i / 3) % 2;
        Append(rows, {a, 0, b, random() & 255, b == 1 ? 48u : 165u});
    }
    const Report simple = Analyze(rows);

    for (std::string_view reason : {"REDUNDANT_COMPONENT", "NO_INCREMENTAL_GAIN", "UNNECESSARY_COMPOSITE"})
    {
        const auto decision = std::ranges::find(simple.diagnostics.decisions, reason, &CandidateDecision::reason);
        Check(decision != simple.diagnostics.decisions.end() && decision->disposition == "REJECTED");
        Check(!decision->ablations.empty() && decision->ablations.front().incrementalGain <= 0.02);
    }
    Check(simple.hypotheses.front().types.size() == 2);
}

void PackedOpcode()
{
    Rows rows;
    std::mt19937 random{813};
    constexpr std::array a{72u, 1u, 169u};
    constexpr std::array b{202u, 51u, 234u};
    for (unsigned i = 0; i < 256; ++i)
    {
        const unsigned code = random() % 3;
        Append(rows, {(code << 5) | (i & 31), a[code], random() & 255, b[code]});
    }
    const Report report = Analyze(rows);
    const TypeHypothesis& h = report.hypotheses.at(0);
    Check(h.types.size() == 3 && h.validation.independentTargets >= 2);
    Check(std::ranges::any_of(h.rules,
                              [](const RuleEvidence& evidence)
                              {
                                  const Field* code = std::get_if<Field>(&evidence.rule);
                                  return code && *code == Field{Anchor::RecordStart, 0, Encoding::UInt8, 224} &&
                                         !std::ranges::contains(evidence.roles, Role::CounterProjection);
                              }));
    Check(report.diagnostics.conclusion == Conclusion::Identified);
}

void ConditionalCoverage()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
    {
        if (i % 4)
            Append(rows, {0, 55});
        else if (i % 8)
            Append(rows, {1, 55, 13, 71});
        else
            Append(rows, {1, 55, 29, 204});
    }
    const Report report = Analyze(rows);
    Check(std::ranges::any_of(report.hypotheses,
                              [](const TypeHypothesis& h)
                              {
                                  return h.assignments[std::to_underlying(Assignment::NotApplicable)] == 192 &&
                                         h.assignments[std::to_underlying(Assignment::MissingField)] == 0 &&
                                         h.validation.applicable == 32 && h.validation.classified == 32 &&
                                         h.validation.independentRows == 32 && h.support == Support::Supported;
                              }));
}

void PassiveCounter()
{
    Rows rows;
    for (unsigned i = 0; i < 4096; ++i)
    {
        std::vector<unsigned> bytes(32);
        bytes[4] = (i + 13470) >> 8;
        bytes[5] = (i + 13470) & 255;
        bytes[28] = i >> 8;
        bytes[29] = i & 255;
        Append(rows, bytes).validation = i >= 3072;
    }
    const Report report = Analyze(rows, 3072);
    Check(report.diagnostics.conclusion == Conclusion::NoTypeEvidence);
    Check(std::ranges::all_of(report.hypotheses, [](const TypeHypothesis& h)
                              { return h.support == Support::Weak && !h.validation.independentTargets; }));
    const auto blocked =
        std::ranges::find(report.diagnostics.decisions, "COUNTER_PROJECTION", &CandidateDecision::reason);
    Check(blocked != report.diagnostics.decisions.end() && blocked->count > 0);
    Check(std::ranges::any_of(report.diagnostics.dependencies,
                              [](const Dependency& edge)
                              {
                                  return edge.operation == Operation::Add && edge.constant == 13470 &&
                                         edge.output.offset == 4 && edge.output.encoding == Encoding::UInt16BE &&
                                         edge.hits == 1024 && edge.checks == 1024;
                              }));
}

void NullControls()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
        Append(rows, {i % 8 == 1 ? 7u : 0u, i % 8 == 1 ? 37u : 0u, 42, 42});
    const Report stationary = Analyze(rows, 128, 8);
    Check(stationary.diagnostics.conclusion == Conclusion::NoTypeEvidence);
    rows.clear();
    for (unsigned i = 0; i < 256; ++i)
        Append(rows, {42, 42, 42, 42});
    Check(Analyze(rows).diagnostics.conclusion == Conclusion::NoTypeEvidence);
    rows.resize(134);
    Check(Analyze(rows).diagnostics.conclusion == Conclusion::InsufficientData);
}

void ContextControls()
{
    Rows rows;
    for (unsigned i = 0; i < 256; ++i)
    {
        const unsigned code = i % 2 ? 7 : 14;
        MessageRecord& row = Append(rows, {code, i % 2 ? 73u : 55u, i % 2 ? 131u : 233u, i});
        row.context.session = i / 32 + 1;
        row.context.source = i / 16 % 2 + 1;
    }
    const Report report = Analyze(rows);
    const TypeHypothesis& h = report.hypotheses.at(0);
    Check(h.support == Support::Strong && h.order.segments == 8);
    for (std::string_view name : {"CROSS_SESSION", "CROSS_SOURCE", "BLOCKED", "ORDERED_HOLDOUT"})
    {
        const auto check = std::ranges::find(h.validation.checks, name, &ValidationCheck::kind);
        Check(check != h.validation.checks.end() && check->status == "PASSED" && check->passed == check->folds);
    }
    const auto unknown = std::ranges::find(h.validation.checks, "LEAVE_ONE_TYPE", &ValidationCheck::kind);
    Check(unknown != h.validation.checks.end() && unknown->classified == 0 && unknown->records == 128);
    Check(h.validation.permutation.trials == 999 && h.validation.permutation.adjustedP == 0.001);
    Check(h.validation.permutation.pValue <= h.validation.permutation.adjustedP);
}
} // namespace

/// Run the deterministic regression suite.
int main()
try
{
    OrderStatistics();
    CaptureTime();
    Degenerate();
    Ablations();
    PackedOpcode();
    ConditionalCoverage();
    PassiveCounter();
    NullControls();
    ContextControls();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
