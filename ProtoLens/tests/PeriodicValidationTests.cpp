// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify raw markers, hold-out rejection and frozen order controls.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.replay;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.periodic;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.report;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::periodic;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
}

void Raw()
{
    struct Fixture
    {
        std::filesystem::path path =
            std::filesystem::temp_directory_path() / std::format("markers-{}.bin", std::random_device{}());
        ~Fixture()
        {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    } file;
    std::ofstream out(file.path, std::ios::binary);
    std::mt19937 rng{13470};
    for (unsigned i = 0; i < 512; ++i)
    {
        for (unsigned k = 0; k < 29; ++k)
        {
            const unsigned value = k == 12 && i != 400 ? 0xaa : k == 13 ? 0x55 : 1 + rng() % 80;
            out.put(static_cast<char>(value));
        }
    }
    out.close();
    Check(out.good());
    const boundary::InputFile input = boundary::InputFile::Open(file.path).value();
    boundary::BoundaryReport empty{};
    empty.fixed.maxPeriod = 256;
    SignalScope scope;
    const std::vector<PeriodicHypothesis> markers = RawMarkers(input, empty, nullptr, scope).value();
    Check(!markers.empty() && markers.front().scopeId == 0);
    const PeriodicHypothesis& marker = markers.front();
    Check(marker.rule.axis == Axis::ByteOffset && marker.rule.period == 29 && marker.rule.phase == 12);
    Check(marker.rule.marker == std::vector{std::byte{170}, std::byte{85}});
    Check(marker.validation.events.missed == 1 && marker.validation.events.matched == 127);
    Check(marker.periodicity == Support::Strong && marker.identifier == Support::Weak);
    Check(marker.failures.front().record.begin == 400 * 29 + 12);
    empty.fixed.maxPeriod = 12;
    SignalScope capped;
    Check(RawMarkers(input, empty, nullptr, capped)->empty());
}

std::vector<MessageRecord> Sequence(bool broken)
{
    std::vector<MessageRecord> rows;
    for (unsigned i = 0; i < 512; ++i)
    {
        MessageRecord& row = rows.emplace_back();
        row.ordinal = i + 1;
        row.validation = i >= 384;
        row.raw = {i * 2ull, i * 2ull + 2};
        row.length = 2;
        row.rules = 1;
        const unsigned slot = (i + (broken && row.validation ? 1 : 0)) % 11;
        row.wire = {static_cast<std::byte>((slot * 7) % 11), static_cast<std::byte>(i % 251)};
        for (std::size_t j = 0; j < 2; ++j)
            row.symbols[j] = {row.raw.begin + j, 1, 1, row.wire[j], true};
    }
    return rows;
}

void HoldOut()
{
    const std::vector<MessageRecord> rows = Sequence(true);
    const std::span training = std::span(rows).first(384);
    ReplayPlan plan{};
    plan.info.id = 1;
    plan.info.support = Support::Strong;
    plan.info.ruleIds = {1};
    plan.strengths = {Support::Strong};
    SignalScope scope;
    boundary::SearchSummary search;
    type::Diagnostics report;
    const type::FieldAnalysis fields(training, report, search, {});
    PeriodicDetector detector(plan, training, fields, scope);
    for (const MessageRecord& row : rows)
        detector.Observe(row);
    detector.Validate("mismatch.bin", {}, "FRAMING_MISMATCH", 0);
    const std::vector<PeriodicHypothesis> results = std::move(detector).Finish();
    const auto found =
        std::ranges::find_if(results,
                             [](const PeriodicHypothesis& h)
                             {
                                 const Field* field = std::get_if<Field>(&h.rule.selector);
                                 return field && *field == Field{} && h.rule.period == 11 && !h.rule.identifier;
                             });
    Check(found != results.end() && found->confirmed && found->validation.matched == 0);
    Check(found->conclusion == "INCONSISTENT" && found->periodicity == Support::Weak);
    Check(found->external.front().status == "FRAMING_MISMATCH");
    Check(found->failures.size() == MessageBudget::Failures && found->failures.front().validation);
}

void NegativeControl()
{
    const std::vector<MessageRecord> rows = Sequence(false);
    type::TypeModel model;
    model.evidence.trial = 1;
    model.evidence.rule = Field{};
    model.mask = 1;
    for (unsigned k = 0; k < 11; ++k)
        model.vocabulary.emplace(k, k + 1);
    const relation::LabeledRows discovery(std::span<const MessageRecord>(rows).first(384), &model);
    relation::RelationRule rule;
    rule.source = 1;
    rule.target = 8;
    rule.kind = relation::Kind::Next;
    relation::ControlOrder(std::span(&rule, 1), discovery, {});
    Check(rule.periodic && rule.schedule.phases.size() == 11);
    const relation::LabeledRows validation(std::span<const MessageRecord>(rows).subspan(384), &model);
    relation::Trial trial;
    trial.result.rule = rule;
    relation::ObserveOrder({validation, 0, validation.rows.size(), true, 1}, trial);
    const relation::RelationEvidence& evidence = trial.result.validation;
    Check(evidence.prediction.Gain() > 0.9 && evidence.IndependentGain() == 0);
    Check(evidence.scheduled.background == evidence.prediction.matched);
    std::vector<Point> broken;
    for (unsigned i = 0; i < 32; ++i)
        broken.push_back({i % 2, 0, i + 1});
    PeriodicHypothesis h;
    Check(!FitCycle(broken, h));
    Assess(h, Support::Strong);
    Check(h.conclusion == "INSUFFICIENT_DATA");
    h.confirmation.cycles = 2;
    h.confirmation.comparable = 6;
    h.confirmation.matched = 1;
    Assess(h, Support::Strong);
    Check(h.conclusion == "INCONSISTENT");
    Check(!Agreement(broken, 2).pairs);
    ControlSample constant;
    for (unsigned i = 0; i < 100; ++i)
        constant.Add({1, 1, 0});
    Check(!Calibrate(std::span(&constant, 1), {}).front().adjustedP);
}
} // namespace

/// Compare control populations without recomputing the held-out model.
int main()
try
{
    Raw();
    HoldOut();
    NegativeControl();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
