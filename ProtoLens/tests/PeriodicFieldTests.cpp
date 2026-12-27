// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Distinguish value cycles from events and counter projections.
 */
import std;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.validation;
import protolens.analysis.message.type.fields;
import protolens.analysis.message.type.report;
import protolens.analysis.message.periodic;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.periodic.evidence;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::analysis::message::periodic;
using Rows = std::vector<MessageRecord>;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
}

void Append(Rows& rows, const std::vector<unsigned>& bytes, std::size_t split)
{
    MessageRecord& row = rows.emplace_back();
    row.ordinal = rows.size();
    row.rules = 1;
    row.length = bytes.size();
    row.validation = rows.size() > split;
    row.raw = {row.ordinal * 32, row.ordinal * 32 + row.length};
    for (std::size_t k = 0; k < bytes.size(); ++k)
    {
        row.wire.push_back(static_cast<std::byte>(bytes[k] & 255));
        row.symbols[k] = {row.raw.begin + k, 1, 1, row.wire.back(), true};
    }
}

std::vector<PeriodicHypothesis> Run(const Rows& rows, std::size_t split)
{
    ReplayPlan plan{};
    plan.info.support = Support::Strong;
    plan.strengths = {Support::Strong};
    plan.info.ruleIds = {1};
    plan.info.id = 1;
    const std::span training = std::span(rows).first(split);
    type::Diagnostics diagnostics;
    boundary::SearchSummary search;
    const type::FieldAnalysis fields(training, diagnostics, search, {});
    SignalScope scope;
    PeriodicDetector detector(plan, training, fields, scope);
    for (const MessageRecord& row : rows)
        detector.Observe(row);
    return std::move(detector).Finish();
}

bool At(const PeriodicHypothesis& h, int offset, std::uint8_t mask = 255)
{
    const Field* field = std::get_if<Field>(&h.rule.selector);
    return field && *field == Field{Anchor::RecordStart, offset, Encoding::UInt8, mask};
}

void Cycles()
{
    std::vector<Point> series;
    Rows rows;
    for (unsigned i = 0; i < 128; ++i)
    {
        const unsigned value = std::array{1u, 2u, 1u, 3u}[i % 4];
        series.push_back({value, i, 1});
        Append(rows, {value}, 96);
    }
    Check(Agreement(series, 2).equal == 63 && Agreement(series, 2).pairs == 126);
    Check(Agreement(series, 4).equal == 124 && Agreement(series, 8).equal == 120);
    const std::vector<PeriodicHypothesis> results = Run(rows, 96);
    const auto cycle =
        std::ranges::find_if(results, [](const PeriodicHypothesis& h) { return At(h, 0) && !h.rule.identifier; });
    Check(cycle != results.end() && cycle->rule.period == 4);
    Check(cycle->discovery.lag.equal == 92 && cycle->validation.lag.equal == 28);
    Check(cycle->validation.comparable == 32 && cycle->validation.matched == 32);
    Check(cycle->periodicity == Support::Supported && cycle->identifier == Support::Supported);
    Check(std::ranges::contains(cycle->harmonics, 8));
    const auto event =
        std::ranges::find_if(results, [](const PeriodicHypothesis& h) { return At(h, 0) && h.rule.identifier == 1; });
    Check(event != results.end() && event->rule.period == 2 && event->validation.events.matched == 16);
    Check(event->validation.events.f1 == 1 && event->permutation.adjustedP.value_or(1) <= 0.05);
}

void Projections()
{
    Rows rows;
    for (unsigned b = 0; b < 4096; ++b)
    {
        const unsigned a = b + 13470;
        std::vector<unsigned> bytes(32);
        bytes[4] = a >> 8;
        bytes[5] = a & 255;
        bytes[28] = b >> 8;
        bytes[29] = b & 255;
        Append(rows, bytes, 3072);
    }
    const std::vector<PeriodicHypothesis> results = Run(rows, 3072);
    for (int offset : {5, 29})
    {
        const auto projected = std::ranges::find_if(results, [&](const PeriodicHypothesis& h)
                                                    { return At(h, offset, 240) && !h.rule.identifier; });
        Check(projected != results.end());
        Check(std::ranges::none_of(results, [&](const PeriodicHypothesis& h)
                                   { return h.role == "PERIODIC_PROJECTION" && h.identifier != Support::Weak; }));
        Check(projected->rule.period == 256 && projected->role == "PERIODIC_PROJECTION");
        Check(projected->identifier == Support::Weak && projected->validation.independentGain <= 0);
        Check(projected->periodicity != Support::Weak && projected->validation.lag.equal == 768);
        Check(Rate(projected->validation.unchanged, projected->validation.consecutive) > 0.93);
    }
}

void MixedCounter()
{
    Rows rows;
    for (unsigned i = 0; i < 512; ++i)
    {
        const unsigned label = std::array{0x11u, 0x82u, 0x11u, 0x46u}[i % 4];
        Append(rows, {label, i & 255}, 384);
    }
    const std::vector<PeriodicHypothesis> results = Run(rows, 384);
    Check(std::ranges::any_of(
        results, [](const PeriodicHypothesis& h)
        { return At(h, 0) && !h.rule.identifier && h.rule.period == 4 && h.identifier != Support::Weak; }));
    bool compound = false;
    for (const PeriodicHypothesis& h : results)
        if (const auto* pair = std::get_if<type::CompositeRule>(&h.rule.selector);
            pair && pair->minor.offset == 1 && pair->minor.mask == 15)
        {
            Check(h.role == "PERIODIC_PROJECTION" && h.identifier == Support::Weak);
            compound = true;
        }
    Check(compound);
}

void Encodings()
{
    Rows rows;
    for (unsigned i = 0; i < 512; ++i)
    {
        const unsigned lane = ((i / 2) + (i % 2 ? 80 : 1)) & 255;
        Append(rows, {i % 3 + 1, i % 2 + 7, i % 10, lane, 128 + i % 4, 1}, 384);
    }
    const std::vector<PeriodicHypothesis> results = Run(rows, 384);
    Check(std::ranges::any_of(results,
                              [](const PeriodicHypothesis& h)
                              {
                                  return h.rule.kind == Kind::HierarchicalCycle && h.rule.period == 6 &&
                                         h.subperiods.size() == 2 && h.validation.matched == 128;
                              }));
    Check(std::ranges::any_of(results,
                              [](const PeriodicHypothesis& h)
                              {
                                  return At(h, 2) && h.rule.kind == Kind::ModularCounter && h.rule.modulus == 10 &&
                                         h.rule.step == 1 && h.identifier == Support::Weak;
                              }));
    Check(std::ranges::any_of(results,
                              [](const PeriodicHypothesis& h)
                              {
                                  return At(h, 3) && h.rule.kind == Kind::InterleavedSequence && h.rule.stride == 2 &&
                                         h.rule.step == 1 && h.validation.matched == 128 &&
                                         h.identifier == Support::Weak;
                              }));
    Check(std::ranges::any_of(results,
                              [](const PeriodicHypothesis& h)
                              {
                                  const Field* scalar = std::get_if<Field>(&h.rule.selector);
                                  return scalar && scalar->encoding == Encoding::Uleb128 && scalar->offset == 4 &&
                                         h.rule.period == 4 && h.confirmed;
                              }));
}

void Lanes()
{
    Rows rows;
    for (unsigned i = 0; i < 512; ++i)
    {
        const unsigned sender = i % 2;
        const unsigned value = sender ? 40 + i / 2 % 5 : 3 + i / 2 % 3;
        Append(rows, {value, static_cast<unsigned>(((i % 3) << 5) | (i & 31))}, 384);
        rows.back().context.source = sender + 1;
    }
    const std::vector<PeriodicHypothesis> results = Run(rows, 384);
    for (unsigned id : {1u, 2u})
        Check(std::ranges::any_of(results,
                                  [&](const PeriodicHypothesis& h)
                                  {
                                      return At(h, 0) && h.rule.source == id && h.rule.period == (id == 1 ? 3 : 5) &&
                                             h.rule.kind == Kind::InterleavedSequence && h.validation.matched == 64;
                                  }));
    Check(std::ranges::any_of(results,
                              [](const PeriodicHypothesis& h) {
                                  return At(h, 1, 224) && h.rule.period == 3 && h.role == "PERIODIC_IDENTIFIER" &&
                                         h.identifier != Support::Weak;
                              }));
}
} // namespace

/// Verify recurrence, reduction and competing field explanations.
int main()
try
{
    Cycles();
    Projections();
    MixedCounter();
    Encodings();
    Lanes();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
