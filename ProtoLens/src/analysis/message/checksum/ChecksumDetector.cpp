// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify check fields on ordered and independent capture data.
 */
module protolens.analysis.message.checksum;

import std;
import protolens.core.task;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.coverage;
import protolens.analysis.message.checksum.evidence;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.type.evidence;

namespace protolens::analysis::message::checksum
{
namespace
{
void Example(ChecksumHypothesis& h, const MessageRecord& row, const Comparison& result)
{
    if (result.state == Outcome::NotApplicable)
        return;
    const bool hit = result.state == Outcome::Match;
    ChecksumExample* example = hit ? ExampleSlot(h.examples, row.validation)
                                   : ExampleSlot(h.failures, row.validation, MessageBudget::Failures);
    if (!example)
        return;
    constexpr std::array reasons{"MATCH",          "CHECKSUM_MISMATCH", "NOT_APPLICABLE", "MISSING_CHECKSUM",
                                 "UNKNOWN_SYMBOL", "INVALID_COVERAGE"};
    *example = {row.raw,
                result.raw,
                {result.parts.begin(), result.parts.begin() + result.count},
                result.stored,
                result.computed,
                result.residue,
                row.validation,
                reasons[std::to_underlying(result.state)]};
}

enum class Phase
{
    Fit,
    Confirm,
    Validate
};
} // namespace

// External replay only needs to know whether the discovery set could
// already contain a coverage input. A collision can suppress novelty,
// never create extra evidence. Do not put the payload in the snapshot.
static std::uint64_t InputSignature(std::span<const std::byte> bytes)
{
    std::uint64_t result = 14695981039346656037ull;
    for (std::byte value : bytes)
        result = (result ^ std::to_integer<unsigned>(value)) * 1099511628211ull;
    return result;
}

struct ChecksumDetector::State
{
    const ReplayPlan& plan;
    const boundary::InputFile* input;
    SignalScope& scope;
    std::stop_token stop;
    std::vector<CheckTrial> trials;
    std::vector<ControlSample> controls;
    std::vector<Population> confirmation;
    std::vector<Contrast> contrasts;
    std::vector<Comparison> current;
    std::vector<ChecksumHypothesis> frozen;
    bool extended = false;
    InputIndex index;
    SequenceKey previous;
    std::uint64_t ordinal = 0;
    std::uint64_t segment = 0;
    std::vector<std::byte> bytes;

    State(const ReplayPlan& view, const boundary::InputFile* file, SignalScope& diagnostics, std::stop_token token)
        : plan(view), input(file), scope(diagnostics), stop(token)
    {
        scope.scopeId = plan.info.id;
    }

    Result<void> Compare(const MessageRecord& row, Phase phase)
    {
        if (stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        if (row.Sequence() != previous || row.ordinal != ordinal + 1)
            ++segment;
        previous = row.Sequence();
        ordinal = row.ordinal;
        CoverageReader reader(row, plan.rules, input, stop);
        for (std::size_t i = 0; i < trials.size(); ++i)
        {
            CheckTrial& trial = trials[i];
            ChecksumHypothesis& h = trial.finding;
            const Result<Comparison> result = reader.Evaluate(h.rule, &bytes);
            if (!result)
                return std::unexpected(result.error());
            trial.ObserveCopies(row, *result);
            trial.Controls(row, *result, bytes, phase == Phase::Fit, phase == Phase::Validate);
            current[i] = *result;
            for (std::size_t j = 0; j < i; ++j)
                contrasts[j * trials.size() + i].Compare(current[j], *result, row.raw);
            const std::uint32_t key = result->Comparable() ? index.Identify(bytes, result->bytes) : 0;
            if (phase == Phase::Validate)
            {
                if (trial.primary.Add(h.validation, *result, key, &trial.training))
                    controls[i].Add({result->computed, result->stored, segment});
            }
            else
            {
                if (phase == Phase::Confirm)
                    confirmation[i].Add(h.confirmation, *result, key, &trial.training);
                const bool novel = trial.training.Add(h.discovery, *result, key, nullptr);
                if (novel)
                    h.knownInputs.push_back(InputSignature(bytes));
                if (novel && trial.probes.size() < 128)
                {
                    if (bytes.size() <= 128)
                        trial.probes.push_back(bytes);
                    else
                    {
                        std::vector<std::byte>& probe = trial.probes.emplace_back(bytes.begin(), bytes.begin() + 64);
                        probe.insert(probe.end(), bytes.end() - 64, bytes.end());
                    }
                }
            }
            Example(h, row, *result);
        }
        return {};
    }
};

ChecksumDetector::ChecksumDetector(const ReplayPlan& plan, const boundary::InputFile* input, SignalScope& scope,
                                   std::stop_token stop)
    : state_(std::make_unique<State>(plan, input, scope, stop))
{
}

ChecksumDetector::~ChecksumDetector() = default;

void ChecksumDetector::Restore(std::span<const ChecksumHypothesis> frozen)
{
    state_->frozen.assign(frozen.begin(), frozen.end());
}

void ChecksumDetector::Extend(std::span<const ChecksumHypothesis> candidates)
{
    State& s = *state_;
    s.extended = true;
    for (const auto& candidate : candidates)
        s.trials.emplace_back().finding = candidate;
    s.current.resize(candidates.size());
    s.contrasts.resize(candidates.size() * candidates.size());
}

std::vector<ChecksumRule> ChecksumDetector::Nominees() const
{
    std::vector<ChecksumRule> result;
    for (const auto& trial : state_->trials)
        result.push_back(trial.finding.rule);
    return result;
}

Result<void> ChecksumDetector::Discover(std::span<const MessageRecord> rows, const std::vector<ChecksumRule>* saved)
{
    State& s = *state_;
    const DiscoverySplit split(rows);
    s.scope.fit = split.fit.size();
    s.scope.confirmation = split.confirm.size();
    s.scope.search.sampled = rows.size();
    const Result<std::vector<ChecksumRule>> nominees =
        saved ? Result<std::vector<ChecksumRule>>(*saved) : Nominate(s.plan, split.fit, s.input, s.scope, s.stop);
    if (!nominees)
        return std::unexpected(nominees.error());
    const std::size_t n = nominees->size();
    s.scope.search.verified = n;
    s.controls.resize(n);
    s.confirmation.resize(n);
    s.contrasts.resize(n * n);
    s.current.resize(n);
    for (const ChecksumRule& rule : *nominees)
    {
        ChecksumHypothesis& h = s.trials.emplace_back().finding;
        h.rule = rule;
        h.scopeId = s.plan.info.id;
        h.ruleIds.push_back(rule.bit < s.plan.info.ruleIds.size() ? s.plan.info.ruleIds[rule.bit] : rule.bit + 1);
        h.randomRate = std::ldexp(1.0, -8 * static_cast<int>(Profiles()[rule.profile].width));
    }
    for (const MessageRecord& row : split.fit)
    {
        const Result<void> status = s.Compare(row, Phase::Fit);
        if (!status)
            return status;
    }
    for (const MessageRecord& row : split.confirm)
    {
        const Result<void> status = s.Compare(row, Phase::Confirm);
        if (!status)
            return status;
    }
    for (std::size_t i = 0; i < n; ++i)
    {
        CheckTrial& trial = s.trials[i];
        ChecksumHypothesis& h = trial.finding;
        std::ranges::sort(h.knownInputs);
        h.varyingInputs = trial.Diversity();
        if (h.discovery.limited || h.confirmation.limited)
            s.scope.search.Limit("CHECKSUM_DIVERSITY");
    }
    s.confirmation.clear();
    s.frozen = Reduce(s.trials, s.contrasts, s.plan.info.support, true, s.scope);
    for (const ChecksumHypothesis& group : s.frozen)
        if (group.confirmed)
            for (CheckTrial& trial : s.trials)
                if (trial.finding.rule == group.rule ||
                    std::ranges::any_of(
                        group.alternatives, [&](const Alternative& alt)
                        { return alt.rule == trial.finding.rule && alt.reason != "CONTRADICTED_ALTERNATIVE"; }))
                    trial.finding.confirmed = true;
    return {};
}

std::span<const ChecksumHypothesis> ChecksumDetector::Frozen() const noexcept
{
    return state_->frozen;
}

Result<void> ChecksumDetector::Protect(MessageRecord& row, const boundary::InputFile* input) const
{
    const State& s = *state_;
    CoverageReader reader(row, s.plan.rules, input ? input : s.input, s.stop);
    std::array<ByteRange, Budget::Outputs> ranges{};
    std::size_t count = 0;
    for (const ChecksumHypothesis& h : s.frozen)
    {
        if (!h.confirmed || !(row.rules & (1ull << h.rule.bit)))
            continue;
        const Result<Comparison> result = reader.ReadStorage(h.rule);
        if (!result)
            return std::unexpected(result.error());
        if (result->state == Outcome::Readable)
            ranges[count] = result->raw;
        ++count;
    }
    row.checksums = ranges;
    return {};
}

Result<void> ChecksumDetector::Observe(const MessageRecord& row)
{
    if (!row.validation)
        return {};
    ++state_->scope.validation;
    return state_->Compare(row, Phase::Validate);
}

Result<void> ChecksumDetector::Validate(std::string_view file, const boundary::InputFile* input,
                                        std::span<const MessageRecord> rows, std::string_view status, std::size_t bit)
{
    State& s = *state_;
    std::vector<Counts> counts(s.trials.size());
    std::vector<Population> samples(s.trials.size());
    for (const MessageRecord& row : rows)
    {
        if (s.stop.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        CoverageReader reader(row, s.plan.rules, input, s.stop);
        for (std::size_t i = 0; i < s.trials.size(); ++i)
        {
            CheckTrial& trial = s.trials[i];
            if (trial.finding.rule.bit != bit)
                continue;
            const Result<Comparison> result = reader.Evaluate(trial.finding.rule, &s.bytes);
            if (!result)
                return std::unexpected(result.error());
            const std::uint32_t key = result->Comparable() ? s.index.Identify(s.bytes, result->bytes) : 0;
            if (s.extended && key &&
                (trial.finding.discovery.limited ||
                 std::ranges::binary_search(trial.finding.knownInputs, InputSignature(s.bytes))))
                trial.training.outputs.try_emplace(key, result->stored);
            samples[i].Add(counts[i], *result, key, &trial.training);
            trial.ObserveCopies(row, *result);
            s.current[i] = *result;
            for (std::size_t j = 0; j < i; ++j)
                if (s.trials[j].finding.rule.bit == bit)
                    s.contrasts[j * s.trials.size() + i].Compare(s.current[j], *result, row.raw);
        }
    }
    for (std::size_t i = 0; i < s.trials.size(); ++i)
    {
        ChecksumHypothesis& h = s.trials[i].finding;
        if (h.rule.bit != bit)
            continue;
        const Counts& c = counts[i];
        std::string outcome(status);
        if (c.records)
            outcome = !c.applicable                           ? "NOT_APPLICABLE"
                      : c.matched < c.comparable || c.missing ? "FAILED"
                      : c.comparable < 16 || c.novel < 8      ? "INSUFFICIENT_DATA"
                                                              : "PASSED";
        if (c.limited)
            s.scope.search.Limit("CHECKSUM_DIVERSITY");
        h.external.push_back({std::string(file), h.ruleIds.front(), outcome, c.records, c.comparable, c.matched,
                              c.novel, c.missing, c.notApplicable});
    }
    return {};
}

std::vector<ChecksumHypothesis> ChecksumDetector::Finish() &&
{
    State& s = *state_;
    if (s.extended)
    {
        std::vector<ChecksumHypothesis> updated;
        for (auto& trial : s.trials)
        {
            auto& h = trial.finding;
            if (std::ranges::any_of(h.external, [](const CaptureCheck& check)
                                    { return check.status == "FAILED" || check.status == "FRAMING_MISMATCH"; }))
            {
                h.match = h.conclusion = "INCONSISTENT";
                h.support = h.constraint = h.coverage = h.algorithm = h.storage = Support::Weak;
                if (!std::ranges::contains(h.reasons, "CROSS_FILE_FAILURE"))
                    h.reasons.push_back("CROSS_FILE_FAILURE");
            }
            updated.push_back(std::move(h));
        }
        return updated;
    }
    std::vector<type::PermutationTest> tests = Calibrate(s.controls, s.stop);
    for (std::size_t i = 0; i < s.trials.size(); ++i)
    {
        ChecksumHypothesis& h = s.trials[i].finding;
        h.permutation = std::move(tests[i]);
        h.background = s.controls[i].Background();
        if (h.validation.limited)
            s.scope.search.Limit("CHECKSUM_DIVERSITY");
    }
    return Reduce(s.trials, s.contrasts, s.plan.info.support, false, s.scope);
}
} // namespace protolens::analysis::message::checksum
