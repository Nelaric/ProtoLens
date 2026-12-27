// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Remeasure exactly one prior detector rule in original record order.
 */
module protolens.analysis.message.run.signal;

import std;
import protolens.core.result;
import protolens.analysis.message.record;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.periodic.evidence;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.coverage;
import protolens.analysis.message.run;

namespace protolens::analysis::message
{
SignalReplay::SignalReplay(const RunRequest& request, const ScopeCache& cache, const ReplayPlan& plan,
                           const boundary::InputFile& input, std::stop_token stop)
    : plan_(plan), input_(input), stop_(stop)
{
    result_.reference = request.reference;
    if (request.actionKind == "VERIFY_PERIODIC_IDENTIFIER")
    {
        for (const auto& h : cache.periods)
            if (ObjectId('P', h.id) == request.reference)
            {
                cycle_ = &h.rule;
                training_.emplace(*cycle_);
                result_.period = cycle_->period;
                result_.method = h.role;
                break;
            }
    }
    else
    {
        for (const auto& h : cache.checksums)
            if (ObjectId('K', h.id) == request.reference)
            {
                check_ = &h.rule;
                result_.method = checksum::Profiles()[check_->profile].name;
                break;
            }
    }
}

Result<void> SignalReplay::Observe(const MessageRecord& row)
{
    if (cycle_)
    {
        if (const auto point = cursor_.Next(row, *cycle_))
        {
            if (!row.validation)
                training_->Observe(*point);
            else
            {
                if (!holdout_)
                    holdout_.emplace(*cycle_, nullptr, training_->Origin());
                holdout_->Observe(*point, &witnesses_, true);
            }
        }
        return {};
    }
    if (!check_)
        return std::unexpected(Error::From(RunFailure::Action));
    if (!row.validation || !(row.rules & (1ull << check_->bit)))
        return {};
    ++result_.records;
    checksum::CoverageReader reader(row, plan_.rules, &input_, stop_);
    auto test = reader.Evaluate(*check_);
    if (!test)
        return std::unexpected(test.error());
    if (test->Comparable())
    {
        ++result_.comparable;
        if (result_.coverage.empty())
        {
            result_.storage = test->raw;
            result_.coverage.assign(test->parts.begin(), test->parts.begin() + test->count);
        }
        if (test->state == checksum::Outcome::Match)
            ++result_.matched;
        else if (result_.failures.size() < MessageBudget::Failures)
            result_.failures.push_back(row.raw);
    }
    return {};
}

SignalReview SignalReplay::Finish() &&
{
    if (holdout_)
    {
        const auto stats = std::move(*holdout_).Finish();
        result_.records = stats.records;
        result_.comparable = stats.comparable;
        result_.matched = stats.matched;
        if (cycle_->identifier)
            result_.eventScore = stats.events.f1;
        for (const auto& example : witnesses_.failures)
            result_.failures.push_back(example.record);
    }
    if (!result_.comparable)
        result_.status = "NO_COMPARABLE_RECORDS";
    else if (result_.comparable < 16)
        result_.status = "INSUFFICIENT_DATA";
    else if (result_.matched == result_.comparable)
        result_.status = "ALL_MATCHED";
    else
        result_.status = "MISMATCHES_OBSERVED";
    return std::move(result_);
}
} // namespace protolens::analysis::message
