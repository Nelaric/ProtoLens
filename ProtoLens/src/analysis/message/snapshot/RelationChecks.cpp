// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Separate exploratory stability from genuinely unseen groups.
 */
module protolens.analysis.message.run;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.relation.report;

namespace protolens::analysis::message
{
namespace
{
using namespace relation;
Validation Holdout(const Relationship& link)
{
    Validation test{"ORDERED_HOLDOUT"};
    const auto& p = link.validation.prediction;
    test.basis = "FROZEN_RULE";
    test.eligible = p.eligible;
    test.matched = p.matched;
    test.independent = true;
    if (p.eligible >= 16 && p.controls >= 16)
    {
        test.folds = 1;
        test.passed = Rate(p.matched, p.eligible) >= 0.8 && link.validation.IndependentGain() >= 0.2;
        test.status = test.passed ? "PASSED" : "UNSTABLE";
    }
    else if (p.eligible)
        test.status = "INSUFFICIENT_DATA";
    return test;
}

Validation CrossFit(const Relationship& link)
{
    Validation test{"BLOCKED_CROSS_VALIDATION"};
    test.basis = "DISCOVERY_RATE_STABILITY";
    // The rule itself was selected on these rows. Fit only its predicted
    // success rate on the other folds. Never count this as fresh evidence.
    const auto n = static_cast<std::size_t>(std::ranges::find(link.decisions, true, &Decision::validation) -
                                            link.decisions.begin());
    if (n < 40 || link.limited)
        return test;
    const auto w = link.rule.window;
    const auto left = link.rule.key ? 2 * w : link.rule.kind == Kind::CoOccurrence ? w : 0;
    const auto right = link.rule.key || link.rule.kind == Kind::Repeat ? 2 * w : w;
    const auto first = link.decisions.front().ordinal;
    const auto count = link.decisions[n - 1].ordinal - first + 1;
    for (std::size_t k = 0; k < 5; ++k)
    {
        const auto begin = first + count * k / 5;
        const auto end = first + count * (k + 1) / 5;
        std::uint64_t train = 0, trainingHits = 0, held = 0, hits = 0;
        for (const auto& d : link.decisions | std::views::take(n))
        {
            if (d.state != Outcome::Matched && d.state != Outcome::Ambiguous && d.state != Outcome::Missed)
                continue;
            const bool hit = link.rule.kind == Kind::Pair ? d.unique : d.state != Outcome::Missed;
            if (d.ordinal >= begin + left && d.ordinal + right < end)
            {
                ++held;
                hits += hit;
            }
            else if (d.ordinal + right < begin || d.ordinal >= end + left)
            {
                ++train;
                trainingHits += hit;
            }
        }
        if (train < 16 || held < 8)
            continue;
        ++test.folds;
        test.eligible += held;
        test.matched += hits;
        test.passed += Rate(hits, held) >= 0.8 && std::abs(Rate(hits, held) - Rate(trainingHits, train)) <= 0.2;
    }
    if (test.folds >= 2)
        test.status = test.passed == test.folds ? "PASSED" : "UNSTABLE";
    return test;
}

Validation ByGroup(const Relationship& link, std::string_view dimension)
{
    Validation test{std::string("CROSS_") + std::string(dimension)};
    test.basis = "STRATIFIED_HOLDOUT";
    const bool block = dimension == "BLOCK";
    for (const auto& [group, s] : link.validation.strata)
    {
        if (!group.starts_with(dimension) || s.eligible < 8)
            continue;
        ++test.folds;
        test.eligible += s.eligible;
        test.matched += s.matched;
        test.unseen += !block && !link.discovery.strata.contains(group);
        const bool control = s.controls < 8 || Rate(s.matched, s.eligible) - Rate(s.background, s.controls) >= 0.2;
        test.passed += control && Rate(s.matched, s.eligible) >= 0.8;
    }
    test.independent = block || (test.folds && test.unseen == test.folds);
    if (test.unseen && test.unseen == test.folds)
        test.basis = "UNSEEN_GROUPS";
    if (test.folds >= 2 || (test.unseen && test.eligible >= 16))
        test.status = test.passed == test.folds ? "PASSED" : "UNSTABLE";
    if (link.validation.reasons.contains("STRATA_LIMIT"))
        test.status = "INCOMPLETE";
    return test;
}
} // namespace

void CheckStability(relation::Relationship& link)
{
    auto& checks = link.checks;
    checks.clear();
    checks.push_back(Holdout(link));
    checks.push_back(CrossFit(link));
    for (const auto dimension : {"BLOCK", "SESSION", "SOURCE"})
        checks.push_back(ByGroup(link, dimension));
    for (const auto& external : link.external)
    {
        auto& x = checks.emplace_back();
        x.kind = "CROSS_FILE";
        x.status = external.status;
        x.independent = true;
        x.basis = ObjectId('F', external.file);
        x.eligible = external.stats.prediction.eligible;
        x.matched = external.stats.prediction.matched;
        x.folds = x.eligible > 0;
        x.passed = x.status == "PASSED";
    }
}
} // namespace protolens::analysis::message
