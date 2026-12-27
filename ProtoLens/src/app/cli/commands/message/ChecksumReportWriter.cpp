// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Render recomputable checks, coverage alternatives and failures.
 */
module protolens.cli.commands.message.reports;

import std;
import protolens.cli.commands.message.evidence;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.checksum.report;

namespace protolens::cli::signals
{
using evidence::Json;
using namespace analysis::message;
namespace
{
using namespace checksum;
constexpr std::array bases{"RECORD_START",  "FIELD_START", "FIELD_END",      "PAYLOAD_START", "PAYLOAD_END",
                           "TRAILER_START", "RECORD_END",  "CHECKSUM_START", "CHECKSUM_END"};
constexpr std::array domains{"WIRE", "LAYER_WIRE", "LOGICAL"};
constexpr std::array storage{"UINT_BE", "UINT_LE", "ASCII_HEX"};
constexpr std::array treatments{"EXCLUDE", "ZERO_FILL", "INCLUDE_RESIDUE"};
constexpr std::array tests{"ALWAYS", "EQUAL", "NOT_EQUAL", "MASK_SET", "MASK_CLEAR", "LENGTH_RANGE", "FIELD_PRESENT"};

void Address(Json& item, const checksum::Position& pos)
{
    item.Put("anchor", bases[std::to_underlying(pos.base)]);
    item.Put("offset", pos.offset);
}

void IntervalJson(Json& item, const Interval& range)
{
    item.Object("begin", [&](Json& position) { Address(position, range.begin); });
    item.Object("end", [&](Json& position) { Address(position, range.end); });
}

void Formula(Json& item, const ChecksumRule& rule)
{
    const Profile& p = Profiles()[rule.profile];
    item.Put("algorithm", p.name);
    item.Put("framing_bit", rule.bit);
    if (!p.alias.empty())
        item.Put("alias", p.alias);
    item.Put("width_bits", 8 * p.width);
    item.Put("word_bytes", p.word);
    if (p.word > 1)
    {
        item.Put("input_order", p.little ? "LE" : "BE");
        item.Put("odd_bytes", "RIGHT_ZERO_PAD");
    }
    item.Put("check", p.check);
    if (p.method == Method::Crc)
    {
        item.Put("polynomial", p.polynomial);
        item.Put("init", p.initial);
        item.Put("refin", p.reflected);
        item.Put("refout", p.reflected);
        item.Put("xorout", p.xorOut);
    }
    item.Integer("residue", p.residue);
    item.Put("domain", domains[std::to_underlying(rule.domain)]);
    item.Put("treatment", treatments[std::to_underlying(rule.treatment)]);
    item.Object("storage",
                [&](Json& target)
                {
                    Address(target, rule.location);
                    target.Put("encoding", rule.Width() == 1 ? "UINT8" : storage[std::to_underlying(rule.storage)]);
                    target.Put("octets", rule.Width());
                });
    std::vector<Interval> intervals{rule.coverage};
    if (rule.second)
        intervals.push_back(*rule.second);
    item.List("coverage", intervals, IntervalJson);
    item.Object("condition",
                [&](Json& condition)
                {
                    const Condition& c = rule.condition;
                    condition.Put("test", tests[std::to_underlying(c.test)]);
                    if (c.test == Test::Always)
                        return;
                    if (c.test == Test::LengthRange)
                        condition.Put("upper", c.upper);
                    else
                        condition.Object("guard", [&](Json& guard) { evidence::Position(guard, c.guard); });
                    if (c.test != Test::FieldPresent)
                        condition.Put("value", c.value);
                });
}

void Population(Json& item, const Counts& c)
{
    item.Put("records", c.records);
    item.Put("applicable", c.applicable);
    item.Put("not_applicable", c.notApplicable);
    item.Put("missing_checksum", c.missing);
    item.Put("unknown", c.unknown);
    item.Put("comparable", c.comparable);
    item.Put("matched", c.matched);
    item.Put("mismatches", c.comparable - c.matched);
    if (c.comparable)
        item.Put("match_rate", Rate(c.matched, c.comparable));
    else
        item.Null("match_rate");
    item.Put("coverage", Rate(c.comparable, c.applicable));
    item.Put("distinct_inputs", c.distinct);
    item.Put("distinct_predictions", c.distinctOutputs);
    item.Put("novel_inputs", c.novel);
    item.Put("novel_matched", c.novelMatched);
    item.Put("conflicts", c.conflicts);
    item.Put("diversity_limited", c.limited);
}

void Sample(Json& item, const ChecksumExample& example)
{
    item.Range("record_range", example.record);
    item.Put("validation", example.validation);
    item.Put("reason", example.reason);
    if (example.storage.Size())
        item.Range("storage_range", example.storage);
    item.List("input_ranges", example.coverage,
              [](Json& entry, const ByteRange& range)
              {
                  if (range.Size())
                      entry.Range("range", range);
              });
    if (example.reason == "MATCH" || example.reason == "CHECKSUM_MISMATCH")
    {
        item.Put("stored", example.observed);
        item.Put("computed", example.expected);
        item.Integer("residue", example.residue);
    }
}

std::string AnchorName(const checksum::Position& pos)
{
    return std::format("{}{:+}", bases[std::to_underlying(pos.base)], pos.offset);
}
} // namespace

void Constraint(Json& object, const ChecksumHypothesis& h)
{
    object.Put("id", h.id);
    object.Put("scope_id", h.scopeId);
    object.Put("scope_trial", h.scopeTrial);
    object.Put("rule_ids", h.ruleIds);
    object.Put("conclusion", h.conclusion);
    object.Put("match", h.match);
    object.Put("evidence", Strength(h.support));
    object.Put("constraint_evidence", Strength(h.constraint));
    object.Put("algorithm_evidence", Strength(h.algorithm));
    object.Put("coverage_evidence", Strength(h.coverage));
    object.Put("storage_evidence", Strength(h.storage));
    object.Put("location_ambiguous", h.locationAmbiguous);
    object.Put("copy_displacements", h.copyDisplacements);
    object.Put("covered_checksum_ids", h.coveredChecks);
    object.Put("coverage_ambiguous", h.coverageAmbiguous);
    object.Put("algorithm_ambiguous", h.algorithmAmbiguous);
    object.Put("discovery_confirmed", h.confirmed);
    object.Put("varying_inputs", h.varyingInputs);
    object.Put("random_match_reference", h.randomRate);
    object.Number("empirical_background", h.background);
    object.Number("independent_gain", h.independentGain);
    object.List("controls", h.controls,
                [](Json& item, const Rival& control)
                {
                    item.Put("basis", control.basis);
                    item.Put("offset", control.offset);
                    item.Put("operation", control.operation);
                    item.Put("constant", control.constant);
                    item.Put("confirmation_hits", control.confirmed);
                    item.Put("validation_comparable", control.compared);
                    item.Put("validation_hits", control.matched);
                });
    object.Object("rule", [&](Json& item) { Formula(item, h.rule); });
    object.Object("discovery", [&](Json& item) { Population(item, h.discovery); });
    object.Object("confirmation", [&](Json& item) { Population(item, h.confirmation); });
    object.Object("validation", [&](Json& item) { Population(item, h.validation); });
    Calibration(object, h.external, h.permutation);
    object.Put("reasons", h.reasons);
    object.List("alternatives", h.alternatives,
                [](Json& item, const Alternative& alternative)
                {
                    item.Put("reason", alternative.reason);
                    item.Put("differences", alternative.differences);
                    item.Put("failures", alternative.failures);
                    if (alternative.first)
                        item.Range("first_difference", *alternative.first);
                    item.Object("rule", [&](Json& formula) { Formula(formula, alternative.rule); });
                });
    object.List("examples", h.examples, Sample);
    object.List("failures", h.failures, Sample);
}

void Preview(std::ostream& out, const ChecksumHypothesis& h)
{
    const ChecksumRule& rule = h.rule;
    std::println(out, "\nChecksum {}  scope {}  {}  {}  {}  {}", h.id, h.scopeId, Profiles()[rule.profile].name,
                 h.conclusion, h.match, Strength(h.support));
    std::println(out, "  Storage  {}  {}  {} octets  condition {}", AnchorName(rule.location),
                 rule.Width() == 1 ? "UINT8" : storage[std::to_underlying(rule.storage)], rule.Width(),
                 tests[std::to_underlying(rule.condition.test)]);
    std::print(out, "  Coverage  {}  [{}, {})", domains[std::to_underlying(rule.domain)],
               AnchorName(rule.coverage.begin), AnchorName(rule.coverage.end));
    if (rule.second)
        std::print(out, " + [{}, {})", AnchorName(rule.second->begin), AnchorName(rule.second->end));
    std::println(out, "  {}", treatments[std::to_underlying(rule.treatment)]);
    std::println(out, "  Evidence  constraint {}  algorithm {}  coverage {}  storage {}", Strength(h.constraint),
                 Strength(h.algorithm), Strength(h.coverage), Strength(h.storage));
    const Counts& v = h.validation;
    std::println(out, "  Discovery {}/{}  confirmation {}/{}  validation {}/{}  novel {}/{}  conflicts {}",
                 h.discovery.matched, h.discovery.comparable, h.confirmation.matched, h.confirmation.comparable,
                 v.matched, v.comparable, v.novelMatched, v.novel, v.conflicts);
    std::println(out, "  Missing {}  unknown {}  not applicable {}  variation patterns {}", v.missing, v.unknown,
                 v.notApplicable, h.varyingInputs);
    if (h.independentGain)
        std::println(out, "  Empirical background {:.2f}%  independent gain {:+.2f}%", 100 * h.background.value_or(0),
                     100 * *h.independentGain);
    for (const Rival& control : h.controls | std::views::take(3))
        std::println(out, "  Simpler rule  {} {:+}  {} {}  validation {}/{}", control.basis, control.offset,
                     control.operation, control.constant, control.matched, control.compared);
    if (!h.coveredChecks.empty())
        std::println(out, "  Includes checksum fields  {}", h.coveredChecks);
    Checks(out, h.external, h.permutation);
    if (!h.reasons.empty())
        std::println(out, "  Reasons  {}", h.reasons);
    for (const Alternative& alt : h.alternatives | std::views::take(3))
        std::println(out, "  Alternative  {}  {}  {}", Profiles()[alt.rule.profile].name, AnchorName(alt.rule.location),
                     alt.reason);
    for (const ChecksumExample& example : h.failures | std::views::take(3))
    {
        std::print(out, "  Record [{}, {})  {}", example.record.begin, example.record.end, example.reason);
        if (example.reason == "CHECKSUM_MISMATCH")
            std::print(out, "  stored {:X}  computed {:X}", example.observed, example.expected);
        out << '\n';
    }
}
} // namespace protolens::cli::signals
