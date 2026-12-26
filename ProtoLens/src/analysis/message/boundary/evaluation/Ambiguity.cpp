// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Link discriminating observations to specific ranked rules.
 */
module protolens.analysis.message.boundary.evaluation;

import std;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
import protolens.analysis.message.boundary.report;

namespace protolens::analysis::message::boundary
{
namespace
{
class RuleComparison final
{
public:
    static const BytePattern* Terminator(const RuleObservation& item)
    {
        if (const DelimiterObservation* delimiter = std::get_if<DelimiterObservation>(&item.detail))
        {
            return &delimiter->rule.delimiter;
        }
        if (const MarkerObservation* marker = std::get_if<MarkerObservation>(&item.detail))
        {
            return marker->rule.Suffix();
        }
        return nullptr;
    }

    static void Compare(const RuleObservation& a, const RuleObservation& b, Ambiguity relation,
                        std::vector<Ambiguity>& result)
    {
        const LengthObservation* first = std::get_if<LengthObservation>(&a.detail);
        const LengthObservation* second = std::get_if<LengthObservation>(&b.detail);
        if (first && second && first->rule.field.offset == second->rule.field.offset &&
            first->rule.formula == second->rule.formula)
        {
            const std::uint32_t x = FixedIntegerField::Width(first->rule.field.encoding);
            const std::uint32_t y = FixedIntegerField::Width(second->rule.field.encoding);
            if (x != y)
            {
                relation.kind = AmbiguityKind::FieldWidth;
                relation.offset = first->rule.field.offset;
                relation.widths = {std::min(x, y), std::max(x, y)};
                relation.probe = 1ull << (8 * std::min(x, y));
                result.push_back(relation);
            }
            return;
        }
        const VarIntObservation* left = std::get_if<VarIntObservation>(&a.detail);
        const VarIntObservation* right = std::get_if<VarIntObservation>(&b.detail);
        if (left && right && left->rule.field == right->rule.field &&
            left->rule.formula.origin != right->rule.formula.origin)
        {
            relation.kind = AmbiguityKind::LengthOrigin;
            relation.offset = left->rule.field.offset;
            result.push_back(relation);
        }
        const BytePattern* ta = Terminator(a);
        const BytePattern* tb = Terminator(b);
        if (ta && tb)
        {
            const bool delimiterA = std::holds_alternative<DelimiterObservation>(a.detail);
            const bool delimiterB = std::holds_alternative<DelimiterObservation>(b.detail);
            if (*ta == *tb && delimiterA != delimiterB)
            {
                relation.kind = AmbiguityKind::MarkerRole;
                result.push_back(relation);
            }
            else if (ta->Size() != tb->Size() && (ta->Contains(*tb) || tb->Contains(*ta)))
            {
                relation.kind = AmbiguityKind::DelimiterWidth;
                relation.widths = {std::min(ta->Size(), tb->Size()), std::max(ta->Size(), tb->Size())};
                result.push_back(relation);
            }
        }
        if (std::holds_alternative<FixedObservation>(a.detail) != std::holds_alternative<FixedObservation>(b.detail))
        {
            relation.kind = AmbiguityKind::FixedOrVariable;
            result.push_back(relation);
        }
        const bool stuffedA = std::holds_alternative<EscapedLengthObservation>(a.detail);
        const bool stuffedB = std::holds_alternative<EscapedLengthObservation>(b.detail);
        if ((stuffedA && (second || right || stuffedB)) || (stuffedB && (first || left)))
        {
            relation.kind = AmbiguityKind::EscapeOverhead;
            result.push_back(relation);
        }
    }
};
} // namespace

void AmbiguityAnalyzer::Analyze(FramingHypothesis& group) const
{
    group.ambiguities.clear();
    for (std::size_t i = 0; i < group.rules.size(); ++i)
    {
        const RuleObservation& item = group.rules[i];
        for (std::size_t j = i + 1; j < group.rules.size(); ++j)
        {
            RuleComparison::Compare(item, group.rules[j], {AmbiguityKind::FieldWidth, i + 1, j + 1, {}, {}, {}},
                                    group.ambiguities);
        }
        if (const LengthObservation* field = std::get_if<LengthObservation>(&item.detail);
            field && field->rule.field.encoding == IntegerEncoding::UInt8 && !field->validation.highOctet)
        {
            group.ambiguities.push_back({AmbiguityKind::IntegerEncoding, i + 1, {}, field->rule.field.offset, 128, {}});
        }
        if (const MarkerObservation* marker = std::get_if<MarkerObservation>(&item.detail); marker && marker->conflicts)
        {
            group.ambiguities.push_back({AmbiguityKind::MarkerCollision, i + 1, {}, {}, {}, {}});
        }
        if (const EscapedLengthObservation* escaped = std::get_if<EscapedLengthObservation>(&item.detail);
            escaped && escaped->rule.escape.mode != EscapeMode::Doubled)
        {
            group.ambiguities.push_back({AmbiguityKind::EscapeMapping, i + 1, {}, {}, {}, {}});
        }
    }
    if (!group.nested.empty())
    {
        const NestedStructure& child = group.nested.front();
        group.ambiguities.push_back({AmbiguityKind::NestedStructure, child.parentRule, {}, {}, {}, {}});
        for (const NestedStructure& other : group.nested)
        {
            if (other.layout != child.layout)
            {
                group.ambiguities.push_back(
                    {AmbiguityKind::PayloadLayout, child.parentRule, other.parentRule, {}, {}, {}});
                break;
            }
        }
    }
}
} // namespace protolens::analysis::message::boundary
