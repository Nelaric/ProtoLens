// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Verify long physical records once per active body class.
 */
module protolens.analysis.message.relation.repeats;

import std;
import protolens.core.task;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.input;

namespace protolens::analysis::message::relation
{
Result<bool> RepeatIndex::Equal(ByteRange a, ByteRange b)
{
    for (std::uint64_t offset = 0; offset < a.Size();)
    {
        if (stop_.stop_requested())
            return std::unexpected(Error::From(TaskCancelled{}));
        const std::uint64_t width = std::min<std::uint64_t>(65536, a.Size() - offset);
        left_.resize(width);
        right_.resize(width);
        const Result<void> first = input_.ReadAt(a.begin + offset, left_);
        if (!first)
            return std::unexpected(first.error());
        const Result<void> second = input_.ReadAt(b.begin + offset, right_);
        if (!second)
            return std::unexpected(second.error());
        if (left_ != right_)
            return false;
        offset += width;
    }
    return true;
}

Result<void> RepeatIndex::Identify(MessageRecord& row)
{
    if (row.wire.size() == row.raw.Size())
        return {};
    if (parent_.begin != row.parent.begin || parent_.end != row.parent.end || validation_ != row.validation)
    {
        recent_.clear();
        parent_ = row.parent;
        validation_ = row.validation;
    }
    while (!recent_.empty() && row.ordinal - recent_.front().ordinal > 2 * MessageBudget::Distance)
        recent_.pop_front();
    const ByteRange body{row.raw.begin + row.wire.size(), row.raw.end};
    row.bodyId = row.ordinal;
    std::set<std::uint64_t> tested;
    for (const Entry& other : recent_ | std::views::reverse)
    {
        if (other.range.Size() != body.Size() || other.tail != row.wireTail || !tested.insert(other.identity).second)
            continue;
        const Result<bool> equal = Equal(other.range, body);
        if (!equal)
            return std::unexpected(equal.error());
        if (*equal)
        {
            row.bodyId = other.identity;
            break;
        }
    }
    recent_.push_back({row.ordinal, row.bodyId, body, row.wireTail});
    return {};
}
} // namespace protolens::analysis::message::relation
