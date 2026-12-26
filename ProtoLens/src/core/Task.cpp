// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Preserve task failures when a concurrent stop request arrives.
 */
module protolens.core.task;

import std;
import protolens.core.result;

namespace protolens
{
Result<void> Task::Run(std::stop_token stop) const
{
    if (stop.stop_requested())
    {
        return std::unexpected(Error::From(TaskCancelled{}));
    }

    Result<void> result = Execute(stop);
    if (result && stop.stop_requested())
    {
        return std::unexpected(Error::From(TaskCancelled{}));
    }
    return result;
}
} // namespace protolens
