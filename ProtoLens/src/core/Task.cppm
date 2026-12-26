// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Define one unit of cooperative work and its cancellation result.
 */
export module protolens.core.task;

import std;
export import protolens.core.result;

export namespace protolens
{
/// The task observed a stop request before publishing a successful result.
struct TaskCancelled
{
};

/// Cancellation needs no context from the task or the worker thread.
template <> struct ErrorTraits<TaskCancelled>
{
    /// Task-domain code reserved for cooperative cancellation.
    static constexpr ErrorId Id{ErrorDomain::Task, 1};

    /**
     * @brief Encode a stop request without a payload.
     * @return Three unused words.
     */
    static constexpr Error::Context Encode(TaskCancelled) noexcept
    {
        return {};
    }

    /**
     * @brief Recover a cancellation after the identity check.
     * @return The cancellation marker.
     */
    static constexpr TaskCancelled Decode(const Error::Context&) noexcept
    {
        return {};
    }
};

/**
 * @brief Base for every operation in an analysis task plan.
 * @invariant Each object belongs to one node. The caller keeps borrowed
 * data alive and orders conflicting accesses with dependencies.
 */
class Task
{
public:
    /// Release derived resources through the owning base pointer.
    virtual ~Task() = default;
    /// A task belongs to a single node.
    Task(const Task&) = delete;
    /**
     * @brief A registered task cannot be replaced.
     * @return Unavailable because assignment is deleted.
     */
    Task& operator=(const Task&) = delete;
    /// The task remains at its original address throughout execution.
    Task(Task&&) = delete;
    /**
     * @brief Moving the owner leaves the task itself in place.
     * @return Unavailable because assignment is deleted.
     */
    Task& operator=(Task&&) = delete;

    /**
     * @brief Run the operation unless cancellation has already arrived.
     * @param stop The session token, shared by all tasks in the plan.
     * @validation Check for cancellation on entry and after success.
     * @return The operation's error takes precedence over cancellation.
     * Otherwise return TaskCancelled on stop, or success.
     * @failure Exceptions propagate. Existing writes are not rolled back.
     */
    [[nodiscard]] Result<void> Run(std::stop_token stop = {}) const;

protected:
    /// Derived tasks bind their own inputs and outputs.
    Task() = default;

    /**
     * @brief Perform the computation on the current worker.
     * @param stop Check between bounded units of long-running work.
     * @pre Do not block waiting for work on the same executor.
     * @return Success, TaskCancelled, or a domain-specific failure.
     * @sideeffects Only write owned or explicitly synchronized outputs.
     */
    [[nodiscard]] virtual Result<void> Execute(std::stop_token stop) const = 0;
};
} // namespace protolens
