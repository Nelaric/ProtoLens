// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Build a plan of typed tasks and run it on a shared worker pool.
 */
export module protolens.analysis.engine;

import std;
export import protolens.core.task;
import protolens.third_party.taskflow;

/// Independent plans share workers but own their cancellation and results.
export namespace protolens::analysis
{
/// Reference to one prerequisite within its originating plan.
using TaskHandle = third_party::taskflow::TaskHandle;

/// Exclusive control of one submitted plan.
class AnalysisSession;

/// Shared executor for independent sessions.
class AnalysisEngine;

/**
 * @brief Collect tasks and dependencies before submitting them once.
 * @invariant Build on one thread. Moving the plan preserves task addresses
 * and handles. Submission transfers all tasks to the returned session.
 */
class TaskPlan final
{
public:
    /// Start with no tasks. An empty plan succeeds immediately.
    TaskPlan();
    /// Release tasks that were never submitted.
    ~TaskPlan();

    /**
     * @brief Transfer the plan without moving its nodes.
     * @param other Plan that becomes empty and may only be destroyed.
     */
    TaskPlan(TaskPlan&& other) noexcept;

    /**
     * @brief Transfer one task into this plan.
     * @param task Unique operation to run once.
     * @param prerequisites Previously registered tasks from this plan.
     * @pre Keep all borrowed inputs and outputs alive until completion.
     * Order conflicting accesses or synchronize them in the tasks.
     * @validation Check task presence. TaskGraph checks handle ownership.
     * @throws std::invalid_argument For a null task or foreign handle.
     * @throws std::logic_error If the plan was already transferred.
     * @failure A rejected task is destroyed and leaves the plan unchanged.
     * @return Handle valid until the owning plan or session releases it.
     */
    TaskHandle AddTask(std::unique_ptr<Task> task, std::span<const TaskHandle> prerequisites = {});

    /**
     * @brief Construct and register a concrete Task in place.
     * @tparam TTask Publicly derived task type.
     * @tparam TArgs Constructor argument types.
     * @param prerequisites Handles passed to AddTask.
     * @param args Arguments forwarded to the concrete task.
     * @validation AddTask checks dependencies and owns the new object.
     * @return A handle usable by later tasks in this plan.
     */
    template <std::derived_from<Task> TTask, class... TArgs>
    TaskHandle EmplaceTask(std::span<const TaskHandle> prerequisites, TArgs&&... args)
    {
        return AddTask(std::make_unique<TTask>(std::forward<TArgs>(args)...), prerequisites);
    }

private:
    /// Only a submitted session can take the graph away from its builder.
    friend class AnalysisSession;
    /// Fixed-address graph, task records and cooperative stop state.
    struct State;
    /// Sole owner until submission.
    std::unique_ptr<State> state_;
};

/**
 * @brief Join one run and collect its result on the controlling thread.
 * @invariant One owner at a time. Share a copy of StopSource with other
 * threads. Never join or destroy a live session on its own worker pool.
 */
class AnalysisSession final
{
public:
    /**
     * @brief Transfer responsibility for joining one submission.
     * @param other Handle that becomes empty.
     */
    AnalysisSession(AnalysisSession&& other) noexcept;

    /**
     * @brief Request cancellation and join any unfinished work.
     * @sideeffects May block until executing tasks return. Use Get to
     * observe failures and exceptions before dropping the session.
     */
    ~AnalysisSession() noexcept;

    /**
     * @brief Obtain independent control of this session's cancellation.
     * @return Shared stop source, or an inert source for an empty handle.
     */
    [[nodiscard]] std::stop_source StopSource() const noexcept;

    /**
     * @brief Wait for this graph only and consume the session.
     * @return First non-cancellation error in registration order, then
     * cancellation if observed, otherwise success.
     * @throws std::logic_error If the session was moved or consumed.
     * @failure Task exceptions propagate after all workers leave the
     * graph. Cancellation and failure never undo writes.
     * @invalidates The session and its task handles, even on failure.
     */
    [[nodiscard]] Result<void> Get() &&;

private:
    /// Only an engine may launch a plan.
    friend class AnalysisEngine;

    /**
     * @brief Take the plan before submitting its graph.
     * @param plan Independent tasks and their dependencies.
     * @param executor Pool shared across sessions.
     * @validation Reject an already transferred plan.
     */
    AnalysisSession(TaskPlan&& plan, const third_party::taskflow::Executor& executor);

    /// Keeps every borrowed node and task alive through completion.
    std::unique_ptr<TaskPlan::State> state_;
    /// Completion of this submission, including any worker exception.
    std::future<void> completion_;
};

/**
 * @brief Own a fixed worker pool shared across independent task graphs.
 * @invariant Threads are reused until engine destruction. Callers may
 * submit distinct plans concurrently.
 */
class AnalysisEngine final
{
public:
    /**
     * @brief Choose ninety percent of the hardware concurrency.
     * @return Rounded down, with at least one worker even if unknown.
     */
    [[nodiscard]] static int DefaultThreadCount() noexcept;

    /**
     * @brief Start the shared pool with a fixed worker count.
     * @param threadCount Number of workers excluding the caller.
     * @validation Executor delegates the positive count check to Taskflow.
     * @throws std::runtime_error For zero workers or thread creation failure.
     */
    explicit AnalysisEngine(std::size_t threadCount = DefaultThreadCount());

    /**
     * @brief Query the worker pool actually created.
     * @return Number of workers available to all sessions combined.
     */
    [[nodiscard]] std::size_t ThreadCount() const noexcept;

    /**
     * @brief Schedule a plan and return without waiting for its tasks.
     * @param plan Ownership of all nodes passes to the session.
     * @pre Finish sessions before destroying the engine if any tasks may
     * require a cancellation request to exit.
     * @throws std::logic_error If the plan was already transferred.
     * @return Exclusive handle to the running graph.
     * @sideeffects Tasks can begin before this call returns.
     */
    [[nodiscard]] AnalysisSession Submit(TaskPlan plan) const;

private:
    /// Shared by all submissions. Destruction waits for pending work.
    third_party::taskflow::Executor executor_;
};
} // namespace protolens::analysis
