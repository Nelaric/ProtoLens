// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Build and run directed acyclic task graphs with Taskflow.
 */
export module protolens.third_party.taskflow;

import std;

/// Taskflow scheduling with caller-owned graphs and reusable worker pools.
export namespace protolens::third_party::taskflow
{
/// Owns the tasks referenced by each handle.
class TaskGraph;

/// A copyable dependency handle valid for the lifetime of its graph.
class TaskHandle final
{
    /// Only the graph that creates a node can issue its handle.
    friend class TaskGraph;

    /**
     * @brief Identify an existing task in its owning graph.
     * @param owner Graph that allocated the task.
     * @param index Position in the graph's append-only list of tasks.
     */
    TaskHandle(const TaskGraph& owner, std::size_t index) noexcept;

    /// Stable identity used to reject dependencies from another graph.
    const TaskGraph* owner_;
    /// Stable across reallocations as the graph grows.
    std::size_t index_;
};

/// A reusable pool of worker threads joined when the executor is destroyed.
class Executor final
{
public:
    /**
     * @brief Start workers for subsequent graph runs.
     * @param workerCount Thread count, defaulting to the hardware concurrency
     * or one when the platform cannot determine it.
     * @validation Taskflow rejects a zero worker count.
     * @throws std::runtime_error If the count is zero or thread creation fails.
     */
    explicit Executor(std::size_t workerCount = std::max(1u, std::thread::hardware_concurrency()));

    /// Join all worker threads before releasing the executor.
    ~Executor();

    /**
     * @brief Inspect the fixed size of the worker pool.
     * @return Number of worker threads, excluding the submitting thread.
     */
    [[nodiscard]] std::size_t ThreadCount() const noexcept;

    /**
     * @brief Submit a graph without waiting for its tasks.
     * @param graph Graph borrowed until the returned future is ready.
     * @pre Keep the graph and its captures alive and do not modify or
     * resubmit it until completion. Distinct graphs may run concurrently.
     * @return Completion of this run only. Use get to observe exceptions.
     * @sideeffects Dropping the future neither cancels nor joins the run.
     */
    [[nodiscard]] std::future<void> Submit(TaskGraph& graph) const;

    /**
     * @brief Run the graph once and wait for completion. Empty graphs are valid.
     * @param graph Graph borrowed until the run finishes.
     * @pre Keep captured references alive. Do not modify or resubmit this
     * graph during a run, or call Run from a worker of this executor.
     * @sideeffects Independent tasks may execute concurrently. The caller
     * synchronizes shared data accessed by independent tasks.
     * @failure Rethrows a task exception on the calling thread. Completed
     * work is not rolled back.
     */
    void Run(TaskGraph& graph) const;

private:
    /// Taskflow worker pool defined in the implementation unit.
    struct Workers;
    /// Owns the pool for all runs on this executor.
    std::unique_ptr<Workers> workers_;
};

/**
 * @brief Own a reusable set of tasks and their dependencies.
 * @invariant Each dependency points to a previously added task in this
 * graph. The graph stays at a fixed address while handles refer to it.
 */
class TaskGraph final
{
public:
    /// Start with an empty graph.
    TaskGraph();

    /// Release the callables and invalidate all handles to this graph.
    ~TaskGraph();

    /**
     * @brief Add work that runs after all its prerequisites finish.
     * @param work Callable owned by the graph and reused on each run.
     * @param prerequisites Task handles borrowed only for this call.
     * @pre Add tasks from one thread while the graph is idle. Each handle
     * must still refer to a live graph.
     * @validation Check the callable and graph identities before adding a node.
     * @throws std::invalid_argument For empty work or a foreign dependency.
     * @failure Invalid input leaves the graph unchanged.
     * @return A handle that later tasks can use as a prerequisite.
     */
    TaskHandle AddTask(std::function<void()> work, std::span<const TaskHandle> prerequisites = {});

private:
    /// The executor submits the graph without transferring ownership.
    friend class Executor;

    /// Taskflow graph and the mapping from handles to nodes.
    struct Storage;
    /// Sole owner of the graph and its callables.
    std::unique_ptr<Storage> storage_;
};
} // namespace protolens::third_party::taskflow
