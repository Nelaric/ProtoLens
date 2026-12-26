// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Translate ProtoLens task dependencies into Taskflow edges.
 * @details MSVC 19.52 sees an incomplete tf::Graph when instantiating
 * Taskflow 4.1.0 node variants through the tf module. Compile the full
 * definitions in the global module fragment of this adapter only.
 */
module;
#include <taskflow/taskflow.hpp>

module protolens.third_party.taskflow;

import std;

namespace protolens::third_party::taskflow
{
/// Keep native task handles in insertion order for dependency lookup.
struct TaskGraph::Storage
{
    tf::Taskflow graph;
    std::vector<tf::Task> tasks;
};

/// Share one native executor across all graphs submitted to this pool.
struct Executor::Workers
{
    explicit Workers(std::size_t workerCount) : executor(workerCount)
    {
    }

    tf::Executor executor;
};

TaskHandle::TaskHandle(const TaskGraph& owner, std::size_t index) noexcept : owner_(&owner), index_(index)
{
}

Executor::Executor(std::size_t workerCount) : workers_(std::make_unique<Workers>(workerCount))
{
}

Executor::~Executor() = default;

std::size_t Executor::ThreadCount() const noexcept
{
    return workers_->executor.num_workers();
}

std::future<void> Executor::Submit(TaskGraph& graph) const
{
    return workers_->executor.run(graph.storage_->graph);
}

void Executor::Run(TaskGraph& graph) const
{
    Submit(graph).get();
}

TaskGraph::TaskGraph() : storage_(std::make_unique<Storage>())
{
}

TaskGraph::~TaskGraph() = default;

TaskHandle TaskGraph::AddTask(std::function<void()> work, std::span<const TaskHandle> prerequisites)
{
    if (!work)
    {
        throw std::invalid_argument("A task needs a callable");
    }
    for (const TaskHandle& prerequisite : prerequisites)
    {
        if (prerequisite.owner_ != this)
        {
            throw std::invalid_argument("A prerequisite belongs to another task graph");
        }
    }

    tf::Task node = storage_->graph.emplace(std::move(work));
    try
    {
        for (const TaskHandle& prerequisite : prerequisites)
        {
            node.succeed(storage_->tasks[prerequisite.index_]);
        }
        storage_->tasks.push_back(node);
    }
    catch (...)
    {
        // A failed registration must not leave runnable work without a handle.
        storage_->graph.erase(node);
        throw;
    }
    return TaskHandle(*this, storage_->tasks.size() - 1);
}
} // namespace protolens::third_party::taskflow
