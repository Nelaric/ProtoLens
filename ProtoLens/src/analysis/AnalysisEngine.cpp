// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Keep graph callbacks, task objects and cancellation scoped to
 * one submission. Only the workers are shared across submissions.
 */
module protolens.analysis.engine;

import std;
import protolens.core.result;
import protolens.core.task;
import protolens.third_party.taskflow;

namespace protolens::analysis
{
/// Callbacks borrow this object. Only its owning pointer ever moves.
struct TaskPlan::State final
{
    /// Each worker writes only its own result. Get reads after joining.
    struct Record
    {
        std::unique_ptr<Task> task;
        Result<void> result{};
    };

    std::stop_source stop;
    std::vector<Record> tasks;
    third_party::taskflow::TaskGraph graph;

    /// Signal siblings before a failed node can release its successors.
    void RunTask(std::size_t index)
    {
        Record& record = tasks[index];
        try
        {
            record.result = record.task->Run(stop.get_token());
        }
        catch (...)
        {
            // Taskflow propagates the exception. Already running siblings
            // also need the cooperative signal to terminate long operations.
            stop.request_stop();
            throw;
        }
        if (!record.result)
        {
            stop.request_stop();
        }
    }

    /// Prefer the originating failure over peers stopped as a consequence.
    Result<void> Finish() const
    {
        bool cancelled = false;
        for (const Record& record : tasks)
        {
            if (!record.result)
            {
                if (record.result.error().Id() != ErrorTraits<TaskCancelled>::Id)
                {
                    return record.result;
                }
                cancelled = true;
            }
        }
        if (cancelled)
        {
            return std::unexpected(Error::From(TaskCancelled{}));
        }
        return {};
    }
};

TaskPlan::TaskPlan() : state_(std::make_unique<State>())
{
}

TaskPlan::~TaskPlan() = default;
TaskPlan::TaskPlan(TaskPlan&&) noexcept = default;

TaskHandle TaskPlan::AddTask(std::unique_ptr<Task> task, std::span<const TaskHandle> prerequisites)
{
    if (!state_)
    {
        throw std::logic_error("Task plan already transferred");
    }
    if (!task)
    {
        throw std::invalid_argument("A plan requires a task");
    }

    // Registration may grow the vector. Bind its stable index and the
    // fixed state address, never a reference into the growing vector.
    const std::size_t index = state_->tasks.size();
    state_->tasks.push_back({std::move(task)});
    try
    {
        return state_->graph.AddTask([state = state_.get(), index] { state->RunTask(index); }, prerequisites);
    }
    catch (...)
    {
        state_->tasks.pop_back();
        throw;
    }
}

AnalysisSession::AnalysisSession(TaskPlan&& plan, const third_party::taskflow::Executor& executor)
    : state_(std::move(plan.state_))
{
    if (!state_)
    {
        throw std::logic_error("Task plan already transferred");
    }
    completion_ = executor.Submit(state_->graph);
}

AnalysisSession::AnalysisSession(AnalysisSession&&) noexcept = default;

AnalysisSession::~AnalysisSession() noexcept
{
    if (completion_.valid() && completion_.wait_for(std::chrono::seconds::zero()) != std::future_status::ready)
    {
        state_->stop.request_stop();
        completion_.wait();
    }
}

std::stop_source AnalysisSession::StopSource() const noexcept
{
    return state_ ? state_->stop : std::stop_source(std::nostopstate);
}

Result<void> AnalysisSession::Get() &&
{
    if (!state_)
    {
        throw std::logic_error("Analysis session already transferred or consumed");
    }
    // Release task objects on this thread after joining, even on exception.
    std::unique_ptr<TaskPlan::State> state = std::move(state_);
    completion_.get();
    return state->Finish();
}

namespace
{
/// Widen before multiplying and keep the default in the CLI integer range.
constexpr int WorkerCount(unsigned logicalProcessors) noexcept
{
    const std::uint64_t workers = static_cast<std::uint64_t>(logicalProcessors) * 9 / 10;
    return static_cast<int>(std::clamp<std::uint64_t>(workers, 1, std::numeric_limits<int>::max()));
}

static_assert(WorkerCount(0) == 1 && WorkerCount(1) == 1);
static_assert(WorkerCount(10) == 9 && WorkerCount(32) == 28);
} // namespace

int AnalysisEngine::DefaultThreadCount() noexcept
{
    return WorkerCount(std::thread::hardware_concurrency());
}

AnalysisEngine::AnalysisEngine(std::size_t threadCount) : executor_(threadCount)
{
}

std::size_t AnalysisEngine::ThreadCount() const noexcept
{
    return executor_.ThreadCount();
}

AnalysisSession AnalysisEngine::Submit(TaskPlan plan) const
{
    return AnalysisSession(std::move(plan), executor_);
}
} // namespace protolens::analysis
