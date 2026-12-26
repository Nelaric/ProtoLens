// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check the Taskflow adapter through the third-party module.
 */
import std;
import protolens.third_party;

namespace taskflow = protolens::third_party::taskflow;

/**
 * @brief Check the worker count constraint delegated to Taskflow.
 * @return True if a pool with no workers is rejected at construction.
 */
static bool RejectsZeroWorkers()
{
    try
    {
        taskflow::Executor executor(0);
        return false;
    }
    catch (const std::runtime_error&)
    {
        return true;
    }
}

/**
 * @brief Join two independent computations and reuse the same graph.
 * @param executor Worker pool shared by the tests.
 * @return True if both runs observe all prerequisite writes on return.
 */
static bool CheckDependencies(taskflow::Executor& executor)
{
    int left = 0;
    int right = 0;
    int total = 0;
    taskflow::TaskGraph graph;
    const taskflow::TaskHandle first = graph.AddTask([&] { left += 2; });
    const taskflow::TaskHandle second = graph.AddTask([&] { right += 3; });
    graph.AddTask([&] { total = left + right; }, std::array{first, second});

    executor.Submit(graph).get();
    if (total != 5)
    {
        return false;
    }
    executor.Run(graph);
    return total == 10;
}

/**
 * @brief Reject invalid work and dependencies before changing the graph.
 * @param executor Worker pool shared by the tests.
 * @return True if the graph remains empty and can still run.
 */
static bool CheckInvalidTasks(taskflow::Executor& executor)
{
    bool ran = false;
    taskflow::TaskGraph graph;
    taskflow::TaskGraph other;
    const taskflow::TaskHandle foreign = other.AddTask([] {});
    try
    {
        graph.AddTask({});
        return false;
    }
    catch (const std::invalid_argument&)
    {
        // Empty work must be rejected before submission.
    }
    try
    {
        graph.AddTask([&] { ran = true; }, std::array{foreign});
        return false;
    }
    catch (const std::invalid_argument&)
    {
        executor.Run(graph);
        return !ran;
    }
}

/**
 * @brief Observe a task exception on the caller and retry the graph.
 * @param executor Worker pool shared by the tests.
 * @return True if only the successful run reaches the dependent task.
 */
static bool CheckTaskFailure(taskflow::Executor& executor)
{
    int attempts = 0;
    int completions = 0;
    taskflow::TaskGraph graph;
    const taskflow::TaskHandle start = graph.AddTask(
        [&]
        {
            if (++attempts == 1)
            {
                throw std::runtime_error("first attempt");
            }
        });
    graph.AddTask([&] { ++completions; }, std::array{start});
    try
    {
        executor.Run(graph);
        return false;
    }
    catch (const std::runtime_error& error)
    {
        if (std::string_view(error.what()) != "first attempt" || completions != 0)
        {
            return false;
        }
    }
    executor.Run(graph);
    return attempts == 2 && completions == 1;
}

/**
 * @brief Exercise synchronous scheduling through the public module.
 * @return Zero when dependencies, validation and error propagation hold.
 */
int main()
{
    if (!RejectsZeroWorkers())
    {
        return 1;
    }
    taskflow::Executor executor(2);
    return CheckDependencies(executor) && CheckInvalidTasks(executor) && CheckTaskFailure(executor) ? 0 : 1;
}
