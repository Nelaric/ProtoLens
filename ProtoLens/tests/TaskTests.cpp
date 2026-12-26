// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise typed work, dependency ordering and session lifetime
 * without requiring any protocol analysis algorithms.
 */
import std;
import protolens.analysis;

namespace protolens
{
/// Test failures carry the identity of the node that produced them.
struct TestFailure
{
    std::uint32_t node;
};

/// Reserve a test-only code distinct from cooperative cancellation.
template <> struct ErrorTraits<TestFailure>
{
    static constexpr ErrorId Id{ErrorDomain::Task, 65000};

    static constexpr Error::Context Encode(TestFailure failure) noexcept
    {
        return {failure.node, 0, 0};
    }

    static constexpr TestFailure Decode(const Error::Context& words) noexcept
    {
        return {words[0]};
    }
};
} // namespace protolens

namespace
{
using protolens::Error;
using protolens::Result;
using protolens::Task;
using protolens::TaskCancelled;
using protolens::TestFailure;
using protolens::analysis::AnalysisEngine;
using protolens::analysis::AnalysisSession;
using protolens::analysis::TaskHandle;
using protolens::analysis::TaskPlan;

/// Fail even in release builds and report the original assertion site.
void Check(bool condition, std::source_location where = std::source_location::current())
{
    if (!condition)
    {
        throw std::runtime_error(std::string(where.function_name()) + " failed at line " +
                                 std::to_string(where.line()));
    }
}

/// Bind small test operations through the same virtual entry as real tasks.
class Probe final : public Task
{
public:
    using Action = std::function<Result<void>(std::stop_token)>;

    explicit Probe(Action action) : action_(std::move(action))
    {
    }

private:
    Result<void> Execute(std::stop_token stop) const override
    {
        return action_(stop);
    }

    Action action_;
};

static_assert(std::is_abstract_v<Task> && std::has_virtual_destructor_v<Task>);
static_assert(!std::is_copy_constructible_v<Probe> && !std::is_move_constructible_v<Probe>);
static_assert(!std::is_copy_constructible_v<TaskPlan> && !std::is_copy_constructible_v<AnalysisSession>);
static_assert(!std::is_copy_constructible_v<AnalysisEngine>);

/// Detect deadlocks without relying on sleep durations for ordering.
constexpr std::chrono::seconds Timeout(5);

/// Tell the test when a worker is waiting and when it has left the node.
struct WaitingTask
{
    std::binary_semaphore started{0};
    bool exited = false;

    Result<void> Wait(std::stop_token stop)
    {
        std::binary_semaphore cancelled{0};
        std::stop_callback wake(stop, [&] { cancelled.release(); });
        started.release();
        Check(cancelled.try_acquire_for(Timeout));
        exited = true;
        return {};
    }
};

void CheckEntryAndPool()
{
    bool executed = false;
    Probe probe(
        [&](std::stop_token) -> Result<void>
        {
            executed = true;
            return {};
        });
    std::stop_source stop;
    stop.request_stop();
    const Result<void> skipped = probe.Run(stop.get_token());
    Check(!skipped && skipped.error().As<TaskCancelled>().has_value() && !executed);
    Check(probe.Run().has_value() && executed);

    const std::uint64_t logical = std::thread::hardware_concurrency();
    Check(AnalysisEngine::DefaultThreadCount() == static_cast<int>(std::max<std::uint64_t>(1, logical * 9 / 10)));
    bool rejected = false;
    try
    {
        const AnalysisEngine zero(0);
    }
    catch (const std::runtime_error&)
    {
        rejected = true;
    }
    Check(rejected);

    const AnalysisEngine engine(1);
    Check(engine.ThreadCount() == 1 && engine.Submit(TaskPlan{}).Get().has_value());
    std::array<std::thread::id, 2> workers;
    for (std::thread::id& worker : workers)
    {
        TaskPlan plan;
        plan.EmplaceTask<Probe>({},
                                [&](std::stop_token) -> Result<void>
                                {
                                    worker = std::this_thread::get_id();
                                    return {};
                                });
        Check(engine.Submit(std::move(plan)).Get().has_value());
    }
    Check(workers[0] == workers[1] && workers[0] != std::this_thread::get_id());
}

/// Reject invalid nodes without changing the dependencies of later work.
void CheckPlan()
{
    const AnalysisEngine engine(2);
    TaskPlan plan;
    TaskPlan other;
    int total = 0;
    const Probe::Action invalid = [&](std::stop_token) -> Result<void>
    {
        total = -1;
        return {};
    };
    const TaskHandle foreign = other.EmplaceTask<Probe>({}, invalid);
    try
    {
        plan.AddTask(nullptr);
        Check(false);
    }
    catch (const std::invalid_argument&)
    {
    }
    try
    {
        plan.EmplaceTask<Probe>(std::array{foreign}, invalid);
        Check(false);
    }
    catch (const std::invalid_argument&)
    {
    }

    // Grow the record vector after capturing the first index and move
    // the plan while its handles still refer to the same graph.
    std::array<int, 128> values{};
    std::vector<TaskHandle> handles;
    for (int& value : values)
    {
        handles.push_back(plan.EmplaceTask<Probe>({},
                                                  [&](std::stop_token) -> Result<void>
                                                  {
                                                      value = 1;
                                                      return {};
                                                  }));
    }
    TaskPlan moved(std::move(plan));
    moved.AddTask(std::make_unique<Probe>(
                      [&](std::stop_token) -> Result<void>
                      {
                          total += std::accumulate(values.begin(), values.end(), 0);
                          return {};
                      }),
                  handles);
    AnalysisSession submitted = engine.Submit(std::move(moved));
    AnalysisSession session(std::move(submitted));
    Check(!submitted.StopSource().stop_possible());
    Check(std::move(session).Get().has_value() && total == 128);
    try
    {
        (void)std::move(session).Get();
        Check(false);
    }
    catch (const std::logic_error&)
    {
    }
}

void CheckIndependentSessions()
{
    const AnalysisEngine engine(2);
    WaitingTask waiting;
    TaskPlan first;
    first.EmplaceTask<Probe>({}, [&](std::stop_token stop) { return waiting.Wait(stop); });
    AnalysisSession blocked = engine.Submit(std::move(first));
    Check(waiting.started.try_acquire_for(Timeout));

    int result = 0;
    TaskPlan second;
    second.EmplaceTask<Probe>({},
                              [&](std::stop_token) -> Result<void>
                              {
                                  result = 42;
                                  return {};
                              });
    Check(engine.Submit(std::move(second)).Get().has_value() && result == 42);
    std::stop_source control = blocked.StopSource();
    Check(control.request_stop());
    const Result<void> cancelled = std::move(blocked).Get();
    Check(!cancelled && cancelled.error().As<TaskCancelled>().has_value() && waiting.exited);

    WaitingTask abandoned;
    {
        TaskPlan plan;
        plan.EmplaceTask<Probe>({}, [&](std::stop_token stop) { return abandoned.Wait(stop); });
        AnalysisSession session = engine.Submit(std::move(plan));
        Check(abandoned.started.try_acquire_for(Timeout));
    }
    Check(abandoned.exited);
}

/// A late non-cancellation error from an earlier node takes precedence.
void CheckFailureOrder()
{
    const AnalysisEngine engine(2);
    WaitingTask first;
    TaskPlan plan;
    const Probe::Action earlier = [&](std::stop_token stop) -> Result<void>
    {
        (void)first.Wait(stop);
        return std::unexpected(Error::From(TestFailure{1}));
    };
    const Probe::Action later = [&](std::stop_token) -> Result<void>
    {
        Check(first.started.try_acquire_for(Timeout));
        return std::unexpected(Error::From(TestFailure{2}));
    };
    plan.EmplaceTask<Probe>({}, earlier);
    plan.EmplaceTask<Probe>({}, later);
    const Result<void> result = engine.Submit(std::move(plan)).Get();
    Check(!result && first.exited);
    const std::optional<TestFailure> failure = result.error().As<TestFailure>();
    Check(failure && failure->node == 1);
}

/**
 * @brief Keep cancellation from masking the failure that triggered it.
 * @param throwException Throw on a worker instead of returning an error.
 */
void CheckFailure(bool throwException)
{
    const AnalysisEngine engine(2);
    WaitingTask sibling;
    bool successor = false;
    TaskPlan plan;
    plan.EmplaceTask<Probe>({}, [&](std::stop_token stop) { return sibling.Wait(stop); });
    const TaskHandle failed = plan.EmplaceTask<Probe>({},
                                                      [&](std::stop_token) -> Result<void>
                                                      {
                                                          Check(sibling.started.try_acquire_for(Timeout));
                                                          if (throwException)
                                                          {
                                                              throw std::runtime_error("worker failure");
                                                          }
                                                          return std::unexpected(Error::From(TestFailure{7}));
                                                      });
    plan.EmplaceTask<Probe>(std::array{failed},
                            [&](std::stop_token) -> Result<void>
                            {
                                successor = true;
                                return {};
                            });
    AnalysisSession session = engine.Submit(std::move(plan));
    try
    {
        const Result<void> result = std::move(session).Get();
        Check(!throwException && !result);
        const std::optional<TestFailure> failure = result.error().As<TestFailure>();
        Check(failure && failure->node == 7);
    }
    catch (const std::runtime_error& error)
    {
        Check(throwException && std::string_view(error.what()) == "worker failure");
    }
    Check(sibling.exited && !successor);
    Check(engine.Submit(TaskPlan{}).Get().has_value());
}
} // namespace

/// Exercise both return-based and exception-based failure paths.
int main()
try
{
    CheckEntryAndPool();
    CheckPlan();
    CheckIndependentSessions();
    CheckFailureOrder();
    CheckFailure(false);
    CheckFailure(true);
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
