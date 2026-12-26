// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check the application entry point and individual CLI components.
 *
 * @details Application checks use the same Run method as main. Local
 * example commands exercise the parser and command chain directly.
 */
import std;
import protolens.core.result;
import protolens.analysis.engine;
import protolens.application;
// The fixture instantiates these types and must track their defining modules.
import protolens.cli.argument_parser;
import protolens.cli.parameters;
import protolens.cli.binding;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.command_chain;

namespace protolens
{
/// Simulated inspection failure after the input buffer has expired.
struct ReadFailed
{
    std::uint32_t offset;
    std::uint32_t required;
    std::uint32_t available;
};

/// Test-only CLI code distinct from the built-in output failure.
template <> struct ErrorTraits<ReadFailed>
{
    static constexpr ErrorId Id{ErrorDomain::Cli, 2};

    static constexpr Error::Context Encode(ReadFailed detail) noexcept
    {
        return {detail.offset, detail.required, detail.available};
    }

    static constexpr ReadFailed Decode(const Error::Context& words) noexcept
    {
        return {words[0], words[1], words[2]};
    }
};
} // namespace protolens

/**
 * @brief Private fixtures and scenarios for this test executable. Their
 * command names and simulated actions never enter the production registry.
 */
namespace
{
using protolens::Error;
using protolens::ReadFailed;
using protolens::Result;
using protolens::analysis::AnalysisEngine;

static_assert(Result<int>{42}.value() == 42);
static_assert(Error::From(ReadFailed{0, 1, 0}).As<ReadFailed>()->offset == 0);
static_assert(Error::From(protolens::cli::OutputFailed{}).As<protolens::cli::OutputFailed>().has_value());

/// Local shorthand for the public command and binding interfaces under test.
namespace cli = protolens::cli;
/// The scenario transfers all selected nodes to its local chain.
using Nodes = std::vector<std::unique_ptr<cli::Command>>;

/**
 * @brief Invocation-local export fields copied by the recording action
 * after a successful bind. Both paths retain their original meaning as
 * data. This fixture performs no file operations.
 */
struct ExportOptions
{
    /// Required operand. The dash spelling is preserved for the action.
    std::filesystem::path input;
    /// Optional output destination, initially empty to detect an omitted option.
    std::filesystem::path output;
    /// Test-only switch used to exercise short-option groups.
    bool text = false;
    /// Confirmation preference. An attached path suffix must never set this flag.
    bool yes = false;

    /**
     * @brief Bind export fields by member pointer.
     * @tparam TFields Declaration type supplied by the schema.
     * @param fields Declaration surface for this fixture type.
     * @validation The schema checks spellings. The binder checks values.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &ExportOptions::input);
        fields.Flag(cli::Option("text", 't'), &ExportOptions::text);
        fields.Yes(&ExportOptions::yes);
        fields.Output(&ExportOptions::output);
    }
};

/**
 * @brief Values used to distinguish an absent format choice from an
 * explicit JSON selection.
 */
enum class Format
{
    /// Default used for a fresh invocation.
    Text,
    /// Alternate value selected by its declared label.
    Json
};

/**
 * @brief Typed inspection settings for checking defaults, bounds and
 * cross-field constraints. A new instance is required for every bind so a
 * rejected invocation cannot seed the next.
 */
struct InspectOptions
{
    /// Required path used by the action to make routing observable.
    std::filesystem::path input;
    /// Positive record count. The default also appears in the local help page.
    int limit = 100;
    /// Signed offset in records, validated against the selected limit.
    int offset = 0;
    /// Default report format advertised by the help page.
    Format format = Format::Text;
    /// Nonempty sentinel to distinguish omission from an explicitly empty string.
    std::string label = "default";
    /// Ordered occurrences for this invocation only.
    std::vector<std::string> tags;

    /**
     * @brief Register field conversions independently of cross-field
     * validation.
     * @tparam TFields Declaration type supplied by the schema.
     * @param fields Declaration surface for this fixture type.
     * @validation The schema checks defaults and the binder checks values.
     */
    template <class TFields> static void Describe(TFields& fields)
    {
        fields.Input("input", &InspectOptions::input);
        fields.Integer(cli::Option("limit", 'n'), &InspectOptions::limit, {.minimum = 1});
        fields.Integer(cli::Option("offset"), &InspectOptions::offset);
        fields.Choice(cli::Option("format"), &InspectOptions::format, {{"text", Format::Text}, {"json", Format::Json}});
        fields.Text(cli::Option("label"), &InspectOptions::label);
        fields.List(cli::Option("tag"), &InspectOptions::tags);
    }

    /**
     * @brief Check that a backward offset does not exceed the selected record
     * count.
     * @pre The limit has passed the positive-integer constraint.
     * @validation Compares both fields after conversion regardless of option
     * order.
     * @return False directs the command to discard this invocation before the
     * action.
     */
    bool IsValid() const
    {
        return offset >= -limit;
    }
};

/**
 * @brief Keep observations after the current invocation has ended.
 * @tparam Options Copyable settings of the command being observed.
 */
template <class Options> struct Recording
{
    int calls = 0;            ///< Action count.
    Options last;             ///< Last accepted settings.
    cli::GlobalOptions flags; ///< Last accepted flags.
};

/// Observe export options without performing any file operation.
class ExportCommand final : public cli::TypedCommand<ExportOptions>
{
public:
    /**
     * @brief Register export switches against a scenario's recording.
     * @param[out] record Observation storage that outlives the command.
     */
    explicit ExportCommand(Recording<ExportOptions>& record)
        : TypedCommand(cli::CommandSpec({"export"}, "Export a file"), helpText), record_(record)
    {
    }

private:
    /// Page owned by this command's definition, with static text storage.
    static constexpr std::string_view helpText = "Export a file\nUsage\n  export <input> [-t] [-y] [-o path]\n";

    /// Save the accepted paths and flags for assertions after dispatch.
    Result<void> Execute(const ExportOptions& options, const cli::CommandContext& context) const override
    {
        ++record_.calls;
        record_.last = options;
        record_.flags = context.Options();
        return {};
    }

    /// Owned by the scenario until after the chain is destroyed.
    Recording<ExportOptions>& record_;
};

/// Capture converted fields to check command reuse across binding failures.
class InspectCommand final : public cli::TypedCommand<InspectOptions>
{
public:
    /**
     * @brief Register the parent command and borrow its observation storage.
     * @param[out] record Recording that outlives this command.
     */
    explicit InspectCommand(Recording<InspectOptions>& record)
        : TypedCommand(cli::CommandSpec({"inspect"}, "Inspect an input"), helpText), record_(record)
    {
    }

    /// Parent page lists its own supported arguments and the example child.
    static constexpr std::string_view helpText =
        "Inspect an input\nUsage\n  inspect <input> [options]\n"
        "Commands\n  schema  Inspect the schema\n"
        "Options\n  -n, --limit <integer> (default 100)\n  --format <text|json> (default text)\n"
        "  --offset <integer>\n  --label <text>\n  --tag <text>\n";

private:
    /// Copy only accepted values so rejected requests leave no trace.
    Result<void> Execute(const InspectOptions& options, const cli::CommandContext& context) const override
    {
        ++record_.calls;
        record_.last = options;
        record_.flags = context.Options();
        return {};
    }

    /// Scenario-owned observation, valid for the entire chain.
    Recording<InspectOptions>& record_;
};

/// Child command with a separate literal page and an observable action.
class InspectSchemaCommand final : public cli::TypedCommand<InspectOptions>
{
public:
    /**
     * @brief Register the more specific two-word command.
     * @param[in,out] calls Scenario counter valid until node destruction.
     */
    explicit InspectSchemaCommand(int& calls)
        : TypedCommand(cli::CommandSpec({"inspect", "schema"}, "Inspect the schema"), helpText), calls_(calls)
    {
    }

private:
    /// The child describes its own arguments and has no subcommands.
    static constexpr std::string_view helpText =
        "Inspect the schema\nUsage\n  inspect schema <input> [options]\n"
        "Options\n  -n, --limit <integer> (default 100)\n  --format <text|json> (default text)\n"
        "  --offset <integer>\n  --label <text>\n  --tag <text>\n";

    /// Echo the operand to distinguish child execution from parent binding.
    Result<void> Execute(const InspectOptions& options, const cli::CommandContext& context) const override
    {
        ++calls_;
        context.Output() << options.input.string();
        return {};
    }

    /// Counter borrowed from the scenario to detect accidental execution.
    int& calls_;
};

/// Test-local trace of selection, action and polymorphic destruction.
struct Trace
{
    /// Selector labels in visit order, with an exclamation mark for execution.
    std::string events;
    /// Expected suffix borrowed from the scenario's live instruction.
    cli::Tokens expected;
    /// Every candidate received the exact original suffix without copying.
    bool shared = true;
    /// Concrete nodes destroyed, including those rejected at registration.
    int destroyed = 0;
};

/// Observable selector sharing a single path with other priority candidates.
class ShowCommand final : public cli::TypedCommand<InspectOptions>
{
public:
    /**
     * @brief Register one observable candidate for the same command path.
     * @param name Selector identity and trace label.
     * @param priority Sort key for this candidate.
     * @param accept Fixed selection result independent of the trace.
     * @param[in,out] trace Shared observation kept alive through destruction.
     */
    ShowCommand(std::string name, int priority, bool accept, Trace& trace)
        : TypedCommand(cli::CommandSpec({"show"}, "Show an input", priority, name,
                                        [name, accept, &trace](cli::Tokens tokens)
                                        {
                                            trace.events += name;
                                            trace.shared = trace.shared && tokens.data() == trace.expected.data() &&
                                                           tokens.size() == trace.expected.size();
                                            return accept;
                                        }),
                       "Show an input\n"),
          trace_(trace)
    {
    }

    /// Count releases through the abstract base, even during unwinding.
    ~ShowCommand() override
    {
        ++trace_.destroyed;
    }

private:
    /// Fail after accepting the request to expose any attempted retry.
    Result<void> Execute(const InspectOptions&, const cli::CommandContext&) const override
    {
        trace_.events += '!';
        return std::unexpected(Error::From(ReadFailed{42, 8, 3}));
    }

    /// Outlives every node and its captured selector.
    Trace& trace_;
};

/// Exercise the diagnostic policy without touching the real filesystem.
class DiagnosticCommand final : public cli::TypedCommand<InspectOptions>
{
public:
    /// Use the inspection rules to exercise logging at several levels.
    DiagnosticCommand() : TypedCommand(cli::CommandSpec({"inspect"}, "Read records"), InspectCommand::helpText)
    {
    }

private:
    /// Emit optional diagnostics and return the simulated error separately.
    Result<void> Execute(const InspectOptions& options, const cli::CommandContext& context) const override
    {
        context.Log("Reading", 0);
        context.Log("Details");
        context.Log("Trace", 2);
        if (options.input == "missing")
        {
            return std::unexpected(Error::From(ReadFailed{0, 1, 0}));
        }
        context.Output() << "Result";
        return {};
    }
};

/// Exercise the lazy engine from a bound command without protocol data.
class WorkersCommand final : public cli::TypedCommand<InspectOptions>
{
public:
    WorkersCommand() : TypedCommand(cli::CommandSpec({"workers"}), "Worker probe\n")
    {
    }

private:
    Result<void> Execute(const InspectOptions&, const cli::CommandContext& context) const override
    {
        context.Output() << context.Engine().ThreadCount();
        return {};
    }
};

/// Independent scenarios running against the ordinary public entry points.
class CliTests final
{
public:
    /**
     * @brief Run all scenarios and translate the first exception for mcpp.
     * @validation Each scenario checks its own observable results.
     * @return Zero on success or one after reporting a failed expectation.
     */
    int Run() const
    {
        try
        {
            ApplicationEntry();
            GlobalThreads();
            Parser();
            ShortOptions();
            TypedBinding();
            HelpAndPaths();
            PriorityAndFailure();
            Diagnostics();
            Registration();
            return 0;
        }
        catch (const std::exception& error)
        {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }

private:
    /**
     * @brief Enforce an expectation in every build configuration.
     * @param condition Result of the check at the call site.
     * @param location Source of the expectation, captured at the caller by
     * default.
     * @validation Tests the supplied condition once.
     * @throws std::runtime_error On failure, reporting the originating
     * function and line.
     */
    static void Check(bool condition, const std::source_location& location = std::source_location::current())
    {
        if (!condition)
        {
            throw std::runtime_error(std::string(location.function_name()) + " failed at line " +
                                     std::to_string(location.line()));
        }
    }

    /**
     * @brief Check status codes and streams through the normal application
     * entry.
     * @validation Exercise a malformed request, a valid request and an output
     * failure without replacing any application commands.
     * @throws std::runtime_error If an observable result differs.
     */
    static void ApplicationEntry()
    {
        // Exercise the same adapter used by main, including an empty argument.
        const char* argv[] = {"ProtoLens", "input file", "", nullptr};
        const protolens::application::ProcessArguments arguments(3, argv);
        const std::span<const std::string_view> views = arguments.View();
        Check(views.size() == 2 && views[0] == "input file" && views[1].empty());
        Check(views[0].data() == argv[1] && views[1].data() == argv[2]);
        std::ostringstream out;
        std::ostringstream err;
        const protolens::application::Application application(out, err);
        const std::string_view malformed[] = {"show", "--=bad"};
        Check(application.Run(malformed) == 2);
        Check(out.str().empty() && err.str().empty());

        const std::string_view help[] = {"--help"};
        Check(application.Run(help) == 0);
        Check(out.str().contains("Usage") && err.str().empty());

        out.setstate(std::ios::badbit);
        Check(application.Run(help) == 1);
        Check(err.str() == "cli.output_failed: Cannot write command output\n");
        out.clear();
        Check(application.Run(help) == 0);
        Check(err.str() == "cli.output_failed: Cannot write command output\n");
    }

    /**
     * @brief Observe a CLI component's result before application error
     * reporting. Keep the action's structured error separate from optional
     * diagnostics.
     */
    struct Response
    {
        /// True for Handled, including a failed action. False for Discarded.
        bool handled;
        /// Exact result bytes, including line breaks or an empty response.
        std::string output;
        /// Text sent directly to the diagnostic stream by the command.
        std::string diagnostics;
        /// Error returned to the caller by a failed action.
        std::optional<protolens::ErrorId> failure{};

        /**
         * @brief Compare the outcome and both channels, including whitespace.
         * @return True when all observations match, including the action error.
         */
        bool operator==(const Response&) const = default;
    };

    /**
     * @brief Observe the public parser and dispatcher with a local command
     * chain.
     * @param chain Component fixture reused within a scenario.
     * @param args Lexically valid arguments excluding the executable name.
     * @validation Require a parsed instruction and a terminal dispatch result.
     * @return The raw disposition, captured streams and any action error.
     * @throws std::runtime_error If parsing fails or the chain returns Pass.
     */
    static Response Invoke(const cli::CommandChain& chain, std::initializer_list<std::string_view> args)
    {
        std::optional<AnalysisEngine> engine;
        return Invoke(chain, args, engine);
    }

    /// Share the same worker pool across sequential invocations.
    static Response Invoke(const cli::CommandChain& chain, std::initializer_list<std::string_view> args,
                           std::optional<AnalysisEngine>& engine)
    {
        const std::optional<cli::ParsedInstruction> tokens = cli::ArgumentParser(args).Parse();
        Check(tokens.has_value());
        std::ostringstream out;
        std::ostringstream err;
        const cli::CommandResult result = chain.Dispatch(*tokens, cli::CommandContext(out, err, engine));
        if (const cli::Handled* handled = std::get_if<cli::Handled>(&result))
        {
            Response response{true, out.str(), err.str()};
            if (!handled->result)
            {
                response.failure = handled->result.error().Id();
            }
            return response;
        }
        Check(std::holds_alternative<cli::Discarded>(result));
        return {false, out.str(), err.str()};
    }

    /**
     * @brief Rejected input must leave both channels empty even when verbose
     * flags were supplied.
     */
    inline static const Response discarded{false, {}, {}};
    /// A recording action can succeed without writing to either stream.
    inline static const Response silentSuccess{true, {}, {}};

    /// Global spelling, scope, defaults and lazy execution use one binding.
    static void GlobalThreads()
    {
        std::optional<AnalysisEngine> engine;
        Recording<InspectOptions> recording;
        Nodes nodes;
        nodes.push_back(std::make_unique<WorkersCommand>());
        nodes.push_back(std::make_unique<InspectCommand>(recording));
        const cli::CommandChain chain(std::move(nodes));

        Check(Invoke(chain, {"--threads=2", "--help"}, engine).output.contains("--threads"));
        Check(Invoke(chain, {"-j2", "-h", "workers"}, engine).output == "Worker probe\n");
        Check(Invoke(chain, {"-j", "2", "--version"}, engine).handled);
        Check(Invoke(chain, {"--threads", "2", "workers", "a", "-j2"}, engine) == discarded);
        Check(Invoke(chain, {"--threads=", "-h", "workers"}, engine) == discarded);
        Check(Invoke(chain, {"-j0", "workers", "a"}, engine) == discarded);
        Check(Invoke(chain, {"-j2v", "workers", "a"}, engine) == discarded);
        Check(Invoke(chain, {"--threads", "-2", "workers", "a"}, engine) == discarded);
        Check(Invoke(chain, {"-j", "workers", "a"}, engine) == discarded);
        Check(Invoke(chain, {"-j1", "--threads=2", "workers", "a"}, engine) == discarded);
        Check(Invoke(chain, {"-h", "workers", "-j2"}, engine).output == "Worker probe\n");
        Check(Invoke(chain, {"-vj3", "inspect", "a"}, engine) == silentSuccess);
        Check(recording.last.input == "a" && recording.flags.ThreadCount() == 3 && recording.flags.Verbosity() == 1);
        Check(Invoke(chain, {"inspect", "--", "-j3"}, engine) == silentSuccess);
        Check(recording.last.input == "-j3" && !recording.flags.ThreadCount());
        Check(!engine);
        Check(Invoke(chain, {"workers", "-j2", "a"}, engine).output == "2");
        Check(Invoke(chain, {"workers", "a", "--threads", "2"}, engine).output == "2");
        Check(Invoke(chain, {"workers", "a", "--threads=2"}, engine).output == "2");

        Check(Invoke(chain, {"--threads", "1", "workers", "a"}, engine).output == "1");
        Check(engine && engine->ThreadCount() == 1);
        Check(Invoke(chain, {"-j", "2", "workers", "a"}, engine).output == "2");
        Check(Invoke(chain, {"--threads=2", "workers", "a"}, engine).output == "2");
        Check(Invoke(chain, {"workers", "a", "-j0"}, engine) == discarded);
        Check(engine->ThreadCount() == 2);
        Check(Invoke(chain, {"workers", "a"}, engine).output == std::to_string(AnalysisEngine::DefaultThreadCount()));
    }

    /**
     * @brief Verify that syntax classification preserves token boundaries and
     * text ownership.
     * @validation Check compares each view with its original argument and
     * verifies separator, empty-value and malformed-name behavior.
     * @throws std::runtime_error If an observation differs from the expected
     * token contract.
     */
    static void Parser()
    {
        using enum cli::TokenKind;
        const std::string_view args[] = {"inspect",  "a b", "-ty", "-oy",    "--limit",    "20", "--label=a=b",
                                         "--label=", "-",   "--",  "--help", "--=literal", "--"};
        const std::optional<cli::ParsedInstruction> parsed = cli::ArgumentParser(args).Parse();
        Check(parsed && parsed->Tokens().size() == std::size(args));
        const cli::Tokens tokens = parsed->Tokens();
        // Equal content alone would not detect an unintended copy of the launcher's character data.
        for (std::size_t i = 0; i < tokens.size(); ++i)
        {
            Check(tokens[i].raw == args[i] && tokens[i].raw.data() == args[i].data());
        }
        Check(tokens[1].kind == Word && tokens[1].raw == "a b");
        Check(tokens[2].kind == ShortOptions && tokens[2].name == "ty");
        Check(tokens[3].name == "oy");
        Check(tokens[4].kind == LongOption && !tokens[4].inlineValue && tokens[5].kind == Word);
        Check(tokens[6].name == "label" && tokens[6].inlineValue == "a=b");
        Check(tokens[7].inlineValue && tokens[7].inlineValue->empty());
        Check(tokens[8].kind == Word && tokens[9].kind == Separator);
        Check(tokens[10].kind == Literal && tokens[11].kind == Literal && tokens[12].kind == Literal);
        const std::string_view missingName[] = {"--=x"};
        Check(!cli::ArgumentParser(missingName).Parse());
    }

    /**
     * @brief Verify grouped flags, attached paths and silent rejection after
     * partial binding.
     * @validation Check compares the action's copied settings and counts
     * successful invocations.
     * @throws std::runtime_error If a value is reinterpreted as a flag or
     * invalid input reaches the action.
     */
    static void ShortOptions()
    {
        Recording<ExportOptions> record;
        const auto& [calls, last, global] = record;
        Nodes nodes;
        nodes.push_back(std::make_unique<ExportCommand>(record));
        const cli::CommandChain chain(std::move(nodes), "Commands\n  export\n");

        Check(Invoke(chain, {"export", "a.bin", "-t", "-y", "-o", "out"}) == silentSuccess);
        Check(last.text && last.yes && last.output == "out");
        Check(Invoke(chain, {"export", "-yt", "-oout", "a.bin"}) == silentSuccess);
        Check(last.text && last.yes && last.output == "out");
        Check(Invoke(chain, {"export", "a.bin", "--text", "--yes", "--output=out"}) == silentSuccess);
        Check(last.text && last.yes && last.output == "out" && calls == 3);

        Check(Invoke(chain, {"export", "a.bin", "-vty"}) == silentSuccess);
        Check(Invoke(chain, {"export", "-tv", "a.bin"}) == silentSuccess);
        Check(Invoke(chain, {"export", "-tj2", "a.bin"}) == silentSuccess);
        Check(calls == 6);
        Check(Invoke(chain, {"-v", "export", "a.bin", "-ty"}) == silentSuccess);
        Check(last.text && last.yes && global.Verbosity() == 1);
        // The suffix of -o belongs to the path even when it spells a recognized local or global switch.
        Check(Invoke(chain, {"export", "-t", "8", "-oy"}) == silentSuccess);
        Check(last.input == "8" && last.output == "y" && !last.yes && global.Verbosity() == 0);
        Check(Invoke(chain, {"export", "a.bin", "-oh"}) == silentSuccess);
        Check(last.output == "h" && !last.text);
        Check(Invoke(chain, {"export", "a.bin", "-ov"}) == silentSuccess);
        Check(last.output == "v" && global.Verbosity() == 0);
        Check(Invoke(chain, {"export", "-", "-o", "-"}) == silentSuccess);
        Check(last.input == "-" && last.output == "-");
        Check(Invoke(chain, {"export", "a.bin", "--output=-y", "-tt"}) == silentSuccess);
        Check(last.output == "-y" && !last.yes && last.text);
        // The following requests include invalid tokens after valid fields. None may run the action.
        const int before = calls;
        Check(Invoke(chain, {"export", "a.bin", "-t", "-", "y"}) == discarded);
        Check(Invoke(chain, {"export", "a.bin", "-o", "-y"}) == discarded);
        Check(Invoke(chain, {"export", "a.bin", "--yes=false"}) == discarded);
        Check(Invoke(chain, {"export", "a.bin", "--output="}) == discarded);
        Check(Invoke(chain, {"export", "a.bin", "-o", "--"}) == discarded);
        Check(Invoke(chain, {"export", "a.bin", "-tyz"}) == discarded);
        Check(Invoke(chain, {"-t", "export", "a.bin"}) == discarded);
        Check(calls == before);
    }

    /**
     * @brief Exercise typed conversions and reuse the same chain across
     * failures.
     * @validation Check covers equivalent option forms, integer and
     * enumeration constraints, order of repeated values, flag conflicts and
     * restoration of initial defaults.
     * @throws std::runtime_error If accepted values, discard behavior or
     * invocation isolation change.
     */
    static void TypedBinding()
    {
        Recording<InspectOptions> record;
        const auto& [calls, last, global] = record;
        Nodes nodes;
        nodes.push_back(std::make_unique<InspectCommand>(record));
        const cli::CommandChain chain(std::move(nodes), "Commands\n  inspect\n");
        Check(Invoke(chain, {"inspect", "-n20", "a b.bin"}) == silentSuccess);
        Check(last.input == "a b.bin" && last.limit == 20);
        Check(Invoke(chain, {"inspect", "a", "-n", "20"}) == silentSuccess && last.limit == 20);
        Check(Invoke(chain, {"inspect", "a", "--limit=20"}) == silentSuccess && last.limit == 20);
        Check(Invoke(chain, {"inspect", "--limit", "20", "a"}) == silentSuccess && last.limit == 20);
        Check(Invoke(chain, {"-v", "inspect", "-n", "1", "/tmp/a=b"}) == silentSuccess);
        Check(last.limit == 1 && last.input == "/tmp/a=b" && global.Verbosity() == 1);
        Check(Invoke(chain, {"-vv", "inspect", "-vn20", "C:\\input file.bin", "--offset", "-5", "--format=json",
                             "--label=", "--tag", "first", "--tag=a=b"}) == silentSuccess);
        Check(last.input == "C:\\input file.bin" && global.Verbosity() == 3);
        Check(last.offset == -5 && last.limit == 20 && last.format == Format::Json && last.label.empty());
        Check(last.tags == std::vector<std::string>{"first", "a=b"});

        // A malformed request may have written fields locally. The action must never see those writes.
        const int before = calls;
        for (const char* const value : {"0", "-1", "10abc", "2147483648", "", " 2"})
        {
            Check(Invoke(chain, {"inspect", "a", "-n", value}) == discarded);
        }
        Check(Invoke(chain, {"inspect", "a", "-n20", "--limit", "30"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "--format=csv"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "--offset=-21", "-n20"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "--lim=20"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "--limit"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "--version"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "-v", "--quiet"}) == discarded);
        Check(Invoke(chain, {"-q", "inspect", "a", "-v"}) == discarded);
        Check(Invoke(chain, {"inspect", "a", "b"}) == discarded);
        Check(Invoke(chain, {"inspect", ""}) == discarded);
        Check(calls == before);

        // Omit every optional field after the failures to expose accidental state retained by the chain.
        Check(Invoke(chain, {"-q", "inspect", "b"}) == silentSuccess);
        Check(last.input == "b" && last.limit == 100 && last.offset == 0 && last.format == Format::Text);
        Check(last.label == "default" && last.tags.empty() && global.Quiet() && !global.Verbosity());
    }

    /**
     * @brief Check help selection, path precedence and literal operands.
     * @validation Check compares root and nested usage and counts calls to an
     * echo action.
     * @throws std::runtime_error If help executes an action or an invalid
     * child falls through.
     */
    static void HelpAndPaths()
    {
        int calls = 0;
        Recording<InspectOptions> parent;
        Nodes nodes;
        // Register the shorter path first so only priority can make the child win.
        nodes.push_back(std::make_unique<InspectCommand>(parent));
        std::unique_ptr<InspectSchemaCommand> child = std::make_unique<InspectSchemaCommand>(calls);
        const cli::CommandSpec& spec = child->Spec();
        Check(spec.Name() == "inspect schema" && spec.Depth() == 2 && spec.Priority() == 2);
        Check(spec.Description() == "Inspect the schema");
        nodes.push_back(std::move(child));
        static constexpr std::string_view page = "Usage\n  inspect <input>\n  inspect schema <input>\n";
        const cli::CommandChain chain(std::move(nodes), page);
        const Response root = Invoke(chain, {});
        Check(root.handled && !root.failure && root.output.contains("inspect schema"));
        Check(Invoke(chain, {"--help"}) == root && Invoke(chain, {"-h"}) == root);
        Check(Invoke(chain, {"help"}) == root);
        Check(root.output == page);
        const Response local = Invoke(chain, {"help", "inspect"});
        Check(local == Invoke(chain, {"-h", "inspect"}));
        Check(local == Invoke(chain, {"--help", "inspect"}));
        Check(Invoke(chain, {"inspect", "-h"}) == local);
        Check(Invoke(chain, {"inspect", "--help"}) == local);
        Check(local.output == InspectCommand::helpText);
        Check(local.output.contains(std::format("schema  {}", spec.Description())));
        Check(Invoke(chain, {"--help", "inspect", "--offset=-101"}) == local);
        Check(Invoke(chain, {"--help", "inspect", "--limit=0"}) == discarded);
        const Response help = Invoke(chain, {"--help", "inspect", "schema"});
        Check(help.handled && !help.failure && help.diagnostics.empty() && help.output.contains("Inspect the schema"));
        Check(help.output.find("--limit") != std::string::npos && help.output.find("default 100") != std::string::npos);
        Check(help.output.find("text|json") != std::string::npos);
        Check(Invoke(chain, {"help", "inspect", "schema"}) == help);
        Check(Invoke(chain, {"-h", "inspect", "schema"}) == help);
        Check(Invoke(chain, {"-h", "inspect", "--unknown"}) == discarded);
        Check(Invoke(chain, {"inspect", "-j2", "schema", "data"}) == discarded);
        Check(Invoke(chain, {"inspect", "schema", "-j2", "data", "-j3"}) == discarded);
        Check(Invoke(chain, {"inspect", "schema", "-h"}) == help);
        Check(Invoke(chain, {"help", "inspect", "missing"}) == discarded);
        Check(Invoke(chain, {"inspection", "a"}) == discarded);
        Check(Invoke(chain, {"Inspect", "a"}) == discarded);
        // The parent could treat schema as a filename. A matched child missing its file must stop here.
        Check(Invoke(chain, {"inspect", "schema"}) == discarded);
        Check(Invoke(chain, {"inspect", "schema", "--limit=0", "x"}) == discarded);
        Check(calls == 0 && parent.calls == 0);
        Check(Invoke(chain, {"inspect", "schema", "data"}) == Response{true, "data", ""});
        Check(calls == 1 && parent.calls == 0);
        for (const char* const name : {"schema", "--help", "-ty"})
        {
            Check(Invoke(chain, {"inspect", "--", name}) == silentSuccess);
            Check(parent.last.input == name);
        }
        Check(parent.calls == 3 && calls == 1);
        Check(Invoke(chain, {"--help", "inspect", "schema"}) == help);
    }

    /**
     * @brief Verify priority, stable ties, shared token storage and terminal
     * failures.
     * @validation Check compares the selector trace for execution failure and
     * binding failure.
     * @throws std::runtime_error If the chain copies the suffix, retries or
     * changes visit order.
     */
    static void PriorityAndFailure()
    {
        // Keep the original token arrays alive for every identity comparison.
        const std::string_view accepted[] = {"show", "a"};
        const std::string_view invalid[] = {"show", "a", "-n0"};
        const std::string_view help[] = {"help", "show"};
        const std::optional<cli::ParsedInstruction> validRequest = cli::ArgumentParser(accepted).Parse();
        const std::optional<cli::ParsedInstruction> invalidRequest = cli::ArgumentParser(invalid).Parse();
        const std::optional<cli::ParsedInstruction> helpRequest = cli::ArgumentParser(help).Parse();
        Check(validRequest && invalidRequest && helpRequest);
        std::ostringstream out;
        std::ostringstream err;
        std::optional<AnalysisEngine> engine;
        const cli::CommandContext context(out, err, engine);
        Trace trace;
        {
            Nodes nodes;
            nodes.push_back(std::make_unique<ShowCommand>("L", 1, true, trace));
            nodes.push_back(std::make_unique<ShowCommand>("A", 3, false, trace));
            nodes.push_back(std::make_unique<ShowCommand>("B", 3, false, trace));
            nodes.push_back(std::make_unique<ShowCommand>("C", 2, true, trace));
            nodes.push_back(std::make_unique<ShowCommand>("D", 2, true, trace));
            const cli::CommandChain chain(std::move(nodes), "Commands\n  show\n");
            trace.expected = validRequest->Tokens().subspan(1);
            const cli::CommandResult failure = chain.Dispatch(*validRequest, context);
            const Result<void>& execution = std::get<cli::Handled>(failure).result;
            Check(!execution);
            const Error copy = execution.error();
            Check(!copy.As<cli::OutputFailed>());
            const std::optional<ReadFailed> detail = copy.As<ReadFailed>();
            Check(detail && detail->offset == 42 && detail->required == 8 && detail->available == 3);
            Check(trace.events == "ABC!" && trace.shared);

            trace.expected = invalidRequest->Tokens().subspan(1);
            trace.events.clear();
            Check(std::holds_alternative<cli::Discarded>(chain.Dispatch(*invalidRequest, context)));
            Check(trace.events == "ABC" && trace.shared);
            Check(out.str().empty() && err.str().empty());

            // Explicit help uses the same selector order and an empty suffix.
            trace.expected = helpRequest->Tokens().subspan(2);
            trace.events.clear();
            Check(std::get<cli::Handled>(chain.Dispatch(*helpRequest, context)).result.has_value());
            Check(trace.events == "ABC" && trace.shared);
            Check(out.str() == "Show an input\n" && err.str().empty());
            Check(trace.destroyed == 0);
        }
        Check(trace.destroyed == 5);
    }

    /**
     * @brief Verify the separation of optional diagnostics and action errors.
     * @validation Check both streams and the returned error identity, including
     * for quiet and rejected requests.
     * @throws std::runtime_error If an optional log leaks through or a real
     * failure is suppressed.
     */
    static void Diagnostics()
    {
        Nodes nodes;
        nodes.push_back(std::make_unique<DiagnosticCommand>());
        const cli::CommandChain chain(std::move(nodes), "Commands\n  inspect\n");
        Check(Invoke(chain, {"inspect", "file"}) == Response{true, "Result", "Reading\n"});
        Check(Invoke(chain, {"-v", "inspect", "file"}) == Response{true, "Result", "Reading\nDetails\n"});
        Check(Invoke(chain, {"-v", "--verbose", "inspect", "file"}) ==
              Response{true, "Result", "Reading\nDetails\nTrace\n"});
        Check(Invoke(chain, {"-q", "inspect", "file"}) == Response{true, "Result", ""});
        Check(Invoke(chain, {"inspect", "file", "-v"}) == Response{true, "Result", "Reading\nDetails\n"});
        Check(Invoke(chain, {"inspect", "--verbose", "file"}) == Response{true, "Result", "Reading\nDetails\n"});
        Check(Invoke(chain, {"inspect", "file", "-q"}) == Response{true, "Result", ""});
        Check(Invoke(chain, {"inspect", "--quiet", "file"}) == Response{true, "Result", ""});
        Check(Invoke(chain, {"--quiet", "inspect", "missing"}) ==
              Response{true, "", "", protolens::ErrorTraits<ReadFailed>::Id});
        Check(Invoke(chain, {"--verbose", "inspect", "--unknown"}) == discarded);
    }

    /// Declare an invalid local alias that conflicts with a global flag.
    struct Conflict
    {
        /// The short name of this local switch is already globally reserved.
        bool flag = false;
        /// Request a conflicting short form for an otherwise valid name.
        template <class TFields> static void Describe(TFields& fields)
        {
            fields.Flag(cli::Option("local", 'v'), &Conflict::flag);
        }
    };

    /// The initial value fails before any request arrives.
    struct InvalidDefault
    {
        /// Below the declared inclusive minimum.
        int limit = 0;
        /// Reject this default during construction of the schema.
        template <class TFields> static void Describe(TFields& fields)
        {
            fields.Integer(cli::Option("limit"), &InvalidDefault::limit, {.minimum = 1});
        }
    };

    /// Duplicate text labels would make lookup ambiguous.
    struct InvalidChoice
    {
        /// The default is present so only the duplicate label is invalid.
        Format format = Format::Text;
        /// Deliberately map one label to two distinct values.
        template <class TFields> static void Describe(TFields& fields)
        {
            fields.Choice(cli::Option("format"), &InvalidChoice::format,
                          {{"same", Format::Text}, {"same", Format::Json}});
        }
    };

    /**
     * @brief Require registration to reject a malformed declaration.
     * @tparam TRegister Callable that attempts registration.
     * @param registerCommand Registration attempt to run once.
     * @throws std::runtime_error If the declaration is accepted.
     * @throws std::exception Unexpected exceptions reach the test runner.
     */
    template <class TRegister> static void ExpectInvalidRegistration(TRegister registerCommand)
    {
        try
        {
            registerCommand();
        }
        catch (const std::invalid_argument&)
        {
            return;
        }
        throw std::runtime_error("Invalid registration was accepted");
    }

    /**
     * @brief Check registration failures separately from user input errors.
     * @validation The invalid fixture accepts only std::invalid_argument.
     * Check verifies root behavior when no application command is present.
     * @throws std::runtime_error If a broken declaration succeeds or root
     * dispatch is incorrect.
     */
    static void Registration()
    {
        static_assert(std::is_abstract_v<cli::Command>);
        static_assert(std::is_abstract_v<cli::TypedCommand<InspectOptions>>);
        static_assert(std::has_virtual_destructor_v<cli::Command>);
        static_assert(!std::is_copy_constructible_v<cli::CommandChain>);
        static_assert(!std::is_copy_constructible_v<protolens::application::Application>);
        Trace trace;
        ExpectInvalidRegistration(
            [&]
            {
                Nodes nodes;
                nodes.push_back(std::make_unique<ShowCommand>("same", 1, true, trace));
                nodes.push_back(std::make_unique<ShowCommand>("same", 2, false, trace));
                const cli::CommandChain chain(std::move(nodes));
            });
        Check(trace.destroyed == 2);
        ExpectInvalidRegistration([] { const cli::CommandChain chain(Nodes(1)); });
        ExpectInvalidRegistration([] { const cli::CommandChain chain({}, ""); });
        ExpectInvalidRegistration([] { cli::CommandSpec spec({}); });
        ExpectInvalidRegistration([] { cli::CommandSpec spec({"help"}); });
        ExpectInvalidRegistration([] { cli::CommandSpec spec({"version"}); });
        ExpectInvalidRegistration([] { cli::CommandSpec spec({"bad--name"}); });
        ExpectInvalidRegistration([] { cli::CommandSpec spec({"show"}, {}, 1, "unpaired"); });
        ExpectInvalidRegistration([] { cli::CommandSpec spec({"show"}, {}, 1, {}, [](cli::Tokens) { return true; }); });
        ExpectInvalidRegistration([] { cli::ParameterSchema<Conflict> schema; });
        ExpectInvalidRegistration([] { cli::ParameterSchema<InvalidDefault> schema; });
        ExpectInvalidRegistration([] { cli::ParameterSchema<InvalidChoice> schema; });
        const cli::CommandChain empty;
        Check(Invoke(empty, {"unknown", "--help"}) == discarded);
        Check(Invoke(empty, {"--help", "--version"}) == discarded);
        Check(Invoke(empty, {"--version", "extra"}) == discarded);
        Check(Invoke(empty, {"-V"}) == Invoke(empty, {"--version"}));
    }
};
} // namespace

/**
 * @brief Run the in-memory application and component tests.
 * @return The test suite's exit status.
 */
int main()
{
    return CliTests{}.Run();
}
