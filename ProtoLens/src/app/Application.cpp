// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Own the production command set and translate CLI results into
 * exit codes.
 * @details Each invocation releases its handlers, bindings and token views
 * on every exit path.
 */
module protolens.application;

import std;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.report;
import protolens.core.result;
// These modules define objects stored by value in Run. Import each owner
// directly so an interface layout change also rebuilds this translation unit.
import protolens.cli.argument_parser;
import protolens.cli.command;
import protolens.cli.command_chain;
import protolens.cli.commands.message;
import protolens.cli.commands.message.boundary;

namespace protolens::application
{
ProcessArguments::ProcessArguments(int argc, const char* const* argv)
{
    for (int i = 1; i < argc; ++i)
    {
        arguments_.emplace_back(argv[i]);
    }
}

std::span<const std::string_view> ProcessArguments::View() const
{
    return arguments_;
}

Application::Application(std::ostream& out, std::ostream& err) : out_(out), err_(err)
{
}

int Application::Run(std::span<const std::string_view> args) const
{
    try
    {
        const std::optional<cli::ParsedInstruction> instruction = cli::ArgumentParser(args).Parse();
        if (!instruction)
        {
            return 2;
        }

        // The chain owns the production nodes. A new context isolates all flag changes.
        std::vector<std::unique_ptr<cli::Command>> commands;
        commands.push_back(std::make_unique<cli::MessageCommand>());
        commands.push_back(std::make_unique<cli::BoundaryCommand>());
        const cli::CommandChain chain(std::move(commands));
        const cli::CommandContext context(out_, err_, engine_);
        const cli::CommandResult result = chain.Dispatch(*instruction, context);
        const cli::Handled* handled = std::get_if<cli::Handled>(&result);
        if (!handled)
        {
            return 2;
        }
        if (!handled->result)
        {
            // Report a terminal failure even in quiet mode.
            const ErrorId id = handled->result.error().Id();
            if (id == ErrorTraits<cli::OutputFailed>::Id)
            {
                err_ << "cli.output_failed: Cannot write command output\n";
            }
            else if (const std::optional<analysis::message::boundary::BoundaryFailure> reason =
                         handled->result.error().As<analysis::message::boundary::BoundaryFailure>())
            {
                constexpr std::array messages{"Invalid period limit", "Cannot open input file",
                                              "Cannot read input file", "Input changed during boundary analysis"};
                err_ << "message boundary: " << messages[std::to_underlying(*reason)] << '\n';
            }
            else
            {
                err_ << "Command failed (domain " << static_cast<std::uint16_t>(id.domain) << ", code " << id.code
                     << ")\n";
            }
            return 1;
        }
        return out_ && err_ ? 0 : 1;
    }
    catch (const std::exception& error)
    {
        err_ << error.what() << '\n';
        return 1;
    }
}
} // namespace protolens::application
