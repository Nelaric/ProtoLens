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
// These modules define objects stored by value in Run. Import each owner
// directly so an interface layout change also rebuilds this translation unit.
import protolens.cli.argument_parser;
import protolens.cli.command;
import protolens.cli.command_chain;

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
        const cli::CommandChain chain;
        const cli::CommandContext context(out_, err_);
        const cli::CommandResult result = chain.Dispatch(*instruction, context);
        const cli::Handled* handled = std::get_if<cli::Handled>(&result);
        if (!handled)
        {
            return 2;
        }
        if (!handled->error.empty())
        {
            // Report a terminal failure even in quiet mode.
            err_ << handled->error << '\n';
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
