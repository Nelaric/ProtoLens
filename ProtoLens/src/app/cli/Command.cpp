// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Resolve node identity, preserve token views and enforce terminal
 * results.
 */
module protolens.cli.command;

import std;
import protolens.analysis.engine;
import protolens.cli.argument_parser;
import protolens.cli.parameters;

namespace protolens::cli
{
CommandContext::CommandContext(std::ostream& out, std::ostream& err, std::optional<analysis::AnalysisEngine>& engine)
    : out_(out), err_(err), engine_(engine)
{
}

CommandContext CommandContext::WithOptions(GlobalOptions options) const
{
    CommandContext child = *this;
    child.options_ = options;
    return child;
}

const GlobalOptions& CommandContext::Options() const
{
    return options_;
}

const analysis::AnalysisEngine& CommandContext::Engine() const
{
    const std::optional<int> requested = options_.ThreadCount();
    const std::size_t count =
        static_cast<std::size_t>(requested ? *requested : analysis::AnalysisEngine::DefaultThreadCount());
    if (!engine_ || engine_->ThreadCount() != count)
    {
        // Dispatch is serial. Emplace joins the prior pool before acquiring
        // new threads, so the two pools never overlap.
        engine_.emplace(count);
    }
    return *engine_;
}

std::ostream& CommandContext::Output() const
{
    return out_;
}

void CommandContext::Log(std::string_view message, unsigned level) const
{
    if (!options_.Quiet() && options_.Verbosity() >= level)
    {
        err_ << message << '\n';
    }
}

CommandSpec::CommandSpec(std::initializer_list<std::string_view> path, std::string description,
                         std::optional<int> priority, std::string selector, Predicate matches)
    : description_(std::move(description)), priority_(priority.value_or(static_cast<int>(path.size()))),
      selector_(std::move(selector)), matches_(std::move(matches))
{
    if (!path.size() || *path.begin() == "help" || *path.begin() == "version")
    {
        throw std::invalid_argument("Missing or reserved command path");
    }
    if (static_cast<bool>(matches_) != !selector_.empty())
    {
        throw std::invalid_argument("Provide the selector name and its match rule together");
    }
    for (const std::string_view word : path)
    {
        path_.emplace_back(word);
        if (!name_.empty())
        {
            name_ += ' ';
        }
        name_ += word;
    }
}

std::string_view CommandSpec::Name() const
{
    return name_;
}

std::string_view CommandSpec::Description() const
{
    return description_;
}

std::string_view CommandSpec::Selector() const
{
    return selector_;
}

std::size_t CommandSpec::Depth() const
{
    return path_.size();
}

int CommandSpec::Priority() const
{
    return priority_;
}

std::optional<Tokens> CommandSpec::MatchPath(Tokens request) const
{
    for (const CliName& word : path_)
    {
        if (request.empty() || request.front().kind != TokenKind::Word || request.front().raw != word.View())
        {
            return std::nullopt;
        }
        request = request.subspan(1);
    }
    if (matches_ && !matches_(request))
    {
        return std::nullopt;
    }
    return request;
}

Command::Command(CommandSpec spec) : spec_(std::move(spec))
{
}

const CommandSpec& Command::Spec() const
{
    return spec_;
}

CommandResult Command::TryHandle(Tokens request, const CommandContext& context) const
{
    const std::optional<Tokens> suffix = Match(request, context);
    if (!suffix)
    {
        return Pass{};
    }
    // Only selection can yield Pass. A matched handler cannot ask for a retry.
    return std::visit([]<class TOutcome>(TOutcome outcome) -> CommandResult { return outcome; },
                      HandleMatched(*suffix, context));
}
} // namespace protolens::cli
