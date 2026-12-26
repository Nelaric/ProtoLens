// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Enforce the shared spelling rules and per-invocation flag policy.
 */
module protolens.cli.parameters;

import std;

namespace protolens::cli
{
CliName::CliName(std::string_view name) : text_(name)
{
    if (name.empty() || name.front() < 'a' || name.front() > 'z' || name.ends_with('-') || name.contains("--") ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != std::string_view::npos)
    {
        throw std::invalid_argument("Invalid CLI name " + text_);
    }
}

std::string_view CliName::View() const
{
    return text_;
}

Option::Option(std::string_view name, char alias) : name_(name), alias_(alias)
{
    if (alias && !(alias >= 'a' && alias <= 'z') && !(alias >= 'A' && alias <= 'Z'))
    {
        throw std::invalid_argument("Invalid short option for --" + std::string(name));
    }
}

std::string_view Option::Name() const
{
    return name_.View();
}

char Option::Alias() const
{
    return alias_;
}

bool Option::Matches(std::string_view name, char alias) const
{
    return alias ? alias == alias_ : name == name_.View();
}

bool IntegerRange::Contains(int value) const
{
    return minimum <= value && value <= maximum;
}

std::optional<int> IntegerRange::Parse(std::string_view text) const
{
    if (text.empty())
    {
        return std::nullopt;
    }
    int parsed{};
    const char* const end = text.data() + text.size();
    const auto [next, error] = std::from_chars(text.data(), end, parsed);
    if (error != std::errc{} || next != end || !Contains(parsed))
    {
        return std::nullopt;
    }
    return parsed;
}

std::span<const Option> GlobalOptions::Definitions()
{
    // Only immutable names are shared. Each invocation starts with fresh flags.
    static const std::array definitions{Option("help", 'h'), Option("version", 'V'), Option("verbose", 'v'),
                                        Option("quiet", 'q'), Option("threads", 'j')};
    return definitions;
}

bool GlobalOptions::Apply(char alias, bool root)
{
    switch (alias)
    {
    case 'h':
        help_ = true;
        break;
    case 'V':
        if (!root)
        {
            return false;
        }
        version_ = true;
        break;
    case 'v':
        ++verbosity_;
        break;
    case 'q':
        quiet_ = true;
        break;
    default:
        return false;
    }
    // Conflicting flags may occur on opposite sides of the command path.
    return !(quiet_ && verbosity_) && !(help_ && version_);
}

bool GlobalOptions::SetThreadCount(std::string_view text)
{
    if (threadCount_)
    {
        return false;
    }
    threadCount_ = IntegerRange{.minimum = 1}.Parse(text);
    return threadCount_.has_value();
}

std::optional<int> GlobalOptions::ThreadCount() const noexcept
{
    return threadCount_;
}

unsigned GlobalOptions::Verbosity() const
{
    return verbosity_;
}

bool GlobalOptions::Quiet() const
{
    return quiet_;
}

bool GlobalOptions::Help() const
{
    return help_;
}

bool GlobalOptions::Version() const
{
    return version_;
}
} // namespace protolens::cli
