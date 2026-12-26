// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Implement the lexical pass over the launcher's string views.
 * Preserve the spelling needed by command matching. Binding interprets the
 * values after a handler has accepted the command path.
 */
module protolens.cli.argument_parser;

import std;

namespace protolens::cli
{
ParsedInstruction::ParsedInstruction(std::vector<Token> tokens) : tokens_(std::move(tokens))
{
}

std::span<const Token> ParsedInstruction::Tokens() const
{
    return tokens_;
}

ArgumentParser::ArgumentParser(std::span<const std::string_view> args) : args_(args)
{
}

std::optional<ParsedInstruction> ArgumentParser::Parse() const
{
    std::vector<Token> tokens;
    tokens.reserve(args_.size());
    // Literal mode lasts to the end of this invocation. A second separator is data.
    bool literal = false;

    for (const std::string_view arg : args_)
    {
        if (literal)
        {
            tokens.push_back({TokenKind::Literal, arg});
        }
        else if (arg == "--")
        {
            tokens.push_back({TokenKind::Separator, arg});
            literal = true;
        }
        else if (arg.starts_with("--"))
        {
            // Split only once so later equals signs and an explicitly empty value survive binding.
            const std::string_view body = arg.substr(2);
            const std::size_t split = body.find('=');
            if (split == 0)
            {
                return std::nullopt;
            }

            Token option{TokenKind::LongOption, arg, body.substr(0, split)};
            if (split != std::string_view::npos)
            {
                option.inlineValue = body.substr(split + 1);
            }
            tokens.push_back(option);
        }
        else if (arg.size() > 1 && arg.front() == '-')
        {
            // A suffix can contain more flags, an attached value or the digits of a negative number.
            tokens.push_back({TokenKind::ShortOptions, arg, arg.substr(1)});
        }
        else
        {
            tokens.push_back({TokenKind::Word, arg});
        }
    }
    return ParsedInstruction(std::move(tokens));
}
} // namespace protolens::cli
