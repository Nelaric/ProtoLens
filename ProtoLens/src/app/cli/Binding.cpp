// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Interpret leading global flags and borrowed option values.
 * @details ParameterSchema supplies local field rules after routing.
 */
module protolens.cli.binding;

import std;
import protolens.cli.argument_parser;
import protolens.cli.parameters;

namespace protolens::cli
{
ArgumentBinder::ArgumentBinder(std::span<const Token> tokens) : remaining_(tokens)
{
}

const Token& ArgumentBinder::Consume()
{
    const Token& token = remaining_.front();
    remaining_ = remaining_.subspan(1);
    return token;
}

std::optional<std::span<const Token>> ArgumentBinder::ReadGlobals(GlobalOptions& globals) &&
{
    while (!remaining_.empty())
    {
        const Token& token = remaining_.front();
        if (token.kind == TokenKind::ShortOptions)
        {
            // All global spellings are switches, so no letter can consume the tail.
            for (const char alias : token.name)
            {
                if (!globals.Apply(alias, true))
                {
                    return std::nullopt;
                }
            }
        }
        else if (token.kind == TokenKind::LongOption)
        {
            const std::span<const Option> flags = GlobalOptions::Definitions();
            const std::span<const Option>::iterator flag = std::ranges::find(flags, token.name, &Option::Name);
            if (token.inlineValue || flag == flags.end() || !globals.Apply(flag->Alias(), true))
            {
                return std::nullopt;
            }
        }
        else
        {
            break;
        }
        remaining_ = remaining_.subspan(1);
    }
    return remaining_;
}

std::optional<std::string_view> ArgumentBinder::TakeValue(std::optional<std::string_view> attached, bool numeric)
{
    if (attached || remaining_.empty())
    {
        return attached;
    }
    // Only the numeric converter can distinguish a negative value from a flag.
    const TokenKind kind = remaining_.front().kind;
    if (kind == TokenKind::Word || (numeric && kind == TokenKind::ShortOptions))
    {
        return Consume().raw;
    }
    return std::nullopt;
}
} // namespace protolens::cli
