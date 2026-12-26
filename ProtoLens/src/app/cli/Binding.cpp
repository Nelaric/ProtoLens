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
    while (!remaining_.empty() &&
           (remaining_.front().kind == TokenKind::ShortOptions || remaining_.front().kind == TokenKind::LongOption))
    {
        const Token& token = Consume();
        std::string_view letters;
        if (token.kind == TokenKind::ShortOptions)
        {
            letters = token.name;
            while (!letters.empty())
            {
                const char alias = letters.front();
                letters.remove_prefix(1);
                if (!BindGlobal(alias, token, letters, true, globals))
                {
                    return std::nullopt;
                }
            }
        }
        else
        {
            const std::span<const Option> flags = GlobalOptions::Definitions();
            const std::span<const Option>::iterator flag = std::ranges::find(flags, token.name, &Option::Name);
            if (flag == flags.end() || !BindGlobal(flag->Alias(), token, letters, true, globals))
            {
                return std::nullopt;
            }
        }
    }
    return remaining_;
}

bool ArgumentBinder::BindGlobal(char alias, const Token& token, std::string_view& letters, bool root,
                                GlobalOptions& globals)
{
    if (alias != 'j')
    {
        return !token.inlineValue && globals.Apply(alias, root);
    }
    // The rest of a short group belongs to -j, even if it resembles flags.
    const std::optional<std::string_view> attached = letters.empty() ? token.inlineValue : std::optional{letters};
    letters = {};
    const std::optional<std::string_view> value = TakeValue(attached, true);
    return value && globals.SetThreadCount(*value);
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
