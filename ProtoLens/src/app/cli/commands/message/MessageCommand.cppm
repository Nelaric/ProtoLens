// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Select the message help page for the parent path.
 */
export module protolens.cli.commands.message;

import std;
import protolens.core.result;
import protolens.cli.command;
import protolens.cli.typed_command;

export namespace protolens::cli
{
/// The message group takes neither operands nor local options.
struct MessageOptions
{
    /**
     * @brief Declare an empty schema.
     * @tparam TFields Parameter declaration surface.
     */
    template <class TFields> static void Describe(TFields&)
    {
    }
};

/// Display the available message operations without starting workers.
class MessageCommand final : public TypedCommand<MessageOptions>
{
public:
    /// Bind the parent path to its local help.
    MessageCommand();

private:
    /**
     * @brief A bare invocation also displays the message help.
     * @param context Borrowed output stream.
     * @return The result of writing the help page.
     */
    Result<void> Execute(const MessageOptions&, const CommandContext& context) const override;
};
} // namespace protolens::cli
