// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Public CLI interfaces for defining and dispatching commands.
 *
 * @details Re-export the parser, parameter bindings, command definitions
 * and responsibility chain. The application owns the process entry points.
 */
export module protolens.cli;

export import protolens.cli.argument_parser;
export import protolens.cli.parameters;
export import protolens.cli.binding;
export import protolens.cli.command;
export import protolens.cli.commands.builtins;
export import protolens.cli.typed_command;
export import protolens.cli.command_chain;
