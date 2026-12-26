<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](README.zh-CN.md)

# Coding standards

ProtoLens uses C++23 named modules and the standard library. Follow the conventions in the surrounding code. Prefer a shared default and introduce a setting only for a concrete use case that the default cannot serve. During development before the first release, add compatibility handling only on explicit request.

## Modules and naming

Keep related declarations in a PascalCase `.cppm` file. Put templates and inline definitions with their declarations. Use a matching `.cpp` implementation unit for out-of-line definitions. Import dependencies directly and limit exports to what callers need. Use `export import` to assemble a public entry point such as [Cli.cppm](../../ProtoLens/src/app/cli/Cli.cppm). Isolate third-party headers in the implementation's global module fragment where possible, as in [Process.cpp](../../ProtoLens/tests/process/src/Process.cpp).

| Element | Convention | Example |
| --- | --- | --- |
| Module and namespace components | lowercase, underscores between words | `protolens.cli.argument_parser`, `protolens::cli` |
| Types, aliases, functions and enumerators | PascalCase | `ArgumentParser`, `Tokens`, `Parse`, `LongOption` |
| Template type parameters | T followed by a role | `TOptions` |
| Parameters, locals and public data | lower camel case | `helpText`, `inlineValue` |
| Private data | lower camel case with a trailing underscore | `args_`, `rootHelp_` |

## Explicit types and `auto`

Write explicit types in C++ declarations by default. Use `auto` only when the syntax requires it or when deduction is essential because the required type cannot be named directly. A long type name, an obvious initializer or a template context alone does not justify `auto`. Use a named template parameter such as `TOptions` whenever it expresses the required type.

For example, iterate over command-line arguments with `for (const std::string_view arg : args_)`. C++23 requires `auto` in structured bindings, as in `const auto [next, error] = std::from_chars(text.data(), end, parsed);`. You may also use `auto` to store a lambda's unnamed closure object directly.

## Implementation

Keep each function at one level of detail. Use early returns for invalid cases. Name intermediate results when a nested expression hides evaluation order. Favor value types and RAII. Use `const` for read-only operations, `explicit` for constructors that should prevent implicit conversions and `[[nodiscard]]` when ignoring a result loses a decision. Document the backing storage of borrowed views. Keep mutable state local to a call.

Use [clang-format](../../.clang-format) with four spaces, Allman braces, a 120-column limit, unindented namespace bodies and left-aligned pointers and references. Keep the public interface together before private details. Follow [ruff.toml](../../ruff.toml) for Python, with snake_case functions and variables and uppercase constants. Keep Python tooling in the repository checks independent of application state.

## Interfaces and resources

Express valid states through types. Follow `CommandResult` and use `std::variant` for outcomes such as continuing dispatch, rejecting a request or handling it. Use `std::optional` when only presence matters. For example, `Token::inlineValue` is absent for `--key` and present with an empty value for `--key=`. Preserve this distinction through binding.

Use `std::unique_ptr` to transfer exclusive ownership, `std::span` to borrow contiguous data synchronously and `std::string_view` to borrow text. When retaining data across calls, copy it or explicitly take ownership. Before introducing concurrency, measure representative inputs and identify who owns the inputs and results until completion.

## Comments and review

- [Source comments](../Development/SourceComments.md) explain where to record a decision.
- [Module interface and header documentation](HeaderDocumentation.md) covers declarations and Doxygen formatting.
- [Validation responsibility](ValidationResponsibility.md) covers caller obligations, errors and side effects.

Use LF and a final newline. Save Markdown and C++ as UTF-8 with BOM and scripts and configuration as UTF-8 without BOM. Follow [.editorconfig](../../.editorconfig). Start project files that support comments with the Nelaric Contributors copyright notice in the file's own syntax, after a shebang if present. Preserve existing notices.

[Development guide](../Development.md) · [Contributing](../../CONTRIBUTING.md)
