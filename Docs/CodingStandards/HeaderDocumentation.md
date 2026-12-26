<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](HeaderDocumentation.zh-CN.md)

# Module interface and header documentation

Document project-owned `.cppm` files and headers in `ProtoLens/src/` and `ProtoLens/tests/`. Place `@file` and a meaningful `@brief` after the copyright line and before the first directive or declaration. Use the same opening for implementation files. Explain non-obvious dependencies with `@details`.

Document types, aliases, concepts, fields, enumerators and callables at their declarations, including private interface details. Give exported and cross-module declarations enough detail to use them safely. A private member often needs only its role and lifetime. Keep forward declarations and repeated declarations linked to the authoritative contract. Use `@copydoc` only for identical contracts. Document overload differences and additional guarantees explicitly. Maintain generated declarations at their source and preserve upstream code.

## Doxygen syntax

- Use one `///` line for a short description. For longer comments use a leading `/** ... */` block with a star on continuation lines. Start each paragraph with an `@` tag and each tag on its own line. Limit content to 75 characters per line, including tags.
- Reserve `///<` for brief variable or enumerator descriptions of up to 25 characters. Align the slashes within an enum. If any value needs a leading comment, use leading comments throughout that enum.
- Use `@brief`, exact names for `@param` and `@tparam`, and `@return` or individual `@retval` entries for results. Mark output and in/out parameters where relevant. Describe exceptions with `@throws`. Fill each field with usable information.
- Keep public methods in the first public section. Group subsequent implementation details by access. Document each overload where it is declared.

From [ArgumentParser.cppm](../../ProtoLens/src/app/cli/ArgumentParser.cppm):

```cpp
/**
 * @brief Borrow the ordered token sequence for synchronous dispatch.
 * @validation None. Parse has classified each argument once.
 * @return A read-only span valid while the instruction and text are
 * stable.
 */
[[nodiscard]] std::span<const Token> Tokens() const;
```

## Checks

[Public documentation](../../Scripts/check_public_docs.py) checks source interfaces for file comments, public sections and method comments. [Doxygen style](../../Scripts/check_doxygen_style.py) checks comment syntax. [Header checks](../../Scripts/check_header_docs.py) inspect source and test interfaces for file summaries, empty fields and signatures visible in Doxygen XML. PRs compare these findings to the base revision. Run without a base for a full check. [API generation](../../Scripts/run_doxygen.py) builds the source interfaces. Reviewers verify factual accuracy, ownership and failure semantics.

[Validation responsibility](ValidationResponsibility.md) · [Coding standards](README.md)
