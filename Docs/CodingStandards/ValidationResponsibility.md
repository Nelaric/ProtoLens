<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](ValidationResponsibility.zh-CN.md)

# Contracts and validation responsibility

Assign each condition on a given object in a given state to one owner along a call path. Revalidate at a trust boundary, after mutation or when a prior guarantee expires. Make the reason for repeated checks explicit. Use a type to carry established guarantees when multiple operations depend on them.

## Four ways to assign a check

| Role | CLI example | What the caller can rely on |
| --- | --- | --- |
| Check input | [ArgumentParser::Parse](../../ProtoLens/src/app/cli/ArgumentParser.cpp) rejects `--=x` | Failure returns `std::nullopt` before dispatch |
| Delegate | [TypedCommand](../../ProtoLens/src/app/cli/TypedCommand.cppm) calls `ArgumentBinder::Bind` | Supplied fields are bound before execution |
| Rely on an established guarantee | [ParsedInstruction::Tokens](../../ProtoLens/src/app/cli/ArgumentParser.cppm) exposes classified tokens | The caller keeps the instruction and original text alive |
| Validate a combination | An options type supplies `IsValid()` when fields constrain each other | Ordinary execution sees a valid combination. Help skips this check |

Distinguish a precondition that the caller must meet from an invalid value that the operation accepts and reports. A caller can pass malformed text to the parser. The caller must keep the underlying characters alive for as long as the result borrows them. The parser owns the lexical check. The binder knows which options require values. The action receives the validated options.

## Document the contract

Use `@pre` for caller obligations, `@assumes` for established guarantees and `@validation` for local or delegated checks. Name the delegate. Use `@invariant` for stable type properties, `@post` for guarantees on completion, `@failure` for rejection and remaining state, and `@throws` for exceptions. Describe external writes and callbacks with `@sideeffects` and expired views or guarantees with `@invalidates`. The [Doxyfile](../../Doxyfile) defines the project aliases.

Validate lengths before slicing. For a buffer of size `size`, first establish `offset <= size`, then check `length <= size - offset`. Record whether an empty slice at the end is allowed. A checked range stays valid only while its backing storage and relevant bounds remain valid.

## Failure and tests

[CommandChain](../../ProtoLens/src/app/cli/CommandChain.cpp) advances only on `Pass`, preserving the request for the next handler. Once matched, binding failure ends the request with `Discarded`. `Handled` owns a `Result<void>` and ends dispatch even after partial output. The application reports execution failures once. [Application::Run](../../ProtoLens/src/app/Application.cpp) maps success to 0, execution or stream failure to 1, and invalid instructions to 2. Test the exit code, both streams and whether another action ran. Include a second invocation to expose leaked state.

[Interface documentation](HeaderDocumentation.md) · [Coding standards](README.md)
