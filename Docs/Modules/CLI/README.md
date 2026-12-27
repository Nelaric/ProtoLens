<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](README.zh-CN.md)

# Command-line module design

**Parse each instruction once and execute at most one command.** The command path selects the operation, options describe the request and operands supply the data. Only command words increase path depth.

This document defines the intended syntax and dispatch rules. The paths built from `file`, `convert` and `batch` and their options are hypothetical examples.

## Command tree and path depth

```text
ProtoLens [global options]
ProtoLens [global options] <command> [subcommand ...] [options and operands ...] [-- literal operands ...]
```

The following tree shows paths from the root to a third-level command.

```text
ProtoLens
├── help
├── version
└── file
    └── convert
        └── batch
```

`ProtoLens` is the program name and represents the root at depth zero. The built-in commands `help` and `version` sit alongside first-level application commands. Path depth counts consecutive command words matched in the input.

| Level | Invocation | Selected path | Interpretation |
| --- | --- | --- | --- |
| Root | `ProtoLens` | Empty path | Show root help when invoked without arguments |
| First-level built-in | `ProtoLens help file convert` | `help` | `file convert` identifies the help target |
| First-level built-in | `ProtoLens version` | `version` | Show the program version |
| First-level application command | `ProtoLens file input.bin` | `file` | `input.bin` is an operand |
| Second-level application command | `ProtoLens file convert input.bin` | `file convert` | `input.bin` is an operand |
| Third-level application command | `ProtoLens file convert batch ./inputs` | `file convert batch` | `./inputs` is an operand |

The same rule applies at greater depths. Each path can define its own arguments, help and execution logic. Paths express parent-child relationships. Application commands at every depth can derive directly from `TypedCommand<TOptions>`.

Path matching uses complete, case-sensitive words. Command words and long option names start with a lowercase letter and allow lowercase letters, digits and single internal hyphens. Once a path begins, an option or separator stops it from growing. To pass a child's name to its parent as an operand, use `ProtoLens file convert -- batch`.

## Roles of command-line arguments

Every item after the program name is an argument. The parser preserves argument boundaries. Matching and binding determine each item's role from the path and the declared fields. In this example, `-t` and `-y` are switches and `-o` takes an output path.

```text
ProtoLens -v file convert -ty -o - -- -input.bin
```

| Input | Role | Interpretation |
| --- | --- | --- |
| `-v` | Global option | Increase diagnostic detail |
| `file convert` | Command path | Two words select a single second-level command |
| `-ty` | Short option group | Enable `-t` and `-y` in order |
| `-o -` | Option and value | A lone `-` is a plain word. The output field interprets it as standard output here |
| `--` | Separator | The first occurrence ends option and subcommand recognition without consuming an operand slot |
| `-input.bin` | Literal operand | Keep the leading hyphen. A subsequent `--help` or a second `--` is also literal |

### Three independent properties of an option

| Property | Categories | Convention |
| --- | --- | --- |
| Scope | Root, global, local | Root options apply to the program itself. Global options are shared across levels. Local options belong to one complete path and do not automatically pass to its children |
| Spelling | Short, long | `-x` is a case-sensitive single-letter alias. `--name` is a full long name. Both can identify one option. Declare aliases explicitly |
| Value handling | Switch, counter, single value, multiple values | The declaration controls value consumption, conversion and repetition. Hyphen count has no effect on scope, path depth or priority |

Global options can precede the path or follow the complete path. Local options follow their own path and can be interleaved with operands. Multiple compatible options may appear in one invocation. Case distinguishes `-v` from `-V`. The options `-q` and `-v` are mutually exclusive.

- Bind short options from left to right. The first option that needs a value takes the rest of its group, or the next argument if the group is exhausted. `-n20` and `-n 20` are equivalent. In `-oh`, the value `h` belongs to `-o` and does not request help.
- Long options accept `--name value` and `--name=value`. Split only at the first equals sign. `--name=` supplies an explicit empty value for the field to validate.
- The three arguments in `-t - y` remain separate. The middle `-` is an argument in its own right, so the parser cannot combine the three arguments into `-t -y`.

## Built-in commands and option forms

The bare words `help` and `version` name commands in the tree. The global options `-h`, `--help`, `-V` and `--version` do not increase path depth. Help can target any depth. A version query targets only the program root. An invocation containing only modifiers such as `-v` is invalid because it specifies no operation.

| Request | Equivalent invocations | Single operation |
| --- | --- | --- |
| Root help | `ProtoLens`, `ProtoLens help`, `ProtoLens -h`, `ProtoLens --help` | `HelpCommand` displays root help |
| Help for a path | `ProtoLens help file convert`, `ProtoLens file convert -h`, `ProtoLens file convert --help` | `HelpCommand` displays the same second-level page and skips the action |
| Program version | `ProtoLens version`, `ProtoLens -V`, `ProtoLens --version` | `VersionCommand` displays the version |
| Help for the version command | `ProtoLens help version`, `ProtoLens version --help` | `HelpCommand` displays usage for `version` |

`help <path>` requires an exact target. An unknown target cannot fall back to a parent's help. Help requested through an option validates supplied fields, allows missing required operands and skips cross-field validation and execution. Each scope's `HelpCommand` writes a complete `constexpr std::string_view` page backed by text with static storage duration.

In `help version`, the word `version` identifies the help target, so the invocation makes a single request. Both `--help --version` and `-hV` request two kinds of output. Both `--version file convert` and `file convert --version` combine a root version query with an application path. **Conflicts always exit silently with `2`. Priority never selects a winner between conflicting requests.**

## How the chain selects a command

1. **Parse once.** `ProcessArguments` skips the program name. `ArgumentParser::Parse` produces a read-only `ParsedInstruction` preserving words, short groups, long options and their inline values, the separator and literal arguments. A syntax error ends the request here.
2. **Establish the order.** `CommandChain` checks registration identities at construction. A stable sort places ordinary commands in descending priority order. Priority defaults to path depth. Ties preserve registration order. Override priority only when the default order cannot express the required behavior.
3. **Read the prefix.** `ArgumentBinder::ReadGlobals` consumes global options before the path. The chain recognizes built-in command words and root requests, checking for known conflicts first. Help for a specific target proceeds to path matching.
4. **Match the path.** `CommandSpec::MatchPath` matches complete words before passing the remaining tokens to an optional predicate. Each candidate advances only its own view. Matching opens no files, writes no output and starts no tasks.
5. **Complete the request.** After a match, bind the remaining arguments. Combine prefix and suffix options and check scope, duplicates and conflicts. On success, display the target help, report the version or execute one action. If every node passes, silently discard the instruction.

`Command::TryHandle` is public and nonvirtual. When `Match` returns `std::nullopt`, the candidate did not match. An engaged but empty view means the candidate matched and no arguments remain. The return type of `HandleMatched` is `TerminalResult`, which permits only `Discarded` and `Handled`. A handler cannot pass a request on after accepting it.

| Result | Chain behavior | Application behavior |
| --- | --- | --- |
| `Pass` | Offer the original request to the next node | Await a terminal result |
| `Discarded` | Stop immediately | Leave both standard streams silent and exit with `2` |
| `Handled` | Stop immediately, including on execution failure | Return `0` when `Result<void>` indicates success and both streams are healthy. Return `1` on execution or stream failure. Report an execution error once |

## Class relationships and lifetimes

```mermaid
classDiagram
    direction TB
    class Command {
        <<abstract>>
        +Spec()
        +TryHandle(request, context)
        #Match(request, context)
        #HandleMatched(suffix, context)
    }
    class TypedCommand {
        <<abstract>>
        #Execute(options, context)
    }
    class HelpCommand {
        +Show(context)
    }
    Command <|-- TypedCommand
    Command <|-- HelpCommand
    Command <|-- VersionCommand
    TypedCommand <|-- ConcreteCommand
    CommandChain "1" *-- "0..*" Command
    CommandChain *-- HelpCommand
    CommandChain ..> VersionCommand
    TypedCommand *-- ParameterSchema
    TypedCommand *-- HelpCommand
    TypedCommand ..> ArgumentBinder
    CommandChain ..> ArgumentBinder
    Command ..> CommandContext
    Application ..> CommandChain
    Application ..> ArgumentParser
    Application ..> CommandContext
```

`ConcreteCommand` represents any concrete application command. `TypedCommand` and `ParameterSchema` share the same options type, `TOptions`. Hollow triangles point to base classes, filled diamonds indicate ownership and dashed arrows indicate creation or borrowing.

| Object | Responsibility and lifetime |
| --- | --- |
| `Application` | Created by `main`, it borrows the result and diagnostic streams. Its single entry point, `Run(args)`, creates the instruction, chain and context for one call |
| `ArgumentParser`, `ParsedInstruction` | The parser borrows the arguments. The instruction owns the token array. The caller keeps the original characters alive through dispatch |
| `CommandChain` | Owns registered nodes through `std::unique_ptr<Command>`. Sorting moves only the owning pointers. Failed construction and chain destruction release all acquired nodes |
| `Command`, `CommandSpec` | The abstract base holds a read-only specification containing the path, description, priority and selector. A virtual destructor supports destruction through a base pointer |
| `TypedCommand<TOptions>` | Marks its implementations of `Match` and `HandleMatched` as `final` and owns the schema and local help. Concrete classes implement `Execute` |
| `ParameterSchema<TOptions>` | Built once per command, it owns defaults, member pointers and conversion rules. Each binding starts with a copy of the defaults |
| `ArgumentBinder` | Separate binders consume the prefix and suffix. The cursor, operand index and occurrence flags last for one binding pass |
| `CommandContext` | Holds global options by value and borrows the streams and the application's on-demand analysis engine. `WithOptions` copies the options and shares resources. Sequential calls can reuse a pool with the same worker count |
| `HelpCommand`, `VersionCommand` | Root help lives with the chain and local help lives with its command. Dispatch creates the version node. Command words and option forms share the corresponding handler logic. Both nodes borrow output streams only during the request |

The application, chain and nodes are noncopyable. Each dispatch on a reused chain has independent request state. Actions must release references to tokens, options and the context before returning. Tasks that borrow resources must finish before those resources expire.

## Field declarations and validation

During schema construction, `TOptions::Describe` declares fields through `Declaration`. Member pointers select fields on the current options object without capturing temporary variables. `Input` declares a required operand. `Flag`, `Integer`, `Text`, `List` and `Choice` describe switches, integers, strings, lists and enumerated choices. `Output` and `Yes` provide conventional option declarations.

- **At registration**, check global reservations, collisions between long names or aliases, operand labels, integer defaults and choice mappings. A selector name and predicate must be supplied together. Selector names must be unique within a path. Invalid declarations throw `std::invalid_argument`.
- **During binding**, check arity, repetition, conversion and bounds. Repeated switches stay enabled, counters accumulate and lists append in order. A single-value option can occur only once, even if the caller uses both spellings. Discard the working copy on failure.
- **Before execution**, the optional `TOptions::IsValid()` checks relationships between fields. `Execute` receives read-only options and context, writes results through `Output()`, emits optional diagnostics through `Log()` and returns `Result<void>`. Quiet mode suppresses only optional diagnostics.

## Adding an application command

1. Define an independently copyable options type. Initialize each field with its default and declare bindings in `Describe`.
2. Derive a concrete class from `TypedCommand<TOptions>`. Supply a `CommandSpec` and a constant local help page at construction. Implement the action in `Execute`.
3. Register the node by its full path in the application and update its immediate parent's help page. Each command owns its wording. Check option spellings, defaults and examples whenever fields change.
4. Verify exit status and both streams through the normal application entry point. Component tests should cover stable ties, passing on a mismatch, stopping after acceptance, equivalent entry points, conflicting requests, the separator and fresh defaults after a failed invocation.

The [message analysis guide](../Message/README.md) explains the production `message boundary`, `message type` and `message relation` commands, their common options and the report scopes.
