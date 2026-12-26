<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](SourceComments.zh-CN.md)

# Source comments

Write comments in English. Explain decisions, constraints and observable behavior. Prefer a precise name or a simpler expression when it can carry the same information. Update comments, tests and affected guides with the code.

| Level | Where to write | What to record |
| --- | --- | --- |
| L0 Project | Repository overview | Goals, implemented features and planned work |
| L1 Module | Module guide or entry point | Responsibility, dependencies, data flow and lifetime |
| L2 File | File comment | Purpose and constraints on imports or platform code |
| L3 Type | Authoritative declaration | Ownership, invariants and allowed states |
| L4 Callable | Authoritative declaration | Inputs, results, checks and visible effects |
| L5 Implementation | Beside the relevant operation | Why a branch, ordering constraint or workaround matters |

Keep one authoritative contract per operation. Link to it from related interfaces. Describe units, byte order, offsets and bounds when interpreting binary data. For concurrent work, identify the owner of shared data, synchronization and when borrowed input can be released.

The argument parser treats every argument after the first separator as literal, including another separator. The local comment in [ArgumentParser.cpp](../../ProtoLens/src/app/cli/ArgumentParser.cpp) explains why the flag stays set through the loop.

```cpp
// Literal mode lasts to the end of this invocation. A second separator is data.
bool literal = false;
```

Use `TODO` for a concrete follow-up with a completion condition. For a workaround, record the affected dependency and version, the symptom, a reference when available and the condition for removal. Keep generated documentation in its source template and preserve third-party attribution.

[Declaration documentation](../CodingStandards/HeaderDocumentation.md) · [Coding standards](../CodingStandards/README.md)
