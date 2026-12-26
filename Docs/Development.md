<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](Development.zh-CN.md)

# Developing ProtoLens

## Repository layout

Open [ProtoLens/](../ProtoLens/) as the mcpp workspace. Keep application sources in `src/`, tests and test packages in `tests/`, and project scripts, manifests, lockfiles, caches and build output inside that workspace. Keep repository documentation, GitHub configuration and quality tooling at the repository level. Reserve [Scripts/](../Scripts/) for CI, formatting and repository checks.

## Build and test

Use Visual Studio on Windows with MSVC, standard library modules and the Windows SDK. Install [mcpp 2026.12.18.1](https://github.com/mcpp-community/mcpp/releases/tag/v2026.12.18.1) as pinned in [CI](../.github/workflows/ci.yml). Keep the `registry/` directory and add `bin/` to `PATH`. From the repository root run:

```sh
cd ProtoLens
mcpp build
mcpp test --locked
```

Declare application dependencies in [mcpp.toml](../ProtoLens/mcpp.toml). After an intentional dependency change, run `mcpp test`, review [mcpp.lock](../ProtoLens/mcpp.lock) and commit the matching resolution. Keep test helpers in development dependencies, as in [the process runner](../ProtoLens/tests/process/mcpp.toml).

Test each new behavior at the boundary that exposes it. Use [CliTests.cpp](../ProtoLens/tests/CliTests.cpp) for parsing, binding, dispatch and repeated calls. Use [CliProcess.cpp](../ProtoLens/tests/CliProcess.cpp) for real argument boundaries, exit status and separate output streams. Cover success, invalid input and relevant failure cases. Check that rejected requests have no unintended effects.

## Local checks and review

Run the relevant [quality checks](../.github/workflows/quality.yml) from the repository root. Start with `python Scripts/check_text.py` and `python Scripts/CI/check_repository.py copyright`. For C++ changes, check formatting, public declarations, Doxygen style, interface documentation and API generation. For quality scripts, run Ruff and the Python tests. Check workflows with actionlint.

[CI](../.github/workflows/ci.yml) combines the Windows build and tests with [Quality](../.github/workflows/quality.yml). PR validation checks the merge candidate, source branch, PR title and commit subjects. See [Contributing](../CONTRIBUTING.md) for examples.

## Coding and documentation

Follow the [coding standards](CodingStandards/README.md). Keep user instructions in the README and design decisions close to the module. Distinguish available commands from test fixtures and proposed functionality. When changing a documented workflow, run the example from the stated directory and update both language editions where they exist.
