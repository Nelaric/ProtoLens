<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](CONTRIBUTING.zh-CN.md)

# Contributing to ProtoLens

Start with the [development guide](Docs/Development.md) and [coding standards](Docs/CodingStandards/README.md). For command changes, see the [CLI module](ProtoLens/src/app/cli/Cli.cppm) and [command tests](ProtoLens/tests/CliTests.cpp).

## Report a problem or propose a change

Search [existing issues](https://github.com/Nelaric/ProtoLens/issues) first. Choose a [bug report, feature request or documentation issue](https://github.com/Nelaric/ProtoLens/issues/new/choose). English and Chinese are welcome. Small fixes and documentation corrections can go straight to a PR.

- For a bug, include the revision, environment, working directory, exact command, expected result and actual result. Report stdout, stderr and exit status separately. Use a minimal synthetic or redacted example that preserves the relevant bytes and argument boundaries.
- For a feature, explain the task, the current obstacle and a verifiable outcome. For example, show samples that distinguish two possible length fields and how you expect the tool to express uncertainty.

## Branches and titles

Keep each branch focused on one change. External contributors should fork the repository and open a PR against upstream `main`. Follow the [naming check](Scripts/check_git_naming.py).

- Use `<prefix>/<slug>` with lowercase ASCII letters and digits separated into words by single hyphens, for example `fix/parse-empty-option`.
- Use `<prefix>: <summary>` or `<prefix>(<scope>): <summary>` for commit subjects and PR titles. Start the optional scope with a lowercase letter and continue with lowercase letters, digits or hyphens. Use printable ASCII and start the summary with a lowercase English verb after one space, as in `fix(cli): reject empty option names`.
- Allowed prefixes are `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore` and `revert`. A two-parent sync merge can keep a subject such as `Merge branch 'main' into fix/parse-empty-option` with the actual source branch.

## Submit for review

Run the relevant [local checks](Docs/Development.md). Update affected interface comments, help, examples and tests together. Use the [PR template](.github/pull_request_template.md) to describe the problem, change, related issues, observable effects, risks and verification. For exceptions, identify the rule, scope, reason and alternatives. Investigate and fix third-party problems, then report the component, impact, cause, fix, verification and open items.

Preserve [licenses and attribution](LICENSE). Review the diff for local settings, caches, build output, credentials and private traffic. The latest revision must pass **CI Result**. Address review feedback and satisfy the applicable merge requirements.
