// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise the production entry point with real command lines.
 * @details mcpp supplies the executable built for the selected profile.
 */
import std;
import protolens.process;

namespace
{
/// Check the selected executable and report the first failed invocation.
class ProcessTests final
{
public:
    /**
     * @brief Compare each process result with the public CLI contract.
     * @return Zero if every case passes, one on a missing binary or failure.
     * @sideeffects Starts the program and writes failures to standard error.
     */
    int Run() const
    try
    {
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        if (!executable)
        {
            std::cerr << "Run this test with mcpp test to select the ProtoLens executable.\n";
            return 1;
        }

        const protolens::tests::ProcessRunner runner(executable);
        // Compare aliases byte for byte, including the platform's line endings.
        const protolens::tests::ProcessResult root = runner.Run({});
        if (root.code != 0 || !root.err.empty() || !root.out.contains("Usage") || !root.out.contains("Global options"))
        {
            std::print(std::cerr, "Invalid root help, exit {}\nstdout=[{}]\nstderr=[{}]\n", root.code, root.out,
                       root.err);
            return 1;
        }

        const protolens::tests::ProcessResult version = runner.Run(std::array{"--version"});
        if (version.code != 0 || !version.err.empty() || !version.out.contains("ProtoLens (unreleased)"))
        {
            std::print(std::cerr, "Invalid version, exit {}\nstdout=[{}]\nstderr=[{}]\n", version.code, version.out,
                       version.err);
            return 1;
        }

        const Invocation cases[] = {
            {{"--help"}, 0, root.out},         {{"-h"}, 0, root.out},           {{"help"}, 0, root.out},
            {{"help", "--help"}, 0, root.out}, {{"-V"}, 0, version.out},        {{"unknown", "--help"}, 2, ""},
            {{"help", "unknown"}, 2, ""},      {{"--version", "extra"}, 2, ""}, {{"--help", "--version"}, 2, ""},
            {{"--verbose", "unknown"}, 2, ""}, {{"--=invalid"}, 2, ""},         {{"-qv"}, 2, ""},
            {{"--", "--help"}, 2, ""},
        };

        for (const Invocation& request : cases)
        {
            const auto [code, out, err] = runner.Run(request.arguments);
            if (code != request.exitCode || !err.empty() || out != request.output)
            {
                std::print(std::cerr, "ProtoLens {} expected exit {}, got {}\nstdout=[{}]\nstderr=[{}]\n",
                           request.arguments, request.exitCode, code, out, err);
                return 1;
            }
        }
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << '\n';
        return 1;
    }

private:
    /// Expected output borrows a reference result or a literal for silence.
    struct Invocation
    {
        /// Child arguments in their original order, excluding the program.
        std::vector<const char*> arguments;
        int exitCode; ///< Expected exit status.
        /// Complete standard output, including line endings.
        std::string_view output;
    };
};
} // namespace

/**
 * @brief Run the process tests against the selected build.
 * @return The test suite's exit status.
 */
int main()
{
    return ProcessTests{}.Run();
}
