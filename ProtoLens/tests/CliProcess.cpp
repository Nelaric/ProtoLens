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
        for (const std::chrono::milliseconds timeout :
             {std::chrono::milliseconds(-1), std::chrono::milliseconds::zero(), std::chrono::milliseconds::max()})
        {
            try
            {
                runner.Run({}, timeout);
                std::cerr << "Accepted an invalid process timeout.\n";
                return 1;
            }
            catch (const std::invalid_argument&)
            {
                continue;
            }
        }

        // Compare aliases byte for byte, including the platform's line endings.
        const protolens::tests::ProcessResult root = runner.Run({});
        if (root.code != 0 || !root.err.empty() || !root.out.contains("Usage") ||
            !root.out.contains("Global options") || !root.out.contains("-j, --threads"))
        {
            std::print(std::cerr, "Invalid root help, exit {}\nstdout=[{}]\nstderr=[{}]\n", root.code, root.out,
                       root.err);
            return 1;
        }

        const protolens::tests::ProcessResult version = runner.Run(std::array{"--version"});
        if (version.code != 0 || !version.err.empty() || !version.out.contains("ProtoLens v0.3.1"))
        {
            std::print(std::cerr, "Invalid version, exit {}\nstdout=[{}]\nstderr=[{}]\n", version.code, version.out,
                       version.err);
            return 1;
        }

        const protolens::tests::ProcessResult parent = runner.Run(std::array{"message"});
        const protolens::tests::ProcessResult child = runner.Run(std::array{"help", "message", "boundary"});
        const protolens::tests::ProcessResult typeHelp = runner.Run(std::array{"help", "message", "type"});
        const protolens::tests::ProcessResult relationHelp = runner.Run(std::array{"help", "message", "relation"});
        const protolens::tests::ProcessResult versionHelp = runner.Run(std::array{"help", "version"});
        if (typeHelp.code || relationHelp.code || !typeHelp.err.empty() || !relationHelp.err.empty() ||
            !typeHelp.out.contains("message type <input>") || !relationHelp.out.contains("message relation <input>") ||
            !parent.out.contains("type") || !parent.out.contains("relation") ||
            !typeHelp.out.contains("--max-period") || !relationHelp.out.contains("--format"))
        {
            std::cerr << "Missing message analysis command or option.\n";
            return 1;
        }
        if (!root.out.contains("message") || root.out.contains("inspect") || parent.code != 0 || child.code != 0 ||
            !parent.err.empty() || !child.err.empty() || !parent.out.contains("boundary") ||
            !child.out.contains("--max-period") || versionHelp.code != 0 || !versionHelp.err.empty() ||
            !versionHelp.out.contains("Usage") || !versionHelp.out.contains("ProtoLens version"))
        {
            std::cerr << "Unexpected command registration or help page.\n";
            return 1;
        }
        const Invocation cases[] = {
            {{"help", "message"}, 0, parent.out},
            {{"message", "--help"}, 0, parent.out},
            {{"message", "boundary", "--help"}, 0, child.out},
            {{"message", "boundary", "-h"}, 0, child.out},
            {{"--help", "message", "boundary"}, 0, child.out},
            {{"message", "boundary", "--format=json", "-j2", "--help"}, 0, child.out},
            {{"message", "boundary", "--help", "--max-period=1"}, 2, ""},
            {{"message", "boundary"}, 2, ""},
            {{"message", "type", "--help"}, 0, typeHelp.out},
            {{"message", "type", "-h"}, 0, typeHelp.out},
            {{"--help", "message", "type"}, 0, typeHelp.out},
            {{"message", "relation", "--help"}, 0, relationHelp.out},
            {{"message", "relation", "-h"}, 0, relationHelp.out},
            {{"--help", "message", "relation"}, 0, relationHelp.out},
            {{"message", "type", "--format=json", "--max-period=65536", "-j4", "-h"}, 0, typeHelp.out},
            {{"message", "relation", "--max-period=2", "--help"}, 0, relationHelp.out},
            {{"message", "type", "--help", "--max-period=65537"}, 2, ""},
            {{"message", "relation", "--help", "--max-period=1"}, 2, ""},
            {{"message", "type"}, 2, ""},
            {{"message", "relation"}, 2, ""},
            {{"message", "type", "a", "b"}, 2, ""},
            {{"message", "relation", "a", "b"}, 2, ""},
            {{"message", "relation", "--format=csv", "data.bin"}, 2, ""},
            {{"message", "-j2", "relation", "data.bin"}, 2, ""},
            {{"message", "type", "--version"}, 2, ""},
            {{"-j1", "message", "type", "data.bin", "-j3"}, 2, ""},
            {{"message", "relation", "-o", "file", "--output=file", "in"}, 2, ""},
            {{"message", "unknown"}, 2, ""},
            {{"message", "data.bin"}, 2, ""},
            {{"help", "message", "unknown"}, 2, ""},
            {{"message", "-j2", "boundary", "data.bin"}, 2, ""},
            {{"message", "boundary", "--version"}, 2, ""},
            {{"--version", "message", "boundary"}, 2, ""},
            {{"message", "boundary", "a", "b"}, 2, ""},
            {{"-j2", "message", "boundary", "input.bin", "-j3"}, 2, ""},
            {{"message", "boundary", "--format=csv", "input.bin"}, 2, ""},
            {{"message", "boundary", "-o", "out", "--output=other", "in"}, 2, ""},
            {{"--help"}, 0, root.out},
            {{"-h"}, 0, root.out},
            {{"help"}, 0, root.out},
            {{"--help", "help"}, 0, root.out},
            {{"help", "--help"}, 0, root.out},
            {{"-V"}, 0, version.out},
            {{"version"}, 0, version.out},
            {{"version", "-j2"}, 0, version.out},
            {{"version", "-h"}, 0, versionHelp.out},
            {{"version", "--help"}, 0, versionHelp.out},
            {{"version", "extra"}, 2, ""},
            {{"version", "--version"}, 2, ""},
            {{"version", "help", "version"}, 2, ""},
            {{"--version", "version"}, 2, ""},
            {{"unknown", "--help"}, 2, ""},
            {{"help", "unknown"}, 2, ""},
            {{"--version", "extra"}, 2, ""},
            {{"--help", "--version"}, 2, ""},
            {{"--verbose", "unknown"}, 2, ""},
            {{"--=invalid"}, 2, ""},
            {{"-qv"}, 2, ""},
            {{"--", "--help"}, 2, ""},
            {{"--threads", "2", "help"}, 0, root.out},
            {{"help", "--threads", "2"}, 0, root.out},
            {{"help", "-j2"}, 0, root.out},
            {{"help", "-v"}, 0, root.out},
            {{"help", "--quiet"}, 0, root.out},
            {{"inspect", "--help"}, 2, ""},
            {{"inspect", "-j2", "input.bin"}, 2, ""},
            {{"inspect", "input.bin", "--threads=2"}, 2, ""},
            {{"-j2", "help", "--threads", "3"}, 2, ""},
            {{"help", "--version"}, 2, ""},
            {{"--help", "--threads=3"}, 0, root.out},
            {{"-vj2", "-h"}, 0, root.out},
            {{"--version", "-j1"}, 0, version.out},
            {{"-j", "1", "--version"}, 0, version.out},
            {{"--threads", "0", "--help"}, 2, ""},
            {{"--threads=-1", "--help"}, 2, ""},
            {{"--threads=2147483648", "--version"}, 2, ""},
            {{"--threads=2.5", "--help"}, 2, ""},
            {{"--threads", "--help"}, 2, ""},
            {{"--threads=1", "-j2", "-h"}, 2, ""},
            {{"-j2"}, 2, ""},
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
