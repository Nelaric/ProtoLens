// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise metadata validation and frozen cross-file comparisons.
 */
import std;
import protolens.core.result;
import protolens.analysis.engine;
import protolens.analysis.message;
import protolens.analysis.message.capture;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.relation.report;
import protolens.process;

namespace
{
using namespace protolens::analysis::message;
using Path = std::filesystem::path;
using Code = CaptureFailure::Code;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed on line {}", where.function_name(), where.line()));
}

void Write(const Path& path, std::string_view contents)
{
    std::ofstream file(path, std::ios::binary);
    file.write(contents.data(), contents.size());
    file.close();
    Check(file.good());
}

std::string Messages(unsigned groups, bool novel = false)
{
    std::string data;
    for (unsigned g = 0; g < groups; ++g)
    {
        for (unsigned i = 0; i < 4; ++i)
        {
            for (unsigned byte : {170u, 85u, 3 + i % 2,
                                  novel   ? 77u
                                  : i < 2 ? 16u
                                          : 144u,
                                  2 * g + (i == 1 || i == 2), (i < 2 ? 240u : 0u) | ((g + i) % 16)})
                data.push_back(static_cast<char>(byte));
            if (i % 2)
                data.push_back(static_cast<char>(g + i));
        }
    }
    return data;
}

class Suite final
{
public:
    ~Suite()
    {
        std::error_code ignored;
        for (const Path& file : {main_, valid_, novel_, broken_, context_, alias_})
            std::filesystem::remove(file, ignored);
    }

    void Run()
    {
        Write(main_, Messages(128));
        Write(valid_, Messages(32));
        Write(novel_, Messages(32, true));
        Write(broken_, Messages(32).substr(0, 831));
        Parser();
        External();
        Scopes();
        CommandLine();
    }

private:
    void Parser()
    {
        const auto parse = [&](std::string_view text)
        {
            Write(context_, text);
            return CaptureContext::Open(main_, 3328, std::array{valid_}, context_);
        };
        const auto context =
            parse("\xef\xbb\xbf{\"file\":0,\"begin\":0,\"end\":26,\"session\":\"\\u4e00\\ud83d\\udc1f\",\"timestamp_"
                  "ns\":123}\r\n"
                  R"({"file":1,"begin":20,"end":35,"source":"A\"B","direction":"return","protocol":"inner"})");
        Check(context.has_value());
        const RecordContext known = context->Find(0, {18, 26});
        Check(known.session && known.timestamp == 123 && ValidUtf8(context->labels[known.session]));
        Check(!context->Find(0, {23, 27}).session);
        Check(!context->Find(1, {10, 20}).source);
        const RecordContext other = context->Find(1, {20, 21});
        Check(other.source && other.direction && other.protocol);
        Check(context->labels[other.source] == "A\"B");
        for (std::string_view malformed :
             {R"({"begin":0,"end":0,"session":"A"})", R"({"begin":-1,"end":12,"session":"A"})",
              R"({"begin":01,"end":12,"session":"A"})", R"({"begin":1,"end":12,"session":"\ud800"})",
              R"({"file":1,"begin":1,"end":833,"source":"A"})", R"({"file":2,"begin":1,"end":12,"source":"A"})",
              R"({"begin":0,"end":1,"source":"A","source":"B"})", R"({"begin":0,"end":1,"bad":"A"})",
              R"({"begin":0,"end":1,"session":"A"} trailing)"})
        {
            const auto bad = parse(malformed);
            Check(!bad && bad.error().As<CaptureFailure>()->code == Code::InvalidContext);
        }
        const auto overlap = parse(R"({"begin":0,"end":20,"session":"A"}
{"begin":19,"end":21,"session":"B"})");
        Check(!overlap && overlap.error().As<CaptureFailure>()->code == Code::Overlap &&
              overlap.error().As<CaptureFailure>()->line == 2);
        const auto same = CaptureContext::Open(main_, 3328, std::array{valid_, valid_}, {});
        Check(!same && same.error().As<CaptureFailure>()->code == Code::DuplicateFile);
        std::error_code error;
        std::filesystem::create_hard_link(main_, alias_, error);
        if (!error)
        {
            const auto alias = CaptureContext::Open(main_, 3328, std::array{alias_}, {});
            Check(!alias && alias.error().As<CaptureFailure>()->code == Code::DuplicateFile);
        }
    }

    void External()
    {
        const type::TypeReport report = analysis_.AnalyzeType({main_, 2, {valid_, novel_, broken_}}).value();
        Check(report.conclusion == type::Conclusion::Candidates);
        const type::TypeHypothesis& h = report.hypotheses.at(0);
        Check(h.types.size() == 2 && h.assignments[0] == 512);
        std::vector<type::ValidationCheck> files;
        for (const type::ValidationCheck& check : h.validation.checks)
            if (check.kind == "CROSS_FILE")
                files.push_back(check);
        Check(files.size() == 3);
        Check(files[0].status == "PASSED" && files[0].classified == 128 && files[0].prediction.Gain() == 0.5);
        Check(files[1].status == "UNSTABLE" && files[1].records == 128 && !files[1].classified);
        Check(files[2].status == "FRAMING_MISMATCH" && !files[2].records);
        Check(std::ranges::any_of(h.rules, [](const type::RuleEvidence& rule)
                                  { return rule.external.size() == 3 && rule.external[1].classified == 128; }));
        Check(std::ranges::any_of(h.questions, [](const Question& q) { return q.kind == "CROSS_FILE_DISAGREEMENT"; }));
        Check(std::filesystem::file_size(main_) == 3328 && std::filesystem::file_size(broken_) == 831);
    }

    void Scopes()
    {
        Write(context_, R"({"begin":0,"end":832,"protocol":"first","session":"1","source":"S"}
{"begin":832,"end":1664,"protocol":"first","session":"2","source":"T"}
{"begin":1664,"end":2496,"protocol":"second","session":"3","source":"T"}
{"begin":2496,"end":3328,"protocol":"second","session":"4","source":"S"})");
        const type::TypeReport report = analysis_.AnalyzeType({main_, 2, {}, context_}).value();
        const auto scope = std::ranges::find(report.scopes, "second", &ScopeInfo::category);
        Check(scope != report.scopes.end() && scope->dimension == "PROTOCOL" && scope->local);
        Check(scope->range.begin == 1664 && scope->range.end == 3328 && scope->records == 256 &&
              scope->validation == 64);
        bool checked = false;
        for (const type::TypeHypothesis& h : report.hypotheses)
        {
            if (h.scopeId == scope->id)
            {
                for (const type::MessageType& category : h.types)
                    for (const type::TypeExample& example : category.examples)
                        Check(example.range.begin >= 1664 && example.range.end <= 3328);
                checked = true;
            }
        }
        Check(checked);
        const type::TypeHypothesis& first = report.hypotheses.front();
        Check(first.order.segments == 4);
        Check(std::accumulate(first.transitions.begin(), first.transitions.end(), 0ull,
                              [](std::uint64_t sum, const type::Transition& t) { return sum + t.count; }) == 508);
    }

    void CommandLine()
    {
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable);
        const protolens::tests::ProcessRunner runner(executable);
        const std::string original = main_.string();
        const std::string extra = valid_.string();
        const std::string broken = broken_.string();
        const std::string sidecar = context_.string();
        Write(context_, R"({"begin":0,"end":3328,"session":"one"})");
        for (const char* command : {"type", "relation"})
        {
            // Cross-file replay and multi-megabyte JSON output share CPU time with other tests on CI.
            const std::array arguments{"message",        command,      original.c_str(), "--format=json",
                                       "--max-period=2", "--context",  sidecar.c_str(),  "--validate",
                                       extra.c_str(),    "--validate", broken.c_str(),   "-j2"};
            const protolens::tests::ProcessResult result = runner.Run(arguments, std::chrono::seconds(60));
            Check(!result.code && result.err.empty());
            for (std::string_view key : {"\"conclusion\":", "\"field_roles\":", "\"candidate_decisions\":",
                                         "\"structural_validation\":", "\"transitions\":", "\"adjusted_p_value\":",
                                         "\"kind\":\"CROSS_FILE\"", "\"status\":\"FRAMING_MISMATCH\""})
                Check(result.out.contains(key));
        }
        const auto invalid =
            runner.Run(std::array{"message", "boundary", original.c_str(), "--validate", extra.c_str()});
        Check(invalid.code == 2 && invalid.out.empty() && invalid.err.empty());
        const auto duplicate =
            runner.Run(std::array{"message", "type", original.c_str(), "--validate", original.c_str()});
        Check(duplicate.code == 1 && duplicate.out.empty() && duplicate.err.contains("Duplicate validation input"));
        Write(context_, "{}");
        const auto malformed =
            runner.Run(std::array{"message", "relation", original.c_str(), "--context", sidecar.c_str()});
        Check(malformed.code == 1 && malformed.err.contains("Invalid context record at line 1"));
    }

    Path main_ = std::filesystem::temp_directory_path() / std::format("capture {}.bin", std::random_device{}());
    Path valid_ = main_.string() + ".valid";
    Path broken_ = main_.string() + ".partial";
    Path novel_ = main_.string() + ".novel";
    Path alias_ = main_.string() + ".alias";
    Path context_ = main_.string() + ".jsonl";
    protolens::analysis::AnalysisEngine engine_{4};
    MessageAnalysis analysis_{engine_};
};
} // namespace

/// Keep independent files private to this test process.
int main()
try
{
    Suite{}.Run();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
