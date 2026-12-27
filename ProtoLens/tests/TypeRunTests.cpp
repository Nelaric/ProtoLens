// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise immutable runs, external replay and the agent CLI.
 */
import std;
import protolens.core.result;
import protolens.application;
import protolens.analysis.engine;
import protolens.analysis.message;
import protolens.analysis.message.run;
import protolens.analysis.message.record;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;
import protolens.process;

namespace
{
using namespace protolens::analysis::message;
using Path = std::filesystem::path;

void Check(bool condition, std::source_location location = std::source_location::current())
{
    if (!condition)
        throw std::runtime_error(std::format("{} failed at line {}", location.function_name(), location.line()));
}

void Write(const Path& name, std::string_view contents)
{
    std::ofstream file(name, std::ios::binary);
    file << contents;
    file.close();
    Check(file.good());
}

std::string Read(const Path& name)
{
    std::ifstream file(name, std::ios::binary);
    Check(file.good());
    return std::string(std::istreambuf_iterator<char>(file), {});
}

// Two initially equivalent fields disagree on an independent capture.
std::string Messages(unsigned groups, bool novel = false)
{
    std::string data;
    for (unsigned g = 0; g < groups; ++g)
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
    return data;
}

/// Only the generated private files are removed, including on failed checks.
class Suite final
{
public:
    ~Suite()
    {
        std::error_code ignored;
        for (const Path& path : {main_, other_, novel_, context_, saved_, copy_, damaged_, child_, output_})
            std::filesystem::remove(path, ignored);
    }

    void Run()
    {
        Write(main_, Messages(128));
        Write(copy_, Read(main_));
        Write(other_, Messages(32));
        Write(novel_, Messages(32, true));
        const std::string input = main_.string();
        const std::string saved = saved_.string();
        const std::string child = child_.string();
        const std::string output = output_.string();
        const std::string novel = novel_.string();
        const auto first =
            Command({"-j1", "message", "type", input, "--max-period=2", "--format=agent", "--save-run", saved});
        Check(first.size() <= 6144 && first.contains(R"("id":"T001")") && first.contains(R"("run_id":"run_)"));
        Check(first.contains(R"("next_actions":[)") && first.contains(R"("search_status":)"));
        const auto run = ReadRun(saved_).value();
        Check(!run.report.hypotheses.empty() && !run.report.audits.empty());
        Check(run.explanations.size() == run.report.audits.size() && !run.actions.empty());
        const auto omitted =
            std::ranges::find_if(run.actions, [](const NextAction& action)
                                 { return action.kind == "VERIFY_SELECTOR" || action.kind == "ABLATE_COMPONENTS"; });
        Check(omitted != run.actions.end() && omitted->selector && !omitted->target);
        RunRequest review;
        review.parent = &run;
        review.action = omitted->id;
        const auto targeted = analysis_.AnalyzeRun({main_}, review).value();
        Check(targeted.state.action == omitted->kind && targeted.state.adaptive);
        Check(targeted.report.search.tested == (omitted->kind == "VERIFY_SELECTOR" ? 1 : 3));
        Check(type::Operands(targeted.report.audits.front().rule.rule) == type::Operands(*omitted->selector));
        const std::string original = Read(saved_);
        const auto summary = Command({"message", "type", "--from-run", saved, "--summary", "--format=agent"});
        Check(summary.contains(R"("operation":"QUERY")") && summary.contains(R"("verified_rules":0)"));
        Check(summary.contains(run.state.id));
        const auto details = Command({"message", "type", "--from-run", saved, "--detail", "T001", "--format=json"});
        Check(details.contains(R"("class_id":"C001")") && details.contains(R"("primary_rule":)"));
        const auto chain = Command({"message", "type", "--from-run", saved, "--evidence", "R001", "--format=agent"});
        for (const auto* key :
             {"supporting_evidence", "contradicting_evidence", "evidence_gaps", "alternative_explanations",
              "related_dependencies", "statistical_context", "evidence_chain", "rule_key", "decision_path"})
            Check(chain.contains(key));
        Check(!chain.contains(R"("hypothesis_id":"T002")"));
        for (const auto* id : {"E001", "A001", "S001"})
            Check(Command({"message", "type", "--from-run", saved, "--detail", id, "--format=agent"}).contains(id));
        const auto verified = Command({"message", "type", input, "--from-run", saved, "--verify", "T001", "--validate",
                                       novel, "--save-run", child, "--format=agent"});
        Check(verified.contains(R"("mode":"EXTERNAL_VALIDATE")") &&
              verified.contains(R"("global_candidates_generated":0)"));
        Check(verified.contains(R"("global_conclusion":null)") && verified.contains(run.state.id));
        const auto split = ReadRun(child_).value();
        Check(split.report.hypotheses.size() > 1 && split.report.files.size() == 2);
        Check(split.state.boundaryReused && split.report.search.tested == 0);
        Check(verified.contains(R"("primary_measurements_reused":true)") &&
              verified.contains(R"("primary_records_replayed":0)"));
        Check(split.state.scopes.at(split.state.scope - 1).primaryReused);
        Check(!split.report.search.sampled);
        Check(split.report.audits.size() == run.report.hypotheses.front().rules.size());
        Check(std::ranges::any_of(split.report.audits,
                                  [](const auto& a) { return a.failures.reasons.contains("EQUIVALENCE_BROKEN"); }));
        for (const auto& audit : split.report.audits)
        {
            const auto& origin = run.report.audits.at(audit.origin - 1);
            Check(origin.hypothesis == audit.parentHypothesis && origin.hypothesis == 1);
            Check(audit.validation.permutation.comparisons == origin.validation.permutation.comparisons);
            Check(audit.validation.permutation.adjustedP == origin.validation.permutation.adjustedP);
            Check(audit.rule.external.size() == 1 && audit.comparisonRun == run.state.id);
            Check(audit.failures.examples.size() <= MessageBudget::Failures);
        }
        const auto failures =
            Command({"message", "type", "--from-run", child, "--counterexamples", "R001", "--format=agent"});
        Check(failures.contains(R"("reason":"UNSEEN_VALUE")") && failures.contains(R"("affected_records":128)"));
        Check(failures.contains(R"("truncated":true)") && failures.contains(R"("file_id":"F002")"));
        const auto example = Command({"message", "type", "--from-run", child, "--detail", "X001", "--format=agent"});
        Check(example.contains(R"("record_ordinal":1)") && example.contains(R"("record_range":[0,6])"));
        const auto relation =
            Command({"message", "relation", input, "--from-run", saved, "--type-hypothesis", "T001", "--format=json"});
        Check(relation.contains(R"("type_reference":)") && relation.contains(run.state.id) &&
              relation.contains("T001"));
        Check(Read(saved_) == original && Read(main_) == Read(copy_));
        Replay(run, split);
        Invalid();
        Damage(original);
        LongRecords();
        Write(main_, Messages(128, true));
        Check(Command({"message", "type", input, "--from-run", saved, "--verify", "T001"}, 1)
                  .contains("RUN_INPUT_MISMATCH"));
        std::filesystem::remove(main_);
        Check(Command({"message", "type", "--from-run", saved, "--detail", "T001", "--format=agent"})
                  .contains("NOT_REQUESTED"));
        Check(Command({"message", "type", "--from-run", saved, "--detail", "T001", "--format=text"}).contains("R001"));
        Check(!std::filesystem::exists(output_));
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable);
        const auto process = protolens::tests::ProcessRunner(executable)
                                 .Run(std::array{"message", "type", "--from-run", saved.c_str(), "--format=agent"});
        // A Windows console stream translates the terminal newline to CRLF.
        Check(process.code == 0 && process.err.empty());
        Check(process.out == summary || process.out == summary.substr(0, summary.size() - 1) + "\r\n");
    }

private:
    std::string Command(std::initializer_list<std::string_view> args, int expected = 0) const
    {
        std::ostringstream out, err;
        const int code = protolens::application::Application(out, err).Run(args);
        if (code != expected)
            throw std::runtime_error(std::format("Unexpected exit {} ({}) for {}", code, err.str(), std::span(args)));
        Check(code ? out.str().empty() : err.str().empty());
        return code ? err.str() : out.str();
    }

    void Replay(const AnalysisRun& run, const AnalysisRun& split)
    {
        RunRequest replay;
        replay.parent = &run;
        replay.verify = "R001";
        const auto result = analysis_.AnalyzeRun({copy_}, replay).value();
        Check(result.state.parent == run.state.id && result.state.maxPeriod == 2);
        Check(result.report.audits.size() == 1 && result.report.search.verified == 1 && !result.report.search.tested);
        Check(!result.report.search.sampled);
        const auto& audit = result.report.audits.front();
        Check(result.state.scopes[audit.scopeId - 1].graphReused &&
              result.state.scopes[audit.scopeId - 1].signalsReused);
        Check(audit.validation.permutation.comparisons > 1);
        Check(audit.validation.permutation.adjustedP == run.report.audits.front().validation.permutation.adjustedP);
        Check(audit.assignments == run.report.audits.front().assignments);
        Check(analysis_.AnalyzeRun({main_, 4096, {copy_}}, replay).error().As<RunFailure>() == RunFailure::Duplicate);
        replay.parent = &split;
        const auto extra = analysis_.AnalyzeRun({main_, 4096, {other_}}, replay).value();
        Check(extra.report.audits.front().rule.external.size() == 2 && extra.report.files.size() == 3);
        Check(extra.report.audits.front().comparisonRun == run.state.id);
        Check(extra.report.audits.front().failures.records >= 128);
        Check(analysis_.AnalyzeRun({main_, 4096, {novel_}}, replay).error().As<RunFailure>() == RunFailure::Duplicate);
        Write(context_, R"({"begin":0,"end":3328,"session":"another"})");
        Check(analysis_.AnalyzeRun({main_, 4096, {}, context_}, replay).error().As<RunFailure>() ==
              RunFailure::Context);
        RunRequest refined;
        refined.parent = &split;
        refined.selector = type::ParseSelector("3:u8");
        Check(analysis_.AnalyzeRun({main_, 4096, {novel_}}, refined).error().As<RunFailure>() == RunFailure::Duplicate);
        refined.parent = &run;
        refined.scope = audit.scopeId;
        refined.selector = type::ParseSelector("3:u8");
        const auto fresh = analysis_.AnalyzeRun({main_}, refined).value();
        Check(fresh.state.adaptive && fresh.report.audits.size() == 1);
        Check(fresh.report.audits.front().rule.support == Support::Weak);
        Check(fresh.report.audits.front().disposition != "ACCEPTED");
        Check(fresh.report.audits.front().rule.reasons.end() !=
              std::ranges::find(fresh.report.audits.front().rule.reasons, "POST_SELECTION_REQUIRES_CONFIRMATION"));
    }

    void Invalid() const
    {
        const std::string input = main_.string(), saved = saved_.string(), out = output_.string();
        Check(Command({"message", "type", input, "--from-run", saved, "--verify", "T999", "-o", out}, 1)
                  .contains("HYPOTHESIS_NOT_FOUND"));
        Check(Command({"message", "type", "--from-run", saved, "--evidence", "R9999", "-o", out}, 1)
                  .contains("RULE_NOT_FOUND"));
        Check(Command({"message", "type", input, "--from-run", saved, "--apply-action", "A99999"}, 1)
                  .contains("ACTION_NOT_AVAILABLE"));
        Check(
            Command({"message", "type", input, "--from-run", saved, "--scope", "S999"}, 1).contains("SCOPE_NOT_FOUND"));
        Check(Command({"message", "type", input, "--from-run", saved, "--max-period=4096", "--verify", "T001"}, 1)
                  .contains("RUN_PERIOD_MISMATCH"));
        Command({"message", "type", input, "--selector", "2:u8", "--region", "3:end"}, 2);
        Command({"message", "type", input, "--selector", "2:u16be", "--exclude-region", "3:4"}, 2);
        Command({"message", "type", input, "--selector=", "-o", out}, 2);
        Command({"message", "type", input, "--verify", "T001"}, 2);
        Command({"message", "type", input, "--selector", "3:u8", "--verify", "T001", "--from-run", saved}, 2);
        Command({"message", "type", "--from-run", saved, "--summary", "--detail", "T001"}, 2);
        Command({"message", "type", input, "--from-run", saved, "--verify", "T001", "--region", "3:end"}, 2);
        Command({"message", "type", input, "--from-run", saved, "--save-run", saved}, 2);
        Command({"message", "relation", input, "--type-hypothesis", "T001"}, 2);
        Command({"message", "periodic", input, "--selector", "4:u8"}, 2);
        Command({"message", "checksum", input, "--format=agent"}, 2);
        Command({"message", "type", "--help", "--save-run", out});
        Command({"message", "type", input, "--from-run", saved, "--verify", "R001", "--save-run", out, "-o", saved}, 1);
        Check(!std::filesystem::exists(output_));
    }

    void Damage(const std::string& original)
    {
        Write(damaged_, std::string_view(original).substr(0, original.size() / 2));
        Check(ReadRun(damaged_).error().As<RunFailure>() == RunFailure::Corrupt);
        std::string changed = original;
        changed[changed.size() / 2] ^= 1;
        Write(damaged_, changed);
        Check(ReadRun(damaged_).error().As<RunFailure>() == RunFailure::Corrupt);
        changed = original;
        changed[6] = '9';
        Write(damaged_, changed);
        Check(ReadRun(damaged_).error().As<RunFailure>() == RunFailure::Version);
    }

    void LongRecords()
    {
        std::mt19937 rng{205};
        std::string bytes;
        for (unsigned i = 0; i < 128; ++i)
        {
            std::string row(192, '\0');
            for (auto& value : row)
                value = static_cast<char>(rng());
            row[0] = static_cast<char>(0xaa);
            row[1] = 0x55;
            row[2] = 0x31;
            row[3] = 0;
            row[4] = static_cast<char>(187);
            const auto label = rng() % 4;
            row[128] = 0;
            row[129] = static_cast<char>(128 + label);
            row[136] = static_cast<char>(std::array{75, 9, 210, 34}[label]);
            row[148] = static_cast<char>(std::array{8, 31, 151, 67}[label]);
            bytes += row;
        }
        Write(damaged_, bytes);
        RunRequest request;
        request.regions = type::Regions("128:160", std::array<std::string, 1>{"137:141"}).value();
        request.selector = type::ParseSelector("128:u16be");
        const auto run = analysis_.AnalyzeRun({damaged_, 192}, request).value();
        const auto match =
            std::ranges::find_if(run.report.hypotheses, [&](const auto& h)
                                 { return run.report.scopes[h.scopeId - 1].records == 128 && h.types.size() == 4; });
        Check(match != run.report.hypotheses.end());
        for (const auto& category : match->types)
        {
            Check(category.value >= 128 && category.value < 132);
            for (const auto& example : category.examples)
                Check(example.fields[0].begin == example.range.begin + 128 &&
                      example.fields[0].end == example.range.begin + 130 && example.ordinal);
            for (const auto& feature : category.stable)
                Check(run.state.window.Contains(feature.field.offset));
        }
        for (const auto& column : match->comparison)
            Check(run.state.window.Contains(column.offset));
        for (const auto& target : match->validation.structural)
            Check(target.target.dimension != type::Dimension::Length);
    }

    Path main_ = std::filesystem::temp_directory_path() / std::format("agent run {}.bin", std::random_device{}());
    Path other_ = main_.string() + ".other";
    Path novel_ = main_.string() + ".novel";
    Path context_ = main_.string() + ".jsonl";
    Path saved_ = main_.string() + ".plrun";
    Path copy_ = main_.string() + ".copy";
    Path damaged_ = main_.string() + ".damaged";
    Path child_ = main_.string() + ".child";
    Path output_ = main_.string() + ".out";
    protolens::analysis::AnalysisEngine engine_{2};
    MessageAnalysis analysis_{engine_};
};
} // namespace

/**
 * @brief Verify immutable analysis and failure paths through production
 * entry points.
 */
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
