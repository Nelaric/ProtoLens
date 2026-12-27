// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Run association discovery, snapshot queries and append-only replay.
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

std::string Traffic(unsigned offset = 0, bool change = false)
{
    std::string bytes;
    for (unsigned g = 0; g < 128; ++g)
        for (unsigned i = 0; i < 4; ++i)
        {
            unsigned key = 2 * g + (i == 1 || i == 2) + offset;
            if (change && i >= 2)
                ++key;
            for (unsigned b : {170u, 85u, 3 + i % 2, i < 2 ? 16u : 144u, key, (i < 2 ? 240u : 0u) | ((g + i) % 16)})
                bytes.push_back(static_cast<char>(b));
            if (i % 2)
                bytes.push_back(static_cast<char>(g + i + offset));
        }
    return bytes;
}

class Suite final
{
public:
    ~Suite()
    {
        std::error_code ignored;
        for (const auto& file : {main, alt, bad, types, snapshot, child, damaged, partial, copy, novel})
            std::filesystem::remove(file, ignored);
    }

    void Run()
    {
        Write(main, Traffic());
        Write(alt, Traffic(17));
        Write(bad, Traffic(34, true));
        Write(copy, Read(main));
        const auto primary =
            Command({"message", "type", main, "--max-period", "2", "--save-run", types, "--format=agent"});
        Check(primary.contains("T001"));
        const auto summary =
            Command({"message", "relation",     main,     "--from-run",     types,  "--type-hypothesis",
                     "T001",    "--kind",       "PAIR",   "--source-class", "C001", "--target-class",
                     "C002",    "--source-key", "4:u8",   "--target-key",   "4:u8", "--window",
                     "4",       "--save-run",   snapshot, "--format=agent"});
        Check(summary.size() < 6144 && summary.contains("protolens.message.relation.agent.v1") &&
              summary.contains(R"("global_candidates_generated":0)") &&
              summary.contains(R"("relation_conclusion":null)"));
        const auto saved = Read(snapshot);
        const auto first = ReadRun(snapshot).value();
        Check(first.relations && first.relations->relationships.size() == 2);
        const auto& f = *first.relations;
        const auto& pair = f.relationships[1];
        Check(pair.keyRelationId == 1 && pair.purpose == "REQUESTED" && pair.validation.unique == 60);
        Check(pair.validation.prediction.matched == 60 && pair.rule.kind == relation::Kind::Pair);
        Check(!pair.key.empty() && !f.facts[1].empty() && !f.groups.empty() && !f.transactions.empty());
        Check(pair.significance.trials == 999 && pair.significance.adjusted && pair.significance.family >= 2);
        Check(first.state.parent == ReadRun(types)->state.id);
        Query(first);
        External(first);
        Invalid();
        Check(Read(snapshot) == saved && Read(main) == Read(copy));
        std::filesystem::remove(main);
        const auto offline = Command({"message", "relation", "--from-run", snapshot, "--format=agent"});
        Check(offline.contains(R"("operation":"QUERY")") && offline.contains(first.state.id) &&
              offline.contains("L002"));
        const auto graph = Command({"message", "relation", "--from-run", snapshot, "--graph", "--format=json"});
        Check(graph.contains("T001/C001") && graph.contains("T001/C002") && graph.contains("L002"));
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable);
        const auto p = protolens::tests::ProcessRunner(executable)
                           .Run(std::array{"message", "relation", "--from-run", snapshot.c_str(), "--format=agent"});
        Check(!p.code && p.err.empty() &&
              (p.out == offline || p.out == offline.substr(0, offline.size() - 1) + "\r\n"));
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

    void Query(const AnalysisRun& first)
    {
        for (const auto id : {"T001", "R001", "S001", "F001", "A001", "G001", "L001", "L002", "M001", "U001"})
        {
            const auto detail =
                Command({"message", "relation", "--from-run", snapshot, "--detail", id, "--format=agent"});
            Check(detail.contains("DETAIL") && detail.contains(first.state.id));
        }
        const auto evidence =
            Command({"message", "relation", "--from-run", snapshot, "--evidence", "L002", "--format=json"});
        Check(evidence.contains("BIDIRECTIONAL_UNIQUENESS") && evidence.contains("SHARED_OBSERVATIONS") &&
              evidence.contains("statistical_validation") && evidence.contains("ORDER_ONLY_EXPLANATION"));
        const auto& f = *first.relations;
        const auto id = ObjectId('E', f.relationships[1].firstFact);
        Check(Command({"message", "relation", "--from-run", snapshot, "--detail", id, "--format=agent"}).contains(id));
        const auto matches = Command({"message", "relation", main, "--from-run", snapshot, "--matches", "L002",
                                      "--offset", "3", "--limit", "7", "--format=jsonl"});
        Check(std::ranges::count(matches, '\n') == 7);
        const auto trace = Command({"message", "relation", main, "--from-run", snapshot, "--trace", "L002", "--record",
                                    "F001:S001:465", "--format=agent"});
        Check(trace.contains(R"("target_ordinal":468)") && trace.contains(R"("trace_status":"OBSERVED")"));
        for (auto kind : {"TYPE_GRAPH", "INSTANCE_GRAPH", "TRANSACTION_GRAPH"})
            Check(Command({"message", "relation", "--from-run", snapshot, "--graph", "--graph-kind", kind,
                           "--format=agent"})
                      .contains(kind));
        auto topology = Command({"message", "relation", "--from-run", snapshot, "--graph", "--format=json"});
        Check(topology.contains("transition_component") && topology.contains("segment_starts") &&
              topology.contains("OBSERVED_TYPE_TRANSITIONS"));
        auto graph = Command({"message", "relation", "--from-run", snapshot, "--graph", "--graph-kind",
                              "TRANSACTION_GRAPH", "--format=json"});
        Check(graph.contains("transaction_id") && graph.contains("relation_id") && graph.contains("\"edges\":[{"));
        auto text = Command({"message", "relation", main, "--from-run", snapshot, "--trace", "L002", "--record",
                             "F001:S001:465", "--format=text"});
        Check(text.contains("#465") && text.contains("#468") && !text.contains("\"schema\""));
        const auto compare =
            Command({"message", "relation", "--from-run", snapshot, "--compare", "L001,L002", "--format=agent"});
        Check(compare.contains("pair_set_jaccard") && compare.contains("same_unique_pairs"));
        for (const auto& a : f.actions)
        {
            if (a.state != "READY")
                continue;
            const auto response = Command({"message", "relation", main, "--from-run", snapshot, "--apply-action",
                                           ObjectId('A', 1 + (&a - f.actions.data())), "--format=agent"});
            Check(response.contains("\"applied_action\":\"" + a.kind + "\""));
            Check(response.contains(R"("global_candidates_generated":0)"));
        }
        const auto set = Command({"message", "relation", main, "--from-run", types, "--type-hypothesis", "T001",
                                  "--kind", "FOLLOW", "--source-condition", "class=C001,C002", "--target-class", "C002",
                                  "--window", "4", "--format=json"});
        Check(set.contains(R"("class_ids":["C001","C002"])") && set.contains(R"("adaptive_selection":true)"));
        const auto guarded =
            Command({"message",       "relation",     main,   "--from-run",     types,  "--type-hypothesis",
                     "T001",          "--kind",       "PAIR", "--source-class", "C001", "--target-class",
                     "C002",          "--source-key", "4:u8", "--target-key",   "4:u8", "--source-condition",
                     "present(6:u8)", "--window",     "4",    "--format=json"});
        Check(guarded.contains(R"("not_applicable":32)") && guarded.contains("CONDITIONAL_SAMPLE"));
        const auto delta =
            Command({"message",        "relation",     main,          "--from-run",     types,  "--type-hypothesis",
                     "T001",           "--kind",       "FIELD_MATCH", "--source-class", "C001", "--target-class",
                     "C002",           "--source-key", "4:u8",        "--target-key",   "4:u8", "--comparison",
                     "CONSTANT_DELTA", "--delta",      "-13470",      "--format=json"});
        Check(delta.contains(R"("delta":-13470)") && delta.contains("REJECTED"));
        const auto blocked = Command({"message", "relation",     main,   "--from-run",     types,  "--type-hypothesis",
                                      "T001",    "--kind",       "PAIR", "--source-class", "C001", "--target-class",
                                      "C002",    "--source-key", "3:u8", "--target-key",   "4:u8", "--window",
                                      "4",       "--format=json"});
        Check(blocked.contains("TYPE_SELECTOR_OVERLAP") && blocked.contains("REJECTED"));
        const auto composite = Command({"message",
                                        "relation",
                                        main,
                                        "--from-run",
                                        types,
                                        "--type-hypothesis",
                                        "T001",
                                        "--kind",
                                        "PAIR",
                                        "--source-class",
                                        "C001",
                                        "--target-class",
                                        "C002",
                                        "--source-key",
                                        "4:u8,5:u8&0x0F",
                                        "--target-key",
                                        "4:u8,5:u8&0x0F",
                                        "--window",
                                        "4",
                                        "--format=json"});
        Check(composite.contains("CONTROL_A") && composite.contains("CONTROL_B") && composite.contains("ablation"));
    }

    void External(const AnalysisRun& first)
    {
        const auto& original = first.relations->relationships[1];
        const auto reproduced = Command({"message", "relation", main, "--from-run", snapshot, "--verify", "L002",
                                         "--save-run", child, "--format=agent"});
        Check(reproduced.contains("REPRODUCE") && reproduced.contains(R"("global_candidates_generated":0)"));
        const auto baseline = ReadRun(child).value();
        const auto& frozen = baseline.relations->relationships[1];
        Check(frozen.origin == 2 && frozen.key == original.key);
        Check(frozen.significance.family == original.significance.family &&
              frozen.significance.adjusted == original.significance.adjusted);
        auto verified = Command({"message", "relation", main, "--from-run", snapshot, "--verify", "L002", "--validate",
                                 alt, "--validate", bad, "--save-run", novel, "--format=json"});
        Check(verified.contains(R"("primary_records_replayed":0)") &&
              verified.contains(R"("global_candidates_generated":0)"));
        const auto run = ReadRun(novel).value();
        const auto& link = run.relations->relationships[1];
        Check(run.relations->reused && link.key == original.key && link.external.size() == 2);
        Check(link.external[0].types == "PASSED" && link.external[0].status == "PASSED" &&
              link.external[0].stats.unique == 252);
        Check(link.external[1].types == "PASSED" && link.external[1].status == "UNSTABLE");
        Check(link.support == Support::Weak && link.significance.adjusted == original.significance.adjusted);
        Check(link.validation.unique == original.validation.unique);
        const auto trace = Command({"message", "relation", alt, "--from-run", novel, "--trace", "L002", "--record",
                                    "F002:S001:465", "--format=agent"});
        Check(trace.contains(R"("target_ordinal":468)") && trace.contains(R"("primary_records_replayed":0)"));
        Check(Command({"message", "relation", main, "--from-run", novel, "--matches", "L002", "--file", "F002",
                       "--format=json"},
                      1)
                  .contains("RUN_INPUT_MISMATCH"));
        Check(Command({"message", "relation", main, "--from-run", novel, "--verify", "L002", "--validate", alt}, 1)
                  .contains("DUPLICATE_VALIDATION_INPUT"));
        auto tail = Traffic(60);
        tail.pop_back();
        Write(damaged, tail);
        Command({"message", "relation", main, "--from-run", snapshot, "--verify", "L002", "--validate", damaged,
                 "--save-run", partial, "--format=agent"});
        const auto broken = ReadRun(partial).value();
        const auto& external = broken.relations->relationships[1].external.front();
        Check(external.status == "FRAMING_MISMATCH" && !external.stats.prediction.eligible &&
              external.examples.empty());
    }

    void Invalid()
    {
        Command({"message", "relation", main, "--verify", "L001"}, 2);
        Command({"message", "relation", main, "--kind", "PAIR", "--source-key", "4:u8"}, 2);
        Command({"message", "relation", main, "--kind", "NEXT", "--window", "17"}, 2);
        Command({"message", "relation", main, "--kind", "REPEAT", "--window", "33"}, 2);
        Command({"message", "relation", main, "--from-run", snapshot, "--verify", "L001", "--window", "4"}, 2);
        Command({"message", "relation", "--from-run", snapshot, "--detail", "L001", "--summary"}, 2);
        Command({"message", "relation", "--from-run", snapshot, "--trace", "L001", "--record", "F001:1"}, 2);
        Check(Command({"message", "relation", "--from-run", snapshot, "--detail", "L9999"}, 1)
                  .contains("RELATION_NOT_FOUND"));
        Check(Command({"message", "relation", main, "--from-run", snapshot, "--verify", "L002", "--validate", copy}, 1)
                  .contains("DUPLICATE_VALIDATION_INPUT"));
        Check(Command({"message", "relation", bad, "--from-run", snapshot, "--verify", "L002"}, 1)
                  .contains("RUN_INPUT_MISMATCH"));
        Check(Command({"message", "type", "--from-run", snapshot, "--summary"}, 1).contains("RUN_KIND_MISMATCH"));
        std::string contents = Read(snapshot);
        contents[contents.size() / 2] ^= 1;
        Write(damaged, contents);
        Check(Command({"message", "relation", "--from-run", damaged, "--summary"}, 1).contains("RUN_CORRUPTED"));
        Write(damaged, std::string_view(contents).substr(0, 54));
        Check(!ReadRun(damaged));
    }
    std::string main =
        (std::filesystem::temp_directory_path() / std::format("agent relations {}.bin", std::random_device{}()))
            .string();
    std::string alt = main + ".alt", bad = main + ".bad", copy = main + ".copy", types = main + ".types.plrun",
                snapshot = main + ".relations.plrun";
    std::string child = main + ".child", damaged = main + ".corrupt", partial = main + ".partial",
                novel = main + ".append";
};
} // namespace

/**
 * @brief Validate command output, archive consistency and input guards.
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
