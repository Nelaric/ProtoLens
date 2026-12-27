// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Trace checksum exclusions and event controls through all commands.
 */
import std;
import protolens.analysis.engine;
import protolens.analysis.message;
import protolens.analysis.message.run;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.record;
import protolens.analysis.message.validation;
import protolens.analysis.message.replay;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.checksum;
import protolens.analysis.message.checksum.report;
import protolens.analysis.message.checksum.algorithms;
import protolens.analysis.message.periodic.report;
import protolens.analysis.message.relation;
import protolens.analysis.message.relation.report;
import protolens.analysis.message.type;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.evidence;
import protolens.process;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::tests;
using Path = std::filesystem::path;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed at line {}", where.function_name(), where.line()));
}

std::string Read(const Path& path)
{
    std::ifstream input(path, std::ios::binary);
    Check(input.good());
    return std::string(std::istreambuf_iterator<char>(input), {});
}

std::vector<MessageRecord> Generate(unsigned seed, const Path& path, const Path& metadata = {})
{
    const checksum::Profile& profile =
        *std::ranges::find(checksum::Profiles(), "CRC-16/IBM-3740", &checksum::Profile::name);
    std::mt19937 generator(seed);
    std::ofstream file(path, std::ios::binary);
    std::ofstream context;
    if (!metadata.empty())
        context.open(metadata, std::ios::binary);
    std::vector<MessageRecord> rows;
    std::uint64_t start = 0;
    for (unsigned i = 0; i < 256; ++i)
    {
        const unsigned category = std::array{1u, 2u, 1u, 3u}[i % 4];
        MessageRecord& row = rows.emplace_back();
        row.ordinal = i + 1;
        row.validation = i >= 192;
        row.rules = 1;
        for (const unsigned value : {170u, 85u, 9 + category, category, i, category * category + 11})
            row.wire.push_back(static_cast<std::byte>(value));
        for (unsigned n = 0; n < 4 + category; ++n)
            row.wire.push_back(static_cast<std::byte>(generator() & 255));
        checksum::Accumulator accumulator(profile);
        accumulator.Update(row.wire);
        row.wire.push_back(static_cast<std::byte>(accumulator.Finish() >> 8));
        row.wire.push_back(static_cast<std::byte>(accumulator.Finish() & 255));
        row.length = row.wire.size();
        row.raw = {start, start + row.length};
        for (std::size_t j = 0; j < row.length; ++j)
            row.symbols[j] = {start + j, 1, 1, row.wire[j], true};
        if (context.is_open())
            std::println(context, R"({{"begin":{},"end":{},"timestamp_ns":{}}})", start, row.raw.end,
                         1700000000000000001ull + i * 1000000 + i % 3);
        file.write(reinterpret_cast<const char*>(row.wire.data()), row.length);
        start = row.raw.end;
    }
    file.close();
    Check(file.good());
    return rows;
}

void Exclusions(std::vector<MessageRecord> rows)
{
    ReplayPlan plan{};
    plan.info.ruleIds = {1};
    plan.info.id = 1;
    SignalScope scope;
    checksum::ChecksumDetector checks(plan, nullptr, scope);
    checks.Discover(std::span(rows).first(192)).value();
    Check(!checks.Frozen().empty() && checks.Frozen().front().confirmed);
    for (MessageRecord& row : rows)
        checks.Protect(row).value();
    const Field tail{Anchor::RecordEnd, -2, Encoding::UInt16BE};
    const Field selector{Anchor::RecordStart, 3};
    const Field payload{Anchor::RecordStart, 6};
    type::TypeModel model;
    model.mask = 1;
    model.evidence.rule = selector;
    model.vocabulary = {{1, 1}, {2, 2}, {3, 3}};
    const relation::LabeledRows typed(rows, &model);
    const relation::LabeledRows untyped(rows, nullptr);
    for (std::size_t k = 0; k < rows.size(); ++k)
    {
        const MessageRecord& row = rows[k];
        Check(!row.Read(tail) && row.Read(payload));
        Check(!typed.Key(k, tail) && !untyped.Key(k, tail));
        Check(typed.Key(k, payload) && untyped.Key(k, payload));
        Check(type::Select(tail, row).state != type::Assignment::Assigned);
        Check(!type::Measure(row, {type::Dimension::Stable, {Anchor::RecordEnd, -1}}));
        Check(!type::Measure(row, {type::Dimension::Payload, {Anchor::RecordEnd, -4}, 4}));
        Check(type::Measure(row, {type::Dimension::Stable, payload}).has_value());
    }
}

class Suite final
{
public:
    ~Suite()
    {
        std::error_code ignored;
        for (const Path& path : {main_, other_, labels_, output_})
            std::filesystem::remove(path, ignored);
    }

    void Run()
    {
        Check(!analysis_.AnalyzePeriodic({main_}));
        Check(!analysis_.AnalyzeChecksum({main_}));
        std::ofstream(main_, std::ios::binary).close();
        Check(analysis_.AnalyzePeriodic({main_})->status == MessageStatus::InsufficientData);
        Check(analysis_.AnalyzeChecksum({main_})->status == MessageStatus::InsufficientData);
        Exclusions(Generate(105, main_, labels_));
        Generate(206, other_);
        const MessageRequest request{main_, 64, {other_}, labels_};
        const checksum::ChecksumReport checks = analysis_.AnalyzeChecksum(request).value();
        Check(checks.conclusion == "IDENTIFIED");
        Check(std::ranges::any_of(checks.hypotheses,
                                  [](const checksum::ChecksumHypothesis& h)
                                  {
                                      return checksum::Profiles()[h.rule.profile].name == "CRC-16/IBM-3740" &&
                                             h.confirmed && h.validation.matched == 64 && !h.external.empty() &&
                                             h.external.front().status == "PASSED";
                                  }));
        const periodic::PeriodicReport periods = analysis_.AnalyzePeriodic(request).value();
        Check(std::ranges::any_of(periods.hypotheses,
                                  [](const periodic::PeriodicHypothesis& h) {
                                      return h.rule.axis == periodic::Axis::Timestamp && h.rule.period == 4000000 &&
                                             h.validation.events.matched >= 15;
                                  }));
        const relation::RelationReport report = analysis_.AnalyzeRelation(request).value();
        Check(std::ranges::any_of(
            report.types.diagnostics,
            [](const type::Diagnostics& d)
            {
                return std::ranges::any_of(d.roles, [](const type::RoleEvidence& role)
                                           { return role.role == type::Role::ChecksumConfirmed && role.confirmed; }) &&
                       std::ranges::any_of(d.signals, [](const type::SignalEvidence& signal)
                                           { return signal.family == "PERIODIC"; });
            }));
        for (const relation::Relationship& link : report.relationships)
        {
            const relation::RelationEvidence& data = link.validation;
            if (link.rule.periodic && data.scheduled.eligible >= 8 && data.IndependentGain() < 0.2)
                Check(link.support == Support::Weak);
            if (!link.rule.key)
                continue;
            const ScopeInfo& info = report.types.scopes.at(link.scopeId - 1);
            if (info.records == 256 && !info.parentId)
                for (const Field& key : {link.rule.key->source, link.rule.key->target})
                    Check(key.anchor != Anchor::RecordEnd || key.offset < -2);
        }
        RunActions();
        Commands();
    }

private:
    void AssociationSignals(RunRequest bound, std::size_t scope)
    {
        const Field storage{Anchor::RecordEnd, -2, Encoding::UInt16BE};
        auto& spec = bound.links.selector.emplace();
        spec.kind = relation::Kind::Pair;
        spec.source = 1;
        spec.target = 2;
        spec.window = 4;
        spec.key = relation::CorrelationKey{storage, storage, relation::Comparison::IntegerEqual};
        auto rejected = analysis_.AnalyzeRelationRun({main_}, bound).value();
        Check(rejected.relations && rejected.relations->targeted && rejected.relations->generated == 0);
        const auto& report = *rejected.relations;
        Check(report.relationships.size() == 2 && report.relationships[1].rejection == "CHECKSUM_CONFIRMED");
        Check(report.relationships[1].disposition == "REJECTED" &&
              !report.relationships[1].validation.prediction.eligible);
        const auto next = std::ranges::find(report.actions, "VERIFY_CHECKSUM_KEY", &relation::FollowUp::kind);
        Check(next != report.actions.end() && next->reference.starts_with("K"));
        RunRequest verify;
        verify.parent = &rejected;
        verify.links.action = next - report.actions.begin() + 1;
        const auto check = analysis_.AnalyzeRelationRun({main_}, verify).value();
        const auto& review = check.state.scopes[scope - 1].review;
        Check(review && review->matched == 64 && review->comparable == 64 && review->method == "CRC-16/IBM-3740");
        Check(!review->coverage.empty() && review->storage.Size() == 2);
        spec.kind = relation::Kind::Follow;
        spec.window = 2;
        spec.key.reset();
        const auto ordered = analysis_.AnalyzeRelationRun({main_}, bound).value();
        const auto& candidates = ordered.relations->actions;
        const auto periodic = std::ranges::find(candidates, "VERIFY_PERIODIC_KEY", &relation::FollowUp::kind);
        Check(periodic != candidates.end() && periodic->reference.starts_with("P"));
        verify.parent = &ordered;
        verify.links.action = periodic - candidates.begin() + 1;
        const auto repeated = analysis_.AnalyzeRelationRun({main_}, verify).value();
        const auto& period = repeated.state.scopes[scope - 1].review;
        Check(period && period->comparable && period->period > 0);
        Check(std::ranges::none_of(repeated.relations->actions,
                                   [](const auto& a) { return a.kind == "VERIFY_PERIODIC_KEY"; }));
    }

    void RunActions()
    {
        const AnalysisRun run = analysis_.AnalyzeRun({main_, 64, {}, labels_}, {}).value();
        const auto& scopes = run.report.scopes;
        const auto scope =
            std::ranges::find_if(scopes,
                                 [&](const ScopeInfo& info)
                                 {
                                     return info.records == 256 && !info.parentId &&
                                            std::ranges::any_of(run.state.scopes[info.id - 1].checksums,
                                                                [](const auto& finding) { return finding.confirmed; });
                                 });
        Check(scope != scopes.end());
        const auto& cache = run.state.scopes[scope->id - 1];
        Check(!cache.periods.empty() && !cache.protection.empty());
        const auto phase = std::ranges::find_if(run.actions,
                                                [&](const NextAction& suggestion)
                                                {
                                                    if (!suggestion.target)
                                                        return false;
                                                    const auto& trial = run.report.audits.at(suggestion.target - 1);
                                                    return suggestion.scope == scope->id &&
                                                           suggestion.kind == "CONDITIONAL_TYPE_ANALYSIS" &&
                                                           suggestion.period == 4 &&
                                                           trial.validation.independentGain >= 0.2;
                                                });
        Check(phase != run.actions.end() && phase->state == "READY");
        RunRequest action;
        action.parent = &run;
        action.action = phase->id;
        const auto controlled = analysis_.AnalyzeRun({main_}, action).value();
        Check(controlled.state.phase == 4 && controlled.state.adaptive && !controlled.report.search.tested);
        const auto& trial = controlled.report.audits.front();
        Check(trial.phases.size() == 4 && trial.validation.independentGain == 0);
        Check(std::ranges::all_of(trial.phases, [](const auto& p) { return p.controls >= 16 && p.Gain() == 0; }));
        Check(std::ranges::none_of(controlled.actions, [](const NextAction& item)
                                   { return item.kind == "CONDITIONAL_TYPE_ANALYSIS" && item.period == 4; }));
        const auto candidate = std::ranges::find(run.actions, "VERIFY_PERIODIC_IDENTIFIER", &NextAction::kind);
        Check(candidate != run.actions.end());
        action.action = candidate->id;
        const auto repeated = analysis_.AnalyzeRun({main_}, action).value();
        const auto& period = repeated.state.scopes.at(candidate->scope - 1).review;
        Check(period && period->reference == candidate->reference && period->period > 0);
        const auto primary = std::ranges::find_if(run.report.hypotheses, [&](const auto& group)
                                                  { return group.scopeId == scope->id && group.rules.size() > 1; });
        Check(primary != run.report.hypotheses.end());
        RunRequest binding;
        binding.parent = &run;
        binding.verify = ObjectId('T', primary->id);
        const auto links = analysis_.AnalyzeRelation({main_}, binding).value();
        Check(links.status != MessageStatus::InsufficientData && links.types.audits.size() == 1);
        const auto index = links.types.audits.front().origin;
        Check(run.report.audits.at(index - 1).rule.trial == primary->rules.front().trial);
        Check(links.sourceRun == run.state.id && links.sourceType == binding.verify);
        AssociationSignals(binding, scope->id);
        RunRequest tail;
        tail.parent = &run;
        tail.scope = scope->id;
        tail.selector = type::ParseSelector("end-2:u16be");
        const auto rejected = analysis_.AnalyzeRun({main_}, tail).value();
        const auto& decision = rejected.report.audits.front();
        Check(decision.disposition == "REJECTED" && decision.rule.reasons.front() == "CHECKSUM_CONFIRMED");
        Check(!rejected.explanations.front().checksums.empty());
        const auto verify = std::ranges::find(rejected.actions, "VERIFY_CHECKSUM_REGION", &NextAction::kind);
        Check(verify != rejected.actions.end());
        action.parent = &rejected;
        action.action = verify->id;
        const auto reviewed = analysis_.AnalyzeRun({main_}, action).value();
        const auto& check = reviewed.state.scopes.at(scope->id - 1).review;
        Check(check && check->method == "CRC-16/IBM-3740" && check->comparable == 64 && check->matched == 64);
        Check(!check->coverage.empty() && check->storage.Size() == 2 && check->failures.empty());
        Check(std::ranges::none_of(reviewed.actions,
                                   [](const auto& item) { return item.kind == "VERIFY_CHECKSUM_REGION"; }));
        std::ofstream saved(output_, std::ios::binary);
        WriteRun(saved, run);
        saved.close();
        Check(saved.good());
        const std::string path = output_.string();
        const auto runner = ProcessRunner(std::getenv("MCPP_BIN_PROTOLENS"));
        for (const char* id : {"D001", "P001", "K001"})
        {
            const auto result =
                runner.Run(std::array{"message", "type", "--from-run", path.c_str(), "--detail", id, "--format=agent"});
            Check(!result.code && result.err.empty() && result.out.contains(id));
        }
        Check(std::filesystem::remove(output_));
    }

    void Commands()
    {
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable);
        const ProcessRunner runner(executable);
        const std::string input = main_.string();
        const std::string output = output_.string();
        const std::string other = other_.string();
        const std::string labels = labels_.string();
        const std::string before = Read(main_);
        for (const char* name : {"periodic", "checksum"})
        {
            const ProcessResult help = runner.Run(std::array{"help", "message", name});
            Check(!help.code && help.err.empty() && help.out.contains(std::format("message {} <input>", name)));
            Check(runner.Run(std::array{"message", name, "--help"}).out == help.out);
            Check(runner.Run(std::array{"message", name, "--max-period=1", input.c_str()}).code == 2);
            Check(runner.Run(std::array{"message", name, input.c_str(), "--validate", input.c_str()}).code == 1);
            std::string json;
            for (const char* jobs : {"-j1", "-j4", "-j8"})
            {
                const ProcessResult detailed =
                    runner.Run(std::array{jobs, "message", name, input.c_str(), "--max-period=64", "--validate",
                                          other.c_str(), "--context", labels.c_str(), "--format=json"});
                Check(!detailed.code && detailed.err.empty() && detailed.out.starts_with(R"({"input":)"));
                if (json.empty())
                    json = detailed.out;
                Check(detailed.out == json && json.contains(R"("adjusted_p_value":)") &&
                      json.contains(R"("external":[{"file":)"));
            }
            const ProcessResult save =
                runner.Run(std::array{"message", name, input.c_str(), "-o", output.c_str(), "--max-period=64",
                                      "--validate", other.c_str(), "--context", labels.c_str()});
            Check(!save.code && save.err.empty() && save.out.empty());
            std::erase(json, '\r');
            Check(Read(output_) == json);
            const ProcessResult again =
                runner.Run(std::array{"message", name, input.c_str(), "-o", output.c_str(), "--max-period=64"});
            Check(again.code == 1 && again.err.contains("cli.output_failed") && Read(output_) == json);
            Check(std::filesystem::remove(output_));
        }
        Check(before == Read(main_));
    }

    Path main_ = std::filesystem::temp_directory_path() / std::format("signal-{}.bin", std::random_device{}());
    Path other_ = main_.string() + ".other";
    Path labels_ = main_.string() + ".jsonl";
    Path output_ = main_.string() + ".json";
    protolens::analysis::AnalysisEngine engine_{4};
    MessageAnalysis analysis_{engine_};
};
} // namespace

/// Test deterministic CLI output and frozen downstream exclusions.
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
