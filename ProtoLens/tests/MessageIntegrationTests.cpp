// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Exercise both commands and the shared pipeline end to end.
 */
import std;
import protolens.application;
import protolens.process;
import protolens.analysis.engine;
import protolens.analysis.message;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.report;
import protolens.analysis.message.boundary.hypothesis;
import protolens.analysis.message.type.report;
import protolens.analysis.message.relation.report;

namespace
{
using namespace protolens::analysis::message;
using namespace protolens::tests;
using Bytes = std::vector<unsigned char>;

void Check(bool valid, std::source_location where = std::source_location::current())
{
    if (!valid)
        throw std::runtime_error(std::format("{} failed on line {}", where.function_name(), where.line()));
}

std::string Read(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    Check(file.good());
    return std::string(std::istreambuf_iterator<char>(file), {});
}

class AnalysisSuite final
{
public:
    ~AnalysisSuite()
    {
        std::error_code ignored;
        std::filesystem::remove(input_, ignored);
        std::filesystem::remove(output_, ignored);
    }

    void Run()
    {
        InvalidInput();
        SmallSample();
        Commands();
        Pipeline();
        NestedProfiles();
    }

private:
    void Write(const Bytes& data) const
    {
        std::ofstream file(input_, std::ios::binary);
        if (!data.empty())
            file.write(reinterpret_cast<const char*>(data.data()), data.size());
        file.close();
        Check(file.good());
    }

    void InvalidInput()
    {
        Check(!analysis_.AnalyzeType({input_, 1}));
        Check(!analysis_.AnalyzeRelation({input_, 65537}));
        Check(!analysis_.AnalyzeType({input_}));
        Write({});
        Check(analysis_.AnalyzeType({input_})->status == MessageStatus::InsufficientData);
        Write(Bytes(128, 0));
        Check(analysis_.AnalyzeRelation({input_})->status == MessageStatus::NoSignal);
    }

    void SmallSample()
    {
        Write({1, 3, 0, 65, 66, 67, 1, 5, 0, 72, 69, 76, 76, 79, 2, 2, 0, 255, 0});
        const type::TypeReport types = analysis_.AnalyzeType({input_}).value();
        Check(!types.hypotheses.empty() && types.scopes.front().records == 3);
        const type::TypeHypothesis& first = types.hypotheses.front();
        Check(first.support == Support::Weak && !first.validation.records);
        Check(std::get<Field>(first.rules.front().rule) == Field{Anchor::RecordStart, 0});
        Check(first.types.at(0).value == 1 && first.types[0].count == 2);
        Check(first.types.at(1).value == 2 && first.types[1].count == 1);
        const relation::RelationReport relations = analysis_.AnalyzeRelation({input_}).value();
        Check(relations.status == MessageStatus::InsufficientData);
        Check(relations.relationships.empty());
        Check(types.hypotheses.size() == relations.types.hypotheses.size());
    }

    void Commands()
    {
        Write({170, 85, 3, 16,  49, 241, 170, 85, 4, 16,  50, 242, 100,
               170, 85, 3, 144, 50, 0,   170, 85, 4, 144, 49, 1,   101});
        const std::string before = Read(input_);
        const std::string path = input_.string();
        const std::string save = output_.string();
        const std::string absent = path + ".absent";
        const char* executable = std::getenv("MCPP_BIN_PROTOLENS");
        Check(executable);
        const ProcessRunner runner(executable);
        for (const char* command : {"type", "relation"})
        {
            const bool type = std::string_view(command) == "type";
            std::string json;
            for (const char* threads : {"-j1", "-j4", "-j8"})
            {
                const ProcessResult result =
                    runner.Run(std::array{threads, "message", command, "--format=json", "-o", "-", "--", path.c_str()});
                Check(!result.code && result.err.empty() && result.out.starts_with(R"({"input":)"));
                if (json.empty())
                    json = result.out;
                Check(json == result.out);
            }
            Check(json.contains(R"("kind":"INTEGER_FIELD","anchor":"RECORD_START","offset":3)"));
            Check(json.contains(R"("mask":"80")") && json.contains(R"("mask":"F0")"));
            if (type)
                Check(!json.contains(R"("relationships":)"));
            else
            {
                Check(json.contains(R"("kind":"FIELD_MATCH")") && json.contains(R"("kind":"PAIR")"));
                Check(json.contains(
                    R"("source_range":[0,6],"target_range":[19,26],"source_field_range":[4,5],"target_field_range":[23,24])"));
                Check(json.contains(R"("source_range":[6,13],"target_range":[13,19])"));
            }

            const ProcessResult help = runner.Run(std::array{"message", command, "--help", "-o", save.c_str()});
            Check(!help.code && help.err.empty() && !std::filesystem::exists(output_));
            const ProcessResult text = runner.Run(std::array{"message", command, path.c_str(), "-j1"});
            Check(!text.code && text.err.empty() && text.out.contains(type ? "Type hypothesis 1" : "Relationships"));
            const ProcessResult missing = runner.Run(std::array{"-q", "message", command, absent.c_str()});
            Check(missing.code == 1 && missing.out.empty() &&
                  missing.err.contains(std::format("message {}: Cannot open input file", command)));
            const ProcessResult invalid =
                runner.Run(std::array{"message", command, path.c_str(), "--max-period=0", "-o", save.c_str()});
            Check(invalid.code == 2 && invalid.err.empty() && invalid.out.empty() && !std::filesystem::exists(output_));
            const ProcessResult saved =
                runner.Run(std::array{"message", command, path.c_str(), "-o", save.c_str(), "-j2"});
            Check(!saved.code && saved.out.empty() && saved.err.empty());
            const std::string file = Read(output_);
            std::erase(json, '\r');
            Check(file == json);
            const ProcessResult exists =
                runner.Run(std::array{"message", command, path.c_str(), "-o", save.c_str(), "--format=text", "-j2"});
            Check(exists.code == 1 && exists.out.empty() && exists.err.contains("cli.output_failed"));
            Check(Read(output_) == file && Read(input_) == before);
            Check(std::filesystem::remove(output_));
        }

        std::ostringstream out;
        std::ostringstream err;
        const protolens::application::Application app(out, err);
        const std::array<std::string_view, 5> first{"message", "type", path, "-j1", "--format=json"};
        Check(app.Run(first) == 0 && out.str().starts_with("{"));
        out.str("");
        const std::array<std::string_view, 4> second{"message", "relation", path, "-j1"};
        Check(app.Run(second) == 0 && !out.str().starts_with("{") && err.str().empty());
    }

    void Pipeline()
    {
        Bytes data;
        for (unsigned g = 0; g < 128; ++g)
        {
            for (unsigned i = 0; i < 4; ++i)
            {
                data.insert(data.end(), {170, 85, static_cast<unsigned char>(3 + i % 2),
                                         static_cast<unsigned char>(i < 2 ? 16 : 144),
                                         static_cast<unsigned char>(2 * g + (i == 1 || i == 2)),
                                         static_cast<unsigned char>((i < 2 ? 240 : 0) | ((g + i) % 16))});
                if (i % 2)
                    data.push_back(static_cast<unsigned char>(g + i));
            }
        }
        Write(data);
        const relation::RelationReport report = analysis_.AnalyzeRelation({input_}).value();
        Check(report.status == MessageStatus::Candidates);
        for (const ScopeInfo& scope : report.types.scopes)
        {
            auto local = report.types.hypotheses |
                         std::views::filter([&](const type::TypeHypothesis& h) { return h.scopeId == scope.id; });
            Check(std::ranges::is_sorted(local, {}, [](const type::TypeHypothesis& h)
                                         { return std::pair{h.support, -h.validation.independentGain}; }));
        }
        Check(report.types.scopes.front().records == 512 && report.types.scopes.front().validation == 128);
        const type::TypeHypothesis& h = report.types.hypotheses.front();
        Check(h.partitionSupport == Support::Supported && h.validation.predictions.Gain() == 0.5);
        Check(h.validation.independentTargets == 1 && h.validation.permutation.adjustedP.value_or(1) <= 0.05);
        Check(std::ranges::any_of(h.types.front().examples, &type::TypeExample::validation));
        bool paired = false;
        for (const relation::Relationship& link : report.relationships)
        {
            const ScopeInfo& scope = report.types.scopes.at(link.scopeId - 1);
            Check(scope.id == link.scopeId && link.support >= scope.support);
            if (link.typeId)
            {
                const type::TypeHypothesis& dependency = report.types.hypotheses.at(link.typeId - 1);
                Check(dependency.id == link.typeId && dependency.scopeId == link.scopeId &&
                      link.support >= dependency.support);
            }
            if (link.rule.kind != relation::Kind::Pair)
                continue;
            const relation::Relationship& fields = report.relationships.at(link.keyRelationId - 1);
            Check(fields.rule.kind == relation::Kind::FieldMatch && fields.typeId == link.typeId &&
                  fields.scopeId == link.scopeId);
            if (link.typeId == h.id && link.rule.source == 1 && link.rule.target == 2 && link.rule.key &&
                link.rule.key->source == Field{Anchor::RecordStart, 4} &&
                link.rule.key->target == link.rule.key->source)
            {
                Check(link.validation.unique == 60 && link.validation.prediction.background == 0);
                Check(link.validation.ambiguous == 0 && link.support == Support::Supported);
                Check(std::ranges::any_of(link.examples, &relation::RelationExample::validation));
                paired = true;
            }
        }
        Check(paired);
    }

    void NestedProfiles()
    {
        Bytes data{170, 85, 6,  2,  65, 125, 94,  2,  66,  67, 13, 10, 170, 85, 5,  1,
                   68,  2,  69, 70, 13, 10,  170, 85, 128, 1,  2,  65, 125, 94, 124};
        data.insert(data.end(), 124, 72);
        data.insert(data.end(), {13, 10});
        Write(data);
        const relation::RelationReport report = analysis_.AnalyzeRelation({input_, 2}).value();
        bool profiles = false;
        for (const type::TypeHypothesis& h : report.types.hypotheses)
        {
            for (const type::MessageType& category : h.types)
            {
                for (const type::ChildDistribution& histogram : category.children)
                {
                    profiles = true;
                    Check(report.types.scopes.at(histogram.scopeId - 1).parentId == h.scopeId);
                    std::uint64_t count = 0;
                    for (const auto& [children, parents] : histogram.counts)
                    {
                        Check(children >= 2);
                        count += parents;
                    }
                    Check(count <= category.count);
                }
            }
        }
        Check(profiles);
        bool contains = false;
        for (const relation::Relationship& link : report.relationships)
        {
            if (link.rule.kind != relation::Kind::Contains)
                continue;
            contains = true;
            for (const relation::RelationExample& example : link.examples)
                Check(example.target.begin >= example.source.begin && example.target.end <= example.source.end);
        }
        Check(contains);
    }

    std::filesystem::path input_ =
        std::filesystem::temp_directory_path() / std::format("message analysis {}.bin", std::random_device{}());
    std::filesystem::path output_ = input_.string() + ".json";
    protolens::analysis::AnalysisEngine engine_{4};
    MessageAnalysis analysis_{engine_};
};
} // namespace

/// Verify typed output together with process-level behavior.
int main()
try
{
    AnalysisSuite{}.Run();
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
