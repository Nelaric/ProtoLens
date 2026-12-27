// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Analyze a raw stream and publish its relation report.
 */
module protolens.cli.commands.message.relation;

import std;
import protolens.core.result;
import protolens.analysis.message;
import protolens.analysis.message.run;
import protolens.analysis.message.record;
import protolens.analysis.message.type.report;
import protolens.analysis.message.type.selector;
import protolens.analysis.message.relation.report;
import protolens.cli.command;
import protolens.cli.typed_command;
import protolens.cli.commands.message.output;
import protolens.cli.commands.message.reports;

namespace protolens::cli
{
namespace
{
using namespace analysis::message;
using namespace analysis::message::relation;

constexpr std::string_view Help = R"(Infer, compare and replay message relationships.

Usage
  ProtoLens [global options] message relation <input> [options]
  ProtoLens [global options] message relation --from-run <file> [view] [options]

Options
  --from-run <file>          Read frozen types or relationships
  --save-run <file>          Save a new immutable relation snapshot
  --type-hypothesis <id>     Bind a T or R in the supplied run
  --parent-type-hypothesis <id>    Enclosing T or R for CONTAINS
  --scope <S-id>             Original scope for discovery or an untyped test
  --kind <method>            NEXT, FOLLOW, CO_OCCURRENCE, FIELD_MATCH, PAIR,
                             REPEAT, SEQUENCE or CONTAINS
  --source-class <C-id>      Origin within the frozen type vocabulary
  --target-class <C-id>      Destination within the same or child vocabulary
  --source-key <selector>    Origin scalar or tuple, e.g. 2:u8,4:u16be
  --target-key <selector>    Corresponding scalar or tuple
  --comparison <method>      BYTE_EQUAL, INTEGER_EQUAL, MASKED_EQUAL,
                             CONSTANT_DELTA or SEQUENCE_INCREMENT
  --delta <signed>           Target minus source for CONSTANT_DELTA
  --window <records>         Complete record distance (1..32, default 8)
  --sequence <classes>       3..8 comma-separated C identifiers
  --repeat <mode>            EXACT, LOGICAL or STRUCTURAL
  --exclude-counter <field>  Start-relative u8 for structural repeats
  --source-condition <test>  Field=value, present(field), absent(field),
                             class=C001,C002 or phase=slot/period
  --target-condition <test>  Same bounded syntax at the target
  --source-direction <name>  Exact origin capture label
  --target-direction <name>  Exact destination capture label
  --verify <L-id>            Replay one frozen rule, retaining calibration
  --apply-action <A-id>      Run one registered follow-up
  --max-period <bytes>       Maximum fixed period (2..65536, default 4096)
  --validate <file>          Verify frozen relationships on a new capture
  --context <file>           UTF-8 JSON Lines with capture labels
  --format <format>          auto, text, json, agent or jsonl (event views)
  -o, --output <path>        Write a new file or use - for stdout

Views
  --summary                  Summary of distinct explanations
  --detail <id>              Inspect L/G/U/M/X/E/A, T/R/S/D/P/K or F
  --evidence <L-id>          Evidence chain and support limits
  --counterexamples <L-id>   Failures including unusable opportunities
  --matches <L-id>           Matching origins
  --conflicts <L-id>         Rival sources, targets and role conflicts
  --compare <L-id,L-id>      Compare assignments on shared origins
  --trace <L-id>             Trace a specific --record F001:S001:105
  --graph                    Type graph, optionally --graph-kind
                             TYPE_GRAPH, INSTANCE_GRAPH or TRANSACTION_GRAPH
  --file <F-id>              Materialize a page on this indexed capture
  --offset <n> --limit <n>   Skip and page events, up to 4096 per replay

Examples
  ProtoLens message relation stream.bin --save-run links.plrun --format=agent
  ProtoLens message relation --from-run links.plrun --evidence L001 --format=agent
  ProtoLens message relation stream.bin --from-run links.plrun --verify L001 --validate other.bin
  ProtoLens message relation stream.bin --kind PAIR --source-key 4:u16be --target-key 28:u16be --window 8

Offline queries do not open raw files. Supply the primary input for a fresh
event page or a trace beyond saved samples. Messages remain in file order.
No business role or causal direction is implied by a match.
)";

template <typename T> bool Number(std::string_view text, T& out, int base = 10)
{
    if (text.empty())
        return false;
    const auto [last, error] = std::from_chars(text.data(), text.data() + text.size(), out, base);
    return error == std::errc{} && last == text.data() + text.size();
}

std::optional<Field> Scalar(std::string_view text)
{
    const auto rule = type::ParseSelector(text);
    if (!rule || !std::holds_alternative<Field>(*rule))
        return {};
    return std::get<Field>(*rule);
}

bool Guard(std::string_view text, std::string_view label, EndpointGuard& guard)
{
    if (label.size() > 256)
        return false;
    guard.direction = label;
    if (text.empty())
        return true;
    if (text.starts_with("class="))
    {
        for (const auto part : text.substr(6) | std::views::split(','))
        {
            const auto id = ObjectNumber(std::string_view(part.begin(), part.end()), "C");
            if (!id || id > MessageBudget::Classes || std::ranges::contains(guard.categories, id))
                return false;
            guard.categories.push_back(static_cast<std::uint32_t>(id));
        }
        if (guard.categories.empty())
            return false;
        std::ranges::sort(guard.categories);
        return true;
    }
    if (text.starts_with("phase="))
    {
        text.remove_prefix(6);
        const auto slash = text.find('/');
        return slash != text.npos && Number(text.substr(0, slash), guard.phase) &&
               Number(text.substr(slash + 1), guard.period) && guard.period >= 2 && guard.phase < guard.period;
    }
    if ((text.starts_with("present(") || text.starts_with("absent(")) && text.ends_with(")"))
    {
        guard.absent = text.starts_with("absent(");
        text.remove_prefix(guard.absent ? 7 : 8);
        text.remove_suffix(1);
        guard.field = Scalar(text);
        return guard.field.has_value();
    }
    const auto eq = text.find('=');
    if (eq == text.npos)
        return false;
    guard.field = Scalar(text.substr(0, eq));
    if (!guard.field)
        return false;
    text.remove_prefix(eq + 1);
    const bool hex = text.starts_with("0x") || text.starts_with("0X");
    std::uint32_t value = 0;
    if (!Number(hex ? text.substr(2) : text, value, hex ? 16 : 10))
        return false;
    const auto& field = *guard.field;
    if ((field.encoding == Encoding::UInt8 && (value & field.mask) != value) ||
        value > field.CounterMaximum().value_or(std::numeric_limits<std::uint32_t>::max()))
        return false;
    guard.value = value;
    return true;
}

bool Keys(const RelationOptions& options, RelationRule& rule)
{
    const auto a = type::ParseSelector(options.sourceKey);
    const auto b = type::ParseSelector(options.targetKey);
    if (!a || !b)
        return false;
    auto left = type::Operands(*a);
    auto right = type::Operands(*b);
    if (left.empty() || left.size() != right.size() || left.size() > 2)
        return false;
    const auto& name = options.comparison;
    if (options.delta.has_value() && name != "CONSTANT_DELTA")
        return false;
    for (std::size_t n = 0; n < left.size(); ++n)
    {
        Field x = left[n], y = right[n];
        const bool masked = x.mask != 255 || y.mask != 255;
        Comparison method = masked                     ? Comparison::MaskedEqual
                            : x.encoding == y.encoding ? Comparison::ByteEqual
                                                       : Comparison::IntegerEqual;
        std::int64_t delta = 0;
        if (!name.empty())
        {
            if (name == "BYTE_EQUAL" && !masked && x.encoding == y.encoding)
                method = Comparison::ByteEqual;
            else if (name == "INTEGER_EQUAL" && !masked)
                method = Comparison::IntegerEqual;
            else if (name == "MASKED_EQUAL" && masked && x.mask == y.mask)
                method = Comparison::MaskedEqual;
            else if (name == "CONSTANT_DELTA" && !masked && n == 0 && options.delta &&
                     *options.delta >= -4294967295ll && *options.delta <= 4294967295ll)
            {
                delta = *options.delta;
                method = Comparison::ConstantDelta;
            }
            else if (name == "SEQUENCE_INCREMENT" && !masked && rule.kind != Kind::Pair && n == 0)
            {
                method = Comparison::SequenceIncrement;
                delta = 1;
            }
            else
                return false;
        }
        if (masked && x.mask != y.mask)
            return false;
        (n ? rule.secondary : rule.key) = CorrelationKey{x, y, method, delta, 0};
    }
    return true;
}

bool Specify(const RelationOptions& o, RelationRule& rule)
{
    constexpr std::array names{"NEXT", "FOLLOW", "CO_OCCURRENCE", "FIELD_MATCH",
                               "PAIR", "REPEAT", "SEQUENCE",      "CONTAINS"};
    const auto kind = std::ranges::find(names, o.kind);
    if (kind == names.end())
        return false;
    rule.kind = static_cast<Kind>(kind - names.begin());
    rule.window = o.window ? static_cast<std::uint32_t>(o.window) : 8;
    if (rule.kind == Kind::Next)
    {
        if (o.window > 1)
            return false;
        rule.window = 1;
    }
    const bool keyed = rule.kind == Kind::FieldMatch || rule.kind == Kind::Pair;
    const bool contains = rule.kind == Kind::Contains;
    if (keyed)
    {
        if (!Keys(o, rule))
            return false;
    }
    else if (!o.sourceKey.empty() || !o.targetKey.empty() || o.delta.has_value() || !o.comparison.empty())
        return false;
    if (!o.parentType.empty() && !contains)
        return false;
    if (!o.sequence.empty() && rule.kind != Kind::Sequence)
        return false;
    if ((!o.repeat.empty() || !o.counter.empty()) && rule.kind != Kind::Repeat)
        return false;
    if (contains || rule.kind == Kind::Repeat)
    {
        if (!o.sourceGuard.empty() || !o.targetGuard.empty() || !o.sourceDirection.empty() ||
            !o.targetDirection.empty())
            return false;
    }
    else if (!Guard(o.sourceGuard, o.sourceDirection, rule.sourceCondition) ||
             !Guard(o.targetGuard, o.targetDirection, rule.targetCondition))
        return false;
    if (rule.kind == Kind::Repeat)
    {
        if (!o.hypothesis.empty() || !o.source.empty() || !o.target.empty())
            return false;
        if (o.repeat == "STRUCTURAL" || o.repeat == "STRUCTURAL_REPEAT")
        {
            rule.repeat = Repeat::Structural;
            rule.counter = Scalar(o.counter);
            return rule.counter && rule.counter->anchor == Anchor::RecordStart &&
                   rule.counter->encoding == Encoding::UInt8 && rule.counter->mask == 255;
        }
        if (!o.counter.empty())
            return false;
        if (o.repeat == "LOGICAL" || o.repeat == "LOGICAL_REPEAT")
            rule.repeat = Repeat::Logical;
        else if (!o.repeat.empty() && o.repeat != "EXACT" && o.repeat != "EXACT_REPEAT")
            return false;
        return true;
    }
    if (rule.kind == Kind::Sequence)
    {
        if (!rule.sourceCondition.categories.empty() || !rule.targetCondition.categories.empty() ||
            o.sequence.empty() || o.window || !o.source.empty() || !o.target.empty() || o.hypothesis.empty())
            return false;
        for (const auto part : std::string_view(o.sequence) | std::views::split(','))
        {
            const auto id = ObjectNumber(std::string_view(part.begin(), part.end()), "C");
            if (!id || id > MessageBudget::Classes || rule.sequence.size() == MessageBudget::Sequence)
                return false;
            rule.sequence.push_back(static_cast<std::uint32_t>(id));
        }
        if (rule.sequence.size() < 3)
            return false;
        rule.source = rule.sequence.front();
        rule.target = rule.sequence.back();
        rule.window = static_cast<std::uint32_t>(rule.sequence.size() - 1);
        return true;
    }
    if (contains)
    {
        if (o.window || o.from.empty() || (o.hypothesis.empty() && o.scope.empty()))
            return false;
        rule.window = 0;
    }
    else if (!keyed && o.hypothesis.empty())
        return false;
    const auto a = o.source.empty() && !rule.sourceCondition.categories.empty()
                       ? rule.sourceCondition.categories.front()
                       : ObjectNumber(o.source, "C");
    const auto b = o.target.empty() && !rule.targetCondition.categories.empty()
                       ? rule.targetCondition.categories.front()
                       : ObjectNumber(o.target, "C");
    if ((!o.source.empty() && !a) || (!o.target.empty() && !b) || a > MessageBudget::Classes ||
        b > MessageBudget::Classes || bool(a) != (contains ? !o.parentType.empty() : !o.hypothesis.empty()) ||
        bool(b) != !o.hypothesis.empty())
        return false;
    if ((!rule.sourceCondition.categories.empty() && rule.sourceCondition.categories.front() != a) ||
        (!rule.targetCondition.categories.empty() && rule.targetCondition.categories.front() != b))
        return false;
    rule.source = static_cast<std::uint32_t>(a);
    rule.target = static_cast<std::uint32_t>(b);
    return true;
}

bool Page(std::string_view view)
{
    return view == "MATCHES" || view == "CONFLICTS" || view == "COUNTEREXAMPLES" || view == "TRACE";
}

bool SelectView(const RelationOptions& o, AssociationQuery& q)
{
    q.compact = o.format == MessageFormat::Agent;
    q.lines = o.format == MessageFormat::Lines;
    q.json = q.compact || q.lines || o.Json();
    q.offline = o.input.empty();
    q.limit = static_cast<std::size_t>(o.limit);
    q.offset = static_cast<std::size_t>(o.offset);
    const auto views = unsigned(o.summary) + o.graph + !o.detail.empty() + !o.evidence.empty() +
                       !o.counterexamples.empty() + !o.trace.empty() + !o.compare.empty() + !o.matches.empty() +
                       !o.conflicts.empty();
    if (views > 1 || (!o.graph && !o.graphKind.empty()) || (o.record.empty() != o.trace.empty()))
        return false;
    if (o.summary || (!views && q.compact))
        q.view = "SUMMARY";
    if (o.graph)
    {
        q.view = o.graphKind.empty() ? "TYPE_GRAPH" : o.graphKind;
        if (q.view != "TYPE_GRAPH" && q.view != "INSTANCE_GRAPH" && q.view != "TRANSACTION_GRAPH")
            return false;
    }
    if (!o.compare.empty())
    {
        const auto pos = o.compare.find(',');
        if (pos == std::string::npos)
            return false;
        q.view = "COMPARE";
        q.target = o.compare.substr(0, pos);
        q.rival = o.compare.substr(pos + 1);
        if (!ObjectNumber(q.rival, "L") || ObjectNumber(q.rival, "L") == ObjectNumber(q.target, "L"))
            return false;
    }
    for (const auto& [view, id] :
         std::initializer_list<std::pair<std::string_view, std::string_view>>{{"DETAIL", o.detail},
                                                                              {"EVIDENCE", o.evidence},
                                                                              {"MATCHES", o.matches},
                                                                              {"COUNTEREXAMPLES", o.counterexamples},
                                                                              {"CONFLICTS", o.conflicts},
                                                                              {"TRACE", o.trace}})
        if (!id.empty())
        {
            q.target = id;
            q.view = view;
        }
    if (!o.capture.empty())
    {
        q.file = ObjectNumber(o.capture, "F");
        if (!Page(q.view) || !o.trace.empty() || !q.file || q.file > std::numeric_limits<std::uint32_t>::max())
            return false;
    }
    if (!o.trace.empty())
    {
        const auto first = o.record.find(':'), last = o.record.rfind(':');
        if (first == std::string::npos || first == last)
            return false;
        q.file = ObjectNumber(o.record.substr(0, first), "F");
        q.scope = ObjectNumber(o.record.substr(first + 1, last - first - 1), "S");
        if (!q.scope || !q.file || q.file > std::numeric_limits<std::uint32_t>::max() ||
            !Number(o.record.substr(last + 1), q.record) || !q.record)
            return false;
    }
    if (!q.target.empty() && !ObjectNumber(q.target, q.view == "DETAIL" ? "LGUMXEAFTRSDPK" : "L"))
        return false;
    if ((q.lines || q.offset || q.limit) && !Page(q.view))
        return false;
    if (q.lines && !q.limit)
        q.limit = 4096;
    if (q.compact && Page(q.view) && !q.limit)
        q.limit = 8;
    return true;
}

bool OfflineAction(const FollowUp& action, AssociationQuery& q)
{
    if (action.kind == "INSPECT_CONFLICT")
        q.view = "CONFLICTS";
    else if (action.kind == "INSPECT_UNMATCHED")
        q.view = "UNMATCHED";
    else if (action.kind == "INSPECT_ORPHAN_TARGET")
        q.view = "ORPHANS";
    else if (action.kind == "COMPARE_ORDER_BASELINE" || action.kind == "VALIDATE_BY_SESSION")
        q.view = "EVIDENCE";
    else if (action.kind == "COMPARE_COMPETING_KEYS" || action.kind == "COMPARE_TYPE_HYPOTHESES")
    {
        q.view = "COMPARE";
        q.rival = ObjectId('L', action.rival);
    }
    else
        return false;
    q.target = ObjectId('L', action.target);
    q.offline = true;
    q.action = action.kind;
    return true;
}
} // namespace

RelationCommand::RelationCommand()
    : TypedCommand(CommandSpec({"message", "relation"}, "Infer relationships between messages and message types"), Help)
{
}

bool RelationOptions::IsValid()
{
    if (!customWindow)
        window = 0;
    if (!customLimit)
        limit = 0;
    if (!SelectView(*this, query) || save == "-" || from == "-" ||
        (!save.empty() && (save == Destination() || save == input || save == from || save == context ||
                           std::ranges::contains(validate, save))))
        return false;
    operation.overridePeriod = explicitPeriod;
    operation.scope = ObjectNumber(scope, "S");
    operation.verify = hypothesis;
    auto& spec = operation.links;
    spec.action = ObjectNumber(action, "A");
    spec.verify = ObjectNumber(verify, "L");
    spec.parentType = parentType;
    if ((!scope.empty() && !operation.scope) || (!action.empty() && !spec.action) ||
        (!verify.empty() && !spec.verify) ||
        (!hypothesis.empty() && (!ObjectNumber(hypothesis, "TR") || from.empty())) ||
        (!parentType.empty() && (!ObjectNumber(parentType, "TR") || from.empty())))
        return false;
    if (!kind.empty())
    {
        if (!Specify(*this, spec.selector.emplace()))
            return false;
    }
    else if (!source.empty() || !target.empty() || !sourceKey.empty() || !targetKey.empty() || !sourceGuard.empty() ||
             !targetGuard.empty() || !sourceDirection.empty() || !targetDirection.empty() || window ||
             delta.has_value() || !comparison.empty() || !sequence.empty() || !repeat.empty() || !counter.empty() ||
             !parentType.empty())
        return false;
    if ((spec.verify || spec.action) && (from.empty() || !scope.empty() || spec.selector || !hypothesis.empty() ||
                                         (spec.verify && spec.action) || !query.target.empty() || graph))
        return false;
    if (query.offline)
        return !from.empty() && validate.empty() && context.empty() && !explicitPeriod && save.empty() &&
               !spec.selector && !spec.verify && hypothesis.empty() && scope.empty() && !(spec.action && summary);
    if (!query.target.empty())
    {
        if (from.empty() || !Page(query.view) || !save.empty() || spec.selector || !hypothesis.empty() ||
            !scope.empty() || !validate.empty() || explicitPeriod || !context.empty())
            return false;
        query.materialized = true;
        spec.verify = ObjectNumber(query.target, "L");
        spec.trace = {static_cast<std::uint32_t>(query.file ? query.file - 1 : 0), query.record, query.offset,
                      query.limit ? query.limit : 256, query.view};
    }
    return from.empty() || spec.verify || spec.action || spec.selector || !hypothesis.empty();
}

Result<void> RelationCommand::Execute(const RelationOptions& options, const CommandContext& context) const
{
    std::optional<AnalysisRun> parent, created;
    if (!options.from.empty())
    {
        auto restored = ReadRun(options.from);
        if (!restored)
            return std::unexpected(restored.error());
        parent.emplace(std::move(*restored));
    }
    auto q = options.query;
    auto op = options.operation;
    op.parent = parent ? &*parent : nullptr;
    q.input = MessageOutput::FileName(options.input);
    if (op.links.action)
    {
        if (!parent->relations || op.links.action > parent->relations->actions.size())
            return std::unexpected(Error::From(RunFailure::Action));
        const auto& step = parent->relations->actions[op.links.action - 1];
        if (OfflineAction(step, q))
        {
            if (!options.save.empty() || !options.validate.empty() || !options.context.empty() ||
                options.explicitPeriod || options.summary)
                return std::unexpected(Error::From(RunFailure::Action));
        }
        else if (q.offline)
            return std::unexpected(Error::From(RunFailure::Materialize));
    }
    q.snapshot = MessageOutput::FileName(q.offline || q.materialized ? options.from : options.save);
    if (!q.offline)
    {
        context.Log("Inferring message relationships", 1);
        const MessageAnalysis analysis(context.Engine());
        if (q.materialized)
        {
            if (q.scope && parent->relations && op.links.verify <= parent->relations->relationships.size() &&
                q.scope != parent->relations->relationships[op.links.verify - 1].scopeId)
                return std::unexpected(Error::From(RunFailure::Scope));
            auto page = analysis.TraceRelation(options.input, *parent, op.links.verify, op.links.trace);
            if (!page)
                return std::unexpected(MessageOutput::Context(MessageOperation::Relation, page.error()));
            auto& relationship = parent->relations->relationships.at(op.links.verify - 1);
            relationship.traces = std::move(page->events);
            relationship.traceTotal = page->total;
            q.replayed = page->records;
        }
        else
        {
            auto result = analysis.AnalyzeRelationRun(options.Request(), std::move(op));
            if (!result)
                return std::unexpected(MessageOutput::Context(MessageOperation::Relation, result.error()));
            created.emplace(std::move(*result));
        }
    }
    const auto& run = created ? *created : *parent;
    if (!run.relations)
        return std::unexpected(Error::From(RunFailure::Kind));
    if (const auto checked = RelationReportWriter::Check(run, q); !checked)
        return checked;
    if (!options.save.empty())
    {
        if (!options.Destination().empty())
        {
            std::error_code error;
            if (std::filesystem::exists(options.Destination(), error) || error)
                return std::unexpected(Error::From(OutputFailed{}));
        }
        auto written =
            MessageOutput::Publish(context.Output(), options.save, [&](std::ostream& out) { WriteRun(out, run); });
        if (!written)
            return written;
    }
    return MessageOutput::Publish(context.Output(), options.Destination(),
                                  [&](std::ostream& out) { RelationReportWriter::Write(out, run, q); });
}
} // namespace protolens::cli
