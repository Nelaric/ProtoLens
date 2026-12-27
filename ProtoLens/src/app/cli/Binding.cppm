// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Build reusable rules for assigning typed command fields.
 * @details Each rule owns its names, bounds and conversion tables. Member
 * pointers select fields on the current invocation only.
 */
export module protolens.cli.binding;

import std;
import protolens.cli.argument_parser;
import protolens.cli.parameters;

namespace protolens::cli
{
/// One-pass consumer of the schema's private assignment rules.
export class ArgumentBinder;

/**
 * @brief Immutable defaults and field rules for a registered command.
 * @tparam TOptions Copyable settings with defaults and a static Describe
 * method.
 * @invariant Assignment targets must be fresh instances of TOptions. Rules
 * remain valid until the owning command is destroyed.
 */
export template <class TOptions> class ParameterSchema final
{
    /// Assignment categories determine suffix consumption and repetition.
    enum class Kind
    {
        /// Idempotent, consumes no value.
        Switch,
        /// One value per occurrence, repeated values append.
        List,
        /// Single value, possibly a separate signed number.
        Integer,
        /// Exactly one value when supplied.
        Single
    };

    /// A checked spelling and conversion targeting a caller-owned instance.
    struct Field
    {
        /// Both spellings identify this same declaration.
        Option option;
        /// Controls duplicate and negative-value handling.
        Kind kind;
        /// Return false on conversion failure before committing the value.
        std::function<bool(TOptions&, std::string_view)> assign;
    };

    /// Positional file name and its destination member.
    struct Operand
    {
        /// Unique label within the positional declarations.
        CliName name;
        /// Member selected on the current invocation only.
        std::filesystem::path TOptions::*member;
        /// Optional operands may only follow required ones.
        bool required;
    };

public:
    /**
     * @brief Limited declaration surface available while the schema is built.
     * @details Describe must not retain this object. It can append rules
     * without gaining access to the finished schema's storage.
     */
    class Declaration final
    {
    public:
        /// A declaration must not outlive construction of the parent.
        Declaration(const Declaration&) = delete;
        /**
         * @brief A declaration cannot be redirected to another schema.
         * @return Unavailable because assignment is deleted.
         */
        Declaration& operator=(const Declaration&) = delete;

        /**
         * @brief Register a file operand in positional order.
         * @param name Unprefixed operand label.
         * @param required Whether the operand must be present outside help.
         * @param member Path member on the current settings instance.
         * @validation CliName checks spelling. Validate checks uniqueness.
         * @throws std::invalid_argument For an invalid label or null member.
         */
        void Input(std::string_view name, std::filesystem::path TOptions::*member, bool required = true)
        {
            RequireMember(member);
            if (required && !schema_.operands_.empty() && !schema_.operands_.back().required)
                throw std::invalid_argument("Required operand after optional operand");
            schema_.operands_.push_back({CliName(name), member, required});
        }

        /**
         * @brief Register an idempotent switch.
         * @param option Long name and optional short alias.
         * @param member Boolean set to true when the switch occurs.
         * @validation RequireMember checks the target. Bind rejects values.
         * @throws std::invalid_argument For a null member.
         */
        void Flag(Option option, bool TOptions::*member)
        {
            RequireMember(member);
            Add(std::move(option), Kind::Switch,
                [member](TOptions& values, std::string_view)
                {
                    values.*member = true;
                    return true;
                });
        }

        /**
         * @brief Declare a single base-ten integer with inclusive bounds.
         * @param option Checked spellings for the field.
         * @param member Integer initialized from the command defaults.
         * @param range Inclusive bounds for both default and explicit values.
         * @param supplied Optional flag distinguishing omission from an explicit
         * default.
         * @validation Check the default now. Each conversion requires a complete
         * int inside the same interval.
         * @failure Invalid user input leaves this assignment uncommitted.
         * @throws std::invalid_argument For a null member or invalid default.
         */
        void Integer(Option option, int TOptions::*member, IntegerRange range = {}, bool TOptions::*supplied = nullptr)
        {
            RequireMember(member);
            if (!range.Contains(schema_.defaults_.*member))
            {
                throw std::invalid_argument("Integer default outside range for --" + std::string(option.Name()));
            }
            Add(std::move(option), Kind::Integer,
                [member, range, supplied](TOptions& values, std::string_view text)
                {
                    const std::optional<int> parsed = range.Parse(text);
                    if (!parsed)
                    {
                        return false;
                    }
                    values.*member = *parsed;
                    if (supplied)
                        values.*supplied = true;
                    return true;
                });
        }

        /**
         * @brief Bind an optional wide decimal integer, including a leading minus.
         * @param option Name of the option.
         * @param member Destination left empty when not supplied.
         * @validation Accept an entire signed decimal token in range.
         * @throws std::invalid_argument For a null member.
         */
        void Signed(Option option, std::optional<std::int64_t> TOptions::*member)
        {
            RequireMember(member);
            Add(std::move(option), Kind::Integer,
                [member](TOptions& values, std::string_view text)
                {
                    if (text.empty())
                        return false;
                    std::int64_t parsed = 0;
                    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), parsed);
                    if (error != std::errc{} || end != text.data() + text.size())
                        return false;
                    values.*member = parsed;
                    return true;
                });
        }

        /**
         * @brief Register a text option with an explicit empty-value policy.
         * @param allowEmpty Accept a supplied empty value when true.
         * @param option Long and short spellings.
         * @param member String retaining its default when omitted.
         * @validation RequireMember checks the target. Bind checks arity.
         * @throws std::invalid_argument For a null member.
         */
        void Text(Option option, std::string TOptions::*member, bool allowEmpty = true)
        {
            RequireMember(member);
            Add(std::move(option), Kind::Single,
                [member, allowEmpty](TOptions& values, std::string_view text)
                {
                    if (!allowEmpty && text.empty())
                        return false;
                    values.*member = text;
                    return true;
                });
        }

        /**
         * @brief Append each supplied string in command-line order.
         * @param option Repeatable option spellings.
         * @param member List initialized from the invocation defaults.
         * @validation Bind requires a value for each occurrence.
         * @throws std::invalid_argument For a null member.
         */
        void List(Option option, std::vector<std::string> TOptions::*member)
        {
            RequireMember(member);
            Add(std::move(option), Kind::List,
                [member](TOptions& values, std::string_view text)
                {
                    (values.*member).emplace_back(text);
                    return true;
                });
        }

        /**
         * @brief Bind an optional file name with the operand path rules.
         * @param option Long name and optional short alias.
         * @param member Destination path on the current options.
         * @validation Bind rejects repeated or empty paths.
         * @throws std::invalid_argument For a null member.
         */
        void File(Option option, std::filesystem::path TOptions::*member)
        {
            RequireMember(member);
            Add(std::move(option), Kind::Single,
                [member](TOptions& values, std::string_view text) { return AssignPath(values.*member, text); });
        }

        /**
         * @brief Collect multiple nonempty paths in argument order.
         * @param option Repeatable option spellings.
         * @param member Destination list on the current options.
         * @validation Each path must satisfy the operand path rules.
         * @throws std::invalid_argument For a null member.
         */
        void Files(Option option, std::vector<std::filesystem::path> TOptions::*member)
        {
            RequireMember(member);
            Add(std::move(option), Kind::List,
                [member](TOptions& values, std::string_view text)
                {
                    std::filesystem::path path;
                    if (!AssignPath(path, text))
                        return false;
                    (values.*member).push_back(std::move(path));
                    return true;
                });
        }

        /**
         * @brief Reserve -o and --output for a single path.
         * @param member Output path on the current settings.
         * @validation Reject empty paths. Preserve a single dash literally.
         * @throws std::invalid_argument For a null member.
         */
        void Output(std::filesystem::path TOptions::*member)
        {
            File(Option("output", 'o'), member);
        }

        /**
         * @brief Declare the standard -y and --yes preference.
         * @param member Flag read by an action that requests confirmation.
         * @validation Flag checks the member. Permission checks stay with the
         * action.
         * @throws std::invalid_argument For a null member.
         */
        void Yes(bool TOptions::*member)
        {
            Flag(Option("yes", 'y'), member);
        }

        /**
         * @brief Register a closed set of exact labels and typed values.
         * @tparam T Copyable, assignable field type supporting equality.
         * @param option Long name and optional alias.
         * @param member Member whose default must occur in the mapping.
         * @param choices Labels and values copied into the rule.
         * @validation Check labels and default at registration. Lookup validates
         * user input before writing a value.
         * @failure An unknown label rejects the invocation.
         * @throws std::invalid_argument For null members, empty or duplicate
         * labels or an unrepresented default.
         */
        template <class T>
        void Choice(Option option, T TOptions::*member, std::initializer_list<std::pair<std::string, T>> choices)
        {
            RequireMember(member);
            // Own the mapping beyond the initializer list's lifetime.
            using ChoiceTable = std::map<std::string, T, std::less<>>;
            ChoiceTable table;
            // Even an omitted option must select one of the declared values.
            bool hasDefault = false;
            for (const auto& [name, value] : choices)
            {
                if (name.empty() || !table.emplace(name, value).second)
                {
                    throw std::invalid_argument("Invalid choice label for --" + std::string(option.Name()));
                }
                hasDefault = hasDefault || value == schema_.defaults_.*member;
            }
            if (!hasDefault)
            {
                throw std::invalid_argument("Missing default choice for --" + std::string(option.Name()));
            }
            Add(std::move(option), Kind::Single,
                [member, table = std::move(table)](TOptions& values, std::string_view text)
                {
                    // Transparent lookup avoids making a temporary owning string.
                    const typename ChoiceTable::const_iterator found = table.find(text);
                    if (found == table.end())
                    {
                        return false;
                    }
                    values.*member = found->second;
                    return true;
                });
        }

    private:
        /// Only the parent can open a declaration session.
        friend class ParameterSchema;

        /**
         * @brief Borrow the partially built schema for Describe.
         * @param schema Parent being constructed.
         * @pre The parent outlives this declaration.
         */
        explicit Declaration(ParameterSchema& schema) : schema_(schema)
        {
        }

        /**
         * @brief Guard every pointer-to-member before access or capture.
         * @tparam T Field type.
         * @param member Target in the options object.
         * @validation Reject null pointers before adding a rule.
         * @throws std::invalid_argument For a missing assignment target.
         */
        template <class T> static void RequireMember(T TOptions::*member)
        {
            if (!member)
            {
                throw std::invalid_argument("Missing option member");
            }
        }

        /**
         * @brief Store one conversion and its consumption policy.
         * @param option Validated spellings.
         * @param kind Value and repetition policy.
         * @param assign Conversion capturing only owned rules and member pointers.
         * @assumes The declaring method already checked the member and default.
         */
        void Add(Option option, Kind kind, std::function<bool(TOptions&, std::string_view)> assign)
        {
            schema_.fields_.push_back({std::move(option), kind, std::move(assign)});
        }

        /// Exclusive construction-time access to the enclosing schema.
        ParameterSchema& schema_;
    };

    /**
     * @brief Build declarations once per command from the type's own defaults.
     * @validation Describe provides rules. Validate rejects name conflicts.
     * @post Every alias and long name identifies a single field.
     * @throws std::invalid_argument For malformed or conflicting rules. No
     * partial schema is published.
     */
    ParameterSchema()
    {
        // Only this temporary exposes mutation to the options type.
        Declaration declaration(*this);
        TOptions::Describe(declaration);
        Validate();
    }

    /**
     * @brief Start one independent set of invocation values.
     * @assumes The options type copies mutable fields independently.
     * @return A copy of the validated defaults.
     */
    [[nodiscard]] TOptions Defaults() const
    {
        return defaults_;
    }

private:
    /// The binder reads rules and writes only to its own invocation.
    friend class ArgumentBinder;

    /**
     * @brief Store a nonempty file spelling without accessing the filesystem.
     * @param[out] destination Member of the current invocation.
     * @param text Unmodified operand or option value.
     * @validation Rejects empty input before assignment.
     * @return False leaves the field untouched. True stores the path.
     */
    static bool AssignPath(std::filesystem::path& destination, std::string_view text)
    {
        if (text.empty())
        {
            return false;
        }
        destination = std::filesystem::path(text);
        return true;
    }

    /**
     * @brief Verify named fields and operands in their respective scopes.
     * @validation Reserve global spellings before checking local fields.
     * @throws std::invalid_argument For a duplicate or reserved name.
     */
    void Validate() const
    {
        // Both spellings of a global option are reserved in every scope.
        std::set<std::string_view> names;
        // Zero represents no short form and never occupies an alias slot.
        std::set<char> aliases;
        // Every accepted spelling must point to exactly one named rule.
        const auto reserve = [&](const Option& option)
        {
            if (!names.insert(option.Name()).second || (option.Alias() && !aliases.insert(option.Alias()).second))
            {
                throw std::invalid_argument("Conflicting option --" + std::string(option.Name()));
            }
        };
        for (const Option& option : GlobalOptions::Definitions())
        {
            reserve(option);
        }
        for (const Field& field : fields_)
        {
            reserve(field.option);
        }
        // Operand labels are positional and have a separate naming scope.
        std::set<std::string_view> labels;
        for (const Operand& input : operands_)
        {
            if (!labels.insert(input.name.View()).second)
            {
                throw std::invalid_argument("Duplicate operand " + std::string(input.name.View()));
            }
        }
    }

    /// Initial state copied on each match.
    TOptions defaults_{};
    /// Conversion rules in registration order.
    std::vector<Field> fields_;
    /// Path operands in positional order.
    std::vector<Operand> operands_;
};

/**
 * @brief Consume one token span with fresh per-binding cursor state.
 * @details The prefix pass binds global options before the command path.
 * A suffix may combine local fields and global options.
 * @invariant Use one binder for one pass. Discard partial state on
 * failure.
 */
class ArgumentBinder final
{
public:
    /**
     * @brief Borrow the ordered token range for this pass.
     * @param tokens Tokens and text kept alive by the caller.
     * @validation Defers field checks until a binding rule is selected.
     */
    explicit ArgumentBinder(std::span<const Token> tokens);

    /**
     * @brief Consume leading global options until reaching a non-option.
     * @param[in,out] globals Working copy of the invocation options.
     * @validation Checks spelling, scope and conflicts with GlobalOptions.
     * @return A suffix starting at the first non-option, possibly empty, or
     * std::nullopt for an invalid prefix.
     * @failure No output. Discard the partially modified flags.
     */
    [[nodiscard]] std::optional<std::span<const Token>> ReadGlobals(GlobalOptions& globals) &&;

    /**
     * @brief Apply the selected command's rules to a fresh set of fields.
     * @tparam TOptions Type of the registered command settings.
     * @param schema Checked rules for this command.
     * @param[in,out] values An independent copy of the initial defaults.
     * @param[in,out] globals Prefix settings extended for this invocation.
     * @validation BindOption checks each option. The operand index checks
     * arity. Help allows missing operands after checking supplied values.
     * @return True for a complete binding, false on invalid user input.
     * @failure Discard the working copy. Earlier writes are not undone.
     */
    template <class TOptions>
    [[nodiscard]] bool Bind(const ParameterSchema<TOptions>& schema, TOptions& values, GlobalOptions& globals) &&
    {
        seen_.resize(schema.fields_.size());
        while (!remaining_.empty())
        {
            // The token remains in the instruction while the cursor moves.
            const Token& token = Consume();
            switch (token.kind)
            {
            case TokenKind::ShortOptions:
            case TokenKind::LongOption:
                if (!BindOption(token, schema, values, globals))
                {
                    return false;
                }
                break;
            case TokenKind::Word:
            case TokenKind::Literal:
            {
                if (operand_ >= schema.operands_.size())
                {
                    return false;
                }
                // The current operand selects a path on this invocation's copy.
                std::filesystem::path TOptions::*const member = schema.operands_[operand_].member;
                if (!schema.AssignPath(values.*member, token.raw))
                {
                    return false;
                }
                ++operand_;
                break;
            }
            case TokenKind::Separator:
                break;
            }
        }
        return globals.Help() || operand_ == schema.operands_.size() || !schema.operands_[operand_].required;
    }

private:
    /**
     * @brief Advance this cursor without changing anyone else's span.
     * @pre The remaining range is nonempty.
     * @return The original token, borrowing the instruction storage.
     */
    [[nodiscard]] const Token& Consume();

    /**
     * @brief Supply one inline or separate value to a matched field.
     * @param attached Optional suffix, preserving explicit empty values.
     * @param numeric Permit a signed value classified as a short group.
     * @validation Require a plain word or a potential negative integer.
     * @return No value if missing. The field validates the returned text.
     */
    [[nodiscard]] std::optional<std::string_view> TakeValue(std::optional<std::string_view> attached, bool numeric);

    /**
     * @brief Bind a global option in either position.
     * @param alias Canonical letter of the matched global option.
     * @param token Original option, including any inline long value.
     * @param[in,out] letters Unconsumed part of a short option group.
     * @param[in,out] globals Settings accumulated in this invocation.
     * @validation GlobalOptions checks switch conflicts and thread count.
     * @return False if the option or its value is invalid.
     */
    [[nodiscard]] bool BindGlobal(char alias, const Token& token, std::string_view& letters, GlobalOptions& globals);

    /**
     * @brief Resolve one long name or a short group from left to right.
     * @tparam TOptions Type of the local fields.
     * @param token An option consumed from this cursor.
     * @param schema The selected command's immutable declarations.
     * @param[in,out] values Temporary settings receiving field assignments.
     * @param[in,out] globals Flags for both sides of the path.
     * @validation Check spelling and duplicates. TakeValue supplies the text
     * and the field owns conversion and range checks.
     * @return True only when the entire option is accepted.
     * @failure A false result invalidates the pending invocation.
     */
    template <class TOptions>
    bool BindOption(const Token& token, const ParameterSchema<TOptions>& schema, TOptions& values,
                    GlobalOptions& globals)
    {
        /// Consumption policy of the matched declaration.
        using Kind = typename ParameterSchema<TOptions>::Kind;
        /// Local option rule in the selected schema.
        using Field = typename ParameterSchema<TOptions>::Field;
        // Long names use a single iteration. Short letters share the same cursor.
        std::string_view letters = token.kind == TokenKind::ShortOptions ? token.name : std::string_view{};
        const std::vector<Field>& fields = schema.fields_;
        do
        {
            // Zero selects long-name matching in the command's fields.
            const char alias = letters.empty() ? 0 : letters.front();
            if (!letters.empty())
            {
                letters.remove_prefix(1);
            }
            const auto matches = [&](const Option& option) { return option.Matches(token.name, alias); };
            const std::span<const Option> shared = GlobalOptions::Definitions();
            const std::span<const Option>::iterator global = std::ranges::find_if(shared, matches);
            if (global != shared.end())
            {
                if (global->Alias() == 'V' || !BindGlobal(global->Alias(), token, letters, globals))
                {
                    return false;
                }
                continue;
            }
            const typename std::vector<Field>::const_iterator field =
                std::ranges::find_if(fields, matches, &Field::option);
            if (field == fields.end())
            {
                return false;
            }
            if (field->kind == Kind::Switch)
            {
                if (token.inlineValue || !field->assign(values, {}))
                {
                    return false;
                }
                continue;
            }
            // Long and short spellings share a single occurrence bit.
            const std::size_t index = static_cast<std::size_t>(field - fields.begin());
            if (seen_[index] && field->kind != Kind::List)
            {
                return false;
            }
            seen_[index] = true;
            // A value-taking letter owns the entire suffix, including h or y.
            const std::optional<std::string_view> value =
                TakeValue(letters.empty() ? token.inlineValue : std::optional{letters}, field->kind == Kind::Integer);
            return value && field->assign(values, *value);
        } while (!letters.empty());
        return true;
    }

    /// Unconsumed suffix of the immutable instruction.
    std::span<const Token> remaining_;
    /// Next required positional field.
    std::size_t operand_ = 0;
    /// Occurrence bits indexed by named declaration.
    std::vector<bool> seen_;
};
} // namespace protolens::cli
