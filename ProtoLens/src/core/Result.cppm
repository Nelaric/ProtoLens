// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Carry operation failures across modules with fixed inline storage.
 */
export module protolens.core.result;

import std;

/// Shared result contracts used by application and domain modules.
export namespace protolens
{
/// Centrally assigned domains keep local error numbers independent.
enum class ErrorDomain : std::uint16_t
{
    /// Command execution.
    Cli = 1,
    /// Task execution and cooperative cancellation.
    Task = 2,
    /// Message boundary detection.
    MessageBoundary = 3,
    /// Capture metadata and independent validation inputs.
    MessageCapture = 4,
    /// Scoped inference, immutable run files and object references.
    MessageRun = 5
};

/// Identity of one error and its unique context layout.
struct ErrorId
{
    /// Module responsible for interpreting the context.
    ErrorDomain domain;
    /// Stable nonzero number assigned within the domain.
    std::uint16_t code;

    /**
     * @brief Compare both parts of the error identity.
     * @return True when the domain and local number match.
     */
    constexpr bool operator==(const ErrorId&) const = default;
};

/**
 * @brief Specialize once per detail type in the module owning the error.
 * @tparam TDetail Self-contained fields for one error identity.
 * @invariant Id is a constant ErrorId unique to this layout. Encode and
 * Decode round-trip all fields without allocating or borrowing storage.
 */
template <class TDetail> struct ErrorTraits;

/**
 * @brief Owned failure with three inline context words.
 * @invariant Copies preserve all details after the producer expires.
 * Each identity selects exactly one module-defined codec.
 */
class Error
{
public:
    /// Module codecs assign fields to words and zero any unused words.
    using Context = std::array<std::uint32_t, 3>;

    /**
     * @brief Capture a failure using its owning module's codec.
     * @tparam TDetail Detail type with a visible ErrorTraits specialization.
     * @param detail Fields to encode by value.
     * @return An independent copy of the error identity and context.
     */
    template <class TDetail> [[nodiscard]] static constexpr Error From(const TDetail& detail) noexcept
    {
        constexpr ErrorId id = ErrorTraits<TDetail>::Id;
        static_assert(id.code != 0);
        static_assert(noexcept(ErrorTraits<TDetail>::Encode(detail)));
        return Error(id, ErrorTraits<TDetail>::Encode(detail));
    }

    /**
     * @brief Inspect the failure without decoding any fields.
     * @return Domain and local error number.
     */
    [[nodiscard]] constexpr ErrorId Id() const noexcept
    {
        return id_;
    }

    /**
     * @brief Recover typed fields only for the matching error.
     * @tparam TDetail Detail type with a visible ErrorTraits specialization.
     * @validation Compare the full identity before calling Decode.
     * @return Owned fields or no value on a domain or code mismatch.
     */
    template <class TDetail> [[nodiscard]] constexpr std::optional<TDetail> As() const noexcept
    {
        if (id_ != ErrorTraits<TDetail>::Id)
        {
            return std::nullopt;
        }
        static_assert(noexcept(ErrorTraits<TDetail>::Decode(context_)));
        return ErrorTraits<TDetail>::Decode(context_);
    }

private:
    /**
     * @brief Pair the identity with words produced by the same codec.
     * @param id Identity of the encoded detail type.
     * @param context Inline fields in module-defined order.
     */
    constexpr Error(ErrorId id, Context context) noexcept : id_(id), context_(context)
    {
    }

    /// Domain and local number used for dispatch.
    ErrorId id_;
    /// Encoded values independent of the originating operation.
    Context context_;
};

static_assert(sizeof(Error) == 16);
static_assert(std::is_trivially_copyable_v<Error>);

/**
 * @brief An operation's value on success or its owned error on failure.
 * @tparam TValue Success value type, or void for completion alone.
 */
template <class TValue> using Result = std::expected<TValue, Error>;
} // namespace protolens
