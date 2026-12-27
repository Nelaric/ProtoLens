// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Enumerate fixed, non-cryptographic error detection profiles.
 */
export module protolens.analysis.message.checksum.algorithms;

import std;

/// Explicit algorithms keep data order independent of storage order.
export namespace protolens::analysis::message::checksum
{
/// The complete supported accumulator family.
enum class Method
{
    Sum,        ///< Byte sum.
    Negative,   ///< Modular negation.
    Complement, ///< Invert the byte sum.
    Xor,        ///< XOR input words.
    Word,       ///< Sum input words.
    Internet,   ///< End-around carry.
    Fletcher,   ///< Two modular sums.
    Adler,      ///< Adler-32.
    Crc         ///< Named CRC profile.
};

/// Input conventions and reference values for one fixed algorithm.
struct Profile
{
    std::string_view name;                  ///< Canonical identifier.
    Method method;                          ///< Accumulator type.
    unsigned width;                         ///< Stored octets.
    std::uint32_t check;                    ///< ASCII 123456789.
    unsigned word = 1;                      ///< Input word bytes.
    bool little = false;                    ///< Input word order.
    std::uint32_t polynomial = 0;           ///< Normal CRC notation.
    std::uint32_t initial = 0;              ///< Register seed.
    bool reflected = false;                 ///< Reflect in and out.
    std::uint32_t xorOut = 0;               ///< Final inversion.
    std::optional<std::uint32_t> residue;   ///< Before final XOR.
    std::string_view alias;                 ///< Alternate name.
    std::array<std::uint32_t, 256> table{}; ///< Byte transitions.

    /**
     * @brief Select only the low output bits.
     * @return Unsigned output mask.
     */
    [[nodiscard]] std::uint32_t Mask() const noexcept
    {
        return 0xffffffffu >> (32 - width * 8);
    }
};

/**
 * @brief Enumerate the finite search catalogue.
 * @return Stable immutable profiles in deterministic search order.
 */
[[nodiscard]] std::span<const Profile> Profiles();

/// A streaming calculation retains partial input words across chunks.
class Accumulator final
{
public:
    /**
     * @brief Start a new message under a fixed convention.
     * @param profile Immutable catalogue entry borrowed through Finish.
     */
    explicit Accumulator(const Profile& profile) noexcept;

    /**
     * @brief Extend the calculation without padding at range boundaries.
     * @param bytes Next known input bytes in processing order.
     */
    void Update(std::span<const std::byte> bytes) noexcept;

    /**
     * @brief Right-pad a final short input word with zero octets.
     * @return Final value after the named profile's output transform.
     */
    [[nodiscard]] std::uint32_t Finish() const noexcept;

private:
    void Word(std::uint32_t value) noexcept;

    const Profile* profile_;    ///< Catalogue entry.
    std::uint32_t low_;         ///< Main register.
    std::uint32_t high_ = 0;    ///< Second sum.
    std::uint32_t pending_ = 0; ///< Unfinished word.
    unsigned used_ = 0;         ///< Pending byte count.
};
} // namespace protolens::analysis::message::checksum
