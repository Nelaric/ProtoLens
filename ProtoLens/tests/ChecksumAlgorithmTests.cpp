// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Check each named profile and every two-chunk split.
 */
import std;
import protolens.analysis.message.checksum.algorithms;

namespace
{
using namespace protolens::analysis::message::checksum;

void Check(bool ok, const Profile& p, std::source_location where = std::source_location::current())
{
    if (!ok)
        throw std::runtime_error(std::format("{} failed at line {}", p.name, where.line()));
}

void Verify(const Profile& profile)
{
    const std::string_view digits = "123456789";
    const std::span<const std::byte> bytes = std::as_bytes(std::span(digits));
    for (std::size_t i = 0; i <= bytes.size(); ++i)
    {
        Accumulator value(profile);
        value.Update(bytes.first(i));
        value.Update(bytes.subspan(i));
        Check(value.Finish() == profile.check, profile);
        Check(value.Finish() == profile.check, profile);
        if (profile.method != Method::Crc)
            continue;
        std::vector<std::byte> tail;
        for (unsigned j = 0; j < profile.width; ++j)
        {
            const unsigned shift = 8 * (profile.reflected ? j : profile.width - j - 1);
            tail.push_back(static_cast<std::byte>((profile.check >> shift) & 255));
        }
        value.Update(tail);
        Check((value.Finish() ^ profile.xorOut) == profile.residue, profile);
    }
    if (profile.name == "CRC-16/IBM-3740")
    {
        constexpr std::array decoded{std::byte{3}, std::byte{16}, std::byte{126}, std::byte{32}};
        constexpr std::array wire{std::byte{3}, std::byte{16}, std::byte{125}, std::byte{94}, std::byte{32}};
        Accumulator logical(profile);
        logical.Update(decoded);
        Check(logical.Finish() == 0x534b, profile);
        Accumulator raw(profile);
        raw.Update(wire);
        Check(raw.Finish() == 0x77f2, profile);
    }
}
} // namespace

/// Verify all named conventions, storage directions and residues.
int main()
try
{
    std::set<std::string_view> names;
    for (const Profile& profile : Profiles())
    {
        Check(names.insert(profile.name).second, profile);
        Verify(profile);
    }
    return names.size() == 33 ? 0 : 1;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
