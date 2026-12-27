// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Parse closed-schema JSON Lines and preserve input provenance.
 */
module protolens.analysis.message.capture;

import std;
import protolens.analysis.message.record;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.rule;
import protolens.core.result;

namespace protolens::analysis::message
{
namespace
{
using Code = CaptureFailure::Code;
using Input = boundary::InputFile;
using Path = std::filesystem::path;

std::string Name(const Path& path)
{
    const std::u8string bytes = path.filename().u8string();
    return {bytes.begin(), bytes.end()};
}

void Append(std::string& text, unsigned scalar)
{
    if (scalar < 128)
    {
        text.push_back(static_cast<char>(scalar));
        return;
    }
    if (scalar <= 0x7ff)
        text.push_back(static_cast<char>(0xc0 | (scalar >> 6)));
    else
    {
        if (scalar <= 0xffff)
            text.push_back(static_cast<char>(0xe0 | (scalar >> 12)));
        else
        {
            text.push_back(static_cast<char>(0xf0 | (scalar >> 18)));
            text.push_back(static_cast<char>(0x80 | ((scalar >> 12) & 63)));
        }
        text.push_back(static_cast<char>(0x80 | ((scalar >> 6) & 63)));
    }
    text.push_back(static_cast<char>(0x80 | (scalar & 63)));
}

/**
 * @brief Only the flat metadata schema is accepted. A misspelled dimension,
 * duplicate key or lossy numeric conversion must never silently relabel data.
 */
class Line final
{
public:
    explicit Line(std::string_view contents) : text_(contents)
    {
    }

    bool Parse(CaptureInterval& item, const std::vector<std::string>& names, std::map<std::string, unsigned>& labels)
    {
        if (!Consume('{'))
            return false;
        std::set<std::string> keys;
        while (true)
        {
            std::optional<std::string> key = String();
            if (!key || !keys.insert(*key).second || !Consume(':'))
                return false;
            if (*key == "file")
            {
                if (text_.starts_with('"'))
                {
                    const std::optional<std::string> name = String();
                    if (!name || std::ranges::count(names, *name) != 1)
                        return false;
                    item.labels.file = static_cast<unsigned>(std::ranges::find(names, *name) - names.begin());
                }
                else
                {
                    const std::optional<std::uint64_t> id = Number();
                    if (!id || *id >= names.size())
                        return false;
                    item.labels.file = static_cast<unsigned>(*id);
                }
            }
            else if (*key == "begin" || *key == "end" || *key == "timestamp_ns")
            {
                const std::optional<std::uint64_t> value = Number();
                if (!value)
                    return false;
                if (*key == "begin")
                    item.range.begin = *value;
                else if (*key == "end")
                    item.range.end = *value;
                else
                    item.labels.timestamp = *value;
            }
            else
            {
                const std::optional<std::string> value = String();
                if (!value || value->empty() || value->size() > 256 ||
                    std::ranges::any_of(*value, [](unsigned char ch) { return ch < 32 || ch == 127; }))
                    return false;
                const unsigned id = labels.try_emplace(*value, static_cast<unsigned>(labels.size() + 1)).first->second;
                if (*key == "session")
                    item.labels.session = id;
                else if (*key == "source")
                    item.labels.source = id;
                else if (*key == "direction")
                    item.labels.direction = id;
                else if (*key == "protocol")
                    item.labels.protocol = id;
                else if (*key == "region")
                    item.labels.region = id;
                else
                    return false;
            }
            if (Consume('}'))
                break;
            if (!Consume(','))
                return false;
        }
        return text_.empty() && keys.contains("begin") && keys.contains("end") && item.range.begin < item.range.end &&
               keys.size() > 2 + keys.count("file");
    }

private:
    void Space()
    {
        while (!text_.empty() && (text_.front() == ' ' || text_.front() == '\t' || text_.front() == '\r'))
            text_.remove_prefix(1);
    }

    bool Consume(char token)
    {
        Space();
        if (!text_.starts_with(token))
            return false;
        text_.remove_prefix(1);
        Space();
        return true;
    }

    std::optional<std::uint64_t> Number()
    {
        std::uint64_t number = 0;
        const char* start = text_.data();
        const auto [end, error] = std::from_chars(start, start + text_.size(), number);
        if (error != std::errc{} || (end - start > 1 && *start == '0'))
            return {};
        text_.remove_prefix(end - start);
        return number;
    }

    std::optional<unsigned> Hex()
    {
        if (text_.size() < 4)
            return {};
        unsigned code = 0;
        const auto [end, error] = std::from_chars(text_.data(), text_.data() + 4, code, 16);
        if (error != std::errc{} || end != text_.data() + 4)
            return {};
        text_.remove_prefix(4);
        return code;
    }

    bool Unicode(std::string& result)
    {
        std::optional<unsigned> scalar = Hex();
        if (!scalar || (*scalar >= 0xdc00 && *scalar <= 0xdfff))
            return false;
        if (*scalar >= 0xd800 && *scalar <= 0xdbff)
        {
            if (!text_.starts_with("\\u"))
                return false;
            text_.remove_prefix(2);
            const std::optional<unsigned> low = Hex();
            if (!low || *low < 0xdc00 || *low > 0xdfff)
                return false;
            *scalar = 0x10000 + ((*scalar - 0xd800) << 10) + (*low - 0xdc00);
        }
        Append(result, *scalar);
        return true;
    }

    std::optional<std::string> String()
    {
        if (!text_.starts_with('"'))
            return {};
        text_.remove_prefix(1);
        std::string result;
        while (!text_.empty())
        {
            char byte = text_.front();
            text_.remove_prefix(1);
            if (byte == '"')
                return ValidUtf8(result) ? std::optional{std::move(result)} : std::nullopt;
            if (static_cast<unsigned char>(byte) < 32)
                return {};
            if (byte == '\\')
            {
                if (text_.empty())
                    return {};
                byte = text_.front();
                text_.remove_prefix(1);
                if (byte == 'u')
                {
                    if (!Unicode(result))
                        return {};
                    continue;
                }
                // No schema field admits embedded control characters.
                if (byte != '\\' && byte != '/' && byte != '"')
                    return {};
            }
            result.push_back(byte);
        }
        return {};
    }
    std::string_view text_;
};

Result<void> Index(CaptureContext& context, const Input& metadata, std::uint64_t primarySize)
{
    if (metadata.Size() > MessageBudget::Bytes)
        return std::unexpected(Error::From(CaptureFailure{Code::ContextLimit}));
    std::string contents(metadata.Size(), '\0');
    const Result<void> read = metadata.ReadAt(0, std::as_writable_bytes(std::span(contents)));
    if (!read)
        return read;
    std::string_view remaining(contents);
    if (remaining.starts_with("\xef\xbb\xbf"))
        remaining.remove_prefix(3);
    std::map<std::string, unsigned> labels;
    std::uint32_t number = 0;
    while (!remaining.empty())
    {
        const std::size_t end = remaining.find('\n');
        const std::string_view line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        CaptureInterval item{};
        item.line = ++number;
        if (!Line(line).Parse(item, context.names, labels))
            return std::unexpected(Error::From(CaptureFailure{Code::InvalidContext, number}));
        const std::uint32_t file = item.labels.file;
        if (item.range.end > (file ? context.validation[file - 1].Size() : primarySize))
            return std::unexpected(Error::From(CaptureFailure{Code::InvalidContext, number, file}));
        context.intervals[file].push_back(item);
    }
    if (!number)
        return std::unexpected(Error::From(CaptureFailure{Code::InvalidContext, 1}));
    for (std::vector<CaptureInterval>& items : context.intervals)
    {
        std::ranges::sort(items, {},
                          [](const CaptureInterval& item) { return std::pair{item.range.begin, item.line}; });
        for (std::size_t i = 1; i < items.size(); ++i)
            if (items[i].range.begin < items[i - 1].range.end)
                return std::unexpected(Error::From(CaptureFailure{Code::Overlap, items[i].line, items[i].labels.file}));
    }
    context.labels.resize(labels.size() + 1);
    for (const auto& [name, index] : labels)
        context.labels[index] = name;
    return {};
}
} // namespace

Result<CaptureContext> CaptureContext::Open(const Path& primary, std::uint64_t size, std::span<const Path> validation,
                                            const Path& sidecar)
{
    CaptureContext result;
    result.names.push_back(Name(primary));
    result.intervals.resize(validation.size() + 1);
    std::vector<Path> inputs{primary};
    for (const Path& path : validation)
    {
        const unsigned id = static_cast<unsigned>(inputs.size());
        Result<Input> file = Input::Open(path);
        if (!file)
            return std::unexpected(Error::From(CaptureFailure{Code::OpenValidation, 0, id}));
        for (const Path& previous : inputs)
        {
            std::error_code error;
            if (std::filesystem::equivalent(path, previous, error))
                return std::unexpected(Error::From(CaptureFailure{Code::DuplicateFile, 0, id}));
            if (error)
                return std::unexpected(Error::From(CaptureFailure{Code::OpenValidation, 0, id}));
        }
        inputs.push_back(path);
        result.names.push_back(Name(path));
        result.validation.push_back(std::move(*file));
    }
    if (!sidecar.empty())
    {
        Result<Input> metadata = Input::Open(sidecar);
        if (!metadata)
            return std::unexpected(Error::From(CaptureFailure{Code::OpenContext}));
        result.metadata_ = std::move(*metadata);
        const Result<void> indexed = Index(result, *result.metadata_, size);
        if (!indexed)
            return std::unexpected(indexed.error());
    }
    return result;
}

RecordContext CaptureContext::Find(std::uint32_t file, ByteRange range) const
{
    const std::vector<CaptureInterval>& entries = intervals[file];
    const auto next = std::ranges::upper_bound(entries, range.begin, {},
                                               [](const CaptureInterval& item) { return item.range.begin; });
    if (next != entries.begin() && std::prev(next)->range.end >= range.end)
        return std::prev(next)->labels;
    return RecordContext{file};
}

bool CaptureContext::Unchanged() const
{
    return (!metadata_ || metadata_->Unchanged()) && std::ranges::all_of(validation, &Input::Unchanged);
}
} // namespace protolens::analysis::message
