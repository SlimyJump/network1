/*
Examines network_activity.json and outputs a full network summary covering
    PIDs
    process names
    traffic/interface totals
    TCP/UDP protocol deltas
    public endpoints
    connection churn
    wildcard listeners
    diagnostic/review flags
    and post-capture PID checks. 
    It breaks down socket activity per process and PID (total, established, public, listen, udp)
    along with local-to-remote addresses and TCP state histories. 
*/
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

// Zero-dependency JSON reader and network activity analyzer for network_activity.json.

namespace {

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue>;

struct JsonValue
{
    using Variant = std::variant<std::nullptr_t, bool, double, std::string, JsonArray, JsonObject>;
    Variant data;

    JsonValue() : data(nullptr) {}
    explicit JsonValue(std::nullptr_t) : data(nullptr) {}
    explicit JsonValue(bool b) : data(b) {}
    explicit JsonValue(double d) : data(d) {}
    explicit JsonValue(std::string s) : data(std::move(s)) {}
    explicit JsonValue(JsonArray a) : data(std::move(a)) {}
    explicit JsonValue(JsonObject o) : data(std::move(o)) {}

    bool IsNull() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool IsBool() const { return std::holds_alternative<bool>(data); }
    bool IsNumber() const { return std::holds_alternative<double>(data); }
    bool IsString() const { return std::holds_alternative<std::string>(data); }
    bool IsArray() const { return std::holds_alternative<JsonArray>(data); }
    bool IsObject() const { return std::holds_alternative<JsonObject>(data); }

    std::string AsString(const std::string& fallback = "") const
    {
        return IsString() ? std::get<std::string>(data) : fallback;
    }

    double AsDouble(double fallback = 0.0) const
    {
        return IsNumber() ? std::get<double>(data) : fallback;
    }

    uint64_t AsUInt64(uint64_t fallback = 0) const
    {
        if (!IsNumber())
            return fallback;
        double val = std::get<double>(data);
        return val >= 0.0 ? static_cast<uint64_t>(val + 0.5) : fallback;
    }

    const JsonArray& AsArray() const
    {
        static const JsonArray empty;
        return IsArray() ? std::get<JsonArray>(data) : empty;
    }

    const JsonObject& AsObject() const
    {
        static const JsonObject empty;
        return IsObject() ? std::get<JsonObject>(data) : empty;
    }

    const JsonValue& Get(const std::string& key) const
    {
        static const JsonValue nullVal;
        if (!IsObject())
            return nullVal;
        const auto& obj = std::get<JsonObject>(data);
        auto it = obj.find(key);
        return (it != obj.end()) ? it->second : nullVal;
    }
};

class JsonParser
{
public:
    explicit JsonParser(const std::string& src) : src_(src) {}

    JsonValue Parse()
    {
        SkipWhitespace();
        JsonValue root = ParseValue();
        SkipWhitespace();
        if (pos_ != src_.size())
            throw std::runtime_error("Unexpected trailing characters in JSON");
        return root;
    }

private:
    const std::string& src_;
    size_t pos_ = 0;

    void SkipWhitespace()
    {
        while (pos_ < src_.size() &&
               std::isspace(static_cast<unsigned char>(src_[pos_])))
        {
            ++pos_;
        }
    }

    char Peek() const
    {
        if (pos_ >= src_.size())
            throw std::runtime_error("Unexpected end of JSON input");
        return src_[pos_];
    }

    char Consume()
    {
        char c = Peek();
        ++pos_;
        return c;
    }

    void Expect(const char* literal)
    {
        while (*literal)
        {
            if (Consume() != *literal++)
                throw std::runtime_error("Invalid JSON literal");
        }
    }

    JsonValue ParseValue()
    {
        SkipWhitespace();
        char c = Peek();
        if (c == '{') return ParseObject();
        if (c == '[') return ParseArray();
        if (c == '"') return JsonValue(ParseString());
        if (c == 't') { Expect("true"); return JsonValue(true); }
        if (c == 'f') { Expect("false"); return JsonValue(false); }
        if (c == 'n') { Expect("null"); return JsonValue(nullptr); }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c)))
            return ParseNumber();

        throw std::runtime_error(std::string("Unexpected JSON token: ") + c);
    }

    static void AppendUtf8(std::string& out, uint32_t cp)
    {
        if (cp <= 0x7F)
        {
            out.push_back(static_cast<char>(cp));
        }
        else if (cp <= 0x7FF)
        {
            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
        else if (cp <= 0xFFFF)
        {
            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
        else
        {
            out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    uint32_t ParseHex4()
    {
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i)
        {
            char c = Consume();
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
            else throw std::runtime_error("Invalid hex escape in JSON string");
        }
        return val;
    }

    std::string ParseString()
    {
        if (Consume() != '"')
            throw std::runtime_error("Expected opening quote");

        std::string out;
        while (true)
        {
            char c = Consume();
            if (c == '"')
                break;

            if (c == '\\')
            {
                char esc = Consume();
                switch (esc)
                {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u':
                {
                    uint32_t cp = ParseHex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF &&
                        pos_ + 1 < src_.size() && src_[pos_] == '\\' && src_[pos_ + 1] == 'u')
                    {
                        pos_ += 2;
                        uint32_t low = ParseHex4();
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default:
                    throw std::runtime_error("Unsupported JSON escape");
                }
            }
            else
            {
                out.push_back(c);
            }
        }
        return out;
    }

    JsonValue ParseNumber()
    {
        size_t start = pos_;
        if (src_[pos_] == '-')
            ++pos_;

        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_])))
            throw std::runtime_error("Invalid JSON number");

        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_])))
            ++pos_;

        if (pos_ < src_.size() && src_[pos_] == '.')
        {
            ++pos_;
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_])))
                throw std::runtime_error("Invalid JSON fraction");
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_])))
                ++pos_;
        }

        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E'))
        {
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-'))
                ++pos_;
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_])))
                throw std::runtime_error("Invalid JSON exponent");
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_])))
                ++pos_;
        }

        double value = std::strtod(src_.substr(start, pos_ - start).c_str(), nullptr);
        return JsonValue(value);
    }

    JsonValue ParseArray()
    {
        Consume(); // '['
        JsonArray arr;
        SkipWhitespace();
        if (Peek() == ']')
        {
            Consume();
            return JsonValue(std::move(arr));
        }

        while (true)
        {
            arr.push_back(ParseValue());
            SkipWhitespace();
            char next = Consume();
            if (next == ']')
                break;
            if (next != ',')
                throw std::runtime_error("Expected ',' or ']' in JSON array");
        }
        return JsonValue(std::move(arr));
    }

    JsonValue ParseObject()
    {
        Consume(); // '{'
        JsonObject obj;
        SkipWhitespace();
        if (Peek() == '}')
        {
            Consume();
            return JsonValue(std::move(obj));
        }

        while (true)
        {
            SkipWhitespace();
            std::string key = ParseString();
            SkipWhitespace();
            if (Consume() != ':')
                throw std::runtime_error("Expected ':' after JSON key");
            obj[std::move(key)] = ParseValue();
            SkipWhitespace();
            char next = Consume();
            if (next == '}')
                break;
            if (next != ',')
                throw std::runtime_error("Expected ',' or '}' in JSON object");
        }
        return JsonValue(std::move(obj));
    }
};

std::string FormatBytes(uint64_t bytes)
{
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    if (bytes >= 1024ULL * 1024ULL * 1024ULL)
        oss << (static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0)) << " GiB";
    else if (bytes >= 1024ULL * 1024ULL)
        oss << (static_cast<double>(bytes) / (1024.0 * 1024.0)) << " MiB";
    else if (bytes >= 1024ULL)
        oss << (static_cast<double>(bytes) / 1024.0) << " KiB";
    else
        oss << bytes << " B";
    return oss.str();
}

std::string FormatEndpointAddr(const std::string& protocol, const std::string& ip, uint64_t port)
{
    if (protocol == "TCP6" || protocol == "UDP6")
        return "[" + ip + "]:" + std::to_string(port);
    return ip + ":" + std::to_string(port);
}

std::string JoinStates(const JsonArray& states)
{
    std::string out;
    for (size_t i = 0; i < states.size(); ++i)
    {
        if (i > 0)
            out += " -> ";
        out += states[i].AsString();
    }
    return out;
}

void PrintTcpDeltaSection(const std::string& label, const JsonValue& obj, std::vector<std::string>& alerts)
{
    if (!obj.IsObject())
        return;

    uint64_t segIn = obj.Get("segments_in").AsUInt64();
    uint64_t segOut = obj.Get("segments_out").AsUInt64();
    uint64_t retrans = obj.Get("retransmitted_segments").AsUInt64();
    uint64_t actOpen = obj.Get("active_opens").AsUInt64();
    uint64_t pasOpen = obj.Get("passive_opens").AsUInt64();
    uint64_t fails = obj.Get("attempt_fails").AsUInt64();
    uint64_t resets = obj.Get("estab_resets").AsUInt64();
    uint64_t outRsts = obj.Get("out_resets").AsUInt64();
    uint64_t inErrs = obj.Get("in_errors").AsUInt64();
    uint64_t currEst = obj.Get("current_established_end").AsUInt64();

    double retransPct = (segOut > 0) ? (100.0 * static_cast<double>(retrans) / static_cast<double>(segOut)) : 0.0;

    std::cout << "  " << label << ":\n"
              << "    Segments:     " << segIn << " in / " << segOut << " out"
              << " (" << retrans << " retransmitted, " << std::fixed << std::setprecision(2) << retransPct << "%)\n"
              << "    Connections:  " << actOpen << " active opens, " << pasOpen << " passive opens, "
              << currEst << " currently established\n"
              << "    Anomalies:    " << fails << " attempt fails, " << resets << " estab resets, "
              << outRsts << " out RSTs, " << inErrs << " in errors\n";

    if (retrans > 0)
    {
        std::ostringstream oss;
        oss << label << " observed " << retrans << " TCP retransmission(s) ("
            << std::fixed << std::setprecision(2) << retransPct << "% of outbound segments)";
        alerts.push_back(oss.str());
    }
    if (fails > 0)
        alerts.push_back(label + " recorded " + std::to_string(fails) + " failed connection attempt(s)");
    if (resets > 0 || outRsts > 0)
        alerts.push_back(label + " recorded " + std::to_string(resets) + " established reset(s) and " + std::to_string(outRsts) + " outbound RST(s)");
    if (inErrs > 0)
        alerts.push_back(label + " recorded " + std::to_string(inErrs) + " inbound TCP error(s)");
}

void PrintUdpDeltaSection(const std::string& label, const JsonValue& obj, std::vector<std::string>& alerts)
{
    if (!obj.IsObject())
        return;

    uint64_t dgIn = obj.Get("datagrams_in").AsUInt64();
    uint64_t dgOut = obj.Get("datagrams_out").AsUInt64();
    uint64_t noPort = obj.Get("no_port_errors").AsUInt64();
    uint64_t inErrs = obj.Get("in_errors").AsUInt64();

    std::cout << "  " << label << ":\n"
              << "    Datagrams:    " << dgIn << " in / " << dgOut << " out\n"
              << "    Errors:       " << noPort << " no-port errors, " << inErrs << " in errors\n";

    if (noPort > 0)
        alerts.push_back(label + " dropped " + std::to_string(noPort) + " datagram(s) due to closed/unreachable local port");
    if (inErrs > 0)
        alerts.push_back(label + " recorded " + std::to_string(inErrs) + " inbound UDP error(s)");
}

void AnalyzeCapture(const JsonValue& root, const std::string& filename)
{
    const auto& meta = root.Get("metadata");
    const auto& summary = root.Get("summary");
    const auto& interfaces = root.Get("interfaces").AsArray();
    const auto& proto = root.Get("protocol_stack_deltas");
    const auto& endpoints = root.Get("endpoints").AsArray();
    const auto& pidChecks = root.Get("pid_checks").AsArray();

    std::vector<std::string> alerts;

    std::cout << "====================================================================\n"
              << "NETWORK ACTIVITY EXAMINATION REPORT\n"
              << "====================================================================\n"
              << "Source File:      " << filename << "\n"
              << "Host:             " << meta.Get("hostname").AsString("unknown") << "\n"
              << "Capture Mode:     " << meta.Get("capture_mode").AsString("unknown") << "\n"
              << "Window (UTC):     " << meta.Get("start_utc").AsString() << " -> " << meta.Get("end_utc").AsString() << "\n"
              << "Duration:         " << std::fixed << std::setprecision(2) << meta.Get("duration_seconds").AsDouble() << " s"
              << " (" << meta.Get("total_polls").AsUInt64() << " polls @ "
              << meta.Get("poll_interval_ms").AsUInt64() << " ms)\n\n";

    uint64_t totalRx = summary.Get("total_rx_bytes").AsUInt64();
    uint64_t totalTx = summary.Get("total_tx_bytes").AsUInt64();
    uint64_t totalDiscards = summary.Get("total_interface_discards").AsUInt64();
    uint64_t totalErrors = summary.Get("total_interface_errors").AsUInt64();

    if (totalDiscards > 0)
        alerts.push_back("Interface discards detected: " + std::to_string(totalDiscards));
    if (totalErrors > 0)
        alerts.push_back("Interface errors detected: " + std::to_string(totalErrors));

    std::cout << "[1] TRAFFIC & INTERFACE SUMMARY\n"
              << "  Total RX:       " << FormatBytes(totalRx) << " (" << totalRx << " B, "
              << summary.Get("total_rx_packets").AsUInt64() << " pkts, "
              << summary.Get("avg_rx_kbps").AsDouble() << " kbps)\n"
              << "  Total TX:       " << FormatBytes(totalTx) << " (" << totalTx << " B, "
              << summary.Get("total_tx_packets").AsUInt64() << " pkts, "
              << summary.Get("avg_tx_kbps").AsDouble() << " kbps)\n"
              << "  Discards/Errs:  " << totalDiscards << " discards, " << totalErrors << " errors\n\n";

    for (const auto& iface : interfaces)
    {
        uint64_t rxB = iface.Get("rx_bytes").AsUInt64();
        uint64_t txB = iface.Get("tx_bytes").AsUInt64();
        uint64_t rxP = iface.Get("rx_packets").AsUInt64();
        uint64_t txP = iface.Get("tx_packets").AsUInt64();
        uint64_t disc = iface.Get("rx_discards").AsUInt64() + iface.Get("tx_discards").AsUInt64();
        uint64_t errs = iface.Get("rx_errors").AsUInt64() + iface.Get("tx_errors").AsUInt64();

        if (rxB == 0 && txB == 0 && rxP == 0 && txP == 0 && disc == 0 && errs == 0)
            continue;

        std::string mac = iface.Get("mac_address").AsString();
        uint64_t linkBps = iface.Get("link_speed_bps").AsUInt64();

        std::cout << "  Active Interface [" << iface.Get("if_index").AsUInt64() << "] "
                  << iface.Get("alias").AsString() << " - " << iface.Get("description").AsString() << "\n"
                  << "    MAC: " << (mac.empty() ? "n/a" : mac)
                  << " | Link: " << (linkBps / 1000000ULL) << " Mbps\n"
                  << "    RX: " << FormatBytes(rxB) << " (" << rxP << " pkts, " << iface.Get("rx_kbps").AsDouble() << " kbps)"
                  << " | TX: " << FormatBytes(txB) << " (" << txP << " pkts, " << iface.Get("tx_kbps").AsDouble() << " kbps)\n";
    }

    std::cout << "\n[2] PROTOCOL STACK HEALTH\n";
    PrintTcpDeltaSection("TCP IPv4", proto.Get("tcp_ipv4"), alerts);
    PrintTcpDeltaSection("TCP IPv6", proto.Get("tcp_ipv6"), alerts);
    PrintUdpDeltaSection("UDP IPv4", proto.Get("udp_ipv4"), alerts);
    PrintUdpDeltaSection("UDP IPv6", proto.Get("udp_ipv6"), alerts);

    // Group endpoint statistics by process, public connections, churn, and listeners.
    struct ProcessStats
    {
        uint64_t pid = 0;
        std::string name;
        size_t total = 0;
        size_t established = 0;
        size_t listening = 0;
        size_t publicRemote = 0;
        size_t udp = 0;
    };

    std::map<std::string, ProcessStats> procMap;
    std::vector<const JsonValue*> publicEndpoints;
    std::vector<const JsonValue*> lifecycleEvents;
    std::vector<const JsonValue*> wildcardListeners;
    std::vector<std::string> reviewFindings;
    std::map<std::string, size_t> publicEndpointCountByProcess;

    for (const auto& ep : endpoints)
    {
        uint64_t pid = ep.Get("pid").AsUInt64();
        std::string proc = ep.Get("process").AsString("unknown");
        std::string protocol = ep.Get("protocol").AsString();
        std::string scope = ep.Get("scope").AsString();
        std::string lifecycle = ep.Get("lifecycle").AsString();
        std::string localIp = ep.Get("local_ip").AsString();
        const auto& states = ep.Get("state_history").AsArray();
        std::string lastState = states.empty() ? "" : states.back().AsString();

        std::string key = proc + "|" + std::to_string(pid);
        auto& ps = procMap[key];
        ps.pid = pid;
        ps.name = proc;
        ps.total++;

        if (protocol == "UDP4" || protocol == "UDP6")
            ps.udp++;
        if (lastState == "ESTABLISHED")
            ps.established++;
        if (lastState == "LISTEN")
            ps.listening++;
        if (scope == "public")
        {
            ps.publicRemote++;
            publicEndpoints.push_back(&ep);
            ++publicEndpointCountByProcess[key];

            if (proc.empty() || proc == "unknown")
            {
                reviewFindings.push_back(
                    "Public endpoint " + ep.Get("remote_ip").AsString("unknown") + ":" +
                    std::to_string(ep.Get("remote_port").AsUInt64()) +
                    " has no process name; attribution may be incomplete (PID " +
                    std::to_string(pid) + ")");
            }
        }
        if (lifecycle != "persistent")
            lifecycleEvents.push_back(&ep);

        if ((lastState == "LISTEN" || protocol == "UDP4" || protocol == "UDP6") &&
            (localIp == "0.0.0.0" || localIp == "::"))
        {
            wildcardListeners.push_back(&ep);
        }
    }

    std::vector<ProcessStats> procList;
    procList.reserve(procMap.size());
    for (const auto& [k, v] : procMap)
        procList.push_back(v);

    for (const auto& [key, count] : publicEndpointCountByProcess)
    {
        if (count >= 10)
        {
            const auto separator = key.rfind('|');
            const std::string processName = separator == std::string::npos ? key : key.substr(0, separator);
            const std::string pid = separator == std::string::npos ? "unknown" : key.substr(separator + 1);
            reviewFindings.push_back(
                processName + " (PID " + pid + ") had " + std::to_string(count) +
                " public endpoints in this capture; review the destinations and whether this is expected");
        }
    }

    if (!wildcardListeners.empty())
    {
        reviewFindings.push_back(
            std::to_string(wildcardListeners.size()) +
            " wildcard listener/bound endpoint(s) use 0.0.0.0 or ::; check whether each service should listen on all local interfaces");
    }

    std::sort(procList.begin(), procList.end(),
              [](const ProcessStats& a, const ProcessStats& b)
              {
                  if (a.publicRemote != b.publicRemote) return a.publicRemote > b.publicRemote;
                  if (a.total != b.total) return a.total > b.total;
                  return a.name < b.name;
              });

    std::cout << "\n[3] PROCESSES BY NETWORK ACTIVITY (" << procList.size() << " processes)\n";
    for (const auto& ps : procList)
    {
        std::cout << "  " << std::left << std::setw(26) << ps.name
                  << " PID " << std::setw(6) << ps.pid
                  << " | total: " << std::setw(3) << ps.total
                  << " | est: " << std::setw(3) << ps.established
                  << " | public: " << std::setw(3) << ps.publicRemote
                  << " | listen: " << std::setw(3) << ps.listening
                  << " | udp: " << ps.udp << "\n";
    }
    std::cout << std::right;

    std::cout << "\n[4] PUBLIC / EXTERNAL ENDPOINTS (" << publicEndpoints.size() << " connections, "
              << summary.Get("unique_public_remote_ips").AsArray().size() << " unique IPs)\n";
    if (publicEndpoints.empty())
    {
        std::cout << "  (none)\n";
    }
    else
    {
        for (const auto* ep : publicEndpoints)
        {
            std::string protocol = ep->Get("protocol").AsString();
            std::string local = FormatEndpointAddr(protocol, ep->Get("local_ip").AsString(), ep->Get("local_port").AsUInt64());
            std::string remote = FormatEndpointAddr(protocol, ep->Get("remote_ip").AsString(), ep->Get("remote_port").AsUInt64());

            std::cout << "  " << std::left << std::setw(20) << ep->Get("process").AsString()
                      << " (PID " << std::setw(5) << ep->Get("pid").AsUInt64() << ") "
                      << std::setw(5) << protocol << " "
                      << local << " -> " << remote
                      << " [" << JoinStates(ep->Get("state_history").AsArray()) << "]"
                      << " (" << ep->Get("lifecycle").AsString() << ")\n";
        }
        std::cout << std::right;
    }

    std::cout << "\n[5] CONNECTION CHURN DURING CAPTURE (" << lifecycleEvents.size() << " non-persistent)\n";
    if (lifecycleEvents.empty())
    {
        std::cout << "  All observed endpoints remained persistent throughout the capture window.\n";
    }
    else
    {
        for (const auto* ep : lifecycleEvents)
        {
            std::string protocol = ep->Get("protocol").AsString();
            std::string local = FormatEndpointAddr(protocol, ep->Get("local_ip").AsString(), ep->Get("local_port").AsUInt64());
            std::string remote = ep->Get("remote_ip").IsNull()
                ? "*"
                : FormatEndpointAddr(protocol, ep->Get("remote_ip").AsString(), ep->Get("remote_port").AsUInt64());

            std::cout << "  [" << ep->Get("lifecycle").AsString() << "] "
                      << ep->Get("process").AsString() << " (PID " << ep->Get("pid").AsUInt64() << ") "
                      << protocol << " " << local << " -> " << remote
                      << " | t=" << ep->Get("first_seen_ms").AsUInt64()
                      << ".." << ep->Get("last_seen_ms").AsUInt64() << " ms"
                      << " | states: " << JoinStates(ep->Get("state_history").AsArray()) << "\n";
        }
    }

    std::cout << "\n[6] WILDCARD LISTENING / BOUND SOCKETS (0.0.0.0 / ::) (" << wildcardListeners.size() << ")\n";
    for (const auto* ep : wildcardListeners)
    {
        std::string protocol = ep->Get("protocol").AsString();
        std::cout << "  " << std::left << std::setw(5) << protocol << " "
                  << std::setw(14) << FormatEndpointAddr(protocol, ep->Get("local_ip").AsString(), ep->Get("local_port").AsUInt64())
                  << " " << std::setw(22) << ep->Get("process").AsString()
                  << " (PID " << ep->Get("pid").AsUInt64() << ")\n";
    }
    std::cout << std::right;

    std::cout << "\n[7] DIAGNOSTIC FLAGS\n";
    if (alerts.empty())
    {
        std::cout << "  OK: No interface errors, discards, TCP retransmissions, or failed opens detected.\n";
    }
    else
    {
        for (const auto& alert : alerts)
            std::cout << "  ! " << alert << "\n";
    }

    std::cout << "\n[8] HEURISTIC SECURITY REVIEW (not a malware verdict)\n";
    if (reviewFindings.empty())
    {
        std::cout << "  No review indicators matched in the captured endpoint data. This does not establish that the host is clean.\n";
    }
    else
    {
        for (const auto& finding : reviewFindings)
            std::cout << "  REVIEW: " << finding << "\n";
    }
    std::cout << "  These are context-dependent indicators; legitimate software can trigger them. The capture has no domain reputation, packet contents, or executable hashes.\n";

    std::cout << "\n[9] PID VERIFICATION SUMMARY (checked after capture)\n";
    if (pidChecks.empty())
    {
        std::cout << "  No PID verification records were found (this capture may predate PID checks or contain no endpoints).\n";
    }
    else
    {
        size_t pathVerified = 0;
        size_t runningNoPath = 0;
        size_t notRunning = 0;
        size_t unavailable = 0;
        for (const auto& check : pidChecks)
        {
            const std::string status = check.Get("status").AsString("unknown");
            if (status == "running_path_verified") ++pathVerified;
            else if (status == "running_path_unavailable") ++runningNoPath;
            else if (status == "not_running") ++notRunning;
            else ++unavailable;

            std::cout << "  PID " << check.Get("pid").AsUInt64()
                      << " (" << check.Get("captured_process").AsString("unknown") << "): ";
            if (status == "running_path_verified")
                std::cout << "running; image path " << check.Get("image_path").AsString("unavailable");
            else if (status == "running_path_unavailable")
                std::cout << "running; Windows did not provide the image path";
            else if (status == "not_running")
                std::cout << "not running when checked (it may have exited after the observation)";
            else
                std::cout << "could not verify (access denied or process information unavailable)";
            std::cout << "\n";
        }
        std::cout << "  Summary: " << pidChecks.size() << " unique PIDs; " << pathVerified
                  << " running with path verified, " << runningNoPath << " running without path, "
                  << notRunning << " no longer running, " << unavailable << " unavailable.\n"
                  << "  These checks describe process state at the end of capture. A PID match does not establish that software is safe.\n";
    }
    std::cout << "====================================================================\n";
}

} // namespace

int main(int argc, char* argv[])
{
    std::string filename = (argc >= 2) ? argv[1] : "network_activity.json";

    std::ifstream in(filename, std::ios::binary);
    if (!in)
    {
        std::cerr << "Error: could not open '" << filename << "'.\n"
                  << "Usage: " << (argc > 0 ? argv[0] : "examiner") << " [network_activity.json]\n";
        return 1;
    }

    std::ostringstream buffer;
    buffer << in.rdbuf();
    std::string content = buffer.str();

    try
    {
        JsonParser parser(content);
        JsonValue root = parser.Parse();
        if (!root.IsObject())
        {
            std::cerr << "Error: expected top-level JSON object in '" << filename << "'.\n";
            return 1;
        }
        AnalyzeCapture(root, filename);
    }
    catch (const std::exception& ex)
    {
        std::cerr << "Failed to parse '" << filename << "': " << ex.what() << "\n";
        return 1;
    }

    return 0;
}
