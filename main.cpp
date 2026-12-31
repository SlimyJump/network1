/*
This complete Windows C++ program captures raw IPv4 packets into per-adapter .pcap files 
using Winsock2 raw sockets (SIO_RCVALL) when run with Administrator privileges, 
and automatically falls back to a 3-second IP Helper polling capture when run without elevation (WSAEACCES).
In fallback mode, it records 
    interface byte/packet/error/discard deltas, 
    TCP/UDP stack counter deltas, 
    IPv4/IPv6 socket lifecycles, 
    process names via Toolhelp snapshots, 
    and post-capture PID/image-path checks, 
    writing the full structured report to network_activity.json. 
    It also prints a concise console summary at the end of either
    capture path and cleans up Winsock resources before exiting.
*/

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

// Each adapter gets its own PCAP file when run with Administrator privileges
// using native Windows Winsock2 raw sockets (SIO_RCVALL) — no Npcap or extra libraries needed.
// If run without Administrator privileges (WSAEACCES), falls back to a 3-second
// structured JSON capture (network_activity.json) with interface throughput/errors,
// TCP/UDP stack retransmission/reset deltas, IPv4+IPv6 endpoint lifecycles, and process names.

namespace {

constexpr uint32_t PCAP_MAGIC_NUMBER = 0xa1b2c3d4;
constexpr uint16_t PCAP_VERSION_MAJOR = 2;
constexpr uint16_t PCAP_VERSION_MINOR = 4;
constexpr uint32_t PCAP_LINKTYPE_RAW = 101; // Raw IP packets (starts with IPv4 header)
constexpr uint32_t SNAPSHOT_LENGTH = 65535;
constexpr int CAPTURE_SECONDS = 3;
constexpr int READ_TIMEOUT_MS = 100;

#pragma pack(push, 1)
struct PcapGlobalHeader
{
    uint32_t magicNumber;
    uint16_t versionMajor;
    uint16_t versionMinor;
    int32_t thisZone;
    uint32_t sigFigs;
    uint32_t snapLen;
    uint32_t network;
};

struct PcapPacketHeader
{
    uint32_t tsSec;
    uint32_t tsUsec;
    uint32_t inclLen;
    uint32_t origLen;
};
#pragma pack(pop)

struct CaptureSession
{
    std::string adapterName;
    std::string description;
    std::string ipAddress;
    std::string filename;

    SOCKET sock = INVALID_SOCKET;
    std::ofstream pcapFile;

    std::atomic<unsigned long long> packetCount{ 0 };
};

std::string WideToUtf8(const wchar_t* wstr)
{
    if (!wstr || !*wstr)
        return {};

    int sizeNeeded = WideCharToMultiByte(
        CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (sizeNeeded <= 1)
        return {};

    std::string result(static_cast<size_t>(sizeNeeded - 1), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, wstr, -1, &result[0], sizeNeeded, nullptr, nullptr);
    return result;
}

std::string JsonEscape(const std::string& input)
{
    std::ostringstream oss;
    for (unsigned char c : input)
    {
        switch (c)
        {
        case '"':  oss << "\\\""; break;
        case '\\': oss << "\\\\"; break;
        case '\b': oss << "\\b"; break;
        case '\f': oss << "\\f"; break;
        case '\n': oss << "\\n"; break;
        case '\r': oss << "\\r"; break;
        case '\t': oss << "\\t"; break;
        default:
            if (c < 0x20)
            {
                oss << "\\u00"
                    << std::hex << std::setw(2) << std::setfill('0')
                    << static_cast<int>(c) << std::dec;
            }
            else
            {
                oss << static_cast<char>(c);
            }
            break;
        }
    }
    return oss.str();
}

std::string FormatUtcIso8601(std::chrono::system_clock::time_point tp)
{
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        tp.time_since_epoch()) % 1000;
    std::time_t tt = std::chrono::system_clock::to_time_t(tp);
    std::tm utcTm{};
    gmtime_s(&utcTm, &tt);

    std::ostringstream oss;
    oss << std::put_time(&utcTm, "%Y-%m-%dT%H:%M:%S")
        << "." << std::setw(3) << std::setfill('0') << ms.count() << "Z";
    return oss.str();
}

std::string FormatWinSockError(int err)
{
    char* msgBuf = nullptr;
    DWORD len = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        static_cast<DWORD>(err),
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPSTR>(&msgBuf),
        0,
        nullptr);

    std::string msg = "WSA error " + std::to_string(err);
    if (len > 0 && msgBuf)
    {
        std::string sysMsg(msgBuf, len);
        while (!sysMsg.empty() && (sysMsg.back() == '\r' || sysMsg.back() == '\n' || sysMsg.back() == ' '))
            sysMsg.pop_back();
        msg += " (" + sysMsg + ")";
    }
    if (msgBuf)
        LocalFree(msgBuf);

    return msg;
}

std::string FormatIPv4(DWORD addrNetworkOrder)
{
    in_addr addr{};
    addr.s_addr = addrNetworkOrder;
    char buf[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}

std::string FormatIPv6(const UCHAR addrBytes[16])
{
    in6_addr addr{};
    std::memcpy(&addr, addrBytes, 16);
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, &addr, buf, sizeof(buf));
    return std::string(buf);
}

std::string ClassifyIPv4Scope(DWORD addrNetworkOrder)
{
    uint32_t ip = ntohl(addrNetworkOrder);
    if (ip == 0)
        return "unspecified";
    if (ip == 0xFFFFFFFFu)
        return "broadcast";
    uint8_t b1 = static_cast<uint8_t>((ip >> 24) & 0xFF);
    uint8_t b2 = static_cast<uint8_t>((ip >> 16) & 0xFF);
    if (b1 == 127)
        return "loopback";
    if (b1 == 10 || (b1 == 172 && b2 >= 16 && b2 <= 31) || (b1 == 192 && b2 == 168))
        return "private";
    if (b1 == 169 && b2 == 254)
        return "link_local";
    if (b1 >= 224 && b1 <= 239)
        return "multicast";
    return "public";
}

std::string ClassifyIPv6Scope(const UCHAR b[16])
{
    bool allZero = true;
    for (int i = 0; i < 16; ++i)
    {
        if (b[i] != 0)
        {
            allZero = false;
            break;
        }
    }
    if (allZero)
        return "unspecified";

    bool isLoopback = true;
    for (int i = 0; i < 15; ++i)
    {
        if (b[i] != 0)
        {
            isLoopback = false;
            break;
        }
    }
    if (isLoopback && b[15] == 1)
        return "loopback";

    if (b[0] == 0xFF)
        return "multicast";
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
        return "link_local";
    if ((b[0] & 0xFE) == 0xFC)
        return "unique_local";
    return "public";
}

std::string FormatMacAddress(const UCHAR* addr, ULONG length)
{
    if (!addr || length == 0 || length > IF_MAX_PHYS_ADDRESS_LENGTH)
        return "";

    std::ostringstream oss;
    for (ULONG i = 0; i < length; ++i)
    {
        if (i > 0)
            oss << ":";
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(addr[i]);
    }
    return oss.str();
}

std::string TcpStateToString(DWORD state)
{
    switch (state)
    {
    case MIB_TCP_STATE_CLOSED:     return "CLOSED";
    case MIB_TCP_STATE_LISTEN:     return "LISTEN";
    case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
    case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING:    return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
    default:                       return "UNKNOWN";
    }
}

// Make adapter names safe for Windows filenames.
std::string SafeFilename(std::string name)
{
    for (char& c : name)
    {
        if (!std::isalnum(static_cast<unsigned char>(c)))
            c = '_';
    }

    if (name.length() > 55)
        name.resize(55);

    return name;
}

void WritePcapGlobalHeader(std::ofstream& out)
{
    PcapGlobalHeader header{};
    header.magicNumber = PCAP_MAGIC_NUMBER;
    header.versionMajor = PCAP_VERSION_MAJOR;
    header.versionMinor = PCAP_VERSION_MINOR;
    header.thisZone = 0;
    header.sigFigs = 0;
    header.snapLen = SNAPSHOT_LENGTH;
    header.network = PCAP_LINKTYPE_RAW;

    out.write(reinterpret_cast<const char*>(&header), sizeof(header));
}

void WritePcapPacket(std::ofstream& out, const char* data, int length)
{
    auto now = std::chrono::system_clock::now();
    auto usecTotal = std::chrono::duration_cast<std::chrono::microseconds>(
        now.time_since_epoch()).count();

    PcapPacketHeader pktHeader{};
    pktHeader.tsSec = static_cast<uint32_t>(usecTotal / 1000000);
    pktHeader.tsUsec = static_cast<uint32_t>(usecTotal % 1000000);
    pktHeader.inclLen = static_cast<uint32_t>(length);
    pktHeader.origLen = static_cast<uint32_t>(length);

    out.write(reinterpret_cast<const char*>(&pktHeader), sizeof(pktHeader));
    out.write(data, length);
}

// Capture packets on one adapter until deadline.
void CapturePackets(
    CaptureSession* session,
    std::chrono::steady_clock::time_point deadline)
{
    std::vector<char> buffer(SNAPSHOT_LENGTH);

    while (std::chrono::steady_clock::now() < deadline)
    {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(session->sock, &readSet);

        timeval timeout{};
        timeout.tv_sec = 0;
        timeout.tv_usec = READ_TIMEOUT_MS * 1000;

        int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready == 0)
        {
            continue;
        }
        if (ready == SOCKET_ERROR)
        {
            std::cerr
                << "Select error on " << session->description
                << ": " << FormatWinSockError(WSAGetLastError()) << "\n";
            break;
        }

        int bytesRead = recv(
            session->sock,
            buffer.data(),
            static_cast<int>(buffer.size()),
            0);

        if (bytesRead > 0)
        {
            WritePcapPacket(session->pcapFile, buffer.data(), bytesRead);
            session->packetCount++;
        }
        else if (bytesRead == 0)
        {
            break;
        }
        else
        {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAETIMEDOUT)
                continue;

            std::cerr
                << "Capture error on " << session->description
                << ": " << FormatWinSockError(err) << "\n";
            break;
        }
    }

    session->pcapFile.flush();
}

SOCKET OpenPromiscuousRawSocket(const sockaddr_in& bindAddr, int& outError)
{
    SOCKET sock = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (sock == INVALID_SOCKET)
    {
        outError = WSAGetLastError();
        return INVALID_SOCKET;
    }

    int rcvBufSize = 4 * 1024 * 1024;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF,
               reinterpret_cast<const char*>(&rcvBufSize), sizeof(rcvBufSize));

    sockaddr_in addr = bindAddr;
    addr.sin_port = 0;

    if (bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR)
    {
        outError = WSAGetLastError();
        closesocket(sock);
        return INVALID_SOCKET;
    }

    DWORD rcvAllMode = RCVALL_ON;
    DWORD bytesReturned = 0;
    if (WSAIoctl(sock, SIO_RCVALL,
                 &rcvAllMode, sizeof(rcvAllMode),
                 nullptr, 0,
                 &bytesReturned, nullptr, nullptr) == SOCKET_ERROR)
    {
        outError = WSAGetLastError();
        closesocket(sock);
        return INVALID_SOCKET;
    }

    outError = 0;
    return sock;
}

std::map<DWORD, std::string> SnapshotProcessNames()
{
    std::map<DWORD, std::string> names;
    names[0] = "System Idle Process";
    names[4] = "System";

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return names;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry))
    {
        do
        {
            names[entry.th32ProcessID] = WideToUtf8(entry.szExeFile);
        } while (Process32NextW(snap, &entry));
    }

    CloseHandle(snap);
    return names;
}

struct PidCheck
{
    DWORD pid = 0;
    bool running = false;
    std::string processName;
    std::string imagePath;
    std::string status;
};

PidCheck CheckProcessId(DWORD pid, const std::string& capturedName)
{
    PidCheck check;
    check.pid = pid;
    check.processName = capturedName;

    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process)
    {
        check.status = GetLastError() == ERROR_INVALID_PARAMETER ? "not_running" : "access_denied_or_unavailable";
        return check;
    }

    check.running = true;
    wchar_t imagePath[32768] = {};
    DWORD pathLength = static_cast<DWORD>(sizeof(imagePath) / sizeof(imagePath[0]));
    if (QueryFullProcessImageNameW(process, 0, imagePath, &pathLength))
    {
        check.imagePath = WideToUtf8(imagePath);
        check.status = "running_path_verified";
    }
    else
    {
        check.status = "running_path_unavailable";
    }
    CloseHandle(process);
    return check;
}

struct InterfaceStats
{
    ULONG ifIndex = 0;
    std::string alias;
    std::string description;
    std::string macAddress;
    uint64_t linkSpeedBps = 0;
    uint64_t inOctets = 0;
    uint64_t outOctets = 0;
    uint64_t inUcastPkts = 0;
    uint64_t inNucastPkts = 0;
    uint64_t outUcastPkts = 0;
    uint64_t outNucastPkts = 0;
    uint64_t inDiscards = 0;
    uint64_t outDiscards = 0;
    uint64_t inErrors = 0;
    uint64_t outErrors = 0;
};

std::map<uint64_t, InterfaceStats> SnapshotInterfaceStats()
{
    std::map<uint64_t, InterfaceStats> stats;
    PMIB_IF_TABLE2 table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR || !table)
        return stats;

    for (ULONG i = 0; i < table->NumEntries; ++i)
    {
        const MIB_IF_ROW2& row = table->Table[i];
        if (row.OperStatus != IfOperStatusUp ||
            row.InterfaceAndOperStatusFlags.FilterInterface)
        {
            continue;
        }

        InterfaceStats s;
        s.ifIndex = row.InterfaceIndex;
        s.alias = WideToUtf8(row.Alias);
        s.description = WideToUtf8(row.Description);
        if (s.description.empty())
            s.description = s.alias;
        s.macAddress = FormatMacAddress(row.PhysicalAddress, row.PhysicalAddressLength);
        s.linkSpeedBps = row.TransmitLinkSpeed;
        s.inOctets = row.InOctets;
        s.outOctets = row.OutOctets;
        s.inUcastPkts = row.InUcastPkts;
        s.inNucastPkts = row.InNUcastPkts;
        s.outUcastPkts = row.OutUcastPkts;
        s.outNucastPkts = row.OutNUcastPkts;
        s.inDiscards = row.InDiscards;
        s.outDiscards = row.OutDiscards;
        s.inErrors = row.InErrors;
        s.outErrors = row.OutErrors;
        stats[row.InterfaceLuid.Value] = std::move(s);
    }

    FreeMibTable(table);
    return stats;
}

struct ProtocolStackSnapshot
{
    MIB_TCPSTATS tcp4{};
    MIB_TCPSTATS tcp6{};
    MIB_UDPSTATS udp4{};
    MIB_UDPSTATS udp6{};
    bool hasTcp4 = false;
    bool hasTcp6 = false;
    bool hasUdp4 = false;
    bool hasUdp6 = false;
};

ProtocolStackSnapshot SnapshotProtocolStats()
{
    ProtocolStackSnapshot snap{};
    snap.hasTcp4 = (GetTcpStatisticsEx(&snap.tcp4, AF_INET) == NO_ERROR);
    snap.hasTcp6 = (GetTcpStatisticsEx(&snap.tcp6, AF_INET6) == NO_ERROR);
    snap.hasUdp4 = (GetUdpStatisticsEx(&snap.udp4, AF_INET) == NO_ERROR);
    snap.hasUdp6 = (GetUdpStatisticsEx(&snap.udp6, AF_INET6) == NO_ERROR);
    return snap;
}

struct EndpointObservation
{
    std::string protocol;     // TCP4, TCP6, UDP4, UDP6
    std::string localIp;
    uint16_t localPort = 0;
    std::string remoteIp;
    uint16_t remotePort = 0;
    std::string remoteScope;  // loopback, private, link_local, multicast, unspecified, public
    DWORD pid = 0;
    std::string processName;
    std::vector<std::string> stateHistory;
    long long firstSeenMs = 0;
    long long lastSeenMs = 0;
    uint32_t pollHits = 0;
    uint32_t lastSeenPoll = 0;
    bool presentAtStart = false;
    bool presentAtEnd = false;
};

void RecordEndpointHit(
    std::map<std::string, EndpointObservation>& endpoints,
    const std::map<DWORD, std::string>& processNames,
    const std::string& key,
    const std::string& protocol,
    const std::string& localIp,
    uint16_t localPort,
    const std::string& remoteIp,
    uint16_t remotePort,
    const std::string& remoteScope,
    DWORD pid,
    const std::string& state,
    long long elapsedMs,
    uint32_t pollIndex)
{
    auto [it, inserted] = endpoints.try_emplace(key);
    EndpointObservation& ep = it->second;
    if (inserted)
    {
        ep.protocol = protocol;
        ep.localIp = localIp;
        ep.localPort = localPort;
        ep.remoteIp = remoteIp;
        ep.remotePort = remotePort;
        ep.remoteScope = remoteScope;
        ep.pid = pid;
        auto pIt = processNames.find(pid);
        ep.processName = (pIt != processNames.end() && !pIt->second.empty())
            ? pIt->second
            : "unknown";
        ep.firstSeenMs = elapsedMs;
        ep.presentAtStart = (pollIndex == 0);
    }

    ep.lastSeenMs = elapsedMs;
    ep.pollHits++;
    ep.lastSeenPoll = pollIndex;

    if (!state.empty() &&
        (ep.stateHistory.empty() || ep.stateHistory.back() != state))
    {
        ep.stateHistory.push_back(state);
    }
}

void PollEndpoints(
    std::map<std::string, EndpointObservation>& endpoints,
    const std::map<DWORD, std::string>& processNames,
    long long elapsedMs,
    uint32_t pollIndex)
{
    // TCP IPv4
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size > 0)
    {
        std::vector<uint8_t> buf(size);
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET,
                                TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR)
        {
            const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i)
            {
                const auto& row = table->table[i];
                std::string localIp = FormatIPv4(row.dwLocalAddr);
                uint16_t localPort = ntohs(static_cast<u_short>(row.dwLocalPort));
                std::string remoteIp = FormatIPv4(row.dwRemoteAddr);
                uint16_t remotePort = ntohs(static_cast<u_short>(row.dwRemotePort));
                std::string state = TcpStateToString(row.dwState);
                std::string scope = ClassifyIPv4Scope(row.dwRemoteAddr);

                std::string key = "TCP4|" + localIp + ":" + std::to_string(localPort) +
                                  "|" + remoteIp + ":" + std::to_string(remotePort) +
                                  "|" + std::to_string(row.dwOwningPid);
                RecordEndpointHit(endpoints, processNames, key, "TCP4",
                                  localIp, localPort, remoteIp, remotePort, scope,
                                  row.dwOwningPid, state, elapsedMs, pollIndex);
            }
        }
    }

    // TCP IPv6
    size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size > 0)
    {
        std::vector<uint8_t> buf(size);
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET6,
                                TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR)
        {
            const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i)
            {
                const auto& row = table->table[i];
                std::string localIp = FormatIPv6(row.ucLocalAddr);
                uint16_t localPort = ntohs(static_cast<u_short>(row.dwLocalPort));
                std::string remoteIp = FormatIPv6(row.ucRemoteAddr);
                uint16_t remotePort = ntohs(static_cast<u_short>(row.dwRemotePort));
                std::string state = TcpStateToString(row.dwState);
                std::string scope = ClassifyIPv6Scope(row.ucRemoteAddr);

                std::string key = "TCP6|[" + localIp + "]:" + std::to_string(localPort) +
                                  "|[" + remoteIp + "]:" + std::to_string(remotePort) +
                                  "|" + std::to_string(row.dwOwningPid);
                RecordEndpointHit(endpoints, processNames, key, "TCP6",
                                  localIp, localPort, remoteIp, remotePort, scope,
                                  row.dwOwningPid, state, elapsedMs, pollIndex);
            }
        }
    }

    // UDP IPv4
    size = 0;
    GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (size > 0)
    {
        std::vector<uint8_t> buf(size);
        if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET,
                                UDP_TABLE_OWNER_PID, 0) == NO_ERROR)
        {
            const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i)
            {
                const auto& row = table->table[i];
                std::string localIp = FormatIPv4(row.dwLocalAddr);
                uint16_t localPort = ntohs(static_cast<u_short>(row.dwLocalPort));
                std::string scope = ClassifyIPv4Scope(row.dwLocalAddr);

                std::string key = "UDP4|" + localIp + ":" + std::to_string(localPort) +
                                  "|" + std::to_string(row.dwOwningPid);
                RecordEndpointHit(endpoints, processNames, key, "UDP4",
                                  localIp, localPort, "", 0, scope,
                                  row.dwOwningPid, "BOUND", elapsedMs, pollIndex);
            }
        }
    }

    // UDP IPv6
    size = 0;
    GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
    if (size > 0)
    {
        std::vector<uint8_t> buf(size);
        if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET6,
                                UDP_TABLE_OWNER_PID, 0) == NO_ERROR)
        {
            const auto* table = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i)
            {
                const auto& row = table->table[i];
                std::string localIp = FormatIPv6(row.ucLocalAddr);
                uint16_t localPort = ntohs(static_cast<u_short>(row.dwLocalPort));
                std::string scope = ClassifyIPv6Scope(row.ucLocalAddr);

                std::string key = "UDP6|[" + localIp + "]:" + std::to_string(localPort) +
                                  "|" + std::to_string(row.dwOwningPid);
                RecordEndpointHit(endpoints, processNames, key, "UDP6",
                                  localIp, localPort, "", 0, scope,
                                  row.dwOwningPid, "BOUND", elapsedMs, pollIndex);
            }
        }
    }
}

uint64_t SafeDelta(uint64_t after, uint64_t before)
{
    return (after >= before) ? (after - before) : 0;
}

std::string DetermineLifecycle(const EndpointObservation& ep)
{
    if (ep.presentAtStart && ep.presentAtEnd)
        return "persistent";
    if (ep.presentAtStart && !ep.presentAtEnd)
        return "closed_during_capture";
    if (!ep.presentAtStart && ep.presentAtEnd)
        return "opened_during_capture";
    return "transient";
}

void WriteTcpDeltaJson(
    std::ostream& out,
    const char* name,
    const MIB_TCPSTATS& before,
    const MIB_TCPSTATS& after,
    bool trailingComma)
{
    out << "    \"" << name << "\": {\n"
        << "      \"active_opens\": " << SafeDelta(after.dwActiveOpens, before.dwActiveOpens) << ",\n"
        << "      \"passive_opens\": " << SafeDelta(after.dwPassiveOpens, before.dwPassiveOpens) << ",\n"
        << "      \"attempt_fails\": " << SafeDelta(after.dwAttemptFails, before.dwAttemptFails) << ",\n"
        << "      \"estab_resets\": " << SafeDelta(after.dwEstabResets, before.dwEstabResets) << ",\n"
        << "      \"segments_in\": " << SafeDelta(after.dwInSegs, before.dwInSegs) << ",\n"
        << "      \"segments_out\": " << SafeDelta(after.dwOutSegs, before.dwOutSegs) << ",\n"
        << "      \"retransmitted_segments\": " << SafeDelta(after.dwRetransSegs, before.dwRetransSegs) << ",\n"
        << "      \"in_errors\": " << SafeDelta(after.dwInErrs, before.dwInErrs) << ",\n"
        << "      \"out_resets\": " << SafeDelta(after.dwOutRsts, before.dwOutRsts) << ",\n"
        << "      \"current_established_end\": " << after.dwCurrEstab << "\n"
        << "    }" << (trailingComma ? "," : "") << "\n";
}

void WriteUdpDeltaJson(
    std::ostream& out,
    const char* name,
    const MIB_UDPSTATS& before,
    const MIB_UDPSTATS& after,
    bool trailingComma)
{
    out << "    \"" << name << "\": {\n"
        << "      \"datagrams_in\": " << SafeDelta(after.dwInDatagrams, before.dwInDatagrams) << ",\n"
        << "      \"datagrams_out\": " << SafeDelta(after.dwOutDatagrams, before.dwOutDatagrams) << ",\n"
        << "      \"no_port_errors\": " << SafeDelta(after.dwNoPorts, before.dwNoPorts) << ",\n"
        << "      \"in_errors\": " << SafeDelta(after.dwInErrors, before.dwInErrors) << "\n"
        << "    }" << (trailingComma ? "," : "") << "\n";
}

int RunUnprivilegedActivityCapture()
{
    std::cout << "\n[Note] Raw .pcap packet capture requires Administrator privileges.\n"
              << "Running unprivileged " << CAPTURE_SECONDS
              << "-second network analysis capture...\n";

    auto processNames = SnapshotProcessNames();
    auto startUtc = std::chrono::system_clock::now();
    auto startSteady = std::chrono::steady_clock::now();
    auto deadline = startSteady + std::chrono::seconds(CAPTURE_SECONDS);

    auto startIfStats = SnapshotInterfaceStats();
    auto startProtoStats = SnapshotProtocolStats();

    std::map<std::string, EndpointObservation> endpoints;
    uint32_t pollIndex = 0;

    while (true)
    {
        auto nowSteady = std::chrono::steady_clock::now();
        long long elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            nowSteady - startSteady).count();
        PollEndpoints(endpoints, processNames, elapsedMs, pollIndex);

        if (nowSteady >= deadline)
            break;

        ++pollIndex;
        std::this_thread::sleep_for(std::chrono::milliseconds(READ_TIMEOUT_MS));
    }

    auto endSteady = std::chrono::steady_clock::now();
    auto endUtc = std::chrono::system_clock::now();
    double elapsedSeconds = std::chrono::duration<double>(endSteady - startSteady).count();
    if (elapsedSeconds <= 0.0)
        elapsedSeconds = static_cast<double>(CAPTURE_SECONDS);

    auto endIfStats = SnapshotInterfaceStats();
    auto endProtoStats = SnapshotProtocolStats();

    uint32_t finalPollIndex = pollIndex;
    for (auto& [key, ep] : endpoints)
    {
        ep.presentAtEnd = (ep.lastSeenPoll == finalPollIndex);
    }

    char hostNameBuf[256] = {};
    gethostname(hostNameBuf, sizeof(hostNameBuf));

    // Aggregate high-level summary metrics.
    uint64_t totalRxBytes = 0;
    uint64_t totalTxBytes = 0;
    uint64_t totalRxPkts = 0;
    uint64_t totalTxPkts = 0;
    uint64_t totalDiscards = 0;
    uint64_t totalErrors = 0;

    struct InterfaceDeltaRow
    {
        const InterfaceStats* after = nullptr;
        uint64_t rxBytes = 0;
        uint64_t txBytes = 0;
        uint64_t rxUcast = 0;
        uint64_t rxNucast = 0;
        uint64_t txUcast = 0;
        uint64_t txNucast = 0;
        uint64_t rxDiscards = 0;
        uint64_t txDiscards = 0;
        uint64_t rxErrors = 0;
        uint64_t txErrors = 0;
    };
    std::vector<InterfaceDeltaRow> ifaceDeltas;

    for (const auto& [luid, after] : endIfStats)
    {
        auto it = startIfStats.find(luid);
        if (it == startIfStats.end())
            continue;

        const InterfaceStats& before = it->second;
        InterfaceDeltaRow row;
        row.after = &after;
        row.rxBytes = SafeDelta(after.inOctets, before.inOctets);
        row.txBytes = SafeDelta(after.outOctets, before.outOctets);
        row.rxUcast = SafeDelta(after.inUcastPkts, before.inUcastPkts);
        row.rxNucast = SafeDelta(after.inNucastPkts, before.inNucastPkts);
        row.txUcast = SafeDelta(after.outUcastPkts, before.outUcastPkts);
        row.txNucast = SafeDelta(after.outNucastPkts, before.outNucastPkts);
        row.rxDiscards = SafeDelta(after.inDiscards, before.inDiscards);
        row.txDiscards = SafeDelta(after.outDiscards, before.outDiscards);
        row.rxErrors = SafeDelta(after.inErrors, before.inErrors);
        row.txErrors = SafeDelta(after.outErrors, before.outErrors);

        totalRxBytes += row.rxBytes;
        totalTxBytes += row.txBytes;
        totalRxPkts += row.rxUcast + row.rxNucast;
        totalTxPkts += row.txUcast + row.txNucast;
        totalDiscards += row.rxDiscards + row.txDiscards;
        totalErrors += row.rxErrors + row.txErrors;
        ifaceDeltas.push_back(row);
    }

    size_t tcpCount = 0;
    size_t udpCount = 0;
    size_t openedDuringCapture = 0;
    size_t closedDuringCapture = 0;
    size_t transientCount = 0;
    std::set<std::string> publicRemoteIps;
    std::map<std::string, size_t> connectionsByProcess;

    for (const auto& [key, ep] : endpoints)
    {
        if (ep.protocol == "TCP4" || ep.protocol == "TCP6")
            ++tcpCount;
        else
            ++udpCount;

        std::string life = DetermineLifecycle(ep);
        if (life == "opened_during_capture")
            ++openedDuringCapture;
        else if (life == "closed_during_capture")
            ++closedDuringCapture;
        else if (life == "transient")
            ++transientCount;

        if (ep.remoteScope == "public" && !ep.remoteIp.empty())
            publicRemoteIps.insert(ep.remoteIp);

        std::string procLabel = ep.processName + " (PID " + std::to_string(ep.pid) + ")";
        connectionsByProcess[procLabel]++;
    }

    std::map<DWORD, PidCheck> pidChecks;
    for (const auto& [key, ep] : endpoints)
    {
        if (pidChecks.find(ep.pid) == pidChecks.end())
            pidChecks.emplace(ep.pid, CheckProcessId(ep.pid, ep.processName));
    }

    const std::string outFilename = "network_activity.json";
    std::ofstream jsonOut(outFilename, std::ios::trunc);
    if (!jsonOut)
    {
        std::cerr << "Could not write " << outFilename << "\n";
        return 1;
    }

    jsonOut << std::fixed << std::setprecision(2);
    jsonOut << "{\n"
            << "  \"metadata\": {\n"
            << "    \"capture_mode\": \"unprivileged_iphlpapi\",\n"
            << "    \"hostname\": \"" << JsonEscape(hostNameBuf) << "\",\n"
            << "    \"start_utc\": \"" << FormatUtcIso8601(startUtc) << "\",\n"
            << "    \"end_utc\": \"" << FormatUtcIso8601(endUtc) << "\",\n"
            << "    \"duration_seconds\": " << elapsedSeconds << ",\n"
            << "    \"poll_interval_ms\": " << READ_TIMEOUT_MS << ",\n"
            << "    \"total_polls\": " << (finalPollIndex + 1) << ",\n"
            << "    \"note\": \"Run from an elevated Administrator terminal for raw .pcap packet capture.\"\n"
            << "  },\n";

    jsonOut << "  \"summary\": {\n"
            << "    \"total_rx_bytes\": " << totalRxBytes << ",\n"
            << "    \"total_tx_bytes\": " << totalTxBytes << ",\n"
            << "    \"total_rx_packets\": " << totalRxPkts << ",\n"
            << "    \"total_tx_packets\": " << totalTxPkts << ",\n"
            << "    \"avg_rx_kbps\": " << ((totalRxBytes * 8.0) / elapsedSeconds / 1000.0) << ",\n"
            << "    \"avg_tx_kbps\": " << ((totalTxBytes * 8.0) / elapsedSeconds / 1000.0) << ",\n"
            << "    \"total_interface_discards\": " << totalDiscards << ",\n"
            << "    \"total_interface_errors\": " << totalErrors << ",\n"
            << "    \"observed_tcp_endpoints\": " << tcpCount << ",\n"
            << "    \"observed_udp_endpoints\": " << udpCount << ",\n"
            << "    \"opened_during_capture\": " << openedDuringCapture << ",\n"
            << "    \"closed_during_capture\": " << closedDuringCapture << ",\n"
            << "    \"transient_connections\": " << transientCount << ",\n"
            << "    \"unique_public_remote_ips\": [";

    {
        size_t idx = 0;
        for (const auto& ip : publicRemoteIps)
        {
            if (idx++ > 0)
                jsonOut << ", ";
            jsonOut << "\"" << JsonEscape(ip) << "\"";
        }
    }
    jsonOut << "],\n"
            << "    \"endpoints_by_process\": [\n";

    std::vector<std::pair<std::string, size_t>> procSorted(
        connectionsByProcess.begin(), connectionsByProcess.end());
    std::sort(procSorted.begin(), procSorted.end(),
              [](const auto& a, const auto& b)
              {
                  if (a.second != b.second)
                      return a.second > b.second;
                  return a.first < b.first;
              });

    for (size_t i = 0; i < procSorted.size(); ++i)
    {
        jsonOut << "      { \"process\": \"" << JsonEscape(procSorted[i].first)
                << "\", \"endpoints\": " << procSorted[i].second << " }"
                << (i + 1 < procSorted.size() ? "," : "") << "\n";
    }

    jsonOut << "    ]\n  },\n";

    // Interfaces array
    jsonOut << "  \"interfaces\": [\n";
    for (size_t i = 0; i < ifaceDeltas.size(); ++i)
    {
        const auto& r = ifaceDeltas[i];
        uint64_t rxPkts = r.rxUcast + r.rxNucast;
        uint64_t txPkts = r.txUcast + r.txNucast;

        jsonOut << "    {\n"
                << "      \"if_index\": " << r.after->ifIndex << ",\n"
                << "      \"alias\": \"" << JsonEscape(r.after->alias) << "\",\n"
                << "      \"description\": \"" << JsonEscape(r.after->description) << "\",\n"
                << "      \"mac_address\": \"" << JsonEscape(r.after->macAddress) << "\",\n"
                << "      \"link_speed_bps\": " << r.after->linkSpeedBps << ",\n"
                << "      \"rx_bytes\": " << r.rxBytes << ",\n"
                << "      \"tx_bytes\": " << r.txBytes << ",\n"
                << "      \"rx_kbps\": " << ((r.rxBytes * 8.0) / elapsedSeconds / 1000.0) << ",\n"
                << "      \"tx_kbps\": " << ((r.txBytes * 8.0) / elapsedSeconds / 1000.0) << ",\n"
                << "      \"rx_packets\": " << rxPkts << ",\n"
                << "      \"tx_packets\": " << txPkts << ",\n"
                << "      \"rx_unicast_packets\": " << r.rxUcast << ",\n"
                << "      \"rx_multicast_broadcast_packets\": " << r.rxNucast << ",\n"
                << "      \"tx_unicast_packets\": " << r.txUcast << ",\n"
                << "      \"tx_multicast_broadcast_packets\": " << r.txNucast << ",\n"
                << "      \"rx_discards\": " << r.rxDiscards << ",\n"
                << "      \"tx_discards\": " << r.txDiscards << ",\n"
                << "      \"rx_errors\": " << r.rxErrors << ",\n"
                << "      \"tx_errors\": " << r.txErrors << "\n"
                << "    }" << (i + 1 < ifaceDeltas.size() ? "," : "") << "\n";
    }
    jsonOut << "  ],\n";

    // Protocol stack deltas
    jsonOut << "  \"protocol_stack_deltas\": {\n";
    if (startProtoStats.hasTcp4 && endProtoStats.hasTcp4)
        WriteTcpDeltaJson(jsonOut, "tcp_ipv4", startProtoStats.tcp4, endProtoStats.tcp4, true);
    if (startProtoStats.hasTcp6 && endProtoStats.hasTcp6)
        WriteTcpDeltaJson(jsonOut, "tcp_ipv6", startProtoStats.tcp6, endProtoStats.tcp6, true);
    if (startProtoStats.hasUdp4 && endProtoStats.hasUdp4)
        WriteUdpDeltaJson(jsonOut, "udp_ipv4", startProtoStats.udp4, endProtoStats.udp4, true);
    if (startProtoStats.hasUdp6 && endProtoStats.hasUdp6)
        WriteUdpDeltaJson(jsonOut, "udp_ipv6", startProtoStats.udp6, endProtoStats.udp6, false);
    else
        jsonOut << "    \"udp_ipv6\": null\n";
    jsonOut << "  },\n";

    jsonOut << "  \"pid_checks\": [\n";
    {
        size_t idx = 0;
        for (const auto& [pid, check] : pidChecks)
        {
            jsonOut << "    { \"pid\": " << pid
                    << ", \"captured_process\": \"" << JsonEscape(check.processName)
                    << "\", \"running_at_check\": " << (check.running ? "true" : "false")
                    << ", \"status\": \"" << JsonEscape(check.status)
                    << "\", \"image_path\": \"" << JsonEscape(check.imagePath) << "\" }"
                    << (++idx < pidChecks.size() ? "," : "") << "\n";
        }
    }
    jsonOut << "  ],\n";

    // Endpoints array
    jsonOut << "  \"endpoints\": [\n";
    {
        size_t idx = 0;
        for (const auto& [key, ep] : endpoints)
        {
            jsonOut << "    {\n"
                    << "      \"protocol\": \"" << ep.protocol << "\",\n"
                    << "      \"local_ip\": \"" << JsonEscape(ep.localIp) << "\",\n"
                    << "      \"local_port\": " << ep.localPort << ",\n"
                    << "      \"remote_ip\": " << (ep.remoteIp.empty() ? "null" : ("\"" + JsonEscape(ep.remoteIp) + "\"")) << ",\n"
                    << "      \"remote_port\": " << (ep.remoteIp.empty() ? std::string("null") : std::to_string(ep.remotePort)) << ",\n"
                    << "      \"scope\": \"" << ep.remoteScope << "\",\n"
                    << "      \"pid\": " << ep.pid << ",\n"
                    << "      \"process\": \"" << JsonEscape(ep.processName) << "\",\n"
                    << "      \"lifecycle\": \"" << DetermineLifecycle(ep) << "\",\n"
                    << "      \"first_seen_ms\": " << ep.firstSeenMs << ",\n"
                    << "      \"last_seen_ms\": " << ep.lastSeenMs << ",\n"
                    << "      \"observations\": " << ep.pollHits << ",\n"
                    << "      \"state_history\": [";
            for (size_t s = 0; s < ep.stateHistory.size(); ++s)
            {
                if (s > 0)
                    jsonOut << ", ";
                jsonOut << "\"" << JsonEscape(ep.stateHistory[s]) << "\"";
            }
            jsonOut << "]\n"
                    << "    }" << (++idx < endpoints.size() ? "," : "") << "\n";
        }
    }
    jsonOut << "  ]\n}\n";
    jsonOut.close();

    // Concise console summary
    std::cout << std::fixed << std::setprecision(2)
              << "\nCapture complete (" << elapsedSeconds << "s)\n"
              << "  Total RX: " << totalRxBytes << " bytes (" << totalRxPkts << " packets, "
              << ((totalRxBytes * 8.0) / elapsedSeconds / 1000.0) << " kbps)\n"
              << "  Total TX: " << totalTxBytes << " bytes (" << totalTxPkts << " packets, "
              << ((totalTxBytes * 8.0) / elapsedSeconds / 1000.0) << " kbps)\n";

    if (startProtoStats.hasTcp4 && endProtoStats.hasTcp4)
    {
        std::cout << "  TCP4: "
                  << SafeDelta(endProtoStats.tcp4.dwInSegs, startProtoStats.tcp4.dwInSegs) << " segs in, "
                  << SafeDelta(endProtoStats.tcp4.dwOutSegs, startProtoStats.tcp4.dwOutSegs) << " segs out, "
                  << SafeDelta(endProtoStats.tcp4.dwRetransSegs, startProtoStats.tcp4.dwRetransSegs) << " retransmits, "
                  << SafeDelta(endProtoStats.tcp4.dwEstabResets, startProtoStats.tcp4.dwEstabResets) << " resets\n";
    }

    std::cout << "  Observed endpoints: " << endpoints.size()
              << " (" << tcpCount << " TCP, " << udpCount << " UDP, "
              << publicRemoteIps.size() << " unique public remote IPs)\n"
              << "  Saved structured analysis output to: " << outFilename << "\n";
    std::cout << "  PID verification: " << pidChecks.size() << " unique PIDs checked\n";
    for (const auto& [pid, check] : pidChecks)
    {
        std::cout << "    PID " << pid << " (" << check.processName << "): " << check.status;
        if (!check.imagePath.empty())
            std::cout << " | " << check.imagePath;
        std::cout << "\n";
    }

    return 0;
}

} // namespace

int main()
{
    WSADATA wsaData{};
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    {
        std::cerr << "WSAStartup failed.\n";
        return 1;
    }

    std::cout << "Searching for network adapters...\n";

    ULONG bufferSize = 16 * 1024;
    std::vector<uint8_t> adapterBuffer(bufferSize);
    IP_ADAPTER_ADDRESSES* addresses = nullptr;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

    ULONG result = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3; ++attempt)
    {
        addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adapterBuffer.data());
        result = GetAdaptersAddresses(AF_INET, flags, nullptr, addresses, &bufferSize);
        if (result == ERROR_BUFFER_OVERFLOW)
        {
            adapterBuffer.resize(bufferSize);
            continue;
        }
        break;
    }

    if (result != NO_ERROR)
    {
        std::cerr << "Adapter discovery failed (error " << result << ").\n";
        WSACleanup();
        return 1;
    }

    std::vector<std::unique_ptr<CaptureSession>> sessions;
    bool sawAccessDenied = false;
    int adapterIndex = 0;

    for (IP_ADAPTER_ADDRESSES* adapter = addresses;
         adapter != nullptr;
         adapter = adapter->Next)
    {
        if (adapter->OperStatus != IfOperStatusUp)
            continue;

        std::string description = WideToUtf8(adapter->Description);
        if (description.empty())
            description = WideToUtf8(adapter->FriendlyName);
        if (description.empty() && adapter->AdapterName)
            description = adapter->AdapterName;

        for (IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
             unicast != nullptr;
             unicast = unicast->Next)
        {
            if (!unicast->Address.lpSockaddr ||
                unicast->Address.lpSockaddr->sa_family != AF_INET)
            {
                continue;
            }

            sockaddr_in addr{};
            std::memcpy(&addr, unicast->Address.lpSockaddr, sizeof(sockaddr_in));
            if (addr.sin_addr.s_addr == 0)
                continue;

            char ipStr[INET_ADDRSTRLEN] = {};
            inet_ntop(AF_INET, &addr.sin_addr, ipStr, sizeof(ipStr));

            adapterIndex++;

            int wsaError = 0;
            SOCKET sock = OpenPromiscuousRawSocket(addr, wsaError);
            if (sock == INVALID_SOCKET)
            {
                if (wsaError == WSAEACCES)
                    sawAccessDenied = true;

                std::cerr << "\nCould not open raw socket on: " << description
                          << " (" << ipStr << ")"
                          << "\nReason: " << FormatWinSockError(wsaError) << "\n";
                continue;
            }

            auto session = std::make_unique<CaptureSession>();
            session->adapterName = adapter->AdapterName ? adapter->AdapterName : "";
            session->description = description;
            session->ipAddress = ipStr;
            session->sock = sock;
            session->filename =
                "capture_" +
                std::to_string(adapterIndex) +
                "_" +
                SafeFilename(description) +
                ".pcap";

            session->pcapFile.open(session->filename, std::ios::binary | std::ios::trunc);
            if (!session->pcapFile)
            {
                std::cerr << "Could not create " << session->filename << "\n";
                closesocket(session->sock);
                continue;
            }

            WritePcapGlobalHeader(session->pcapFile);

            std::cout << "\nAdapter " << adapterIndex
                      << ": " << session->description << "\n"
                      << "  IPv4: " << session->ipAddress << "\n"
                      << "  Output: " << session->filename << "\n"
                      << "  Link type: " << PCAP_LINKTYPE_RAW << " (Raw IP)\n";

            sessions.push_back(std::move(session));
        }
    }

    if (sessions.empty())
    {
        if (sawAccessDenied)
        {
            int fallbackStatus = RunUnprivilegedActivityCapture();
            WSACleanup();
            return fallbackStatus;
        }

        std::cerr << "\nNo adapters could be opened.\n";
        WSACleanup();
        return 1;
    }

    std::cout << "\nStarting capture for " << CAPTURE_SECONDS << " seconds...\n";

    auto deadline =
        std::chrono::steady_clock::now() +
        std::chrono::seconds(CAPTURE_SECONDS);

    std::vector<std::thread> workers;
    workers.reserve(sessions.size());

    for (auto& session : sessions)
    {
        workers.emplace_back(CapturePackets, session.get(), deadline);
    }

    for (auto& worker : workers)
    {
        worker.join();
    }

    std::cout << "\nCapture complete!\n\n";

    unsigned long long totalPackets = 0;

    for (auto& session : sessions)
    {
        DWORD rcvAllOff = RCVALL_OFF;
        DWORD bytesReturned = 0;
        WSAIoctl(session->sock, SIO_RCVALL,
                 &rcvAllOff, sizeof(rcvAllOff),
                 nullptr, 0, &bytesReturned, nullptr, nullptr);

        session->pcapFile.close();
        closesocket(session->sock);

        unsigned long long count = session->packetCount.load();
        std::cout << session->description << " (" << session->ipAddress << ")\n"
                  << "  Packets: " << count << "\n"
                  << "  File: " << session->filename << "\n\n";

        totalPackets += count;
    }

    std::cout << "Total packets captured: " << totalPackets << "\n";

    WSACleanup();
    return 0;
}
