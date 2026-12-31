//
// shows processes started, stopped
//  shows pid and executable path

#define _WIN32_WINNT 0x0602

#include <algorithm>
#include <condition_variable>
#include <cwchar>
#include <fstream>
#include <iostream>
#include <locale>
#include <mutex>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>

// Microsoft-Windows-Kernel-Process: {22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}
static const GUID kKernelProcessGuid = {
    0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}
};

// Kernel Process keyword for process events (0x10)
static constexpr ULONGLONG kKeywordProcess = 0x10ULL;

// Manifest event IDs for Microsoft-Windows-Kernel-Process
static constexpr USHORT kEventIdProcessStart = 1;
static constexpr USHORT kEventIdProcessStop  = 2;

static const wchar_t* kSessionName = L"Processes2KernelProcessSession";
static const wchar_t* kLogFileName = L"processes2.log";

namespace {

class Logger {
    std::mutex m_mutex;
    std::wofstream m_file;
    bool m_ready{false};

public:
    explicit Logger(const wchar_t* logPath) {
        m_file.open(logPath, std::ios::out | std::ios::app);
        if (m_file.is_open()) {
            try {
                m_file.imbue(std::locale(""));
            } catch (const std::runtime_error&) {
                // Keep default locale if environment/system locale name is unsupported by libstdc++.
            }
            m_ready = true;
        }
    }

    ~Logger() {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_file.is_open()) {
            m_file.flush();
            m_file.close();
        }
    }

    bool IsReady() const {
        return m_ready;
    }

    void Info(const std::wstring& msg) {
        Write(msg);
    }

    void Error(const std::wstring& msg) {
        Write(L"[ERROR] " + msg);
        std::lock_guard<std::mutex> lock(m_mutex);
        std::wcerr << L"[ERROR] " << msg << L'\n';
        std::wcerr.flush();
    }

private:
    void Write(const std::wstring& msg) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_ready) {
            return;
        }
        m_file << msg << L'\n';
        m_file.flush();
    }
};

struct DecodedProcessEvent {
    bool isStart{false};
    DWORD pid{0};
    DWORD parentPid{0};
    LONG exitCode{0};
    std::wstring imageName;
};

class EventQueue {
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::queue<DecodedProcessEvent> m_queue;
    bool m_stopped{false};

public:
    void Push(DecodedProcessEvent ev) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopped) {
                return;
            }
            m_queue.push(std::move(ev));
        }
        m_cv.notify_one();
    }

    bool Pop(DecodedProcessEvent& outEv) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait(lock, [this] { return m_stopped || !m_queue.empty(); });
        if (m_queue.empty()) {
            return false;
        }
        outEv = std::move(m_queue.front());
        m_queue.pop();
        return true;
    }

    void Stop() {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_stopped = true;
        }
        m_cv.notify_all();
    }
};

class ProcessPathCache {
    std::mutex m_mutex;
    std::unordered_map<DWORD, std::wstring> m_paths;

public:
    void Store(DWORD pid, const std::wstring& path) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_paths[pid] = path;
    }

    bool Take(DWORD pid, std::wstring& outPath) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_paths.find(pid);
        if (it == m_paths.end()) {
            return false;
        }
        outPath = std::move(it->second);
        m_paths.erase(it);
        return true;
    }
};

// Converts "\Device\HarddiskVolume3\Windows\System32\conhost.exe" -> "C:\Windows\System32\conhost.exe"
class NtPathResolver {
    std::vector<std::pair<std::wstring, std::wstring>> m_deviceToDrive;

public:
    NtPathResolver() {
        wchar_t drives[512]{};
        DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives)) - 1, drives);
        if (len == 0 || len >= std::size(drives)) {
            return;
        }

        for (const wchar_t* p = drives; *p != L'\0'; p += std::wcslen(p) + 1) {
            std::wstring driveLetter(p); // e.g. L"C:\\"
            if (driveLetter.size() >= 2 && driveLetter[1] == L':') {
                std::wstring dosDevice = driveLetter.substr(0, 2); // e.g. L"C:"
                wchar_t ntTarget[MAX_PATH * 2]{};
                if (QueryDosDeviceW(dosDevice.c_str(), ntTarget, static_cast<DWORD>(std::size(ntTarget))) > 0) {
                    std::wstring ntPrefix(ntTarget);
                    if (!ntPrefix.empty()) {
                        m_deviceToDrive.emplace_back(std::move(ntPrefix), dosDevice);
                    }
                }
            }
        }
    }

    std::wstring ToWin32Path(const std::wstring& rawPath) const {
        if (rawPath.empty()) {
            return rawPath;
        }
        for (const auto& entry : m_deviceToDrive) {
            const std::wstring& ntPrefix = entry.first;
            const std::wstring& dosDevice = entry.second;
            if (rawPath.size() >= ntPrefix.size() &&
                _wcsnicmp(rawPath.c_str(), ntPrefix.c_str(), ntPrefix.size()) == 0) {
                std::wstring rest = rawPath.substr(ntPrefix.size());
                if (!rest.empty() && rest[0] != L'\\') {
                    return dosDevice + L"\\" + rest;
                }
                return dosDevice + rest;
            }
        }
        return rawPath;
    }
};

std::wstring BaseNameFromPath(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

bool ReadUInt32Property(PEVENT_RECORD record, const wchar_t* propName, DWORD& outVal) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;

    DWORD val = 0;
    ULONG status = TdhGetProperty(record, 0, nullptr, 1, &desc, sizeof(val), reinterpret_cast<PBYTE>(&val));
    if (status != ERROR_SUCCESS) {
        return false;
    }
    outVal = val;
    return true;
}

bool ReadInt32Property(PEVENT_RECORD record, const wchar_t* propName, LONG& outVal) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;

    LONG val = 0;
    ULONG status = TdhGetProperty(record, 0, nullptr, 1, &desc, sizeof(val), reinterpret_cast<PBYTE>(&val));
    if (status != ERROR_SUCCESS) {
        return false;
    }
    outVal = val;
    return true;
}

std::wstring ReadStringProperty(PEVENT_RECORD record, const wchar_t* propName) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;

    ULONG propSize = 0;
    ULONG status = TdhGetPropertySize(record, 0, nullptr, 1, &desc, &propSize);
    if (status != ERROR_SUCCESS || propSize == 0) {
        return {};
    }

    std::vector<BYTE> buf(propSize + sizeof(wchar_t) * 2, 0);
    status = TdhGetProperty(record, 0, nullptr, 1, &desc, propSize, buf.data());
    if (status != ERROR_SUCCESS) {
        return {};
    }

    if (propSize >= sizeof(wchar_t)) {
        const wchar_t* wStr = reinterpret_cast<const wchar_t*>(buf.data());
        size_t maxWChars = propSize / sizeof(wchar_t);
        size_t wLen = 0;
        while (wLen < maxWChars && wStr[wLen] != L'\0') {
            ++wLen;
        }
        if (wLen > 0 && wStr[0] != L'\0') {
            bool plausibleWide = true;
            for (size_t i = 0; i < std::min<size_t>(wLen, 8); ++i) {
                if (wStr[i] == 0xFFFE || wStr[i] == 0xFFFF) {
                    plausibleWide = false;
                    break;
                }
            }
            if (plausibleWide) {
                return std::wstring(wStr, wLen);
            }
        }
    }

    const char* aStr = reinterpret_cast<const char*>(buf.data());
    size_t aLen = 0;
    while (aLen < propSize && aStr[aLen] != '\0') {
        ++aLen;
    }
    if (aLen == 0) {
        return {};
    }

    int wideLen = MultiByteToWideChar(CP_UTF8, 0, aStr, static_cast<int>(aLen), nullptr, 0);
    UINT cp = (wideLen > 0) ? CP_UTF8 : CP_ACP;
    if (wideLen <= 0) {
        wideLen = MultiByteToWideChar(CP_ACP, 0, aStr, static_cast<int>(aLen), nullptr, 0);
    }
    if (wideLen <= 0) {
        return {};
    }

    std::wstring result(static_cast<size_t>(wideLen), L'\0');
    MultiByteToWideChar(cp, 0, aStr, static_cast<int>(aLen), result.data(), wideLen);
    return result;
}

VOID WINAPI OnEventRecord(PEVENT_RECORD record) {
    if (!record || !record->UserContext) {
        return;
    }
    if (!IsEqualGUID(record->EventHeader.ProviderId, kKernelProcessGuid)) {
        return;
    }

    USHORT eventId = record->EventHeader.EventDescriptor.Id;
    bool isStart = (eventId == kEventIdProcessStart);
    bool isStop  = (eventId == kEventIdProcessStop);
    if (!isStart && !isStop) {
        return;
    }

    ULONG infoSize = 0;
    ULONG status = TdhGetEventInformation(record, 0, nullptr, nullptr, &infoSize);
    if (status != ERROR_INSUFFICIENT_BUFFER || infoSize == 0) {
        return;
    }
    std::vector<BYTE> infoBuf(infoSize, 0);
    status = TdhGetEventInformation(
        record, 0, nullptr, reinterpret_cast<PTRACE_EVENT_INFO>(infoBuf.data()), &infoSize
    );
    if (status != ERROR_SUCCESS) {
        return;
    }

    DecodedProcessEvent ev;
    ev.isStart = isStart;

    if (!ReadUInt32Property(record, L"ProcessID", ev.pid)) {
        ReadUInt32Property(record, L"ProcessId", ev.pid);
    }

    if (isStart) {
        if (!ReadUInt32Property(record, L"ParentProcessID", ev.parentPid)) {
            ReadUInt32Property(record, L"ParentId", ev.parentPid);
        }
        ev.imageName = ReadStringProperty(record, L"ImageName");
        if (ev.imageName.empty()) {
            ev.imageName = ReadStringProperty(record, L"ImageFileName");
        }
    } else {
        if (!ReadInt32Property(record, L"ExitCode", ev.exitCode)) {
            ReadInt32Property(record, L"ExitStatus", ev.exitCode);
        }
    }

    auto* queue = static_cast<EventQueue*>(record->UserContext);
    queue->Push(std::move(ev));
}

void ConsumerWorker(EventQueue& queue, ProcessPathCache& pathCache, const NtPathResolver& resolver, Logger& logger) {
    DecodedProcessEvent ev;
    while (queue.Pop(ev)) {
        std::wostringstream oss;
        if (ev.isStart) {
            std::wstring fullPath = resolver.ToWin32Path(ev.imageName);
            std::wstring procName = !fullPath.empty() ? BaseNameFromPath(fullPath) : L"<unknown>";
            if (!fullPath.empty()) {
                pathCache.Store(ev.pid, fullPath);
                oss << L"[STARTED] " << procName << L" (PID " << ev.pid
                    << L", PPID " << ev.parentPid << L") -> " << fullPath;
            } else {
                oss << L"[STARTED] <unknown> (PID " << ev.pid
                    << L", PPID " << ev.parentPid << L") -> <path unavailable>";
            }
        } else {
            std::wstring cachedPath;
            bool found = pathCache.Take(ev.pid, cachedPath);
            std::wstring displayPath = found ? cachedPath : L"<path not cached>";
            std::wstring displayName = found ? BaseNameFromPath(displayPath) : L"<unknown>";
            oss << L"[STOPPED] " << displayName << L" (PID " << ev.pid
                << L", Exit: " << ev.exitCode << L") -> " << displayPath;
        }
        logger.Info(oss.str());
    }
}

void StopSessionIfRunning(const wchar_t* sessionName) {
    const size_t propsSize = sizeof(EVENT_TRACE_PROPERTIES) + (MAX_PATH * 2 * sizeof(wchar_t));
    std::vector<BYTE> buf(propsSize, 0);
    auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(buf.data());
    props->Wnode.BufferSize = static_cast<ULONG>(propsSize);
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    ControlTraceW(0, sessionName, props, EVENT_TRACE_CONTROL_STOP);
}

} // namespace

int main() {
    Logger logger(kLogFileName);
    if (!logger.IsReady()) {
        std::wcerr << L"[ERROR] Failed to open log file: " << kLogFileName << L'\n';
        return 1;
    }

    NtPathResolver pathResolver;

    const size_t propsSize = sizeof(EVENT_TRACE_PROPERTIES) + (MAX_PATH * 2 * sizeof(wchar_t));
    std::vector<BYTE> propsBuf(propsSize, 0);
    auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(propsBuf.data());

    props->Wnode.BufferSize = static_cast<ULONG>(propsSize);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->EnableFlags = 0;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    StopSessionIfRunning(kSessionName);

    TRACEHANDLE sessionHandle = 0;
    ULONG status = StartTraceW(&sessionHandle, kSessionName, props);
    if (status != ERROR_SUCCESS) {
        logger.Error(L"StartTraceW failed with Win32 error " + std::to_wstring(status) +
                     (status == ERROR_ACCESS_DENIED ? L" (Run terminal as Administrator)" : L""));
        return 1;
    }
    logger.Info(L"[OK] StartTraceW");

    status = EnableTraceEx2(
        sessionHandle,
        &kKernelProcessGuid,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION,
        kKeywordProcess,
        0,
        0,
        nullptr
    );
    if (status != ERROR_SUCCESS) {
        logger.Error(L"EnableTraceEx2(Microsoft-Windows-Kernel-Process) failed with Win32 error " +
                     std::to_wstring(status));
        ControlTraceW(sessionHandle, kSessionName, props, EVENT_TRACE_CONTROL_STOP);
        return 1;
    }
    logger.Info(L"[OK] EnableTraceEx2(Microsoft-Windows-Kernel-Process)");

    EventQueue queue;
    ProcessPathCache pathCache;
    std::thread worker([&] {
        ConsumerWorker(queue, pathCache, pathResolver, logger);
    });

    EVENT_TRACE_LOGFILEW logFile{};
    logFile.LoggerName = const_cast<LPWSTR>(kSessionName);
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = OnEventRecord;
    logFile.Context = &queue;

    TRACEHANDLE traceHandle = OpenTraceW(&logFile);
    if (traceHandle == INVALID_PROCESSTRACE_HANDLE) {
        DWORD err = GetLastError();
        logger.Error(L"OpenTraceW failed with Win32 error " + std::to_wstring(err));
        ControlTraceW(sessionHandle, kSessionName, props, EVENT_TRACE_CONTROL_STOP);
        queue.Stop();
        if (worker.joinable()) worker.join();
        return 1;
    }
    logger.Info(L"[OK] OpenTraceW");

    std::thread traceThread([traceHandle] {
        TRACEHANDLE h = traceHandle;
        ProcessTrace(&h, 1, nullptr, nullptr);
    });

    std::wcout << L"Logging process events to " << kLogFileName << L". Press Enter to stop...\n";
    std::wstring line;
    std::getline(std::wcin, line);

    EnableTraceEx2(
        sessionHandle,
        &kKernelProcessGuid,
        EVENT_CONTROL_CODE_DISABLE_PROVIDER,
        0, 0, 0, 0, nullptr
    );
    ControlTraceW(sessionHandle, kSessionName, props, EVENT_TRACE_CONTROL_STOP);
    CloseTrace(traceHandle);

    if (traceThread.joinable()) {
        traceThread.join();
    }

    queue.Stop();
    if (worker.joinable()) {
        worker.join();
    }

    logger.Info(L"[OK] ETW session stopped cleanly.");
    return 0;
}