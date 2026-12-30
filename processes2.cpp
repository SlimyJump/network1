#define _WIN32_WINNT 0x0600

#include <condition_variable>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <queue>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <wmistr.h>

// Classic NT Kernel Logger Process event GUID: {3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}
static const GUID kProcessEventGuid = {
    0x3d6fa8d0, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}
};

// SystemTraceControlGuid: {9e814aad-3204-11d2-9a82-006008a86939}
static const GUID kSystemTraceControlGuid = {
    0x9e814aad, 0x3204, 0x11d2, {0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39}
};

namespace {

class Logger {
    std::mutex m_mutex;

public:
    void Info(const std::wstring& msg) {
        Write(std::wcout, msg);
    }

    void Error(const std::wstring& msg) {
        Write(std::wcerr, L"[ERROR] " + msg);
    }

private:
    void Write(std::wostream& stream, const std::wstring& msg) {
        std::lock_guard<std::mutex> lock(m_mutex);
        stream << msg << L'\n';
        stream.flush();
    }
};

struct RawProcessTraceEvent {
    bool isStart{false};
    DWORD pid{0};
    DWORD parentPid{0};
    LONG exitStatus{0};
    std::string imageFileName;
};

class EventQueue {
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::queue<RawProcessTraceEvent> m_queue;
    bool m_stopped{false};

public:
    void Push(RawProcessTraceEvent ev) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopped) {
                return;
            }
            m_queue.push(std::move(ev));
        }
        m_cv.notify_one();
    }

    bool Pop(RawProcessTraceEvent& outEv) {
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

std::wstring ToWide(const std::string& narrow) {
    if (narrow.empty()) {
        return L"<unknown>";
    }
    int len = MultiByteToWideChar(CP_ACP, 0, narrow.data(), static_cast<int>(narrow.size()), nullptr, 0);
    if (len <= 0) {
        return L"<encoding error>";
    }
    std::wstring wide(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_ACP, 0, narrow.data(), static_cast<int>(narrow.size()), wide.data(), len);
    return wide;
}

std::wstring BaseNameFromPath(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

// Classic Process TypeGroup1 layout:
// UniqueProcessKey (pointer), ProcessId (ULONG), ParentId (ULONG), SessionId (ULONG),
// ExitStatus (LONG), DirectoryTableBase (pointer), UserSID (SID), ImageFileName (null-terminated string)
void ParseProcessRecord(PEVENT_RECORD record, EventQueue* queue) {
    if (!record || !queue) {
        return;
    }

    UCHAR opcode = record->EventHeader.EventDescriptor.Opcode;
    bool isStart = (opcode == EVENT_TRACE_TYPE_START);
    bool isStop = (opcode == EVENT_TRACE_TYPE_END);
    if (!isStart && !isStop) {
        return;
    }

    const BYTE* data = static_cast<const BYTE*>(record->UserData);
    ULONG size = record->UserDataLength;
    if (!data || size == 0) {
        return;
    }

    const size_t ptrSize = (record->EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) ? 8 : 4;
    const size_t pidOffset = ptrSize;
    const size_t parentOffset = ptrSize + 4;
    const size_t exitOffset = ptrSize + 12;
    const size_t sidOffset = ptrSize * 2 + 16;

    if (size < sidOffset) {
        return;
    }

    DWORD pid = 0;
    DWORD parentPid = 0;
    LONG exitStatus = 0;
    std::memcpy(&pid, data + pidOffset, sizeof(pid));
    std::memcpy(&parentPid, data + parentOffset, sizeof(parentPid));
    std::memcpy(&exitStatus, data + exitOffset, sizeof(exitStatus));

    size_t nameOffset = sidOffset;
    if (sidOffset < size) {
        BYTE revision = data[sidOffset];
        if (revision == SID_REVISION && sidOffset + 2 <= size) {
            BYTE subAuthCount = data[sidOffset + 1];
            if (subAuthCount <= SID_MAX_SUB_AUTHORITIES) {
                size_t sidLen = 8u + 4u * static_cast<size_t>(subAuthCount);
                if (sidOffset + sidLen <= size) {
                    nameOffset = sidOffset + sidLen;
                }
            }
        }
    }

    RawProcessTraceEvent ev;
    ev.isStart = isStart;
    ev.pid = pid;
    ev.parentPid = parentPid;
    ev.exitStatus = exitStatus;

    if (nameOffset < size) {
        const char* rawName = reinterpret_cast<const char*>(data + nameOffset);
        size_t maxLen = size - nameOffset;
        size_t len = 0;
        while (len < maxLen && rawName[len] != '\0') {
            ++len;
        }
        bool printable = (len > 0);
        for (size_t i = 0; i < len; ++i) {
            unsigned char c = static_cast<unsigned char>(rawName[i]);
            if (c < 0x20 || c == 0x7F) {
                printable = false;
                break;
            }
        }
        if (printable) {
            ev.imageFileName.assign(rawName, len);
        }
    }

    queue->Push(std::move(ev));
}

VOID WINAPI OnEventRecord(PEVENT_RECORD record) {
    if (!record || !record->UserContext) {
        return;
    }
    auto* queue = static_cast<EventQueue*>(record->UserContext);

    if (IsEqualGUID(record->EventHeader.ProviderId, kProcessEventGuid)) {
        ParseProcessRecord(record, queue);
    }
}

void ConsumerWorker(EventQueue& queue, ProcessPathCache& pathCache, Logger& logger) {
    RawProcessTraceEvent ev;
    while (queue.Pop(ev)) {
        std::wstring wideNameOrPath = ToWide(ev.imageFileName);
        std::wstring procName = BaseNameFromPath(wideNameOrPath);
        std::wostringstream oss;

        if (ev.isStart) {
            if (!ev.imageFileName.empty()) {
                pathCache.Store(ev.pid, wideNameOrPath);
                oss << L"[STARTED] " << procName << L" (PID " << ev.pid
                    << L", PPID " << ev.parentPid << L") -> " << wideNameOrPath;
            } else {
                oss << L"[STARTED] <unknown> (PID " << ev.pid
                    << L", PPID " << ev.parentPid << L") -> <no image name in record>";
            }
        } else {
            std::wstring cachedPath;
            bool hasCached = pathCache.Take(ev.pid, cachedPath);
            const std::wstring& displayPath = !ev.imageFileName.empty()
                ? wideNameOrPath
                : (hasCached ? cachedPath : L"<path not cached>");
            std::wstring displayName = (!ev.imageFileName.empty() || hasCached)
                ? BaseNameFromPath(displayPath)
                : L"<unknown>";

            oss << L"[STOPPED] " << displayName << L" (PID " << ev.pid
                << L", Exit: " << ev.exitStatus << L") -> " << displayPath;
        }

        logger.Info(oss.str());
    }
}

} // namespace

int main() {
    Logger logger;

    const size_t propsSize = sizeof(EVENT_TRACE_PROPERTIES) + (MAX_PATH * 2 * sizeof(wchar_t));
    std::vector<BYTE> propsBuf(propsSize, 0);
    auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(propsBuf.data());

    props->Wnode.BufferSize = static_cast<ULONG>(propsSize);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->Wnode.Guid = kSystemTraceControlGuid;
    props->EnableFlags = EVENT_TRACE_FLAG_PROCESS;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    std::vector<BYTE> stopBuf(propsSize, 0);
    auto* stopProps = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(stopBuf.data());
    stopProps->Wnode.BufferSize = static_cast<ULONG>(propsSize);
    stopProps->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    ControlTraceW(0, KERNEL_LOGGER_NAMEW, stopProps, EVENT_TRACE_CONTROL_STOP);

    TRACEHANDLE sessionHandle = 0;
    ULONG status = StartTraceW(&sessionHandle, KERNEL_LOGGER_NAMEW, props);
    if (status != ERROR_SUCCESS) {
        logger.Error(L"StartTraceW(KERNEL_LOGGER_NAMEW) failed with Win32 error " +
                     std::to_wstring(status) +
                     (status == ERROR_ACCESS_DENIED ? L" (Run terminal as Administrator)" : L""));
        return 1;
    }
    logger.Info(L"[OK] StartTraceW(KERNEL_LOGGER_NAMEW)");

    EventQueue queue;
    ProcessPathCache pathCache;
    std::thread worker([&] {
        ConsumerWorker(queue, pathCache, logger);
    });

    EVENT_TRACE_LOGFILEW logFile{};
    logFile.LoggerName = const_cast<LPWSTR>(KERNEL_LOGGER_NAMEW);
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = OnEventRecord;
    logFile.Context = &queue;

    TRACEHANDLE traceHandle = OpenTraceW(&logFile);
    if (traceHandle == INVALID_PROCESSTRACE_HANDLE) {
        DWORD err = GetLastError();
        logger.Error(L"OpenTraceW failed with Win32 error " + std::to_wstring(err));
        ControlTraceW(sessionHandle, KERNEL_LOGGER_NAMEW, props, EVENT_TRACE_CONTROL_STOP);
        queue.Stop();
        if (worker.joinable()) worker.join();
        return 1;
    }
    logger.Info(L"[OK] OpenTraceW");

    std::thread traceThread([traceHandle] {
        TRACEHANDLE h = traceHandle;
        ProcessTrace(&h, 1, nullptr, nullptr);
    });

    logger.Info(L"Monitoring process starts and stops via ETW. Press Enter to exit...");
    std::wstring line;
    std::getline(std::wcin, line);

    ControlTraceW(sessionHandle, KERNEL_LOGGER_NAMEW, props, EVENT_TRACE_CONTROL_STOP);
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