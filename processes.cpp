#define _WIN32_DCOM
#define _WIN32_WINNT 0x0600

#include <condition_variable>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <queue>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>

#include <comdef.h>
#include <wbemidl.h>
#include <windows.h>

namespace {

constexpr HRESULT kWbemECallCancelled = static_cast<HRESULT>(0x80041032L);

std::wstring FormatHr(HRESULT hr) {
    _com_error err(hr);
    std::wostringstream oss;
    oss << L"0x" << std::hex << std::uppercase << std::setw(8) << std::setfill(L'0')
        << static_cast<unsigned long>(hr) << L" (" << err.ErrorMessage();
    if (hr == kWbemECallCancelled) {
        oss << L" / WBEM_E_CALL_CANCELLED";
    }
    oss << L")";
    return oss.str();
}

class Logger {
    std::mutex m_mutex;

public:
    void Info(const std::wstring& msg) {
        Write(std::wcout, msg);
    }

    void Warn(const std::wstring& msg) {
        Write(std::wcerr, L"[WARN] " + msg);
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

struct ProcessEvent {
    bool isStartEvent{false};
    std::wstring name;
    DWORD pid{0};
    long exitCode{0};
};

class EventQueue {
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::queue<ProcessEvent> m_queue;
    bool m_stopped{false};

public:
    void Push(ProcessEvent ev) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopped) {
                return;
            }
            m_queue.push(std::move(ev));
        }
        m_cv.notify_one();
    }

    bool Pop(ProcessEvent& outEvent) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait(lock, [this] { return m_stopped || !m_queue.empty(); });
        if (m_queue.empty()) {
            return false;
        }
        outEvent = std::move(m_queue.front());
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
    void Store(DWORD pid, const std::wstring& fullPath) {
        std::lock_guard<std::mutex> lock(m_mutex);
        // Note: Windows PIDs can be reused over time; overwriting keeps the latest start path.
        m_paths[pid] = fullPath;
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

bool CheckHr(Logger& logger, HRESULT hr, const wchar_t* step) {
    if (FAILED(hr)) {
        logger.Error(std::wstring(step) + L" failed: " + FormatHr(hr));
        return false;
    }
    logger.Info(std::wstring(L"[OK] ") + step + L" (" + FormatHr(hr) + L")");
    return true;
}

std::wstring GetExecutablePathByPid(DWORD pid, DWORD& outWin32Error) {
    outWin32Error = ERROR_SUCCESS;
    if (pid == 0) {
        outWin32Error = ERROR_INVALID_PARAMETER;
        return L"<unknown path>";
    }

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProcess) {
        outWin32Error = GetLastError();
        return L"<unknown path>";
    }

    DWORD bufferSize = 32768;
    std::wstring path(bufferSize, L'\0');
    BOOL ok = QueryFullProcessImageNameW(hProcess, 0, path.data(), &bufferSize);
    if (!ok) {
        outWin32Error = GetLastError();
        CloseHandle(hProcess);
        return L"<unknown path>";
    }

    path.resize(bufferSize);
    CloseHandle(hProcess);
    return path;
}

class ProcessEventSink : public IWbemObjectSink {
    LONG m_refCount{1};
    bool m_isStartEvent;
    EventQueue& m_queue;
    Logger& m_logger;

public:
    ProcessEventSink(bool isStartEvent, EventQueue& queue, Logger& logger)
        : m_isStartEvent(isStartEvent), m_queue(queue), m_logger(logger) {}

    ULONG STDMETHODCALLTYPE AddRef() override {
        return InterlockedIncrement(&m_refCount);
    }

    ULONG STDMETHODCALLTYPE Release() override {
        LONG count = InterlockedDecrement(&m_refCount);
        if (count == 0) {
            delete this;
        }
        return count;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IWbemObjectSink) {
            *ppv = static_cast<IWbemObjectSink*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE Indicate(long objectCount, IWbemClassObject** objectArray) override {
        if (!objectArray) {
            m_logger.Warn(L"Indicate received null objectArray");
            return WBEM_S_NO_ERROR;
        }

        for (long i = 0; i < objectCount; ++i) {
            IWbemClassObject* obj = objectArray[i];
            if (!obj) {
                m_logger.Warn(L"Indicate received null IWbemClassObject at index " + std::to_wstring(i));
                continue;
            }

            ProcessEvent ev;
            ev.isStartEvent = m_isStartEvent;
            ev.name = L"<unknown>";

            _variant_t varName, varPid, varExit;
            HRESULT hrName = obj->Get(L"ProcessName", 0, &varName, nullptr, nullptr);
            if (SUCCEEDED(hrName) && varName.vt == VT_BSTR && varName.bstrVal) {
                ev.name = varName.bstrVal;
            } else if (FAILED(hrName)) {
                m_logger.Warn(L"Get(ProcessName) failed: " + FormatHr(hrName));
            }

            HRESULT hrPid = obj->Get(L"ProcessID", 0, &varPid, nullptr, nullptr);
            if (SUCCEEDED(hrPid) && (varPid.vt == VT_I4 || varPid.vt == VT_UI4)) {
                ev.pid = static_cast<DWORD>(varPid.lVal);
            } else if (FAILED(hrPid)) {
                m_logger.Warn(L"Get(ProcessID) failed: " + FormatHr(hrPid));
            }

            if (!m_isStartEvent) {
                HRESULT hrExit = obj->Get(L"ExitStatus", 0, &varExit, nullptr, nullptr);
                if (SUCCEEDED(hrExit) && (varExit.vt == VT_I4 || varExit.vt == VT_UI4)) {
                    ev.exitCode = varExit.lVal;
                } else if (FAILED(hrExit)) {
                    m_logger.Warn(L"Get(ExitStatus) failed: " + FormatHr(hrExit));
                }
            }

            m_queue.Push(std::move(ev));
        }

        return WBEM_S_NO_ERROR;
    }

    HRESULT STDMETHODCALLTYPE SetStatus(long flags, HRESULT hResult, BSTR strParam, IWbemClassObject*) override {
        std::wostringstream oss;
        oss << L"[WMI STATUS] event="
            << (m_isStartEvent ? L"StartTrace" : L"StopTrace")
            << L" flags=" << flags
            << L" hr=" << FormatHr(hResult);
        if (strParam) {
            oss << L" detail=" << strParam;
        }
        m_logger.Info(oss.str());
        return WBEM_S_NO_ERROR;
    }
};

void ProcessEventWorker(EventQueue& queue, ProcessPathCache& pathCache, Logger& logger) {
    ProcessEvent ev;
    while (queue.Pop(ev)) {
        std::wostringstream oss;
        if (ev.isStartEvent) {
            DWORD win32Err = ERROR_SUCCESS;
            std::wstring fullPath = GetExecutablePathByPid(ev.pid, win32Err);
            if (win32Err == ERROR_SUCCESS) {
                pathCache.Store(ev.pid, fullPath);
                oss << L"[STARTED] " << ev.name << L" (PID " << ev.pid << L") -> " << fullPath;
            } else {
                oss << L"[STARTED] " << ev.name << L" (PID " << ev.pid
                    << L") -> <path unavailable, Win32 error " << win32Err << L">";
            }
        } else {
            std::wstring cachedPath;
            if (pathCache.Take(ev.pid, cachedPath)) {
                oss << L"[STOPPED] " << ev.name << L" (PID " << ev.pid
                    << L", Exit: " << ev.exitCode << L") -> " << cachedPath;
            } else {
                oss << L"[STOPPED] " << ev.name << L" (PID " << ev.pid
                    << L", Exit: " << ev.exitCode << L") -> <path not cached>";
            }
        }
        logger.Info(oss.str());
    }
}

} // namespace

int wmain() {
    Logger logger;

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (!CheckHr(logger, hr, L"CoInitializeEx")) return 1;

    hr = CoInitializeSecurity(
        nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE, nullptr
    );
    if (!CheckHr(logger, hr, L"CoInitializeSecurity")) {
        CoUninitialize();
        return 1;
    }

    IWbemLocator* locator = nullptr;
    hr = CoCreateInstance(
        CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<void**>(&locator)
    );
    if (!CheckHr(logger, hr, L"CoCreateInstance(CLSID_WbemLocator)")) {
        CoUninitialize();
        return 1;
    }

    IWbemServices* services = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);
    locator->Release();

    if (!CheckHr(logger, hr, L"IWbemLocator::ConnectServer(ROOT\\CIMV2)")) {
        CoUninitialize();
        return 1;
    }

    hr = CoSetProxyBlanket(
        services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE
    );
    if (!CheckHr(logger, hr, L"CoSetProxyBlanket")) {
        services->Release();
        CoUninitialize();
        return 1;
    }

    EventQueue eventQueue;
    ProcessPathCache pathCache;
    std::thread workerThread([&] {
        ProcessEventWorker(eventQueue, pathCache, logger);
    });

    auto* startSink = new ProcessEventSink(true, eventQueue, logger);
    auto* stopSink = new ProcessEventSink(false, eventQueue, logger);

    BSTR wql = SysAllocString(L"WQL");
    BSTR startQuery = SysAllocString(L"SELECT * FROM Win32_ProcessStartTrace");
    BSTR stopQuery = SysAllocString(L"SELECT * FROM Win32_ProcessStopTrace");

    HRESULT hrStart = services->ExecNotificationQueryAsync(
        wql, startQuery, WBEM_FLAG_SEND_STATUS, nullptr, startSink
    );
    CheckHr(logger, hrStart, L"ExecNotificationQueryAsync(Win32_ProcessStartTrace)");

    HRESULT hrStop = services->ExecNotificationQueryAsync(
        wql, stopQuery, WBEM_FLAG_SEND_STATUS, nullptr, stopSink
    );
    CheckHr(logger, hrStop, L"ExecNotificationQueryAsync(Win32_ProcessStopTrace)");

    SysFreeString(wql);
    SysFreeString(startQuery);
    SysFreeString(stopQuery);

    if (FAILED(hrStart) && FAILED(hrStop)) {
        logger.Error(L"Neither event subscription succeeded. Exiting.");
        eventQueue.Stop();
        if (workerThread.joinable()) workerThread.join();
        startSink->Release();
        stopSink->Release();
        services->Release();
        CoUninitialize();
        return 1;
    }

    logger.Info(L"Monitoring process starts and stops with full paths. Press Enter to exit...");
    std::wstring line;
    std::getline(std::wcin, line);

    if (SUCCEEDED(hrStart)) {
        HRESULT hrCancelStart = services->CancelAsyncCall(startSink);
        CheckHr(logger, hrCancelStart, L"CancelAsyncCall(startSink)");
    }
    if (SUCCEEDED(hrStop)) {
        HRESULT hrCancelStop = services->CancelAsyncCall(stopSink);
        CheckHr(logger, hrCancelStop, L"CancelAsyncCall(stopSink)");
    }

    eventQueue.Stop();
    if (workerThread.joinable()) {
        workerThread.join();
    }

    startSink->Release();
    stopSink->Release();
    services->Release();
    CoUninitialize();
    return 0;
}