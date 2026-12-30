#define _WIN32_DCOM
#define _WIN32_WINNT 0x0600
#include <iostream>
#include <iomanip>
#include <sstream>
#include <string>
#include <unordered_map>
#include <mutex>
#include <windows.h>
#include <wbemidl.h>
#include <comdef.h>

static std::wstring FormatHr(HRESULT hr) {
    _com_error err(hr);
    std::wostringstream oss;
    oss << L"0x" << std::hex << std::uppercase << std::setw(8) << std::setfill(L'0')
        << static_cast<unsigned long>(hr) << L" (" << err.ErrorMessage() << L")";
    return oss.str();
}

static bool CheckHr(HRESULT hr, const wchar_t* step) {
    if (FAILED(hr)) {
        std::wcerr << L"[ERROR] " << step << L" failed: " << FormatHr(hr) << L"\n";
        return false;
    }
    std::wcout << L"[OK] " << step << L" (" << FormatHr(hr) << L")\n";
    return true;
}

static std::wstring GetExecutablePathByPid(DWORD pid, DWORD& outWin32Error) {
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

class ProcessPathCache {
    std::mutex m_mutex;
    std::unordered_map<DWORD, std::wstring> m_paths;

public:
    void Store(DWORD pid, const std::wstring& fullPath) {
        std::lock_guard<std::mutex> lock(m_mutex);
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

class ProcessEventSink : public IWbemObjectSink {
    LONG m_refCount{1};
    bool m_isStartEvent;
    ProcessPathCache& m_pathCache;

public:
    ProcessEventSink(bool isStartEvent, ProcessPathCache& pathCache)
        : m_isStartEvent(isStartEvent), m_pathCache(pathCache) {}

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
        for (long i = 0; i < objectCount; ++i) {
            IWbemClassObject* obj = objectArray[i];
            if (!obj) {
                std::wcerr << L"[WARN] Indicate received null IWbemClassObject at index " << i << L"\n";
                continue;
            }

            _variant_t varName, varPid, varExit;
            std::wstring name = L"<unknown>";
            long pidSigned = 0;

            HRESULT hrName = obj->Get(L"ProcessName", 0, &varName, nullptr, nullptr);
            if (SUCCEEDED(hrName) && varName.vt == VT_BSTR && varName.bstrVal) {
                name = varName.bstrVal;
            } else if (FAILED(hrName)) {
                std::wcerr << L"[WARN] Get(ProcessName) failed: " << FormatHr(hrName) << L"\n";
            }

            HRESULT hrPid = obj->Get(L"ProcessID", 0, &varPid, nullptr, nullptr);
            if (SUCCEEDED(hrPid) && (varPid.vt == VT_I4 || varPid.vt == VT_UI4)) {
                pidSigned = varPid.lVal;
            } else if (FAILED(hrPid)) {
                std::wcerr << L"[WARN] Get(ProcessID) failed: " << FormatHr(hrPid) << L"\n";
            }

            DWORD pid = static_cast<DWORD>(pidSigned);

            if (m_isStartEvent) {
                DWORD win32Err = ERROR_SUCCESS;
                std::wstring fullPath = GetExecutablePathByPid(pid, win32Err);
                if (win32Err == ERROR_SUCCESS) {
                    m_pathCache.Store(pid, fullPath);
                    std::wcout << L"[STARTED] " << name << L" (PID " << pid
                               << L") -> " << fullPath << L"\n";
                } else {
                    std::wcout << L"[STARTED] " << name << L" (PID " << pid
                               << L") -> <path unavailable, Win32 error " << win32Err << L">\n";
                }
            } else {
                long exitCode = 0;
                HRESULT hrExit = obj->Get(L"ExitStatus", 0, &varExit, nullptr, nullptr);
                if (SUCCEEDED(hrExit) && (varExit.vt == VT_I4 || varExit.vt == VT_UI4)) {
                    exitCode = varExit.lVal;
                } else if (FAILED(hrExit)) {
                    std::wcerr << L"[WARN] Get(ExitStatus) failed: " << FormatHr(hrExit) << L"\n";
                }

                std::wstring cachedPath;
                if (m_pathCache.Take(pid, cachedPath)) {
                    std::wcout << L"[STOPPED] " << name << L" (PID " << pid
                               << L", Exit: " << exitCode << L") -> " << cachedPath << L"\n";
                } else {
                    std::wcout << L"[STOPPED] " << name << L" (PID " << pid
                               << L", Exit: " << exitCode << L") -> <path not cached>\n";
                }
            }
        }
        return WBEM_S_NO_ERROR;
    }

    HRESULT STDMETHODCALLTYPE SetStatus(long flags, HRESULT hResult, BSTR strParam, IWbemClassObject*) override {
        std::wcout << L"[WMI STATUS] event="
                   << (m_isStartEvent ? L"StartTrace" : L"StopTrace")
                   << L" flags=" << flags
                   << L" hr=" << FormatHr(hResult);
        if (strParam) {
            std::wcout << L" detail=" << strParam;
        }
        std::wcout << L"\n";
        return WBEM_S_NO_ERROR;
    }
};

int wmain() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (!CheckHr(hr, L"CoInitializeEx")) return 1;

    hr = CoInitializeSecurity(
        nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE, nullptr
    );
    if (!CheckHr(hr, L"CoInitializeSecurity")) {
        CoUninitialize();
        return 1;
    }

    IWbemLocator* locator = nullptr;
    hr = CoCreateInstance(
        CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<void**>(&locator)
    );
    if (!CheckHr(hr, L"CoCreateInstance(CLSID_WbemLocator)")) {
        CoUninitialize();
        return 1;
    }

    IWbemServices* services = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);
    locator->Release();

    if (!CheckHr(hr, L"IWbemLocator::ConnectServer(ROOT\\CIMV2)")) {
        CoUninitialize();
        return 1;
    }

    hr = CoSetProxyBlanket(
        services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE
    );
    if (!CheckHr(hr, L"CoSetProxyBlanket")) {
        services->Release();
        CoUninitialize();
        return 1;
    }

    ProcessPathCache pathCache;
    auto* startSink = new ProcessEventSink(true, pathCache);
    auto* stopSink = new ProcessEventSink(false, pathCache);

    BSTR wql = SysAllocString(L"WQL");
    BSTR startQuery = SysAllocString(L"SELECT * FROM Win32_ProcessStartTrace");
    BSTR stopQuery = SysAllocString(L"SELECT * FROM Win32_ProcessStopTrace");

    HRESULT hrStart = services->ExecNotificationQueryAsync(
        wql, startQuery, WBEM_FLAG_SEND_STATUS, nullptr, startSink
    );
    CheckHr(hrStart, L"ExecNotificationQueryAsync(Win32_ProcessStartTrace)");

    HRESULT hrStop = services->ExecNotificationQueryAsync(
        wql, stopQuery, WBEM_FLAG_SEND_STATUS, nullptr, stopSink
    );
    CheckHr(hrStop, L"ExecNotificationQueryAsync(Win32_ProcessStopTrace)");

    SysFreeString(wql);
    SysFreeString(startQuery);
    SysFreeString(stopQuery);

    if (FAILED(hrStart) && FAILED(hrStop)) {
        std::wcerr << L"[FATAL] Neither event subscription succeeded. Exiting.\n";
        startSink->Release();
        stopSink->Release();
        services->Release();
        CoUninitialize();
        return 1;
    }

    std::wcout << L"Monitoring process starts and stops with full paths. Press Enter to exit...\n";
    std::wstring line;
    std::getline(std::wcin, line);

    if (SUCCEEDED(hrStart)) {
        HRESULT hrCancelStart = services->CancelAsyncCall(startSink);
        CheckHr(hrCancelStart, L"CancelAsyncCall(startSink)");
    }
    if (SUCCEEDED(hrStop)) {
        HRESULT hrCancelStop = services->CancelAsyncCall(stopSink);
        CheckHr(hrCancelStop, L"CancelAsyncCall(stopSink)");
    }

    startSink->Release();
    stopSink->Release();
    services->Release();
    CoUninitialize();
    return 0;
}