#define _WIN32_DCOM
#include <iostream>
#include <string>
#include <windows.h>
#include <wbemidl.h>
#include <comdef.h>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")

class ProcessEventSink : public IWbemObjectSink {
    LONG m_refCount{1};
    bool m_isStartEvent;

public:
    explicit ProcessEventSink(bool isStartEvent) : m_isStartEvent(isStartEvent) {}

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
            if (!obj) continue;

            _variant_t varName, varPid, varExit;
            std::wstring name = L"<unknown>";
            long pid = 0;

            if (SUCCEEDED(obj->Get(L"ProcessName", 0, &varName, nullptr, nullptr)) && varName.vt == VT_BSTR) {
                name = varName.bstrVal;
            }
            if (SUCCEEDED(obj->Get(L"ProcessID", 0, &varPid, nullptr, nullptr))) {
                pid = varPid.lVal;
            }

            if (m_isStartEvent) {
                std::wcout << L"STARTED: " << name << L" (PID " << pid << L")\n";
            } else {
                long exitCode = 0;
                if (SUCCEEDED(obj->Get(L"ExitStatus", 0, &varExit, nullptr, nullptr))) {
                    exitCode = varExit.lVal;
                }
                std::wcout << L"STOPPED: " << name << L" (PID " << pid << L", Exit: " << exitCode << L")\n";
            }
        }
        return WBEM_S_NO_ERROR;
    }

    HRESULT STDMETHODCALLTYPE SetStatus(long, HRESULT, BSTR, IWbemClassObject*) override {
        return WBEM_S_NO_ERROR;
    }
};

int wmain() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return 1;

    hr = CoInitializeSecurity(
        nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE, nullptr
    );
    if (FAILED(hr)) {
        CoUninitialize();
        return 1;
    }

    IWbemLocator* locator = nullptr;
    hr = CoCreateInstance(
        CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<void**>(&locator)
    );
    if (FAILED(hr)) {
        CoUninitialize();
        return 1;
    }

    IWbemServices* services = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);
    locator->Release();

    if (FAILED(hr)) {
        CoUninitialize();
        return 1;
    }

    CoSetProxyBlanket(
        services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE
    );

    auto* startSink = new ProcessEventSink(true);
    auto* stopSink = new ProcessEventSink(false);

    BSTR wql = SysAllocString(L"WQL");
    BSTR startQuery = SysAllocString(L"SELECT * FROM Win32_ProcessStartTrace");
    BSTR stopQuery = SysAllocString(L"SELECT * FROM Win32_ProcessStopTrace");

    services->ExecNotificationQueryAsync(wql, startQuery, WBEM_FLAG_SEND_STATUS, nullptr, startSink);
    services->ExecNotificationQueryAsync(wql, stopQuery, WBEM_FLAG_SEND_STATUS, nullptr, stopSink);

    SysFreeString(wql);
    SysFreeString(startQuery);
    SysFreeString(stopQuery);

    std::wcout << L"Monitoring process starts and stops in C++. Press Enter to exit...\n";
    std::wstring line;
    std::getline(std::wcin, line);

    services->CancelAsyncCall(startSink);
    services->CancelAsyncCall(stopSink);

    startSink->Release();
    stopSink->Release();
    services->Release();
    CoUninitialize();
    return 0;
}