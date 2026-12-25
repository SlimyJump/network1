// Windows kernel driver process-start monitor.
// Build this file as part of a WDK kernel-mode driver project.

#include <ntddk.h>

namespace
{

VOID ProcessNotifyEx(
    PEPROCESS Process,
    HANDLE ProcessId,
    PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    // CreateInfo is non-null for process creation and null for process exit.
    if (CreateInfo == nullptr)
        return;

    if (CreateInfo->ImageFileName != nullptr)
    {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "applications: process started pid=%p parent=%p image=%wZ\n",
            ProcessId,
            CreateInfo->ParentProcessId,
            CreateInfo->ImageFileName);
    }
    else
    {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "applications: process started pid=%p parent=%p image=<unavailable>\n",
            ProcessId,
            CreateInfo->ParentProcessId);
    }
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    // Remove the callback before the driver unloads.
    PsSetCreateProcessNotifyRoutineEx(ProcessNotifyEx, TRUE);
}

} // namespace

extern "C"
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    DriverObject->DriverUnload = DriverUnload;

    const NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyEx, FALSE);
    if (!NT_SUCCESS(status))
    {
        DriverObject->DriverUnload = nullptr;
        return status;
    }

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "applications: process-start monitoring enabled\n");
    return STATUS_SUCCESS;
}
