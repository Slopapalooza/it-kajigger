// Research only (gate review rerun R2, VM 165): asks the Application Information service for elevation directly,
// with the executable and the command line given as separate values, as CreateProcess allows. The question is what
// the elevation prompt then shows as the program's location, and which image Windows starts. Run as the signed-in
// standard user; it writes one JSON object to the file named by --out.
//
//   aicall.exe --exe <path> --cmd <command line> --out <json file> [--dir <folder>] [--start-flags 1]
#include <windows.h>
#include <stdio.h>
#include <rpc.h>
#include "appinfo_h.h"

void* __RPC_USER midl_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
void __RPC_USER midl_user_free(void* p) { HeapFree(GetProcessHeap(), 0, p); }

static double now_ms(void) {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULONGLONG t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (double)(t - 116444736000000000ULL) / 10000.0;
}

static void jstr(FILE* f, const wchar_t* s) {
    if (!s) { fputs("null", f); return; }
    fputc('"', f);
    for (; *s; s++) {
        wchar_t c = *s;
        if (c == L'"' || c == L'\\') { fputc('\\', f); fputc((char)c, f); }
        else if (c < 0x20) fprintf(f, "\\u%04x", (unsigned)c);
        else if (c < 0x80) fputc((char)c, f);
        else fprintf(f, "\\u%04x", (unsigned)c);
    }
    fputc('"', f);
}

int wmain(int argc, wchar_t** argv) {
    const wchar_t *exe = NULL, *cmd = NULL, *out = NULL, *dir = L"C:\\Windows\\System32";
    long start_flags = 1;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!wcscmp(argv[i], L"--exe")) exe = argv[i + 1];
        else if (!wcscmp(argv[i], L"--cmd")) cmd = argv[i + 1];
        else if (!wcscmp(argv[i], L"--out")) out = argv[i + 1];
        else if (!wcscmp(argv[i], L"--dir")) dir = argv[i + 1];
        else if (!wcscmp(argv[i], L"--start-flags")) start_flags = _wtol(argv[i + 1]);
    }
    if (!exe || !cmd || !out) { fputs("usage: aicall --exe <path> --cmd <line> --out <file>\n", stderr); return 2; }

    RPC_WSTR sb = NULL;
    RPC_BINDING_HANDLE h = NULL;
    RPC_STATUS st = RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, NULL, NULL, &sb);
    if (st == RPC_S_OK) { st = RpcBindingFromStringBindingW(sb, &h); RpcStringFreeW(&sb); }
    if (st == RPC_S_OK) {
        RPC_SECURITY_QOS qos = { RPC_C_SECURITY_QOS_VERSION, RPC_C_QOS_CAPABILITIES_DEFAULT, RPC_C_QOS_IDENTITY_STATIC, RPC_C_IMP_LEVEL_IMPERSONATE };
        st = RpcBindingSetAuthInfoExW(h, NULL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_AUTHN_WINNT, NULL, 0, &qos);
    }
    if (st == RPC_S_OK) st = RpcEpResolveBinding(h, LaunchAdminProcess_v1_0_c_ifspec);

    APP_STARTUP_INFO si; ZeroMemory(&si, sizeof si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    APP_PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof pi);
    long elevation_type = 0, rc = -1;
    unsigned long rpc_exception = 0;
    HWND fg = GetForegroundWindow();
    double t0 = now_ms(), t1 = 0;
    if (st == RPC_S_OK) {
        RpcTryExcept {
            rc = RAiLaunchAdminProcess(h, (wchar_t*)exe, (wchar_t*)cmd, start_flags, CREATE_UNICODE_ENVIRONMENT, (wchar_t*)dir,
                                       L"WinSta0\\Default", &si, (__int3264)(INT_PTR)fg, (long)INFINITE, &pi, &elevation_type);
        }
        RpcExcept(1) { rpc_exception = RpcExceptionCode(); }
        RpcEndExcept
        t1 = now_ms();
    }

    // The image the started process actually runs, from its process handle.
    wchar_t image[1024] = L"";
    DWORD n = ARRAYSIZE(image), exit_code = 0, waited = 0;
    BOOL have_image = FALSE;
    if (pi.ProcessHandle) {
        have_image = QueryFullProcessImageNameW((HANDLE)pi.ProcessHandle, 0, image, &n);
        waited = WaitForSingleObject((HANDLE)pi.ProcessHandle, 15000);
        GetExitCodeProcess((HANDLE)pi.ProcessHandle, &exit_code);
    }

    FILE* f = NULL;
    if (_wfopen_s(&f, out, L"wb") != 0 || !f) return 3;
    fputs("{\"exe\":", f); jstr(f, exe);
    fputs(",\"cmd\":", f); jstr(f, cmd);
    fprintf(f, ",\"binding_status\":%lu,\"rpc_exception\":%lu,\"rc\":%ld,\"elevation_type\":%ld", (unsigned long)st, rpc_exception, rc, elevation_type);
    fprintf(f, ",\"pid\":%ld,\"t0\":%.1f,\"t_return\":%.1f,\"foreground_hwnd\":%lld", pi.ProcessId, t0, t1, (long long)(INT_PTR)fg);
    fputs(",\"started_image\":", f); if (have_image) jstr(f, image); else fputs("null", f);
    fprintf(f, ",\"exited\":%s,\"exit_code\":%lu}", waited == WAIT_OBJECT_0 ? "true" : "false", exit_code);
    fclose(f);
    if (pi.ProcessHandle) CloseHandle((HANDLE)pi.ProcessHandle);
    if (pi.ThreadHandle) CloseHandle((HANDLE)pi.ThreadHandle);
    if (h) RpcBindingFree(&h);
    return 0;
}
