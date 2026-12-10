// Research only (gate review rerun R2, variant N1, VM 165): measures how a path on a remapped drive letter resolves
// across logon sessions during a native UAC elevation. Drive-letter maps (subst / DefineDosDevice) are per logon
// session, so the same string (for example "T:\app.exe") can name different files in two sessions of one user.
//
// A standard user starts this tool, which:
//   --mode spawn : defines the drive letter in its own (the interactive) logon session, pointing at the "real"
//                  folder, then starts a copy of itself in a SECOND logon session of the same user, made with
//                  throwaway network-only credentials (as `runas /netonly` does), passing --mode inner.
//   --mode inner : defines the SAME letter in the second session, pointing at the "decoy" folder, then asks for
//                  elevation of the path with ShellExecuteExW(runas). The lab hand approves the prompt. It records
//                  which file Windows actually started (QueryFullProcessImageNameW on the elevated process).
// The spawn side then reopens the same path in the interactive session and records which file it sees. The three
// answers (prompt, started image, interactive re-check) decide which token the product's same-file check must use.
//
//   sessmap.exe --mode spawn --letter T --real <dir> --decoy <dir> --file "T:\app.exe" --params "<args>" --out <json>
//   sessmap.exe --mode inner --letter T --decoy <dir> --file "T:\app.exe" --params "<args>" --out <json>
//
// The credentials passed to CreateProcessWithLogonW are a fixed throwaway string with LOGON_NETCREDENTIALS_ONLY:
// the process still runs as the calling user locally, only in a new logon session, so no real account is used.

#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

#ifndef LOGON_NETCREDENTIALS_ONLY
#define LOGON_NETCREDENTIALS_ONLY 0x00000002
#endif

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

// The logon session id (AuthenticationId) of this process, as "hi:lo", to show the two sessions differ.
static void auth_id(wchar_t* out, size_t n) {
    HANDLE tok = NULL;
    out[0] = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_STATISTICS ts;
        DWORD got = 0;
        if (GetTokenInformation(tok, TokenStatistics, &ts, sizeof ts, &got)) {
            _snwprintf_s(out, n, _TRUNCATE, L"%lx:%lx", (unsigned long)ts.AuthenticationId.HighPart,
                         (unsigned long)ts.AuthenticationId.LowPart);
        }
        CloseHandle(tok);
    }
}

// What the drive letter currently maps to in this logon session (QueryDosDevice), or empty if undefined.
static void query_letter(const wchar_t* letter, wchar_t* out, size_t n) {
    out[0] = 0;
    QueryDosDeviceW(letter, out, (DWORD)n);
}

// The file the string resolves to in this logon session, by opening it and reading the final path. Empty on failure
// (the caller also records the error).
static DWORD resolve_path(const wchar_t* file, wchar_t* out, size_t n) {
    out[0] = 0;
    HANDLE h = CreateFileW(file, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD r = GetFinalPathNameByHandleW(h, out, (DWORD)n, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    return r ? 0 : GetLastError();
}

static const wchar_t* arg(int argc, wchar_t** argv, const wchar_t* name, const wchar_t* def) {
    for (int i = 1; i + 1 < argc; i++)
        if (!wcscmp(argv[i], name)) return argv[i + 1];
    return def;
}

// --mode inner: define the letter -> decoy in THIS (second) logon session, then ask for elevation of the path and
// record which image Windows started.
static int inner(int argc, wchar_t** argv) {
    const wchar_t* letter = arg(argc, argv, L"--letter", L"T:");
    const wchar_t* decoy = arg(argc, argv, L"--decoy", NULL);
    const wchar_t* file = arg(argc, argv, L"--file", NULL);
    const wchar_t* params = arg(argc, argv, L"--params", L"");
    const wchar_t* out = arg(argc, argv, L"--out", NULL);
    if (!decoy || !file || !out) return 2;

    wchar_t aid[64];
    auth_id(aid, 64);
    BOOL defined = DefineDosDeviceW(DDD_NO_BROADCAST_SYSTEM, letter, decoy);
    DWORD define_err = defined ? 0 : GetLastError();

    wchar_t qdd[2048], resolved[2048];
    query_letter(letter, qdd, 2048);
    DWORD resolve_err = resolve_path(file, resolved, 2048);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SHELLEXECUTEINFOW sei;
    ZeroMemory(&sei, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = file;
    sei.lpParameters = (params && params[0]) ? params : NULL;
    sei.nShow = SW_SHOWNORMAL;
    BOOL ok = ShellExecuteExW(&sei);
    DWORD exec_err = ok ? 0 : GetLastError();

    wchar_t started[2048] = L"";
    BOOL have_started = FALSE;
    DWORD pid = 0, exited = 0, exit_code = 0;
    if (ok && sei.hProcess) {
        DWORD n = ARRAYSIZE(started);
        have_started = QueryFullProcessImageNameW(sei.hProcess, 0, started, &n);
        pid = GetProcessId(sei.hProcess);
        exited = (WaitForSingleObject(sei.hProcess, 60000) == WAIT_OBJECT_0);
        if (exited) GetExitCodeProcess(sei.hProcess, &exit_code);
        CloseHandle(sei.hProcess);
    }

    FILE* f = NULL;
    if (_wfopen_s(&f, out, L"wb") != 0 || !f) return 3;
    fputs("{\"inner_auth_id\":", f); jstr(f, aid);
    fputs(",\"define_decoy_ok\":", f); fputs(defined ? "true" : "false", f);
    fprintf(f, ",\"define_err\":%lu", define_err);
    fputs(",\"l2_querydosdevice\":", f); jstr(f, qdd);
    fputs(",\"l2_resolves\":", f); jstr(f, resolved);
    fprintf(f, ",\"l2_resolve_err\":%lu", resolve_err);
    fputs(",\"shellexec_ok\":", f); fputs(ok ? "true" : "false", f);
    fprintf(f, ",\"shellexec_err\":%lu", exec_err);
    fputs(",\"started_image\":", f); if (have_started) jstr(f, started); else fputs("null", f);
    fprintf(f, ",\"pid\":%lu,\"exited\":%s,\"exit_code\":%lu}", pid, exited ? "true" : "false", exit_code);
    fclose(f);
    return 0;
}

// --mode spawn: define the letter -> real here (the interactive session), start a copy in a second logon session
// that aims the same letter at the decoy, then reopen the path here to show which file the interactive session sees.
static int spawn(int argc, wchar_t** argv) {
    const wchar_t* letter = arg(argc, argv, L"--letter", L"T:");
    const wchar_t* real = arg(argc, argv, L"--real", NULL);
    const wchar_t* decoy = arg(argc, argv, L"--decoy", NULL);
    const wchar_t* file = arg(argc, argv, L"--file", NULL);
    const wchar_t* params = arg(argc, argv, L"--params", L"");
    const wchar_t* out = arg(argc, argv, L"--out", NULL);
    if (!real || !decoy || !file || !out) return 2;

    wchar_t aid[64];
    auth_id(aid, 64);
    BOOL defined = DefineDosDeviceW(DDD_NO_BROADCAST_SYSTEM, letter, real);
    DWORD define_err = defined ? 0 : GetLastError();
    wchar_t qdd[2048];
    query_letter(letter, qdd, 2048);

    wchar_t self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wchar_t inner_out[MAX_PATH * 2];
    _snwprintf_s(inner_out, ARRAYSIZE(inner_out), _TRUNCATE, L"%s.inner.json", out);

    // Command line for the second-session copy. The credentials are a throwaway string with network-only logon, so
    // the copy runs as this same user in a new logon session.
    wchar_t cmd[4096];
    _snwprintf_s(cmd, ARRAYSIZE(cmd), _TRUNCATE,
                 L"\"%s\" --mode inner --letter %s --decoy \"%s\" --file \"%s\" --params \"%s\" --out \"%s\"",
                 self, letter, decoy, file, params, inner_out);

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    si.lpDesktop = (LPWSTR)L"WinSta0\\Default";
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof pi);
    BOOL created = CreateProcessWithLogonW(L"n1-throwaway", L".", L"n1-throwaway-not-a-real-credential",
                                           LOGON_NETCREDENTIALS_ONLY, self, cmd,
                                           CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
    DWORD create_err = created ? 0 : GetLastError();
    if (created) {
        WaitForSingleObject(pi.hProcess, 180000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    // Reopen the path in this (interactive) logon session: which file does a naive re-check see?
    wchar_t interactive[2048];
    DWORD interactive_err = resolve_path(file, interactive, 2048);

    // Read the inner result back as raw JSON.
    char* inner_raw = NULL;
    long inner_len = 0;
    FILE* inf = NULL;
    if (_wfopen_s(&inf, inner_out, L"rb") == 0 && inf) {
        fseek(inf, 0, SEEK_END);
        inner_len = ftell(inf);
        fseek(inf, 0, SEEK_SET);
        if (inner_len > 0 && inner_len < 1 << 20) {
            inner_raw = (char*)malloc((size_t)inner_len + 1);
            if (inner_raw) { fread(inner_raw, 1, (size_t)inner_len, inf); inner_raw[inner_len] = 0; }
        }
        fclose(inf);
    }

    // Leave the letter clean in the interactive session.
    DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_NO_BROADCAST_SYSTEM, letter, real);

    FILE* f = NULL;
    if (_wfopen_s(&f, out, L"wb") != 0 || !f) return 3;
    fputs("{\"outer_auth_id\":", f); jstr(f, aid);
    fputs(",\"letter\":", f); jstr(f, letter);
    fputs(",\"define_real_ok\":", f); fputs(defined ? "true" : "false", f);
    fprintf(f, ",\"define_err\":%lu", define_err);
    fputs(",\"interactive_querydosdevice\":", f); jstr(f, qdd);
    fputs(",\"interactive_resolves\":", f); jstr(f, interactive);
    fprintf(f, ",\"interactive_resolve_err\":%lu", interactive_err);
    fputs(",\"create_process_ok\":", f); fputs(created ? "true" : "false", f);
    fprintf(f, ",\"create_process_err\":%lu", create_err);
    fputs(",\"inner\":", f);
    if (inner_raw) fputs(inner_raw, f); else fputs("null", f);
    fputc('}', f);
    fclose(f);
    free(inner_raw);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    const wchar_t* mode = arg(argc, argv, L"--mode", L"spawn");
    if (!wcscmp(mode, L"inner")) return inner(argc, argv);
    return spawn(argc, argv);
}
