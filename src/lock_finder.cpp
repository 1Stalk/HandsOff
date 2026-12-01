#include "lock_finder.h"
#include <restartmanager.h>
#include <winternl.h>

namespace HandsOff {

namespace {

constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);
constexpr ULONG kSystemExtendedHandleInformation = 64;

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};

using PFN_NtQuerySystemInformation = NTSTATUS(NTAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

// Watchdog thread for GetFinalPathNameByHandleW so blocking pipes/drivers never hang Explorer.
// Never uses TerminateThread (which would orphan heap/loader locks).
class SafePathResolver {
public:
    static SafePathResolver& Instance() {
        static SafePathResolver inst;
        return inst;
    }

    bool QueryFilePath(HANDLE hDup, std::wstring& outPath, bool& outTimedOut) {
        outTimedOut = false;
        SlimLockGuard lock(mutex_);
        EnsureWorker();
        if (!hWorker_ || !ctx_) return false;

        ctx_->currentHandle = hDup;
        ctx_->resultLen = 0;
        ResetEvent(ctx_->hDoneEvent);
        SetEvent(ctx_->hWorkEvent);

        if (WaitForSingleObject(ctx_->hDoneEvent, 4) == WAIT_OBJECT_0) {
            if (ctx_->resultLen > 0 && ctx_->resultLen < 1020) {
                outPath.assign(ctx_->resultBuf, ctx_->resultLen);
                return true;
            }
            return false;
        }

        outTimedOut = true;
        CancelSynchronousIo(hWorker_);
        if (WaitForSingleObject(ctx_->hDoneEvent, 2) != WAIT_OBJECT_0) {
            ctx_->abandoned.store(true);
            SetEvent(ctx_->hWorkEvent);
            CloseHandle(hWorker_);
            hWorker_ = nullptr;
            ctx_ = nullptr;
        }
        return false;
    }

    void Shutdown() {
        SlimLockGuard lock(mutex_);
        if (hWorker_ && ctx_) {
            ctx_->abandoned.store(true);
            SetEvent(ctx_->hWorkEvent);
            WaitForSingleObject(hWorker_, 500);
            CloseHandle(hWorker_);
            hWorker_ = nullptr;
            ctx_ = nullptr;
        }
    }

private:
    struct WorkerContext {
        HANDLE hWorkEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        HANDLE hDoneEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE currentHandle = nullptr;
        DWORD resultLen = 0;
        wchar_t resultBuf[1024] = {};
        std::atomic<bool> abandoned{ false };

        ~WorkerContext() {
            if (hWorkEvent) CloseHandle(hWorkEvent);
            if (hDoneEvent) CloseHandle(hDoneEvent);
        }
    };

    void EnsureWorker() {
        if (!hWorker_) {
            ctx_ = new (std::nothrow) WorkerContext();
            if (!ctx_) return;
            hWorker_ = CreateThread(nullptr, 0, &WorkerProc, ctx_, 0, nullptr);
            if (!hWorker_) {
                delete ctx_;
                ctx_ = nullptr;
            }
        }
    }

    static DWORD WINAPI WorkerProc(LPVOID param) {
        auto* c = static_cast<WorkerContext*>(param);
        while (WaitForSingleObject(c->hWorkEvent, INFINITE) == WAIT_OBJECT_0) {
            if (c->abandoned.load()) break;
            HANDLE h = c->currentHandle;
            c->resultLen = 0;
            if (h && h != INVALID_HANDLE_VALUE) {
                DWORD ft = GetFileType(h);
                if (!c->abandoned.load() && ft == FILE_TYPE_DISK) {
                    DWORD len = GetFinalPathNameByHandleW(h, c->resultBuf, 1020, FILE_NAME_NORMALIZED);
                    if (len > 0 && len < 1020) {
                        c->resultLen = len;
                    }
                }
            }
            if (c->abandoned.load()) break;
            SetEvent(c->hDoneEvent);
        }
        delete c;
        return 0;
    }

    SlimMutex mutex_;
    HANDLE hWorker_ = nullptr;
    WorkerContext* ctx_ = nullptr;
};

USHORT GetFileObjectTypeIndex(const SYSTEM_HANDLE_INFORMATION_EX* info) {
    static USHORT cachedIdx = 0;
    if (cachedIdx != 0) return cachedIdx;

    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    HANDLE hDummy = CreateFileW(
        sysDir, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hDummy == INVALID_HANDLE_VALUE) return 0;

    ULONG_PTR myPid = GetCurrentProcessId();
    ULONG_PTR myHandle = reinterpret_cast<ULONG_PTR>(hDummy);
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& e = info->Handles[i];
        if (e.UniqueProcessId == myPid && e.HandleValue == myHandle) {
            cachedIdx = e.ObjectTypeIndex;
            break;
        }
    }
    CloseHandle(hDummy);
    return cachedIdx;
}

std::wstring NormalizeTargetDosPath(const std::wstring& inputPath, bool& outIsDirectory) {
    outIsDirectory = false;
    std::wstring clean = TrimTrailingSlashes(StripExtendedPathPrefix(inputPath));
    if (clean.empty()) return clean;

    DWORD attrs = GetFileAttributesW(clean.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        outIsDirectory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }

    HANDLE h = CreateFileW(
        clean.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        wchar_t buf[1024];
        DWORD len = GetFinalPathNameByHandleW(h, buf, 1020, FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (len > 0 && len < 1020) {
            return TrimTrailingSlashes(StripExtendedPathPrefix(std::wstring(buf, len)));
        }
    }

    wchar_t fullBuf[1024];
    DWORD fullLen = GetFullPathNameW(clean.c_str(), 1020, fullBuf, nullptr);
    if (fullLen > 0 && fullLen < 1020) {
        return TrimTrailingSlashes(StripExtendedPathPrefix(std::wstring(fullBuf, fullLen)));
    }
    return clean;
}

bool MatchesTargetOrInsideDirectory(
    const std::wstring& candidateDosPath,
    const std::wstring& targetDosPath,
    bool targetIsDirectory,
    std::wstring& outRelativeSubPath)
{
    outRelativeSubPath.clear();
    std::wstring cand = TrimTrailingSlashes(StripExtendedPathPrefix(candidateDosPath));
    if (EqualsCaseInsensitive(cand, targetDosPath)) return true;

    if (targetIsDirectory && cand.size() > targetDosPath.size() + 1 &&
        StartsWithCaseInsensitive(cand, targetDosPath))
    {
        wchar_t sep = cand[targetDosPath.size()];
        if (sep == L'\\' || sep == L'/') {
            outRelativeSubPath = cand.substr(targetDosPath.size() + 1);
            return true;
        }
    }
    return false;
}

std::wstring ExtractFileName(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? path : path.substr(pos + 1);
}

bool QueryProcessImagePath(DWORD pid, std::wstring& outPath) {
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return false;
    wchar_t buf[1024];
    DWORD len = 1020;
    bool ok = (QueryFullProcessImageNameW(hProc, 0, buf, &len) != FALSE);
    if (ok) outPath.assign(buf, len);
    CloseHandle(hProc);
    return ok;
}

void EnableDebugPrivilege() {
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    InitOnceExecuteOnce(&once, [](PINIT_ONCE, PVOID, PVOID*) -> BOOL {
        HANDLE hToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) return TRUE;
        TOKEN_PRIVILEGES tp = {};
        if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(hToken);
        return TRUE;
    }, nullptr, nullptr);
}

bool IsCriticalSystemProcess(DWORD pid, const std::wstring& procName) {
    if (pid <= 4) return true;
    static constexpr const wchar_t* kCritical[] = {
        L"system", L"smss.exe", L"csrss.exe", L"wininit.exe",
        L"services.exe", L"lsass.exe", L"svchost.exe", L"winlogon.exe",
        L"dwm.exe", L"fontdrvhost.exe", L"memory compression", L"registry",
        L"spoolsv.exe", L"searchindexer.exe", L"msmpeng.exe",
        L"sihost.exe", L"taskhostw.exe", L"runtimebroker.exe",
        L"startmenuexperiencehost.exe", L"shellexperiencehost.exe",
        L"searchhost.exe", L"textinputhost.exe", L"ctfmon.exe",
        L"audiodg.exe", L"dllhost.exe", L"conhost.exe", L"wmiprvse.exe"
    };
    for (const wchar_t* name : kCritical) {
        if (_wcsicmp(procName.c_str(), name) == 0) return true;
    }
    return false;
}

bool IsPipeHeavySystemProcess(const std::wstring& exeName) {
    static constexpr const wchar_t* kSkip[] = {
        L"csrss.exe", L"lsass.exe", L"services.exe", L"smss.exe", L"wininit.exe", L"dwm.exe"
    };
    for (const wchar_t* name : kSkip) {
        if (_wcsicmp(exeName.c_str(), name) == 0) return true;
    }
    return false;
}

HWND FindMainWindowForPid(DWORD pid) {
    struct EnumCtx { DWORD pid; HWND hwnd; } ctx{ pid, nullptr };
    EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
        auto* c = reinterpret_cast<EnumCtx*>(lParam);
        DWORD winPid = 0;
        GetWindowThreadProcessId(hwnd, &winPid);
        if (winPid == c->pid && IsWindowVisible(hwnd) && GetWindow(hwnd, GW_OWNER) == nullptr) {
            DWORD_PTR len = 0;
            if (SendMessageTimeoutW(hwnd, WM_GETTEXTLENGTH, 0, 0, SMTO_ABORTIFHUNG | SMTO_NORMAL, 12, &len) && len > 0) {
                c->hwnd = hwnd;
                return FALSE;
            }
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));
    return ctx.hwnd;
}

std::wstring GetFriendlyAppDescription(HWND mainWindow, const std::wstring& imagePath, const std::wstring& fallbackName) {
    if (!imagePath.empty()) {
        DWORD dummy = 0;
        DWORD verSize = GetFileVersionInfoSizeW(imagePath.c_str(), &dummy);
        if (verSize > 0) {
            std::vector<BYTE> verBuf(verSize);
            if (GetFileVersionInfoW(imagePath.c_str(), 0, verSize, verBuf.data())) {
                struct LANGANDCODEPAGE { WORD wLanguage; WORD wCodePage; }* lpTrans = nullptr;
                UINT cbTrans = 0;
                if (VerQueryValueW(verBuf.data(), L"\\VarFileInfo\\Translation",
                                   reinterpret_cast<LPVOID*>(&lpTrans), &cbTrans) &&
                    cbTrans >= sizeof(LANGANDCODEPAGE))
                {
                    std::wstring subBlock = L"\\StringFileInfo\\";
                    AppendHex4(subBlock, lpTrans[0].wLanguage);
                    AppendHex4(subBlock, lpTrans[0].wCodePage);
                    subBlock += L"\\FileDescription";
                    LPWSTR desc = nullptr;
                    UINT descLen = 0;
                    if (VerQueryValueW(verBuf.data(), subBlock.c_str(), reinterpret_cast<LPVOID*>(&desc), &descLen) &&
                        desc && descLen > 1 && wcslen(desc) > 0)
                    {
                        return std::wstring(desc);
                    }
                }
            }
        }
    }

    if (mainWindow) {
        wchar_t title[256] = {};
        DWORD_PTR copied = 0;
        if (SendMessageTimeoutW(mainWindow, WM_GETTEXT, 250, reinterpret_cast<LPARAM>(title),
                                SMTO_ABORTIFHUNG | SMTO_NORMAL, 15, &copied) &&
            copied > 0)
        {
            return std::wstring(title);
        }
    }
    return fallbackName;
}

template <typename Callback>
void ScanKernelFileHandles(
    const std::wstring& normTarget,
    bool isDirectory,
    bool ignoreCurrentProcess,
    const std::vector<DWORD>& filterPids,
    Callback&& onMatch,
    bool* outSawAccessDenied = nullptr)
{
    if (outSawAccessDenied) *outSawAccessDenied = false;
    static auto NtQuerySysInfo = reinterpret_cast<PFN_NtQuerySystemInformation>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (!NtQuerySysInfo) return;

    ULONG bufSize = 2 * 1024 * 1024;
    std::vector<BYTE> buffer(bufSize);
    ULONG returnLen = 0;
    NTSTATUS status = kStatusInfoLengthMismatch;

    for (int attempt = 0; attempt < 6; ++attempt) {
        status = NtQuerySysInfo(kSystemExtendedHandleInformation, buffer.data(), bufSize, &returnLen);
        if (status != kStatusInfoLengthMismatch) break;
        bufSize = (returnLen > bufSize) ? (returnLen + 512 * 1024) : (bufSize * 2);
        buffer.resize(bufSize);
    }
    if (status < 0) return;

    const auto* handleInfo = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX*>(buffer.data());
    USHORT fileTypeIdx = GetFileObjectTypeIndex(handleInfo);
    DWORD currentPid = GetCurrentProcessId();

    struct PidHandleEntry {
        DWORD pid;
        ULONG_PTR handleValue;
    };
    std::vector<PidHandleEntry> pidHandles;
    pidHandles.reserve(256);

    for (ULONG_PTR i = 0; i < handleInfo->NumberOfHandles; ++i) {
        const auto& e = handleInfo->Handles[i];
        if (fileTypeIdx != 0 && e.ObjectTypeIndex != fileTypeIdx) continue;
        DWORD pid = static_cast<DWORD>(e.UniqueProcessId);
        if (pid <= 4) continue;
        if (ignoreCurrentProcess && pid == currentPid) continue;
        if (!filterPids.empty() &&
            std::find(filterPids.begin(), filterPids.end(), pid) == filterPids.end())
        {
            continue;
        }
        pidHandles.push_back({ pid, e.HandleValue });
    }

    std::sort(pidHandles.begin(), pidHandles.end(), [](const PidHandleEntry& a, const PidHandleEntry& b) {
        return a.pid < b.pid;
    });

    struct PidHandleGroup {
        DWORD pid = 0;
        bool isCritical = false;
        bool isSessionZero = false;
        size_t startIdx = 0;
        size_t endIdx = 0;
    };
    std::vector<PidHandleGroup> groups;
    groups.reserve(128);

    for (size_t idx = 0; idx < pidHandles.size();) {
        DWORD pid = pidHandles[idx].pid;
        size_t end = idx + 1;
        while (end < pidHandles.size() && pidHandles[end].pid == pid) {
            ++end;
        }

        bool isCritical = false;
        DWORD sessionId = 1;
        if (ProcessIdToSessionId(pid, &sessionId) == FALSE) {
            sessionId = 1;
        }
        if (filterPids.empty()) {
            std::wstring imgPath;
            if (QueryProcessImagePath(pid, imgPath)) {
                std::wstring exeName = ExtractFileName(imgPath);
                if (IsPipeHeavySystemProcess(exeName)) {
                    idx = end;
                    continue;
                }
                isCritical = IsCriticalSystemProcess(pid, exeName);
            }
        }
        groups.push_back({ pid, isCritical, sessionId == 0, idx, end });
        idx = end;
    }

    // Scan interactive non-critical processes first, then Session 0 non-critical services,
    // and only fall back to critical system services (e.g. svchost.exe) if nothing matched.
    std::stable_sort(groups.begin(), groups.end(), [](const PidHandleGroup& a, const PidHandleGroup& b) {
        if (a.isCritical != b.isCritical) return !a.isCritical;
        if (a.isSessionZero != b.isSessionZero) return !a.isSessionZero;
        return false;
    });

    HANDLE hSelf = GetCurrentProcess();
    size_t totalMatches = 0;

    auto scanRange = [&](bool criticalPass, int maxProcTimeouts, int maxPassTimeouts, DWORD budgetMs) {
        int passTimeouts = 0;
        DWORD passStart = GetTickCount();

        for (const auto& g : groups) {
            if (g.isCritical != criticalPass) continue;
            if (passTimeouts >= maxPassTimeouts) break;
            if ((GetTickCount() - passStart) >= budgetMs) break;

            HANDLE hProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, g.pid);
            if (!hProc) {
                if (outSawAccessDenied && GetLastError() == ERROR_ACCESS_DENIED) {
                    *outSawAccessDenied = true;
                }
                continue;
            }

            int procTimeouts = 0;
            for (size_t k = g.startIdx; k < g.endIdx; ++k) {
                ULONG_PTR hVal = pidHandles[k].handleValue;
                HANDLE hDup = nullptr;
                if (DuplicateHandle(hProc, reinterpret_cast<HANDLE>(hVal), hSelf, &hDup, 0, FALSE, 0)) {
                    std::wstring resolvedPath;
                    bool timedOut = false;
                    if (SafePathResolver::Instance().QueryFilePath(hDup, resolvedPath, timedOut)) {
                        std::wstring relPath;
                        if (MatchesTargetOrInsideDirectory(resolvedPath, normTarget, isDirectory, relPath)) {
                            onMatch(g.pid, relPath, hVal);
                            ++totalMatches;
                        }
                    }
                    CloseHandle(hDup);

                    if (timedOut) {
                        ++passTimeouts;
                        if (++procTimeouts >= maxProcTimeouts) break;
                    }
                }
            }
            CloseHandle(hProc);
        }
    };

    scanRange(false, 4, 10000, 4500);
    DWORD pass1Matches = static_cast<DWORD>(totalMatches);
    if (totalMatches == 0 && filterPids.empty()) {
        scanRange(true, 2, 16, 400);
    }
    {
        TraceBuilder tb;
        tb.AppendStr(L"ScanKernelFileHandles groups=");
        tb.AppendUint(groups.size());
        tb.AppendStr(L" p1Matches=");
        tb.AppendUint(pass1Matches);
        tb.AppendStr(L" totalMatches=");
        tb.AppendUint(totalMatches);
        tb.AppendStr(L" accessDenied=");
        tb.AppendUint((outSawAccessDenied && *outSawAccessDenied) ? 1u : 0u);
        AppendOptionalTraceLine(tb.Finish());
    }
}

std::vector<std::wstring> CollectFilesForRestartManager(const std::wstring& rootDir) {
    constexpr size_t kMaxRmFiles = 128;
    constexpr size_t kMaxRmDirs = 512;
    constexpr DWORD kCollectBudgetMs = 200;

    std::vector<std::wstring> files;
    std::vector<std::wstring> dirs;
    dirs.push_back(rootDir);

    DWORD startTick = GetTickCount();
    for (size_t idx = 0; idx < dirs.size() && idx < kMaxRmDirs && files.size() < kMaxRmFiles; ++idx) {
        if (idx > 0 && (GetTickCount() - startTick) >= kCollectBudgetMs) {
            break;
        }

        const std::wstring& curDir = dirs[idx];
        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileExW(
            (curDir + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
        if (hFind == INVALID_HANDLE_VALUE) {
            continue;
        }

        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
                continue;
            }
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
                    dirs.size() < kMaxRmDirs)
                {
                    dirs.push_back(curDir + L"\\" + fd.cFileName);
                }
            } else {
                files.push_back(curDir + L"\\" + fd.cFileName);
                if (files.size() >= kMaxRmFiles) {
                    break;
                }
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
    return files;
}

bool ConnectElevationServicePipe(HANDLE& outPipe) {
    outPipe = INVALID_HANDLE_VALUE;
    DWORD deadline = GetTickCount() + 1500;
    bool canExpectPipe = false;

    if (SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        SC_HANDLE hSvc = OpenServiceW(hScm, kServiceName, SERVICE_START | SERVICE_QUERY_STATUS);
        if (!hSvc) {
            DWORD openErr = GetLastError();
            CloseServiceHandle(hScm);
            if (openErr == ERROR_SERVICE_DOES_NOT_EXIST) {
                AppendOptionalTraceLine(L"ConnectElevationServicePipe: service does not exist");
                return false;
            }
            TraceBuilder tb;
            tb.AppendStr(L"ConnectElevationServicePipe: OpenServiceW err=");
            tb.AppendUint(openErr);
            AppendOptionalTraceLine(tb.Finish());
        } else {
            for (;;) {
                if (StartServiceW(hSvc, 0, nullptr)) {
                    canExpectPipe = true;
                    break;
                }
                DWORD startErr = GetLastError();
                if (startErr == ERROR_SERVICE_ALREADY_RUNNING) {
                    canExpectPipe = true;
                    break;
                }
                if (startErr != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
                    TraceBuilder tb;
                    tb.AppendStr(L"ConnectElevationServicePipe: StartServiceW err=");
                    tb.AppendUint(startErr);
                    AppendOptionalTraceLine(tb.Finish());
                    break;
                }
                if (static_cast<int>(deadline - GetTickCount()) <= 0) break;
                Sleep(25);
            }
            CloseServiceHandle(hSvc);
            CloseServiceHandle(hScm);
        }
    }

    for (;;) {
        HANDLE hPipe = CreateFileW(
            kServicePipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) {
            outPipe = hPipe;
            return true;
        }
        DWORD err = GetLastError();
        DWORD remaining = deadline - GetTickCount();
        if (static_cast<int>(remaining) <= 0 || (!canExpectPipe && err == ERROR_FILE_NOT_FOUND)) {
            TraceBuilder tb;
            tb.AppendStr(L"ConnectElevationServicePipe: pipe timeout err=");
            tb.AppendUint(err);
            AppendOptionalTraceLine(tb.Finish());
            return false;
        }
        if (err == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(kServicePipeName, remaining)) return false;
        } else if (err == ERROR_FILE_NOT_FOUND) {
            Sleep(25);
        } else {
            TraceBuilder tb;
            tb.AppendStr(L"ConnectElevationServicePipe: CreateFileW err=");
            tb.AppendUint(err);
            AppendOptionalTraceLine(tb.Finish());
            return false;
        }
    }
}

bool RequestElevatedServiceUnlock(
    const std::wstring& targetPath,
    UnlockMode mode,
    uint32_t* outClosedHandles,
    uint32_t* outTerminatedProcs)
{
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    if (!ConnectElevationServicePipe(hPipe)) {
        return false;
    }

    ElevationUnlockRequest req = {};
    req.magic = kElevationUnlockMagic;
    req.mode = static_cast<uint32_t>(mode);
    wcsncpy_s(req.targetPath, targetPath.c_str(), _TRUNCATE);

    DWORD ioBytes = 0;
    ElevationUnlockResponse resp = {};
    bool ok = false;
    if (WriteFile(hPipe, &req, sizeof(req), &ioBytes, nullptr) && ioBytes == sizeof(req) &&
        ReadFile(hPipe, &resp, sizeof(resp), &ioBytes, nullptr) && ioBytes == sizeof(resp))
    {
        ok = (resp.success != 0);
        if (outClosedHandles)   *outClosedHandles += resp.closedHandles;
        if (outTerminatedProcs) *outTerminatedProcs += resp.terminatedProcesses;
    }
    CloseHandle(hPipe);
    return ok;
}

bool RequestElevatedServiceScan(
    const std::wstring& targetPath,
    bool ignoreCurrentProcess,
    ElevationScanResponse& outResp)
{
    ZeroMemory(&outResp, sizeof(outResp));
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    if (!ConnectElevationServicePipe(hPipe)) {
        return false;
    }

    ElevationScanRequest req = {};
    req.magic = kElevationScanMagic;
    req.flags = ignoreCurrentProcess ? 1u : 0u;
    wcsncpy_s(req.targetPath, targetPath.c_str(), _TRUNCATE);

    DWORD ioBytes = 0;
    bool ok = false;
    bool wrote = WriteFile(hPipe, &req, sizeof(req), &ioBytes, nullptr) && ioBytes == sizeof(req);
    bool readOk = wrote && ReadFile(hPipe, &outResp, sizeof(outResp), &ioBytes, nullptr) && ioBytes == sizeof(outResp);
    if (readOk) {
        ok = (outResp.success != 0);
    }
    {
        TraceBuilder tb;
        tb.AppendStr(L"RequestElevatedServiceScan ok=");
        tb.AppendUint(ok ? 1u : 0u);
        tb.AppendStr(L" count=");
        tb.AppendUint(outResp.count);
        tb.AppendStr(L" err=");
        tb.AppendUint(ok ? 0u : GetLastError());
        AppendOptionalTraceLine(tb.Finish());
    }
    CloseHandle(hPipe);
    return ok;
}

SlimMutex g_cacheMutex;
std::wstring g_cachedPath;
bool g_cachedIgnoreSelf = false;
bool g_cachedAllowElev = false;
DWORD g_cachedTick = 0;
std::vector<LockedProcessInfo> g_cachedResults;

} // namespace

std::vector<LockedProcessInfo> LockFinder::FindLocks(
    const std::wstring& targetPath,
    bool ignoreCurrentProcess,
    bool allowElevationFallback)
{
    if (targetPath.empty()) return {};
    EnableDebugPrivilege();

    bool isDirectory = false;
    std::wstring normTarget = NormalizeTargetDosPath(targetPath, isDirectory);
    if (normTarget.empty()) return {};

    {
        SlimLockGuard lock(g_cacheMutex);
        if (GetTickCount() - g_cachedTick < 1200 &&
            g_cachedIgnoreSelf == ignoreCurrentProcess &&
            g_cachedAllowElev == allowElevationFallback &&
            EqualsCaseInsensitive(g_cachedPath, normTarget) &&
            !g_cachedResults.empty())
        {
            return g_cachedResults;
        }
    }

    DWORD currentPid = GetCurrentProcessId();
    std::vector<LockedProcessInfo> results;

    auto addOrUpdate = [&](DWORD pid, const std::wstring& relPath, ULONG_PTR handleVal, const std::wstring& rmAppName) {
        if (pid == 0 || (ignoreCurrentProcess && pid == currentPid)) return;

        auto it = std::find_if(results.begin(), results.end(), [pid](const LockedProcessInfo& info) {
            return info.pid == pid;
        });
        if (it == results.end()) {
            results.emplace_back();
            LockedProcessInfo& info = results.back();
            info.pid = pid;
            std::wstring imagePath;
            if (QueryProcessImagePath(pid, imagePath)) {
                info.processName = ExtractFileName(imagePath);
            }
            if (info.processName.empty()) {
                info.processName = !rmAppName.empty() ? rmAppName : L"System";
            }
            info.mainWindow = FindMainWindowForPid(pid);
            info.appDescription = GetFriendlyAppDescription(
                info.mainWindow, imagePath, !rmAppName.empty() ? rmAppName : info.processName);
            info.isSystemCritical = IsCriticalSystemProcess(pid, info.processName);
            info.isSelfExplorer = (pid == currentPid) || (_wcsicmp(info.processName.c_str(), L"explorer.exe") == 0);
            info.lockedRelativePath = relPath;
            if (handleVal != 0) info.handleValues.push_back(handleVal);
        } else {
            if (it->lockedRelativePath.empty() && !relPath.empty()) {
                it->lockedRelativePath = relPath;
            }
            if (handleVal != 0) {
                auto& hv = it->handleValues;
                if (std::find(hv.begin(), hv.end(), handleVal) == hv.end()) {
                    hv.push_back(handleVal);
                }
            }
        }
    };

    // Stage 1: Running executables inside target path
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe = { sizeof(pe) };
        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID <= 4) continue;
                std::wstring imgPath;
                std::wstring rel;
                if (QueryProcessImagePath(pe.th32ProcessID, imgPath) &&
                    MatchesTargetOrInsideDirectory(imgPath, normTarget, isDirectory, rel))
                {
                    addOrUpdate(pe.th32ProcessID, rel, 0, pe.szExeFile);
                }
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    // Stage 2: Windows Restart Manager API (bounded recursive traversal for directories)
    if (isDirectory || results.empty()) {
        std::vector<std::wstring> rmFiles;
        if (!isDirectory) {
            rmFiles.push_back(normTarget);
        } else {
            rmFiles = CollectFilesForRestartManager(normTarget);
        }

        if (!rmFiles.empty()) {
            DWORD rmSession = 0;
            wchar_t sessionKey[CCH_RM_SESSION_KEY + 1] = {};
            if (RmStartSession(&rmSession, 0, sessionKey) == ERROR_SUCCESS) {
                std::vector<LPCWSTR> ptrs;
                ptrs.reserve(rmFiles.size());
                for (const auto& s : rmFiles) ptrs.push_back(s.c_str());

                if (RmRegisterResources(rmSession, static_cast<UINT>(ptrs.size()), ptrs.data(),
                                        0, nullptr, 0, nullptr) == ERROR_SUCCESS)
                {
                    UINT needed = 0, count = 16;
                    DWORD reasons = RmRebootReasonNone;
                    std::vector<RM_PROCESS_INFO> rmInfos(count);
                    DWORD rmRes = RmGetList(rmSession, &needed, &count, rmInfos.data(), &reasons);
                    if (rmRes == ERROR_MORE_DATA) {
                        count = needed;
                        rmInfos.resize(count);
                        rmRes = RmGetList(rmSession, &needed, &count, rmInfos.data(), &reasons);
                    }
                    if (rmRes == ERROR_SUCCESS) {
                        for (UINT i = 0; i < count; ++i) {
                            addOrUpdate(rmInfos[i].Process.dwProcessId, L"", 0, rmInfos[i].strAppName);
                        }
                    }
                }
                RmEndSession(rmSession);
            }
        }
    }

    // Stage 3: Native NT kernel handle enumeration (filtered to known PIDs for single files)
    std::vector<DWORD> filterPids;
    if (!isDirectory && !results.empty()) {
        filterPids.reserve(results.size());
        for (const auto& info : results) filterPids.push_back(info.pid);
    }

    bool sawAccessDenied = false;
    ScanKernelFileHandles(normTarget, isDirectory, ignoreCurrentProcess, filterPids,
        [&](DWORD pid, const std::wstring& relPath, ULONG_PTR handleVal) {
            addOrUpdate(pid, relPath, handleVal, L"");
        },
        &sawAccessDenied);

    // Stage 4: On-demand elevated scan fallback via HandsOffSvc when unprivileged scanning
    // hit ERROR_ACCESS_DENIED and found no external blockers (e.g. elevated directory handle).
    bool hasNonSelfBlocker = std::any_of(results.begin(), results.end(), [currentPid](const LockedProcessInfo& info) {
        return !info.isSelfExplorer && info.pid != currentPid;
    });
    if (allowElevationFallback && !hasNonSelfBlocker && sawAccessDenied) {
        ElevationScanResponse scanResp = {};
        if (RequestElevatedServiceScan(normTarget, ignoreCurrentProcess, scanResp)) {
            uint32_t count = std::min<uint32_t>(scanResp.count, kMaxElevationScanEntries);
            for (uint32_t i = 0; i < count; ++i) {
                const auto& e = scanResp.entries[i];
                if (e.pid == 0 || (ignoreCurrentProcess && e.pid == currentPid)) continue;
                addOrUpdate(
                    e.pid,
                    e.lockedRelativePath,
                    0,
                    e.appDescription[0] != L'\0' ? e.appDescription : e.processName);
                auto it = std::find_if(results.begin(), results.end(), [&](const LockedProcessInfo& info) {
                    return info.pid == e.pid;
                });
                if (it != results.end()) {
                    if (e.processName[0] != L'\0' &&
                        (it->processName == L"System" || EqualsCaseInsensitive(it->processName, it->appDescription)))
                    {
                        it->processName = e.processName;
                    }
                    if (e.appDescription[0] != L'\0') {
                        it->appDescription = e.appDescription;
                    }
                    if (e.isSystemCritical != 0) it->isSystemCritical = true;
                    if (e.isSelfExplorer != 0)   it->isSelfExplorer = true;
                    it->remoteHandleCount = std::max(it->remoteHandleCount, e.handleCount);
                }
            }
        }
    }

    if (results.size() > 1) {
        results.erase(
            std::remove_if(results.begin(), results.end(), [currentPid](const LockedProcessInfo& info) {
                return info.pid == currentPid;
            }),
            results.end());
    }

    std::sort(results.begin(), results.end(), [](const LockedProcessInfo& a, const LockedProcessInfo& b) {
        if (a.isSelfExplorer != b.isSelfExplorer) return !a.isSelfExplorer;
        if (a.isSystemCritical != b.isSystemCritical) return !a.isSystemCritical;
        return a.pid < b.pid;
    });

    {
        SlimLockGuard lock(g_cacheMutex);
        g_cachedPath = normTarget;
        g_cachedIgnoreSelf = ignoreCurrentProcess;
        g_cachedAllowElev = allowElevationFallback;
        g_cachedTick = GetTickCount();
        g_cachedResults = results;
    }
    return results;
}

std::wstring LockFinder::FormatBlockerSummary(const std::vector<LockedProcessInfo>& locks) {
    if (locks.empty()) return L"Unknown Background Process";

    std::wstring out;
    size_t limit = std::min<size_t>(locks.size(), 2);
    for (size_t i = 0; i < limit; ++i) {
        if (i > 0) out += L"; ";
        const auto& l = locks[i];
        if (!l.appDescription.empty() && !EqualsCaseInsensitive(l.appDescription, l.processName)) {
            out += l.appDescription + L" (" + l.processName + L", PID ";
            AppendUint(out, l.pid);
            out += L")";
        } else {
            out += l.processName + L" (PID ";
            AppendUint(out, l.pid);
            out += L")";
        }
        if (!l.lockedRelativePath.empty()) {
            out += L" [" + l.lockedRelativePath + L"]";
        }
    }
    if (locks.size() > limit) {
        out += L" (+";
        AppendUint(out, locks.size() - limit);
        out += L" more)";
    }
    return out;
}

bool LockFinder::ShouldUseHandleOnlyUnlock(const std::vector<LockedProcessInfo>& locks) {
    if (locks.empty()) return true;
    return std::all_of(locks.begin(), locks.end(), [](const LockedProcessInfo& l) {
        return l.isSelfExplorer || l.isSystemCritical;
    });
}

bool LockFinder::UnlockTarget(
    const std::wstring& targetPath,
    const std::vector<LockedProcessInfo>& initialLocks,
    UnlockMode mode,
    uint32_t* outClosedHandles,
    uint32_t* outTerminatedProcs,
    bool allowElevationFallback)
{
    EnableDebugPrivilege();

    {
        SlimLockGuard lock(g_cacheMutex);
        g_cachedTick = 0;
        g_cachedResults.clear();
    }

    uint32_t closedCount = 0;
    uint32_t killedCount = 0;
    bool needElevationFallback = false;

    std::vector<LockedProcessInfo> locks = initialLocks.empty()
        ? FindLocks(targetPath, false)
        : initialLocks;

    HANDLE hSelf = GetCurrentProcess();
    DWORD selfPid = GetCurrentProcessId();

    for (const auto& proc : locks) {
        if (!proc.handleValues.empty()) {
            HANDLE hDupProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, proc.pid);
            if (hDupProc) {
                for (ULONG_PTR hVal : proc.handleValues) {
                    HANDLE hClosed = nullptr;
                    if (DuplicateHandle(hDupProc, reinterpret_cast<HANDLE>(hVal), hSelf, &hClosed,
                                        0, FALSE, DUPLICATE_CLOSE_SOURCE))
                    {
                        if (hClosed) CloseHandle(hClosed);
                        ++closedCount;
                    }
                }
                CloseHandle(hDupProc);
            } else if (GetLastError() == ERROR_ACCESS_DENIED) {
                needElevationFallback = true;
            }
        } else if (!proc.isSelfExplorer && proc.pid != selfPid) {
            HANDLE hProbe = OpenProcess(PROCESS_DUP_HANDLE, FALSE, proc.pid);
            if (hProbe) {
                CloseHandle(hProbe);
            } else if (GetLastError() == ERROR_ACCESS_DENIED) {
                needElevationFallback = true;
            }
        }

        if (mode == UnlockMode::KillProcessAndCloseHandles &&
            !proc.isSelfExplorer && !proc.isSystemCritical && proc.pid != selfPid)
        {
            HANDLE hTerm = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, proc.pid);
            if (hTerm) {
                if (TerminateProcess(hTerm, 1)) {
                    WaitForSingleObject(hTerm, 400);
                    ++killedCount;
                }
                CloseHandle(hTerm);
            } else if (GetLastError() == ERROR_ACCESS_DENIED) {
                needElevationFallback = true;
            }
        }
    }

    if (needElevationFallback && allowElevationFallback) {
        RequestElevatedServiceUnlock(targetPath, mode, &closedCount, &killedCount);
    }

    if (outClosedHandles)   *outClosedHandles = closedCount;
    if (outTerminatedProcs) *outTerminatedProcs = killedCount;
    return (closedCount > 0 || killedCount > 0);
}

void LockFinder::Shutdown() {
    SafePathResolver::Instance().Shutdown();
}

} // namespace HandsOff
