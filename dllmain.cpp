#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifndef _MSC_VER
#define __try try
#define __except(x) catch (...)
#define EXCEPTION_EXECUTE_HANDLER 1
#endif

#ifndef WINMMAPI
#define WINMMAPI
#endif

#include <mmsystem.h>
#include <mmreg.h>
#include <mmeapi.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "AutomatedSurveyor.h"
#include "azoth/az_entity_interop.h"
#include "azoth_winmm_bridge.h"

#pragma comment(lib, "winhttp.lib")

namespace {

using namespace azoth::interop;
using namespace azoth::proxy;

HMODULE g_realWinMm = nullptr;
std::once_flag g_realWinMmOnce;
std::mutex g_procMutex;
std::atomic<bool> g_shutdown{false};
HANDLE g_workerThread = nullptr;
HMODULE g_selfModule = nullptr;

std::once_flag g_logOnce;
HANDLE g_logFile = INVALID_HANDLE_VALUE;
std::mutex g_logMutex;
bool g_logEnabled = false;
bool g_consoleEnabled = false; // Biến cờ bật/tắt Console
std::unordered_set<std::string> g_loggedProcs;
std::mutex g_loggedProcsMutex;

std::once_flag g_bulkJsonOnce;
HANDLE g_bulkJsonFile = INVALID_HANDLE_VALUE;
std::mutex g_bulkJsonMutex;
bool g_bulkJsonEnabled = false;
bool g_bulkOffline = false;
std::string g_bulkJsonStaging;
constexpr std::size_t kBulkJsonFlushBytes = 512 * 1024;

// --- MÀU SẮC CONSOLE ---
enum class LogColor { 
    Default, 
    Cyan, 
    Yellow, 
    BrightGreen, 
    Red 
};

void SetConsoleColor(LogColor color) {
    if (!g_consoleEnabled) return;
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    WORD attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE; // Default White
    switch (color) {
        case LogColor::Cyan: 
            attr = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY; 
            break;
        case LogColor::Yellow: 
            attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY; 
            break;
        case LogColor::BrightGreen: 
            attr = FOREGROUND_GREEN | FOREGROUND_INTENSITY; 
            break;
        case LogColor::Red: 
            attr = FOREGROUND_RED | FOREGROUND_INTENSITY; 
            break;
        default: break;
    }
    SetConsoleTextAttribute(hConsole, attr);
}

// --- HEURISTIC PACKET DECODER ---
// Hàm này cố gắng tìm kiếm các dữ liệu có nghĩa trong dải bytes lộn xộn
std::string HeuristicPacketDecode(const uint8_t* data, uint32_t size) {
    if (size == 0 || !data) return "[Trống]";

    std::string decoded = "";
    char buf[128] = {};
    
    // 1. Đọc Header cơ bản (Byte đầu tiên thường là Message ID hoặc Flags)
    snprintf(buf, sizeof(buf), "[H: %02X] ", data[0]);
    decoded += buf;

    // 2. Trích xuất Chuỗi văn bản (Strings) - Tìm các ký tự ASCII liên tiếp
    std::string currentStr = "";
    bool foundStr = false;
    for (uint32_t i = 0; i < size; ++i) {
        // Chỉ lấy ký tự in được (từ dấu cách đến dấu ngã)
        if (data[i] >= 32 && data[i] <= 126) {
            currentStr += static_cast<char>(data[i]);
        } else {
            // Nếu chuỗi dài hơn 3 ký tự thì coi như có nghĩa (bỏ qua nhiễu rác)
            if (currentStr.length() >= 4) {
                decoded += "{Str: \"" + currentStr + "\"} ";
                foundStr = true;
            }
            currentStr.clear();
        }
    }
    if (currentStr.length() >= 4) {
        decoded += "{Str: \"" + currentStr + "\"} ";
        foundStr = true;
    }

    // 3. Quét tìm số thực (Floats) có khả năng là tọa độ
    // Quét mỗi 4 bytes, nếu giống tọa độ hợp lý trong game thì hiển thị
    if (size >= 12) { // Cần ít nhất 12 bytes cho X,Y,Z
        bool foundCoord = false;
        for (uint32_t i = 0; i <= size - 4; i += 4) {
            float val = 0.0f;
            std::memcpy(&val, &data[i], sizeof(float));
            // Tọa độ game thường nằm trong khoảng hợp lý (không phải NaN, không quá lớn)
            if (val > -50000.0f && val < 50000.0f && std::abs(val) > 0.01f && !std::isnan(val)) {
                // Chỉ log nếu nó đi kèm thành cặp (hoặc chỉ in ra số có vẻ hợp lý)
                // Để tránh quá nhiễu, ta chỉ ghi chú nếu tìm thấy
                snprintf(buf, sizeof(buf), "[F: %.2f] ", val);
                // decoded += buf; // Bỏ comment dòng này nếu muốn thấy TẤT CẢ số float (hơi nhiễu)
            }
        }
    }

    if (!foundStr) {
        decoded += "(Không tìm thấy chuỗi văn bản rõ ràng)";
    }

    return decoded;
}

// Experimental: signature-scan + INT3 VEH hook to build an entity list without engine-side callbacks.
struct EntityHookScan {
    uintptr_t moduleBase = 0;
    EntityBehaviorScanResult scan{};
    bool valid = false;
};

std::mutex g_entityHookScanMutex;
EntityHookScan g_entityHookScan;

enum class HookKind : uint8_t { Init = 1, Activate = 2, Deactivate = 3 };

// Network Hook Structs
struct NetworkHookScan {
    uintptr_t gridMateSendRva = 0;
    uintptr_t gridMateReceiveRva = 0;
};

std::wstring GetDirectoryFromPath(const std::wstring& path) {
    const auto pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return L"";
    }
    return path.substr(0, pos + 1);
}

bool FileExists(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring GetExeDirectory() {
    wchar_t path[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, path, MAX_PATH) == 0) {
        return L"";
    }
    return GetDirectoryFromPath(path);
}

bool FileFlagEnabled(std::wstring_view filename) {
    const std::wstring exeDir = GetExeDirectory();
    if (exeDir.empty()) {
        return false;
    }
    return FileExists(std::wstring(exeDir).append(filename));
}

bool EntityHookEnabled() {
    wchar_t env[8] = {};
    const DWORD envLen = GetEnvironmentVariableW(L"AZOTH_ENTITY_HOOK", env,
                                                 static_cast<DWORD>(std::size(env)));
    if (envLen > 0 && env[0] != L'0') {
        return true;
    }
    return FileFlagEnabled(L"azoth_entity_hook.enable");
}

void InitLogging() {
    // --- Khởi tạo Console ---
    g_consoleEnabled = true; // Bật sẵn console mặc định để dễ theo dõi
    wchar_t consoleEnv[8] = {};
    const DWORD consoleEnvLen = GetEnvironmentVariableW(L"AZOTH_WINMM_CONSOLE", consoleEnv, static_cast<DWORD>(std::size(consoleEnv)));
    if (consoleEnvLen > 0) {
        g_consoleEnabled = (consoleEnv[0] != L'0');
    } else {
        const std::wstring exeDir = GetExeDirectory();
        if (!exeDir.empty() && FileExists(exeDir + L"azoth_winmm_console.disable")) {
            g_consoleEnabled = false;
        }
    }

    if (g_consoleEnabled) {
        AllocConsole();
        FILE* fp;
        freopen_s(&fp, "CONOUT$", "w", stdout);
        freopen_s(&fp, "CONOUT$", "w", stderr);
        SetConsoleTitleA("Azoth Proxy - Live Monitor Console");
        printf("===================================================\n");
        printf(" Azoth Live Monitor Console Initialized\n");
        printf("===================================================\n");
    }

    // --- Khởi tạo File Log ---
    g_logEnabled = false;

    wchar_t env[8] = {};
    const DWORD envLen =
        GetEnvironmentVariableW(L"AZOTH_WINMM_LOG", env, static_cast<DWORD>(std::size(env)));
    if (envLen > 0 && env[0] != L'0') {
        g_logEnabled = true;
    } else {
        const std::wstring exeDir = GetExeDirectory();
        if (!exeDir.empty() && FileExists(exeDir + L"azoth_winmm_log.enable")) {
            g_logEnabled = true;
        }
    }

    if (!g_logEnabled) {
        return;
    }

    const std::wstring exeDir = GetExeDirectory();
    const std::wstring logPath = (exeDir.empty() ? std::wstring(L"azoth_winmm_proxy.log")
                                                 : (exeDir + L"azoth_winmm_proxy.log"));

    g_logFile = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
}

void LogLine(const char* fmt, ...) {
    std::call_once(g_logOnce, InitLogging);
    
    // Nếu cả file log và console đều tắt thì bỏ qua
    if (!g_logEnabled && !g_consoleEnabled) {
        return;
    }

    char msg[1024] = {};
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
    if (n <= 0) {
        return;
    }

    SYSTEMTIME st{};
    GetLocalTime(&st);

    char line[1200] = {};
    const int ln = std::snprintf(
        line, sizeof(line),
        "[%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu tid=%lu] %.*s\r\n", st.wYear, st.wMonth,
        st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentProcessId(),
        GetCurrentThreadId(), n, msg);
    if (ln <= 0) {
        return;
    }

    // Ghi ra file
    if (g_logEnabled && g_logFile != INVALID_HANDLE_VALUE) {
        std::lock_guard lock(g_logMutex);
        DWORD written = 0;
        WriteFile(g_logFile, line, static_cast<DWORD>(ln), &written, nullptr);
    }

    // In ra màn hình console
    if (g_consoleEnabled) {
        printf("%s", line);
    }
}

void DebugLine(const char* fmt, ...) {
    char msg[1024] = {};
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
    if (n <= 0) {
        return;
    }
    OutputDebugStringA(msg);
    OutputDebugStringA("\r\n");

    // Nếu có console thì in luôn debug line ra console
    if (g_consoleEnabled) {
        printf("[DEBUG] %s\n", msg);
    }
}

uint64_t UnixTimestampMs() {
    const auto now = std::chrono::system_clock::now();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count());
}

std::string EscapeJson(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (const unsigned char ch : value) {
        switch (ch) {
            case '\"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (ch < 0x20) {
                    char buf[7] = {};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(ch));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Trampoline hook — thread-safe alternative to INT3/VEH for Lumberyard.
// ---------------------------------------------------------------------------

constexpr std::size_t kTrampolinePageSize = 4096;
static uint8_t* g_trampolinePage = nullptr;
static std::atomic<std::size_t> g_trampolineOffset{0};

struct TrampolineHook {
    uintptr_t  address        = 0;
    uint8_t    originalBytes[14] = {};
    std::size_t stolenSize   = 0;
    uint8_t* trampoline    = nullptr;
    HookKind   kind          = HookKind::Activate;
    bool       installed     = false;
};

using Int3Hook = TrampolineHook;

std::once_flag g_int3HookOnce;   // kept for call_once compatibility
PVOID g_int3VehHandle = nullptr; // unused now but kept so DllMain cleanup compiles
TrampolineHook g_hookActivate;
TrampolineHook g_hookDeactivate;
TrampolineHook g_hookInit;

// Network Hook Globals
using GridMateSendFn = void*(*)(void* gridMate, const void* buf, uint32_t size, void* target);
using GridMateReceiveFn = void*(*)(void* gridMate, void* buf, uint32_t* size, void* from);

std::atomic<bool> g_networkHookActive{false};
TrampolineHook g_hookGridMateSend;
TrampolineHook g_hookGridMateReceive;

// ---------------------------------------------------------------------------
// Lock-free ring buffer for hook events (unchanged from original).
// ---------------------------------------------------------------------------

struct HookEvent {
    HookKind kind    = HookKind::Activate;
    uintptr_t rcx    = 0;
    uintptr_t rdx    = 0;
    uintptr_t r8     = 0;
    uintptr_t r9     = 0;
    uint64_t  timeMs = 0;
};

constexpr uint32_t kHookEventCap = 8192;
HookEvent g_hookEvents[kHookEventCap] = {};
std::atomic<uint32_t> g_hookWrite{0};
std::atomic<uint32_t> g_hookRead{0};

std::mutex g_hookEntityMutex;
std::unordered_map<uintptr_t, bool> g_hookEntityActive;
std::atomic<uint32_t> g_hookDebugHits{0};
std::atomic<uint32_t> g_hookTotalHits{0};

// Packet event ring buffer
struct PacketEvent {
    bool     isSend   = true;
    uint32_t size     = 0;
    uint64_t timeMs   = 0;
    uint8_t  data[256] = {}; // first 256 bytes
};

constexpr uint32_t kPacketEventCap = 4096;
PacketEvent g_packetEvents[kPacketEventCap] = {};
std::atomic<uint32_t> g_packetWrite{0};
std::atomic<uint32_t> g_packetRead{0};

// Forward declaration
void PushHookEvent(HookKind kind, uintptr_t rcx, uintptr_t rdx, uintptr_t r8, uintptr_t r9);

extern "C" void __cdecl AzothHookRecord(HookKind kind, uintptr_t rcx,
                                         uintptr_t rdx, uintptr_t r8, uintptr_t r9) {
    g_hookTotalHits.fetch_add(1, std::memory_order_relaxed);
    PushHookEvent(kind, rcx, rdx, r8, r9);

    const uint32_t dbg = g_hookDebugHits.fetch_add(1, std::memory_order_relaxed);
    if (dbg < 500) {
        LogLine("EntityHook hit kind=%u rcx=%p rdx=%p r8=%p r9=%p",
                static_cast<unsigned int>(kind),
                reinterpret_cast<void*>(rcx),
                reinterpret_cast<void*>(rdx),
                reinterpret_cast<void*>(r8),
                reinterpret_cast<void*>(r9));
    }
}

// Packet Hook Record
extern "C" void __cdecl AzothNetworkRecord(bool isSend, const void* buf, uint32_t size) {
    if (!buf || size == 0) return;

    const uint32_t idx = g_packetWrite.fetch_add(1, std::memory_order_relaxed);
    PacketEvent& ev = g_packetEvents[idx % kPacketEventCap];
    
    ev.isSend  = isSend;
    ev.size    = size;
    ev.timeMs  = UnixTimestampMs();
    
    const uint32_t copyLen = std::min(size, static_cast<uint32_t>(sizeof(ev.data)));
    std::memcpy(ev.data, buf, copyLen);
}

// ---------------------------------------------------------------------------
// Minimal x64 length disassembler
// ---------------------------------------------------------------------------
static std::size_t InstrLen(const uint8_t* p) {
    std::size_t off = 0;
    bool rex   = false;
    bool rexW  = false;
    bool rex_r = false;
    (void)rex_r;
    if ((p[off] & 0xF0) == 0x40) { rex = true; rexW = (p[off] & 0x08) != 0; rex_r = (p[off] & 0x04) != 0; ++off; }
    (void)rex;

    const uint8_t op = p[off++];

    if ((op & 0xF8) == 0x50 || (op & 0xF8) == 0x58) return off;
    if (op == 0x90) return off;
    if (op == 0xC3 || op == 0xC2) return off + (op == 0xC2 ? 2 : 0);

    if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B ||
        op == 0x8D ||  
        (op >= 0x00 && op <= 0x3B && (op & 0x04) == 0)) {
        const uint8_t modrm = p[off++];
        const uint8_t mod = modrm >> 6;
        const uint8_t rm  = modrm & 0x07;
        if (mod == 3) return off;          
        if (rm == 4) ++off;                
        if (mod == 1) off += 1;            
        if (mod == 2 || (mod == 0 && rm == 5)) off += 4; 
        return off;
    }

    if (op == 0x83 && rexW) { const uint8_t modrm = p[off++]; (void)modrm; return off + 1; }
    if (op == 0x81 && rexW) { const uint8_t modrm = p[off++]; (void)modrm; return off + 4; }
    if (op == 0x83) { const uint8_t modrm = p[off++]; (void)modrm; return off + 1; }
    if (op == 0x81) { const uint8_t modrm = p[off++]; (void)modrm; return off + 4; }

    if (op == 0x33) { ++off; return off; }
    if ((op & 0xF8) == 0xB8) return off + (rexW ? 8 : 4);

    if (op == 0xC7) {
        const uint8_t modrm = p[off++];
        const uint8_t mod = modrm >> 6;
        const uint8_t rm  = modrm & 0x07;
        if (mod == 3) return off + 4;
        if (rm == 4) ++off;
        if (mod == 1) off += 1;
        if (mod == 2 || (mod == 0 && rm == 5)) off += 4;
        return off + 4;
    }

    return 1;
}

static uint8_t* AllocTrampolinePageNear(uintptr_t nearAddr) {
    const uintptr_t lo = (nearAddr > 0x80000000u) ? nearAddr - 0x80000000u : 0;
    const uintptr_t hi = nearAddr + 0x80000000u;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const uintptr_t pageSize = si.dwPageSize;

    for (uintptr_t addr = (nearAddr & ~(pageSize - 1)) - pageSize;
         addr > lo;
         addr -= pageSize) {
        void* p = VirtualAlloc(reinterpret_cast<void*>(addr), kTrampolinePageSize,
                               MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return static_cast<uint8_t*>(p);
    }
    for (uintptr_t addr = (nearAddr & ~(pageSize - 1)) + pageSize;
         addr < hi;
         addr += pageSize) {
        void* p = VirtualAlloc(reinterpret_cast<void*>(addr), kTrampolinePageSize,
                               MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return static_cast<uint8_t*>(p);
    }
    return static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kTrampolinePageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
}

static bool BuildTrampoline(TrampolineHook& hook, uintptr_t target, HookKind kind) {
    if (!g_trampolinePage) {
        g_trampolinePage = AllocTrampolinePageNear(target);
        if (!g_trampolinePage) {
            LogLine("EntityHook: failed to allocate trampoline page");
            return false;
        }
    }

    std::size_t stolen = 0;
    const uint8_t* src = reinterpret_cast<const uint8_t*>(target);
    while (stolen < 5) {
        const std::size_t ilen = InstrLen(src + stolen);
        if (ilen == 0 || stolen + ilen > 14) {
            LogLine("EntityHook: cannot steal bytes at %p (ilen=%zu stolen=%zu)",
                    reinterpret_cast<void*>(target), ilen, stolen);
            return false;
        }
        stolen += ilen;
    }

    constexpr std::size_t kStubMax = 80 + 14 + 14;
    const std::size_t myOffset = g_trampolineOffset.fetch_add(kStubMax);
    if (myOffset + kStubMax > kTrampolinePageSize) {
        LogLine("EntityHook: trampoline page exhausted");
        return false;
    }
    uint8_t* stub = g_trampolinePage + myOffset;

    std::size_t s = 0;
    auto emit = [&](std::initializer_list<uint8_t> bytes) {
        for (uint8_t b : bytes) stub[s++] = b;
    };
    auto emit32 = [&](uint32_t v) {
        stub[s++] = static_cast<uint8_t>(v);
        stub[s++] = static_cast<uint8_t>(v >> 8);
        stub[s++] = static_cast<uint8_t>(v >> 16);
        stub[s++] = static_cast<uint8_t>(v >> 24);
    };
    auto emit64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) { stub[s++] = static_cast<uint8_t>(v); v >>= 8; }
    };

    // sub rsp, 0x48
    emit({0x48, 0x83, 0xEC, 0x48});
    // mov [rsp+0x20], rcx
    emit({0x48, 0x89, 0x4C, 0x24, 0x20});
    // mov [rsp+0x28], rdx
    emit({0x48, 0x89, 0x54, 0x24, 0x28});
    // mov [rsp+0x30], r8
    emit({0x4C, 0x89, 0x44, 0x24, 0x30});
    // mov [rsp+0x38], r9
    emit({0x4C, 0x89, 0x4C, 0x24, 0x38});
    // mov ecx, <kind>
    emit({0xB9}); emit32(static_cast<uint32_t>(kind));
    // mov rdx, [rsp+0x20]   (saved rcx = entity this)
    emit({0x48, 0x8B, 0x54, 0x24, 0x20});
    // mov r8, [rsp+0x28]
    emit({0x4C, 0x8B, 0x44, 0x24, 0x28});
    // mov r9, [rsp+0x30]
    emit({0x4C, 0x8B, 0x4C, 0x24, 0x30});
    // mov rax, <AzothHookRecord abs addr>
    const uint64_t fnAddr = reinterpret_cast<uint64_t>(&AzothHookRecord);
    emit({0x48, 0xB8}); emit64(fnAddr);
    // call rax
    emit({0xFF, 0xD0});
    // restore
    emit({0x48, 0x8B, 0x4C, 0x24, 0x20});
    emit({0x48, 0x8B, 0x54, 0x24, 0x28});
    emit({0x4C, 0x8B, 0x44, 0x24, 0x30});
    emit({0x4C, 0x8B, 0x4C, 0x24, 0x38});
    // add rsp, 0x48
    emit({0x48, 0x83, 0xC4, 0x48});

    std::memcpy(stub + s, src, stolen);
    s += stolen;

    const uint64_t retAddr = target + stolen;
    emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}); emit64(retAddr);

    FlushInstructionCache(GetCurrentProcess(), stub, s);

    hook.address    = target;
    hook.stolenSize = stolen;
    hook.trampoline = stub;
    hook.kind       = kind;
    std::memcpy(hook.originalBytes, src, stolen);

    DWORD oldProt = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(target), stolen, PAGE_EXECUTE_READWRITE, &oldProt)) {
        LogLine("EntityHook: VirtualProtect failed at %p err=%lu",
                reinterpret_cast<void*>(target), GetLastError());
        return false;
    }

    uint8_t* tgt = reinterpret_cast<uint8_t*>(target);
    const int64_t rel = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
                        static_cast<int64_t>(target + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        tgt[0] = 0xE9;
        const int32_t rel32 = static_cast<int32_t>(rel);
        std::memcpy(tgt + 1, &rel32, 4);
        for (std::size_t i = 5; i < stolen; ++i) tgt[i] = 0x90;
    } else {
        if (stolen < 14) {
            LogLine("EntityHook: stolen=%zu < 14 needed for abs JMP at %p — skipping",
                    stolen, reinterpret_cast<void*>(target));
            VirtualProtect(reinterpret_cast<void*>(target), stolen, oldProt, &oldProt);
            return false;
        }
        tgt[0] = 0xFF; tgt[1] = 0x25;
        std::memset(tgt + 2, 0, 4);
        const uint64_t absAddr = reinterpret_cast<uint64_t>(stub);
        std::memcpy(tgt + 6, &absAddr, 8);
        for (std::size_t i = 14; i < stolen; ++i) tgt[i] = 0x90;
    }

    VirtualProtect(reinterpret_cast<void*>(target), stolen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), tgt, stolen);

    hook.installed = true;

    char hexbuf[32 * 3 + 1] = {};
    int hpos = 0;
    for (std::size_t i = 0; i < 32 && hpos < static_cast<int>(sizeof(hexbuf)) - 3; ++i) {
        const uint8_t b = (i < stolen) ? hook.originalBytes[i]
                                       : reinterpret_cast<const uint8_t*>(target)[i];
        hpos += std::snprintf(hexbuf + hpos, sizeof(hexbuf) - hpos, "%02X ", b);
    }
    LogLine("EntityHook: installed kind=%u at %p (stolen=%zu) orig: %s",
            static_cast<unsigned int>(kind), reinterpret_cast<void*>(target), stolen, hexbuf);
    return true;
}

// ---------------------------------------------------------------------------
// Network Trampoline Hook Builder
// ---------------------------------------------------------------------------
static bool BuildNetworkTrampoline(TrampolineHook& hook, uintptr_t target, bool isSend) {
    if (!g_trampolinePage) {
        g_trampolinePage = AllocTrampolinePageNear(target);
        if (!g_trampolinePage) {
            LogLine("NetworkHook: failed to allocate trampoline page");
            return false;
        }
    }

    std::size_t stolen = 0;
    const uint8_t* src = reinterpret_cast<const uint8_t*>(target);
    while (stolen < 5) {
        const std::size_t ilen = InstrLen(src + stolen);
        if (ilen == 0 || stolen + ilen > 14) {
            LogLine("NetworkHook: cannot steal bytes at %p (ilen=%zu stolen=%zu)",
                    reinterpret_cast<void*>(target), ilen, stolen);
            return false;
        }
        stolen += ilen;
    }

    constexpr std::size_t kStubMax = 80 + 14 + 14;
    const std::size_t myOffset = g_trampolineOffset.fetch_add(kStubMax);
    if (myOffset + kStubMax > kTrampolinePageSize) {
        LogLine("NetworkHook: trampoline page exhausted");
        return false;
    }
    uint8_t* stub = g_trampolinePage + myOffset;

    std::size_t s = 0;
    auto emit = [&](std::initializer_list<uint8_t> bytes) {
        for (uint8_t b : bytes) stub[s++] = b;
    };
    auto emit32 = [&](uint32_t v) {
        stub[s++] = static_cast<uint8_t>(v); stub[s++] = static_cast<uint8_t>(v >> 8);
        stub[s++] = static_cast<uint8_t>(v >> 16); stub[s++] = static_cast<uint8_t>(v >> 24);
    };
    auto emit64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) { stub[s++] = static_cast<uint8_t>(v); v >>= 8; }
    };

    // Sub stack and save original arguments
    emit({0x48, 0x83, 0xEC, 0x48});         // sub rsp, 0x48
    emit({0x48, 0x89, 0x4C, 0x24, 0x20});   // mov [rsp+0x20], rcx (this)
    emit({0x48, 0x89, 0x54, 0x24, 0x28});   // mov [rsp+0x28], rdx (buf)
    emit({0x4C, 0x89, 0x44, 0x24, 0x30});   // mov [rsp+0x30], r8  (size)
    emit({0x4C, 0x89, 0x4C, 0x24, 0x38});   // mov [rsp+0x38], r9  (target)

    // Prepare arguments for AzothNetworkRecord(bool isSend, void* buf, uint32_t size)
    emit({0xB9}); emit32(isSend ? 1 : 0);   // mov ecx, <isSend>
    emit({0x48, 0x8B, 0x54, 0x24, 0x28});   // mov rdx, [rsp+0x28] (buf)
    emit({0x4C, 0x8B, 0x44, 0x24, 0x30});   // mov r8,  [rsp+0x30] (size)

    // Call record function
    const uint64_t fnAddr = reinterpret_cast<uint64_t>(&AzothNetworkRecord);
    emit({0x48, 0xB8}); emit64(fnAddr);     // mov rax, AzothNetworkRecord
    emit({0xFF, 0xD0});                     // call rax

    // Restore original arguments
    emit({0x48, 0x8B, 0x4C, 0x24, 0x20});   // mov rcx, [rsp+0x20]
    emit({0x48, 0x8B, 0x54, 0x24, 0x28});   // mov rdx, [rsp+0x28]
    emit({0x4C, 0x8B, 0x44, 0x24, 0x30});   // mov r8,  [rsp+0x30]
    emit({0x4C, 0x8B, 0x4C, 0x24, 0x38});   // mov r9,  [rsp+0x38]
    emit({0x48, 0x83, 0xC4, 0x48});         // add rsp, 0x48

    // Execute stolen bytes
    std::memcpy(stub + s, src, stolen);
    s += stolen;

    // Jump back to original logic
    const uint64_t retAddr = target + stolen;
    emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}); emit64(retAddr);

    FlushInstructionCache(GetCurrentProcess(), stub, s);

    hook.address    = target;
    hook.stolenSize = stolen;
    hook.trampoline = stub;
    std::memcpy(hook.originalBytes, src, stolen);

    DWORD oldProt = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(target), stolen, PAGE_EXECUTE_READWRITE, &oldProt)) {
        LogLine("NetworkHook: VirtualProtect failed at %p err=%lu",
                reinterpret_cast<void*>(target), GetLastError());
        return false;
    }

    uint8_t* tgt = reinterpret_cast<uint8_t*>(target);
    const int64_t rel = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
                        static_cast<int64_t>(target + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        tgt[0] = 0xE9;
        const int32_t rel32 = static_cast<int32_t>(rel);
        std::memcpy(tgt + 1, &rel32, 4);
        for (std::size_t i = 5; i < stolen; ++i) tgt[i] = 0x90;
    } else {
        if (stolen < 14) {
            LogLine("NetworkHook: stolen=%zu < 14 needed for abs JMP at %p — skipping",
                    stolen, reinterpret_cast<void*>(target));
            VirtualProtect(reinterpret_cast<void*>(target), stolen, oldProt, &oldProt);
            return false;
        }
        tgt[0] = 0xFF; tgt[1] = 0x25;
        std::memset(tgt + 2, 0, 4);
        const uint64_t absAddr = reinterpret_cast<uint64_t>(stub);
        std::memcpy(tgt + 6, &absAddr, 8);
        for (std::size_t i = 14; i < stolen; ++i) tgt[i] = 0x90;
    }

    VirtualProtect(reinterpret_cast<void*>(target), stolen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), tgt, stolen);

    hook.installed = true;
    LogLine("NetworkHook: installed %s at %p (stolen=%zu)",
            isSend ? "SEND" : "RECV", reinterpret_cast<void*>(target), stolen);
    return true;
}

void PushHookEvent(HookKind kind, uintptr_t rcx, uintptr_t rdx, uintptr_t r8, uintptr_t r9) {
    const uint32_t idx = g_hookWrite.fetch_add(1, std::memory_order_relaxed);
    g_hookEvents[idx % kHookEventCap] = HookEvent{kind, rcx, rdx, r8, r9, UnixTimestampMs()};
}

void DrainHookEvents() {
    uint32_t read = g_hookRead.load(std::memory_order_relaxed);
    const uint32_t write = g_hookWrite.load(std::memory_order_relaxed);
    if (read == write) return;

    const uint64_t now = UnixTimestampMs();
    std::lock_guard lock(g_hookEntityMutex);
    while (read != write) {
        const HookEvent ev = g_hookEvents[read % kHookEventCap];
        
        // FIX: đợi 200ms sau khi Activate để thực thể hoàn tất khởi tạo, tránh crash.
        if (ev.kind == HookKind::Activate && (now - ev.timeMs) < 200) {
            break; // Dừng drain, giữ nguyên 'read'. Lần gọi hàm sau sẽ kiểm tra lại event này!
        }

        const uintptr_t entityCandidate = ev.rcx;
        if (entityCandidate != 0) {
            switch (ev.kind) {
                case HookKind::Init:
                    // Init: entity tồn tại nhưng chưa active
                    if (g_hookEntityActive.find(entityCandidate) == g_hookEntityActive.end()) {
                        g_hookEntityActive[entityCandidate] = false;
                    }
                    break;
                case HookKind::Activate:
                    g_hookEntityActive[entityCandidate] = true;
                    break;
                case HookKind::Deactivate:
                    // FIX: vẫn insert vào map dù set false,
                    // để trackedActive phản ánh đúng số entity đã seen
                    g_hookEntityActive[entityCandidate] = false;
                    break;
            }
        }
        ++read;
    }
    g_hookRead.store(read, std::memory_order_relaxed);
}

// =========================================================================
// THAY ĐỔI CHÍNH Ở ĐÂY: HÀM IN LOG CỦA MẠNG CÓ MÀU SẮC & GIẢI MÃ
// =========================================================================
void DrainPacketEvents() {
    uint32_t read  = g_packetRead.load(std::memory_order_relaxed);
    const uint32_t write = g_packetWrite.load(std::memory_order_relaxed);
    if (read == write) return;

    SYSTEMTIME st{};
    GetLocalTime(&st);

    while (read != write) {
        const PacketEvent& ev = g_packetEvents[read % kPacketEventCap];
        
        // 1. In header và Hex Dump (Tối đa 16 bytes để không ngập màn hình)
        char hex[16 * 3 + 1] = {};
        for (int i = 0; i < 16 && i < static_cast<int>(ev.size); ++i) {
            std::snprintf(hex + i * 3, 4, "%02X ", ev.data[i]);
        }
        
        char baseLog[512];
        int len = std::snprintf(baseLog, sizeof(baseLog),
                "[%02u:%02u:%02u.%03u] Packet %s | Size: %-5u | Hex: %s",
                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                ev.isSend ? "SEND" : "RECV",
                ev.size,
                hex);

        // 2. Gọi bộ giải mã Heuristic
        std::string decodedData = HeuristicPacketDecode(ev.data, std::min(ev.size, static_cast<uint32_t>(sizeof(ev.data))));

        // 3. Ghi vào file log (nếu có bật)
        if (g_logEnabled && g_logFile != INVALID_HANDLE_VALUE) {
            char fileLine[1024];
            int fileLen = std::snprintf(fileLine, sizeof(fileLine), "%s | Decode: %s\r\n", baseLog, decodedData.c_str());
            if (fileLen > 0) {
                std::lock_guard lock(g_logMutex);
                DWORD written = 0;
                WriteFile(g_logFile, fileLine, static_cast<DWORD>(fileLen), &written, nullptr);
            }
        }

        // 4. In ra Console VỚI MÀU SẮC
        if (g_consoleEnabled) {
            // Đổi màu tùy theo SEND hay RECV
            SetConsoleColor(ev.isSend ? LogColor::Cyan : LogColor::Yellow);
            printf("%s\n", baseLog);

            // In dòng Decode ở dưới với màu Xanh Lá Sáng
            SetConsoleColor(LogColor::BrightGreen);
            printf("  L_> Decode: %s\n", decodedData.c_str());

            // Reset lại màu mặc định
            SetConsoleColor(LogColor::Default);
        }

        ++read;
    }
    g_packetRead.store(read, std::memory_order_relaxed);
}

LONG CALLBACK Int3Veh(PEXCEPTION_POINTERS info) {
    (void)info;
    return EXCEPTION_CONTINUE_SEARCH;
}

void InstallInt3Hook(TrampolineHook& outHook, uintptr_t address, HookKind kind) {
    if (outHook.installed || !address) return;
    BuildTrampoline(outHook, address, kind);
}

void UninstallInt3Hook(TrampolineHook& hook) {
    if (!hook.installed || !hook.address) {
        hook.installed = false;
        return;
    }
    DWORD oldProt = 0;
    VirtualProtect(reinterpret_cast<void*>(hook.address), hook.stolenSize,
                   PAGE_EXECUTE_READWRITE, &oldProt);
    ::memcpy(reinterpret_cast<void*>(hook.address), hook.originalBytes, hook.stolenSize);
    VirtualProtect(reinterpret_cast<void*>(hook.address), hook.stolenSize, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(),
                          reinterpret_cast<void*>(hook.address), hook.stolenSize);
    hook.installed = false;
}

void InitEntityHookOnce() {
    if (!EntityHookEnabled()) {
        return;
    }

    LogLine("EntityHook: trampoline mode active");
}

void InitBulkJsonLogging() {
    g_bulkJsonEnabled = false;
    g_bulkOffline = false;

    wchar_t offlineEnv[8] = {};
    const DWORD offlineEnvLen = GetEnvironmentVariableW(
        L"AZOTH_WINMM_BULK_OFFLINE", offlineEnv, static_cast<DWORD>(std::size(offlineEnv)));
    if (offlineEnvLen > 0 && offlineEnv[0] != L'0') {
        g_bulkOffline = true;
    } else {
        const std::wstring exeDir = GetExeDirectory();
        if (!exeDir.empty() && FileExists(exeDir + L"azoth_winmm_bulk_offline.enable")) {
            g_bulkOffline = true;
        }
    }

    wchar_t env[8] = {};
    const DWORD envLen =
        GetEnvironmentVariableW(L"AZOTH_WINMM_BULK_JSON", env, static_cast<DWORD>(std::size(env)));
    if (envLen > 0 && env[0] != L'0') {
        g_bulkJsonEnabled = true;
    } else {
        const std::wstring exeDir = GetExeDirectory();
        if (!exeDir.empty() && FileExists(exeDir + L"azoth_winmm_bulk_json.enable")) {
            g_bulkJsonEnabled = true;
        }
    }

    if (!g_bulkJsonEnabled && !g_bulkOffline) {
        return;
    }

    const std::wstring exeDir = GetExeDirectory();
    const std::wstring logPath = (exeDir.empty() ? std::wstring(L"azoth_worlddump_bulk.jsonl")
                                                 : (exeDir + L"azoth_worlddump_bulk.jsonl"));

    g_bulkJsonFile =
        CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_bulkJsonFile == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        DebugLine("InitBulkJsonLogging: CreateFileW failed err=%lu", static_cast<unsigned long>(err));
        LogLine("InitBulkJsonLogging: CreateFileW failed err=%lu", static_cast<unsigned long>(err));
    }
}

void FlushBulkJsonStagingLocked() {
    if (g_bulkJsonFile == INVALID_HANDLE_VALUE || g_bulkJsonStaging.empty()) {
        g_bulkJsonStaging.clear();
        return;
    }

    DWORD written = 0;
    WriteFile(g_bulkJsonFile, g_bulkJsonStaging.data(),
              static_cast<DWORD>(g_bulkJsonStaging.size()), &written, nullptr);
    g_bulkJsonStaging.clear();
}

std::size_t EstimateEntityCount(std::string_view payloadJson) {
    constexpr std::string_view kNeedle = "\"entityId\":";
    std::size_t count = 0;
    std::size_t pos = 0;
    while (true) {
        pos = payloadJson.find(kNeedle, pos);
        if (pos == std::string_view::npos) {
            break;
        }
        ++count;
        pos += kNeedle.size();
    }
    return count;
}

void LogBulkJson(std::string_view apiPath, std::string_view payloadJson, int statusCode,
                 bool requestOk, uint32_t win32Error, bool offline) {
    std::call_once(g_bulkJsonOnce, InitBulkJsonLogging);
    if (g_bulkJsonFile == INVALID_HANDLE_VALUE || !(g_bulkJsonEnabled || g_bulkOffline)) {
        return;
    }

    const uint64_t ts = UnixTimestampMs();
    const DWORD pid = GetCurrentProcessId();
    const DWORD tid = GetCurrentThreadId();
    const std::size_t entityCount = EstimateEntityCount(payloadJson);

    std::string prefix;
    prefix.reserve(192);
    prefix += "{\"tsUnixMs\":";
    prefix += std::to_string(ts);
    prefix += ",\"pid\":";
    prefix += std::to_string(pid);
    prefix += ",\"tid\":";
    prefix += std::to_string(tid);
    prefix += ",\"apiPath\":\"";
    prefix += EscapeJson(apiPath);
    prefix += "\",\"statusCode\":";
    prefix += std::to_string(statusCode);
    prefix += ",\"requestOk\":";
    prefix += requestOk ? "true" : "false";
    prefix += ",\"offline\":";
    prefix += offline ? "true" : "false";
    prefix += ",\"win32Error\":";
    prefix += std::to_string(win32Error);
    prefix += ",\"payloadBytes\":";
    prefix += std::to_string(payloadJson.size());
    prefix += ",\"entityCount\":";
    prefix += std::to_string(entityCount);
    prefix += ",\"payload\":";

    const std::string suffix = "}\r\n";

    std::lock_guard lock(g_bulkJsonMutex);
    g_bulkJsonStaging.reserve(g_bulkJsonStaging.size() + prefix.size() + payloadJson.size() +
                              suffix.size());
    g_bulkJsonStaging += prefix;
    g_bulkJsonStaging.append(payloadJson.data(), payloadJson.size());
    g_bulkJsonStaging += suffix;

    if (g_bulkJsonStaging.size() >= kBulkJsonFlushBytes || offline) {
        FlushBulkJsonStagingLocked();
    }
}

std::mutex g_entityProviderMutex;
AzothEnumerateEntitiesFn g_enumeratorFn = nullptr;
void* g_enumeratorUserData = nullptr;
AzothCreateSurveyEntityFn g_createSurveyEntityFn = nullptr;
AzothSetSurveyTransformFn g_setSurveyTransformFn = nullptr;
AzothIsCellLoadingFn g_isCellLoadingFn = nullptr;
AzothGetFrameTimeMsFn g_getFrameTimeMsFn = nullptr;

std::wstring Utf8ToWide(std::string_view value) {
    if (value.empty()) {
        return {};
    }

    const int chars = MultiByteToWideChar(CP_UTF8, 0, value.data(),
                                          static_cast<int>(value.size()), nullptr, 0);
    if (chars <= 0) {
        return {};
    }

    std::wstring out(chars, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(),
                        static_cast<int>(out.size()));
    return out;
}

void LoadRealWinMm() {
    std::call_once(g_realWinMmOnce, [] {
        wchar_t systemDir[MAX_PATH] = {};
        const UINT len = GetSystemDirectoryW(systemDir, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            LogLine("LoadRealWinMm: GetSystemDirectoryW failed (err=%lu)", GetLastError());
            return;
        }

        std::wstring path(systemDir);
        path += L"\\winmm.dll";
        g_realWinMm = LoadLibraryW(path.c_str());
        if (g_realWinMm) {
            LogLine("LoadRealWinMm: loaded System32 winmm.dll");
        } else {
            LogLine("LoadRealWinMm: failed to load System32 winmm.dll (err=%lu)", GetLastError());
        }
    });
}

template <class Fn>
Fn ResolveRealProc(const char* name) {
    LoadRealWinMm();
    if (!g_realWinMm) {
        LogLine("ResolveRealProc(%s): real winmm not loaded", name ? name : "(null)");
        return nullptr;
    }

    std::lock_guard lock(g_procMutex);
    auto fn = reinterpret_cast<Fn>(GetProcAddress(g_realWinMm, name));

    if (name) {
        std::lock_guard loggedLock(g_loggedProcsMutex);
        if (g_loggedProcs.insert(name).second) {
            if (fn) {
                LogLine("Resolved %s -> %p", name, reinterpret_cast<void*>(fn));
            } else {
                LogLine("ResolveRealProc(%s): GetProcAddress failed (err=%lu)", name, GetLastError());
            }
        }
    }

    return fn;
}

static bool TryReadEntityTransform(uintptr_t entityPtr, float& outX, float& outY, float& outZ) {
    if (!entityPtr || (entityPtr & 0x7) != 0) return false;

    __try {
        auto IsValidCoord = [](float x, float y, float z) {
            if (x != x || y != y || z != z) return false;
            if (x < -100000.f || x > 100000.f) return false;
            if (y < -100000.f || y > 100000.f) return false;
            if (z < -10000.f  || z > 50000.f) return false;
            if (std::abs(x) < 0.1f && std::abs(y) < 0.1f && std::abs(z) < 0.1f) return false;
            if (std::abs(x - 1.0f) < 0.001f && std::abs(y - 1.0f) < 0.001f && std::abs(z - 1.0f) < 0.001f) return false;
            if (std::abs(x - 1.0f) < 0.001f && std::abs(y) < 0.001f && std::abs(z) < 0.001f) return false;
            if (std::abs(x) < 0.001f && std::abs(y - 1.0f) < 0.001f && std::abs(z) < 0.001f) return false;
            if (std::abs(x) < 0.001f && std::abs(y) < 0.001f && std::abs(z - 1.0f) < 0.001f) return false;

            return true;
        };

        for (uint32_t off = 0; off <= 0x200; off += 4) {
            const float* p = reinterpret_cast<const float*>(entityPtr + off);
            if (IsBadReadPtr(p, 12)) continue;
            if (IsValidCoord(p[0], p[1], p[2])) {
                outX = p[0]; outY = p[1]; outZ = p[2];
                return true;
            }
        }

        for (uint32_t off = 0x10; off <= 0x100; off += 8) {
            const uintptr_t* ptr = reinterpret_cast<const uintptr_t*>(entityPtr + off);
            if (IsBadReadPtr(ptr, 8)) continue;
            
            uintptr_t childObj = *ptr;
            if (childObj && (childObj & 0x7) == 0 && childObj > 0x10000000) {
                for (uint32_t childOff = 0; childOff <= 0x100; childOff += 4) {
                    const float* p = reinterpret_cast<const float*>(childObj + childOff);
                    if (IsBadReadPtr(p, 12)) continue;
                    if (IsValidCoord(p[0], p[1], p[2])) {
                        outX = p[0]; outY = p[1]; outZ = p[2];
                        return true;
                    }
                }
            }
        }

        for (uint32_t off = 0x20; off <= 0x60; off += 8) {
            const uintptr_t* vectorBegin = reinterpret_cast<const uintptr_t*>(entityPtr + off);
            const uintptr_t* vectorEnd = reinterpret_cast<const uintptr_t*>(entityPtr + off + 8);
            
            if (IsBadReadPtr(vectorBegin, 8) || IsBadReadPtr(vectorEnd, 8)) continue;
            
            uintptr_t begin = *vectorBegin;
            uintptr_t end = *vectorEnd;
            
            if (begin && end > begin && (end - begin) < 500 && (begin & 0x7) == 0) {
                size_t count = (end - begin) / sizeof(uintptr_t);
                for (size_t i = 0; i < count; ++i) {
                    const uintptr_t* compPtr = reinterpret_cast<const uintptr_t*>(begin + i * 8);
                    if (IsBadReadPtr(compPtr, 8)) break;
                    uintptr_t comp = *compPtr;
                    
                    if (comp && (comp & 0x7) == 0 && comp > 0x10000000) {
                        for (uint32_t compOff = 0; compOff <= 0x100; compOff += 4) {
                            const float* p = reinterpret_cast<const float*>(comp + compOff);
                            if (IsBadReadPtr(p, 12)) continue;
                            if (IsValidCoord(p[0], p[1], p[2])) {
                                outX = p[0]; outY = p[1]; outZ = p[2];
                                return true;
                            }
                        }
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return false;
}

class RawEntityRuntimeView final : public IEntityRuntimeView {
public:
    explicit RawEntityRuntimeView(const AzothRawEntity* raw) : m_raw(raw) {}

    uint64_t EntityId() const override {
        return m_raw ? m_raw->entityId : 0;
    }

    bool IsActive() const override {
        return m_raw && m_raw->active != 0;
    }

    TransformData ReadTransform() const override {
        TransformData out;
        if (!m_raw) {
            return out;
        }

        for (int i = 0; i < 3; ++i) {
            out.translation[i] = m_raw->translation[i];
            out.scale[i] = m_raw->scale[i];
        }

        for (int i = 0; i < 4; ++i) {
            out.rotation[i] = m_raw->rotation[i];
        }

        return out;
    }

    std::vector<Guid128> ComponentClassIds() const override {
        std::vector<Guid128> ids;
        if (!m_raw || !m_raw->componentClassIds || m_raw->componentCount == 0) {
            return ids;
        }

        ids.reserve(m_raw->componentCount);
        for (uint32_t i = 0; i < m_raw->componentCount; ++i) {
            ids.push_back(m_raw->componentClassIds[i]);
        }
        return ids;
    }

private:
    const AzothRawEntity* m_raw = nullptr;
};

class AzothEntityContextView final : public IEntityContextView {
public:
    void EnumerateActiveEntities(
        const std::function<void(const IEntityRuntimeView&)>& visitor) const override {
        DrainHookEvents();
        AzothEnumerateEntitiesFn fn = nullptr;
        void* userData = nullptr;
        {
            std::lock_guard lock(g_entityProviderMutex);
            fn = g_enumeratorFn;
            userData = g_enumeratorUserData;
        }

        if (!fn) {
            std::vector<uintptr_t> entities;
            {
                std::lock_guard lock(g_hookEntityMutex);
                entities.reserve(g_hookEntityActive.size());
                for (const auto& kv : g_hookEntityActive) {
                    if (kv.second) {
                        entities.push_back(kv.first);
                    }
                }
            }

            if (!entities.empty()) {
                struct PtrEntityView final : public IEntityRuntimeView {
                    explicit PtrEntityView(uintptr_t ptr) : m_ptr(ptr) {}

                    uint64_t EntityId() const override { return static_cast<uint64_t>(m_ptr); }
                    bool IsActive() const override { return true; }
                    TransformData ReadTransform() const override {
                        TransformData out{};
                        float x = 0.f, y = 0.f, z = 0.f;
                        if (TryReadEntityTransform(m_ptr, x, y, z)) {
                            out.translation[0] = x;
                            out.translation[1] = y;
                            out.translation[2] = z;

                            static std::atomic<bool> s_logged{false};
                            if (!s_logged.exchange(true)) {
                                LogLine("TryReadEntityTransform: first hit entity=%p xyz=(%.2f,%.2f,%.2f)",
                                        reinterpret_cast<void*>(m_ptr), x, y, z);
                            }
                        }
                        return out;
                    }
                    std::vector<Guid128> ComponentClassIds() const override { return {}; }

                    uintptr_t m_ptr = 0;
                };

                for (const uintptr_t ptr : entities) {
                    PtrEntityView view(ptr);
                    visitor(view);
                }
                return;
            }

            static std::atomic<uint64_t> s_lastLogUnixMs{0};
            const uint64_t now = UnixTimestampMs();
            const uint64_t last = s_lastLogUnixMs.load(std::memory_order_relaxed);
            uint64_t expected = last;
            if (now > last + 10'000 && s_lastLogUnixMs.compare_exchange_strong(expected, now)) {
                LogLine("AzothEntityContextView: enumerator not set (call Azoth_SetEntityEnumerator)");
            }
            return;
        }

        struct VisitorBridge {
            const std::function<void(const IEntityRuntimeView&)>& visitor;

            static bool WINAPI Visit(const AzothRawEntity* raw, void* userData) {
                if (!raw || !userData) {
                    return false;
                }

                auto* bridge = static_cast<VisitorBridge*>(userData);
                RawEntityRuntimeView runtimeView(raw);
                bridge->visitor(runtimeView);
                return true;
            }
        };

        VisitorBridge bridge{visitor};
        fn(userData, &VisitorBridge::Visit, &bridge);
    }
};

class LocalhostBulkTransport final : public IWorldDumpTransport, public IHeartbeatPublisher {
public:
    ~LocalhostBulkTransport() override {
        if (m_connect) {
            WinHttpCloseHandle(m_connect);
            m_connect = nullptr;
        }
        if (m_session) {
            WinHttpCloseHandle(m_session);
            m_session = nullptr;
        }
    }

    bool PostBulk(std::string_view apiPath, std::string_view payloadJson) override {
        return PostJson(apiPath, payloadJson);
    }

    bool PublishHeartbeat(const SurveyHeartbeatPayload& heartbeat) override {
        char buffer[768] = {};
        const int n = std::snprintf(
            buffer, sizeof(buffer),
            "{\"sessionId\":\"%s\",\"worldTag\":\"%s\",\"region\":\"%s\",\"dumpedEntities\":%zu,\"currentCell\":%zu,\"totalCells\":%zu,\"progressPercent\":%.3f,\"stepIntervalMs\":%u}",
            heartbeat.sessionId.c_str(), heartbeat.worldTag.c_str(), heartbeat.region.c_str(),
            heartbeat.dumpedEntities, heartbeat.currentCell, heartbeat.totalCells,
            static_cast<double>(heartbeat.progressPercent), heartbeat.stepIntervalMs);
        if (n <= 0) {
            return false;
        }

        return PostJson("/api/world/discovery/heartbeat", std::string_view(buffer, static_cast<size_t>(n)));
    }

private:
    bool PostJson(std::string_view apiPath, std::string_view payloadJson) {
        std::lock_guard lock(m_mutex);
        const bool isBulk = (apiPath == std::string_view("/api/worlddump/bulk"));
        int statusCode = -1;
        bool requestOk = false;
        uint32_t win32Error = 0;

        std::call_once(g_bulkJsonOnce, InitBulkJsonLogging);
        if (isBulk && g_bulkOffline) {
            LogBulkJson(apiPath, payloadJson, 0, true, 0, true);
            if (g_logEnabled) {
                LogLine("BulkPostOffline: bytes=%zu entities=%zu", payloadJson.size(),
                        EstimateEntityCount(payloadJson));
            }
            return true;
        }

        if (!EnsureConnected()) {
            if (isBulk) {
                win32Error = GetLastError();
                LogBulkJson(apiPath, payloadJson, statusCode, requestOk, win32Error, false);
                if (g_logEnabled) {
                    LogLine("BulkPost: connect failed (err=%lu) bytes=%zu entities=%zu", win32Error,
                            payloadJson.size(), EstimateEntityCount(payloadJson));
                }
            }
            return false;
        }

        std::wstring path = Utf8ToWide(apiPath);
        if (path.empty()) {
            path = L"/api/worlddump/bulk";
        }

        HINTERNET req = WinHttpOpenRequest(m_connect, L"POST", path.c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        if (!req) {
            if (isBulk) {
                win32Error = GetLastError();
                LogBulkJson(apiPath, payloadJson, statusCode, requestOk, win32Error, false);
                if (g_logEnabled) {
                    LogLine("BulkPost: WinHttpOpenRequest failed (err=%lu) bytes=%zu entities=%zu",
                            win32Error, payloadJson.size(), EstimateEntityCount(payloadJson));
                }
            }
            return false;
        }

        const wchar_t* headers = L"Content-Type: application/json\r\n";
        BOOL ok = WinHttpSendRequest(req, headers, static_cast<DWORD>(-1),
                                     reinterpret_cast<LPVOID>(const_cast<char*>(payloadJson.data())),
                                     static_cast<DWORD>(payloadJson.size()),
                                     static_cast<DWORD>(payloadJson.size()), 0);
        if (!ok) {
            win32Error = GetLastError();
        }
        if (ok) {
            ok = WinHttpReceiveResponse(req, nullptr);
            if (!ok) {
                win32Error = GetLastError();
            }
        }

        DWORD status = 0;
        DWORD statusLen = sizeof(status);
        if (ok) {
            ok = WinHttpQueryHeaders(req,
                                     WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                     WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusLen,
                                     WINHTTP_NO_HEADER_INDEX);
            if (!ok) {
                win32Error = GetLastError();
            }
        }

        WinHttpCloseHandle(req);

        if (ok) {
            statusCode = static_cast<int>(status);
        }
        requestOk = ok && status >= 200 && status < 300;
        if (isBulk) {
            LogBulkJson(apiPath, payloadJson, statusCode, requestOk, win32Error, false);
            if (g_logEnabled) {
                LogLine("BulkPost: ok=%d status=%d err=%lu bytes=%zu entities=%zu", requestOk ? 1 : 0,
                        statusCode, win32Error, payloadJson.size(), EstimateEntityCount(payloadJson));
            }
        }
        return requestOk;
    }

    bool EnsureConnected() {
        if (m_connect && m_session) {
            return true;
        }

        if (!m_session) {
            m_session = WinHttpOpen(L"Azoth.WinmmProxy/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
            if (!m_session) {
                return false;
            }
            WinHttpSetTimeouts(m_session, 2000, 2000, 5000, 5000);
        }

        if (!m_connect) {
            m_connect = WinHttpConnect(m_session, L"localhost", 5000, 0);
            if (!m_connect) {
                return false;
            }
        }

        return true;
    }

    std::mutex m_mutex;
    HINTERNET m_session = nullptr;
    HINTERNET m_connect = nullptr;
};

void AddModuleSectionsToScanner(HMODULE module, SignatureScanner& scanner) {
    if (!module) {
        return;
    }

    const auto* base = reinterpret_cast<const uint8_t*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }

    const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& sec = sections[i];
        const std::size_t secSize = std::max<std::size_t>(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (secSize == 0) {
            continue;
        }

        MemoryRange range;
        range.baseAddress = reinterpret_cast<uintptr_t>(base + sec.VirtualAddress);
        range.data = base + sec.VirtualAddress;
        range.size = secSize;
        range.executable = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        scanner.AddRange(range);
    }
}

std::vector<Guid128> DefaultEntityGuids() {
    return {
        Guid128{{0x26, 0x6A, 0xE2, 0xE2, 0xF1, 0xAC, 0x5A, 0x4F,
                 0x9D, 0x47, 0xEC, 0x03, 0x36, 0xD2, 0xD8, 0x6E}},
        Guid128{{0x9A, 0xF2, 0xF1, 0x92, 0xC3, 0xBA, 0x5A, 0x4F,
                 0xA0, 0xF7, 0x42, 0x81, 0x51, 0x79, 0x72, 0xED}},
        // Lumberyard TransformComponent {27F1E1A1-8D9D-4C3B-BD3A-AFB9762449C0}
        Guid128{{0x27, 0xF1, 0xE1, 0xA1, 0x8D, 0x9D, 0x4C, 0x3B,
                 0xBD, 0x3A, 0xAF, 0xB9, 0x76, 0x24, 0x49, 0xC0}},
        // AZ::Entity seed {75651658-8663-478D-9090-2432C7C282AA}
        Guid128{{0x75, 0x65, 0x16, 0x58, 0x86, 0x63, 0x47, 0x8D,
                 0x90, 0x90, 0x24, 0x32, 0xC7, 0xC2, 0x82, 0xAA}},
    };
}

std::vector<ExecutionPattern> DefaultLifecyclePatterns() {
    // Lumberyard AZ::Entity x64 lifecycle patterns.
    return {
        {"EntityContextInit",
         {0x48, 0x83, 0xEC, 0x20, 0x8B, 0x81}, "xxxxxx", 6},

        // Pattern A: sub rsp,48h prologue (no frame pointer, saves xmm)
        {"EntityContextActivate",
         {0x48, 0x83, 0xEC, 0x48, 0x33, 0xFF}, "xxxxxx", 6},

        // Pattern C: Entity::Activate thực — thường check m_state trước
        // sub rsp,20 / mov eax,[rcx+stateOffset] / cmp eax,2
        {"EntityContextActivate",
         {0x48, 0x83, 0xEC, 0x20, 0x8B, 0x41}, "xxxxxx", 6},

        {"EntityContextDeactivate",
         {0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xF1}, "xxxxxxx", 7},
    };
}

std::vector<ExecutionPattern> DefaultNetworkPatterns() {
    return {
        {"GridMateSend",
         {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x57},
         "xxxxxxxxxxx", 11},
        {"GridMateReceive",
         {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x30},
         "xxxxxxxxxx", 10},
    };
}

// Walk PE RUNTIME_FUNCTION table to find the actual function entry for `address`.
uintptr_t ResolveToFunctionEntry(uintptr_t address, uintptr_t moduleBase) {
    if (!address || !moduleBase) return address;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(moduleBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return address;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(moduleBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return address;
        const IMAGE_DATA_DIRECTORY& excDir =
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (!excDir.VirtualAddress || !excDir.Size) return address;
        const auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(moduleBase + excDir.VirtualAddress);
        const DWORD count = excDir.Size / sizeof(RUNTIME_FUNCTION);
        const DWORD rva = static_cast<DWORD>(address - moduleBase);
        DWORD lo = 0, hi = count;
        while (lo < hi) {
            const DWORD mid = lo + (hi - lo) / 2;
            if (rf[mid].EndAddress <= rva)       lo = mid + 1;
            else if (rf[mid].BeginAddress > rva) hi = mid;
            else {
                const uintptr_t entry = moduleBase + rf[mid].BeginAddress;
                if (entry != address)
                    LogLine("EntityHook: RVA 0x%llx resolved to function entry 0x%llx (delta=%lld)",
                            static_cast<unsigned long long>(rva),
                            static_cast<unsigned long long>(rf[mid].BeginAddress),
                            static_cast<long long>(entry) - static_cast<long long>(address));
                return entry;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return address;
}

bool IsSafeHookPoint(uintptr_t address) {
    if (!address) return false;
    __try {
        const uint8_t b0 = *reinterpret_cast<const volatile uint8_t*>(address);
        const uint8_t b1 = *reinterpret_cast<const volatile uint8_t*>(address + 1);
        const uint8_t b2 = *reinterpret_cast<const volatile uint8_t*>(address + 2);
        if (b0 == 0x48 && (b1 == 0x89 || b1 == 0x83 || b1 == 0x81)) return true;
        if (b0 == 0x4C && b1 == 0x89) return true;
        if (b0 == 0x40 && b1 >= 0x50 && b1 <= 0x57) return true;
        if (b0 == 0x55 || b0 == 0x53 || b0 == 0x56 || b0 == 0x57) return true;
        if (b0 == 0xCC || b0 == 0x90) return true;
        LogLine("EntityHook: unsafe hook point at %p bytes=%02X %02X %02X",
                reinterpret_cast<void*>(address), b0, b1, b2);
        return false;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool DetectEntityContextReady(SignatureScanner& scanner, uintptr_t moduleBase) {
    const auto scan = scanner.ScanEntityLifecycleByBehavior(DefaultEntityGuids(),
                                                            DefaultLifecyclePatterns(), 160);
    if (!(scan.HasLifecycleCandidates() && scan.confidenceScore > 0)) {
        return false;
    }

    {
        std::lock_guard lock(g_entityHookScanMutex);
        g_entityHookScan.moduleBase = moduleBase;
        g_entityHookScan.scan = scan;
        g_entityHookScan.valid = true;
    }

    LogLine("EntityScan: confidence=%zu initRva=0x%llx activateRva=0x%llx deactivateRva=0x%llx",
            scan.confidenceScore, static_cast<unsigned long long>(scan.initRva),
            static_cast<unsigned long long>(scan.activateRva),
            static_cast<unsigned long long>(scan.deactivateRva));

    return true;
}

std::string BuildSessionId() {
    const auto now = std::chrono::system_clock::now();
    const auto unixMs = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch())
                            .count();

    char value[64] = {};
    std::snprintf(value, sizeof(value), "session-%lld", static_cast<long long>(unixMs));
    return value;
}

std::wstring ResolveSurveyConfigPath() {
    wchar_t modulePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, modulePath, MAX_PATH) == 0) {
        return L"survey_config.json";
    }

    std::wstring path(modulePath);
    const auto pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos) {
        path = path.substr(0, pos + 1);
    } else {
        path.clear();
    }

    path += L"survey_config.json";
    return path;
}

SurveyRuntimeBindings BuildCurrentBindings() {
    SurveyRuntimeBindings bindings;
    std::lock_guard lock(g_entityProviderMutex);
    bindings.createEntity = g_createSurveyEntityFn;
    bindings.setTransform = g_setSurveyTransformFn;
    bindings.isCellLoading = g_isCellLoadingFn;
    bindings.getFrameTimeMs = g_getFrameTimeMsFn;
    return bindings;
}

DWORD WINAPI RuntimeBootstrapThread(LPVOID) {
    LogLine("RuntimeBootstrapThread: started");
    SignatureScanner scanner;
    const auto moduleBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    scanner.SetModuleBase(moduleBase);
    AddModuleSectionsToScanner(GetModuleHandleW(nullptr), scanner);

    LocalhostBulkTransport transport;
    RuntimeWorldDumper dumper(&transport);

    SurveyGridConfig surveyConfig =
        AutomatedSurveyor::LoadConfigFromFile(ResolveSurveyConfigPath(), SurveyGridConfig::Defaults());

    if (EntityHookEnabled()) {
        // In hook mode we may not be able to rely on "settle by entity count" heuristics.
        surveyConfig.settleMinEntities = 0;
        surveyConfig.voidTimeoutMs = 600000;
    }

    const std::string sessionId = BuildSessionId();
    const std::string worldTag = "new_world";

    dumper.SetWorldTag(worldTag);
    dumper.SetSessionId(sessionId);
    dumper.SetBatchPolicy(WorldDumpBatchPolicy{512, 1024 * 1024});

    AzothEntityContextView contextView;
    AutomatedSurveyor surveyor(dumper, contextView, transport, surveyConfig);

    bool contextReady = false;
    bool bridgeWarm = false;
    bool hooksInstalled = false;
    static bool networkHooksInstalled = false;
    auto lastNotReadyLogAt = std::chrono::steady_clock::now();
    auto lastBindingWarnAt = std::chrono::steady_clock::now();
    auto lastHookStatsAt = std::chrono::steady_clock::now();

    while (!g_shutdown.load()) {
        DrainHookEvents();

        if (g_networkHookActive) {
            DrainPacketEvents();
        }

        const SurveyRuntimeBindings bindings = BuildCurrentBindings();
        surveyor.UpdateBindings(bindings);

        if (!contextReady) {
            contextReady = DetectEntityContextReady(scanner, moduleBase);
            if (contextReady) {
                LogLine("RuntimeBootstrapThread: entity context detected");
            } else {
                const auto now = std::chrono::steady_clock::now();
                if ((now - lastNotReadyLogAt) >= std::chrono::seconds(10)) {
                    lastNotReadyLogAt = now;
                    LogLine("RuntimeBootstrapThread: waiting for entity context...");
                }
            }
        }

        // Install Network hooks once context is ready
        if (contextReady && !networkHooksInstalled) {
            networkHooksInstalled = true;
            // The addresses calculation based on the specific game version delta
            const uintptr_t sendAddr    = 0x7FF6366CFB80 - 0x7FF635750000 + moduleBase;
            const uintptr_t receiveAddr = 0x7FF6366CC980 - 0x7FF635750000 + moduleBase;
            
            BuildNetworkTrampoline(g_hookGridMateSend, sendAddr, true);
            BuildNetworkTrampoline(g_hookGridMateReceive, receiveAddr, false);

            if (g_hookGridMateSend.installed && g_hookGridMateReceive.installed) {
                g_networkHookActive = true;
                LogLine("NetworkHook: GridMate Send+Receive installed");
            }
        }

        if (contextReady && !hooksInstalled && EntityHookEnabled()) {
            hooksInstalled = true;
            std::call_once(g_int3HookOnce, InitEntityHookOnce);

            EntityHookScan scanSnapshot;
            {
                std::lock_guard lock(g_entityHookScanMutex);
                scanSnapshot = g_entityHookScan;
            }

            if (!scanSnapshot.valid) {
                LogLine("EntityHook: scan not available");
            } else {
                const uintptr_t base = scanSnapshot.moduleBase ? scanSnapshot.moduleBase : moduleBase;

                if (scanSnapshot.scan.initRva && !scanSnapshot.scan.activateRva) {
                    LogLine("EntityHook: Init at %p, manual scan for Activate near Init suggested",
                            reinterpret_cast<void*>(base + scanSnapshot.scan.initRva));
                }

                auto tryInstall = [&](TrampolineHook& hook, uintptr_t rva,
                                      HookKind hookKind, const char* name) {
                    if (!rva) return;
                    const uintptr_t scanAddr = base + rva;
                    uintptr_t entry = ResolveToFunctionEntry(scanAddr, base);

                    {
                        const uint8_t* pe = reinterpret_cast<const uint8_t*>(entry);
                        const uint8_t* ps = reinterpret_cast<const uint8_t*>(scanAddr);
                        char hexE[32 * 3 + 1] = {};
                        char hexS[32 * 3 + 1] = {};
                        for (int i = 0; i < 32; ++i) {
                            std::snprintf(hexE + i * 3, 4, "%02X ", pe[i]);
                            std::snprintf(hexS + i * 3, 4, "%02X ", ps[i]);
                        }
                        LogLine("EntityHook: %s ENTRY  %p: %s", name, reinterpret_cast<void*>(entry), hexE);
                        LogLine("EntityHook: %s SCANPT %p: %s", name, reinterpret_cast<void*>(scanAddr), hexS);
                    }

                    if (entry != scanAddr) {
                        const int64_t delta = static_cast<int64_t>(scanAddr) - static_cast<int64_t>(entry);
                        if (delta < 0 || delta > 8) {
                            LogLine("EntityHook: %s large delta=%lld, hooking scan addr directly", name, delta);
                            entry = scanAddr;
                        }
                    }

                    if (!IsSafeHookPoint(entry)) {
                        LogLine("EntityHook: skipping %s at %p (not safe entry)", name,
                                reinterpret_cast<void*>(entry));
                        return;
                    }
                    InstallInt3Hook(hook, entry, hookKind);
                };

                tryInstall(g_hookInit,       scanSnapshot.scan.initRva,       HookKind::Init,       "Init");
                tryInstall(g_hookActivate,   scanSnapshot.scan.activateRva,   HookKind::Activate,   "Activate");
                tryInstall(g_hookDeactivate, scanSnapshot.scan.deactivateRva, HookKind::Deactivate, "Deactivate");
            }
        }

        if (hooksInstalled) {
            const auto now = std::chrono::steady_clock::now();
            if ((now - lastHookStatsAt) >= std::chrono::seconds(10)) {
                lastHookStatsAt = now;
                std::size_t activeCount = 0;
                std::size_t totalCount = 0;
                {
                    std::lock_guard lock(g_hookEntityMutex);
                    for (const auto& kv : g_hookEntityActive) {
                        ++totalCount;
                        if (kv.second) {
                            ++activeCount;
                        }
                    }
                }
                const uint32_t hits = g_hookTotalHits.load(std::memory_order_relaxed);
                const uint32_t queued =
                    g_hookWrite.load(std::memory_order_relaxed) - g_hookRead.load(std::memory_order_relaxed);
                LogLine("EntityHook: hits=%u trackedActive=%zu trackedTotal=%zu queued=%u",
                        hits, activeCount, totalCount, queued);
            }
        }

        if (contextReady && !bridgeWarm) {
            const std::string warmupPayload =
                "{\"sessionId\":\"bootstrap\",\"worldTag\":\"bootstrap\",\"sequence\":0,\"capturedAtUnixMs\":0,\"entities\":[]}";
            bridgeWarm = transport.PostBulk("/api/worlddump/bulk", warmupPayload);
            LogLine("RuntimeBootstrapThread: bridge warmup=%d", bridgeWarm ? 1 : 0);
        }

        if (contextReady && bridgeWarm) {
            const auto now = std::chrono::steady_clock::now();
            
            static auto g_bindingWaitStart = now;
            static std::once_flag g_stubBindingOnce;
            static bool g_stubModeActive = false;

            if (!bindings.createEntity || !bindings.setTransform) {
                const auto waitSec = std::chrono::duration_cast<std::chrono::seconds>(now - g_bindingWaitStart).count();
                if (waitSec > 30) {
                    std::call_once(g_stubBindingOnce, []() {
                        LogLine("RuntimeBootstrapThread: installing internal stubs for hook-only mode");
                        std::lock_guard lock(g_entityProviderMutex);
                        if (!g_createSurveyEntityFn) {
                            g_createSurveyEntityFn = [](const char* name, int noMesh) -> uint64_t {
                                (void)name; (void)noMesh;
                                return 0xA20B000000000001ull; 
                            };
                        }
                        if (!g_setSurveyTransformFn) {
                            g_setSurveyTransformFn = [](uint64_t id, float x, float y, float z) -> bool {
                                (void)id; (void)x; (void)y; (void)z;
                                return true; 
                            };
                        }
                        g_stubModeActive = true;
                    });
                } else if ((now - lastBindingWarnAt) >= std::chrono::seconds(10)) {
                    lastBindingWarnAt = now;
                    LogLine("RuntimeBootstrapThread: waiting for external bindings (%llds elapsed)...", waitSec);
                }
            }

            if (g_stubModeActive) {
                static auto lastStubDumpAt = std::chrono::steady_clock::now();
                if ((now - lastStubDumpAt) >= std::chrono::seconds(5)) {
                    lastStubDumpAt = now;
                    const uint32_t delayMs = surveyor.RunStep(sessionId, worldTag, g_shutdown.load());
                    (void)delayMs;
                }
                Sleep(500);
                continue;
            }

            const uint32_t delayMs = surveyor.RunStep(sessionId, worldTag, g_shutdown.load());
            Sleep(delayMs);
            continue;
        }

        Sleep(1200);
    }

    surveyor.FlushRemaining();
    return 0;
}

#define FORWARD_OR_FAIL(name, type, failValue) \
    using name##Fn = type;                     \
    auto fn = ResolveRealProc<name##Fn>(#name);  \
    if (!fn) {                                    \
        return failValue;                         \
    }                                             \
    return fn

}  // namespace

extern "C" __declspec(dllexport) void WINAPI Azoth_SetEntityEnumerator(
    AzothEnumerateEntitiesFn fn, void* userData) {
    std::lock_guard lock(g_entityProviderMutex);
    g_enumeratorFn = fn;
    g_enumeratorUserData = userData;
    LogLine("Azoth_SetEntityEnumerator: fn=%p userData=%p", reinterpret_cast<void*>(fn), userData);
}

extern "C" __declspec(dllexport) void WINAPI Azoth_SetSurveyEntityFactory(
    AzothCreateSurveyEntityFn createFn, AzothSetSurveyTransformFn setTransformFn) {
    std::lock_guard lock(g_entityProviderMutex);
    g_createSurveyEntityFn = createFn;
    g_setSurveyTransformFn = setTransformFn;
    LogLine("Azoth_SetSurveyEntityFactory: create=%p setTransform=%p",
            reinterpret_cast<void*>(createFn), reinterpret_cast<void*>(setTransformFn));
}

extern "C" __declspec(dllexport) void WINAPI Azoth_SetLoadingWatchdog(
    AzothIsCellLoadingFn isCellLoadingFn) {
    std::lock_guard lock(g_entityProviderMutex);
    g_isCellLoadingFn = isCellLoadingFn;
    LogLine("Azoth_SetLoadingWatchdog: fn=%p", reinterpret_cast<void*>(isCellLoadingFn));
}

extern "C" __declspec(dllexport) void WINAPI Azoth_SetPerformanceProbe(
    AzothGetFrameTimeMsFn getFrameTimeMsFn) {
    std::lock_guard lock(g_entityProviderMutex);
    g_getFrameTimeMsFn = getFrameTimeMsFn;
    LogLine("Azoth_SetPerformanceProbe: fn=%p", reinterpret_cast<void*>(getFrameTimeMsFn));
}

extern "C" __declspec(dllexport) DWORD WINAPI timeGetTime() {
    FORWARD_OR_FAIL(timeGetTime, DWORD(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI timeBeginPeriod(UINT uPeriod) {
    FORWARD_OR_FAIL(timeBeginPeriod, MMRESULT(WINAPI*)(UINT), MMSYSERR_ERROR)(uPeriod);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI timeEndPeriod(UINT uPeriod) {
    FORWARD_OR_FAIL(timeEndPeriod, MMRESULT(WINAPI*)(UINT), MMSYSERR_ERROR)(uPeriod);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI timeGetDevCaps(LPTIMECAPS caps, UINT size) {
    FORWARD_OR_FAIL(timeGetDevCaps, MMRESULT(WINAPI*)(LPTIMECAPS, UINT), MMSYSERR_ERROR)(caps,
                                                                                       size);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI timeSetEvent(UINT delay, UINT resolution,
                                                                LPTIMECALLBACK callback,
                                                                DWORD_PTR user, UINT eventType) {
    FORWARD_OR_FAIL(timeSetEvent,
                    MMRESULT(WINAPI*)(UINT, UINT, LPTIMECALLBACK, DWORD_PTR, UINT), 0)(
        delay, resolution, callback, user, eventType);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI timeKillEvent(UINT timerId) {
    FORWARD_OR_FAIL(timeKillEvent, MMRESULT(WINAPI*)(UINT), MMSYSERR_ERROR)(timerId);
}

extern "C" __declspec(dllexport) BOOL WINAPI PlaySoundA(LPCSTR pszSound, HMODULE hmod,
                                                         DWORD fdwSound) {
    FORWARD_OR_FAIL(PlaySoundA, BOOL(WINAPI*)(LPCSTR, HMODULE, DWORD), FALSE)(pszSound, hmod,
                                                                               fdwSound);
}

extern "C" __declspec(dllexport) BOOL WINAPI PlaySoundW(LPCWSTR pszSound, HMODULE hmod,
                                                         DWORD fdwSound) {
    FORWARD_OR_FAIL(PlaySoundW, BOOL(WINAPI*)(LPCWSTR, HMODULE, DWORD), FALSE)(pszSound, hmod,
                                                                                fdwSound);
}

extern "C" __declspec(dllexport) MCIERROR WINAPI mciSendStringA(LPCSTR command, LPSTR ret,
                                                                  UINT cchReturn,
                                                                  HWND callbackHwnd) {
    FORWARD_OR_FAIL(mciSendStringA, MCIERROR(WINAPI*)(LPCSTR, LPSTR, UINT, HWND),
                    MCIERR_INTERNAL)(command, ret, cchReturn, callbackHwnd);
}

extern "C" __declspec(dllexport) MCIERROR WINAPI mciSendStringW(LPCWSTR command, LPWSTR ret,
                                                                  UINT cchReturn,
                                                                  HWND callbackHwnd) {
    FORWARD_OR_FAIL(mciSendStringW, MCIERROR(WINAPI*)(LPCWSTR, LPWSTR, UINT, HWND),
                    MCIERR_INTERNAL)(command, ret, cchReturn, callbackHwnd);
}

extern "C" __declspec(dllexport) BOOL WINAPI mciGetErrorStringA(MCIERROR error, LPSTR text,
                                                                  UINT cchText) {
    FORWARD_OR_FAIL(mciGetErrorStringA, BOOL(WINAPI*)(MCIERROR, LPSTR, UINT), FALSE)(error, text,
                                                                                   cchText);
}

extern "C" __declspec(dllexport) BOOL WINAPI mciGetErrorStringW(MCIERROR error, LPWSTR text,
                                                                  UINT cchText) {
    FORWARD_OR_FAIL(mciGetErrorStringW, BOOL(WINAPI*)(MCIERROR, LPWSTR, UINT), FALSE)(error, text,
                                                                                    cchText);
}

extern "C" __declspec(dllexport) MCIERROR WINAPI mciSendCommandA(MCIDEVICEID id, UINT msg,
                                                                   DWORD_PTR flags,
                                                                   DWORD_PTR param) {
    FORWARD_OR_FAIL(mciSendCommandA, MCIERROR(WINAPI*)(MCIDEVICEID, UINT, DWORD_PTR, DWORD_PTR),
                    MCIERR_INTERNAL)(id, msg, flags, param);
}

extern "C" __declspec(dllexport) MCIERROR WINAPI mciSendCommandW(MCIDEVICEID id, UINT msg,
                                                                   DWORD_PTR flags,
                                                                   DWORD_PTR param) {
    FORWARD_OR_FAIL(mciSendCommandW, MCIERROR(WINAPI*)(MCIDEVICEID, UINT, DWORD_PTR, DWORD_PTR),
                    MCIERR_INTERNAL)(id, msg, flags, param);
}

extern "C" __declspec(dllexport) MCIDEVICEID WINAPI mciGetDeviceIDA(LPCSTR device) {
    FORWARD_OR_FAIL(mciGetDeviceIDA, MCIDEVICEID(WINAPI*)(LPCSTR), static_cast<MCIDEVICEID>(0))(device);
}

extern "C" __declspec(dllexport) MCIDEVICEID WINAPI mciGetDeviceIDW(LPCWSTR device) {
    FORWARD_OR_FAIL(mciGetDeviceIDW, MCIDEVICEID(WINAPI*)(LPCWSTR), static_cast<MCIDEVICEID>(0))(device);
}

extern "C" __declspec(dllexport) HDRVR WINAPI OpenDriver(LPCWSTR driverName, LPCWSTR sectionName,
                                                       LPARAM lParam2) {
    FORWARD_OR_FAIL(OpenDriver, HDRVR(WINAPI*)(LPCWSTR, LPCWSTR, LPARAM), nullptr)(driverName,
                                                                              sectionName,
                                                                              lParam2);
}

extern "C" __declspec(dllexport) LRESULT WINAPI CloseDriver(HDRVR driver, LPARAM lParam1,
                                                          LPARAM lParam2) {
    FORWARD_OR_FAIL(CloseDriver, LRESULT(WINAPI*)(HDRVR, LPARAM, LPARAM), static_cast<LRESULT>(0))(
        driver, lParam1, lParam2);
}

extern "C" __declspec(dllexport) LRESULT WINAPI SendDriverMessage(HDRVR driver, UINT message,
                                                                 LPARAM lParam1, LPARAM lParam2) {
    FORWARD_OR_FAIL(SendDriverMessage, LRESULT(WINAPI*)(HDRVR, UINT, LPARAM, LPARAM),
                    static_cast<LRESULT>(0))(driver, message, lParam1, lParam2);
}

extern "C" __declspec(dllexport) HMODULE WINAPI DrvGetModuleHandle(HDRVR driver) {
    FORWARD_OR_FAIL(DrvGetModuleHandle, HMODULE(WINAPI*)(HDRVR), nullptr)(driver);
}

extern "C" __declspec(dllexport) HMODULE WINAPI GetDriverModuleHandle(HDRVR driver) {
    FORWARD_OR_FAIL(GetDriverModuleHandle, HMODULE(WINAPI*)(HDRVR), nullptr)(driver);
}

extern "C" __declspec(dllexport) LRESULT WINAPI DefDriverProc(DWORD_PTR driverIdentifier,
                                                             HDRVR driver, UINT msg,
                                                             LPARAM lParam1, LPARAM lParam2) {
    FORWARD_OR_FAIL(DefDriverProc, LRESULT(WINAPI*)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM),
                    static_cast<LRESULT>(0))(driverIdentifier, driver, msg, lParam1, lParam2);
}

extern "C" __declspec(dllexport) UINT WINAPI waveOutGetNumDevs() {
    FORWARD_OR_FAIL(waveOutGetNumDevs, UINT(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutOpen(LPHWAVEOUT out, UINT device,
                                                               LPCWAVEFORMATEX format,
                                                               DWORD_PTR callback,
                                                               DWORD_PTR instance,
                                                               DWORD flags) {
    FORWARD_OR_FAIL(waveOutOpen,
                    MMRESULT(WINAPI*)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR,
                                      DWORD),
                    MMSYSERR_ERROR)(out, device, format, callback, instance, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutClose(HWAVEOUT out) {
    FORWARD_OR_FAIL(waveOutClose, MMRESULT(WINAPI*)(HWAVEOUT), MMSYSERR_ERROR)(out);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutPrepareHeader(HWAVEOUT out,
                                                                        LPWAVEHDR hdr,
                                                                        UINT cbwh) {
    FORWARD_OR_FAIL(waveOutPrepareHeader, MMRESULT(WINAPI*)(HWAVEOUT, LPWAVEHDR, UINT),
                    MMSYSERR_ERROR)(out, hdr, cbwh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutUnprepareHeader(HWAVEOUT out,
                                                                          LPWAVEHDR hdr,
                                                                          UINT cbwh) {
    FORWARD_OR_FAIL(waveOutUnprepareHeader, MMRESULT(WINAPI*)(HWAVEOUT, LPWAVEHDR, UINT),
                    MMSYSERR_ERROR)(out, hdr, cbwh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutWrite(HWAVEOUT out, LPWAVEHDR hdr,
                                                                UINT cbwh) {
    FORWARD_OR_FAIL(waveOutWrite, MMRESULT(WINAPI*)(HWAVEOUT, LPWAVEHDR, UINT), MMSYSERR_ERROR)(
        out, hdr, cbwh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutPause(HWAVEOUT out) {
    FORWARD_OR_FAIL(waveOutPause, MMRESULT(WINAPI*)(HWAVEOUT), MMSYSERR_ERROR)(out);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutRestart(HWAVEOUT out) {
    FORWARD_OR_FAIL(waveOutRestart, MMRESULT(WINAPI*)(HWAVEOUT), MMSYSERR_ERROR)(out);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutReset(HWAVEOUT out) {
    FORWARD_OR_FAIL(waveOutReset, MMRESULT(WINAPI*)(HWAVEOUT), MMSYSERR_ERROR)(out);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutGetPosition(HWAVEOUT out, LPMMTIME time,
                                                                      UINT cbmmt) {
    FORWARD_OR_FAIL(waveOutGetPosition, MMRESULT(WINAPI*)(HWAVEOUT, LPMMTIME, UINT),
                    MMSYSERR_ERROR)(out, time, cbmmt);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutGetVolume(HWAVEOUT out,
                                                                    LPDWORD volume) {
    FORWARD_OR_FAIL(waveOutGetVolume, MMRESULT(WINAPI*)(HWAVEOUT, LPDWORD), MMSYSERR_ERROR)(out,
                                                                                           volume);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutSetVolume(HWAVEOUT out, DWORD volume) {
    FORWARD_OR_FAIL(waveOutSetVolume, MMRESULT(WINAPI*)(HWAVEOUT, DWORD), MMSYSERR_ERROR)(out,
                                                                                          volume);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutGetDevCapsA(UINT_PTR device,
                                                                      LPWAVEOUTCAPSA caps,
                                                                      UINT cbwoc) {
    FORWARD_OR_FAIL(waveOutGetDevCapsA, MMRESULT(WINAPI*)(UINT_PTR, LPWAVEOUTCAPSA, UINT),
                    MMSYSERR_ERROR)(device, caps, cbwoc);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutGetDevCapsW(UINT_PTR device,
                                                                      LPWAVEOUTCAPSW caps,
                                                                      UINT cbwoc) {
    FORWARD_OR_FAIL(waveOutGetDevCapsW, MMRESULT(WINAPI*)(UINT_PTR, LPWAVEOUTCAPSW, UINT),
                    MMSYSERR_ERROR)(device, caps, cbwoc);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveOutMessage(HWAVEOUT out, UINT msg,
                                                                  DWORD_PTR dw1, DWORD_PTR dw2) {
    FORWARD_OR_FAIL(waveOutMessage, MMRESULT(WINAPI*)(HWAVEOUT, UINT, DWORD_PTR, DWORD_PTR),
                    MMSYSERR_ERROR)(out, msg, dw1, dw2);
}

extern "C" __declspec(dllexport) UINT WINAPI waveInGetNumDevs() {
    FORWARD_OR_FAIL(waveInGetNumDevs, UINT(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInOpen(LPHWAVEIN in, UINT device,
                                                              LPCWAVEFORMATEX format,
                                                              DWORD_PTR callback,
                                                              DWORD_PTR instance,
                                                              DWORD flags) {
    FORWARD_OR_FAIL(waveInOpen,
                    MMRESULT(WINAPI*)(LPHWAVEIN, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR,
                                      DWORD),
                    MMSYSERR_ERROR)(in, device, format, callback, instance, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInClose(HWAVEIN in) {
    FORWARD_OR_FAIL(waveInClose, MMRESULT(WINAPI*)(HWAVEIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInPrepareHeader(HWAVEIN in,
                                                                       LPWAVEHDR hdr,
                                                                       UINT cbwh) {
    FORWARD_OR_FAIL(waveInPrepareHeader, MMRESULT(WINAPI*)(HWAVEIN, LPWAVEHDR, UINT),
                    MMSYSERR_ERROR)(in, hdr, cbwh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInUnprepareHeader(HWAVEIN in,
                                                                         LPWAVEHDR hdr,
                                                                         UINT cbwh) {
    FORWARD_OR_FAIL(waveInUnprepareHeader, MMRESULT(WINAPI*)(HWAVEIN, LPWAVEHDR, UINT),
                    MMSYSERR_ERROR)(in, hdr, cbwh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInAddBuffer(HWAVEIN in, LPWAVEHDR hdr,
                                                                   UINT cbwh) {
    FORWARD_OR_FAIL(waveInAddBuffer, MMRESULT(WINAPI*)(HWAVEIN, LPWAVEHDR, UINT), MMSYSERR_ERROR)(
        in, hdr, cbwh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInStart(HWAVEIN in) {
    FORWARD_OR_FAIL(waveInStart, MMRESULT(WINAPI*)(HWAVEIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInStop(HWAVEIN in) {
    FORWARD_OR_FAIL(waveInStop, MMRESULT(WINAPI*)(HWAVEIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInReset(HWAVEIN in) {
    FORWARD_OR_FAIL(waveInReset, MMRESULT(WINAPI*)(HWAVEIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInGetDevCapsA(UINT_PTR device,
                                                                     LPWAVEINCAPSA caps,
                                                                     UINT cbwic) {
    FORWARD_OR_FAIL(waveInGetDevCapsA, MMRESULT(WINAPI*)(UINT_PTR, LPWAVEINCAPSA, UINT),
                    MMSYSERR_ERROR)(device, caps, cbwic);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInGetDevCapsW(UINT_PTR device,
                                                                     LPWAVEINCAPSW caps,
                                                                     UINT cbwic) {
    FORWARD_OR_FAIL(waveInGetDevCapsW, MMRESULT(WINAPI*)(UINT_PTR, LPWAVEINCAPSW, UINT),
                    MMSYSERR_ERROR)(device, caps, cbwic);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI waveInMessage(HWAVEIN in, UINT msg,
                                                                 DWORD_PTR dw1, DWORD_PTR dw2) {
    FORWARD_OR_FAIL(waveInMessage, MMRESULT(WINAPI*)(HWAVEIN, UINT, DWORD_PTR, DWORD_PTR),
                    MMSYSERR_ERROR)(in, msg, dw1, dw2);
}

extern "C" __declspec(dllexport) UINT WINAPI mixerGetNumDevs() {
    FORWARD_OR_FAIL(mixerGetNumDevs, UINT(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetID(HMIXEROBJ obj, UINT* mixerId,
                                                              DWORD flags) {
    FORWARD_OR_FAIL(mixerGetID, MMRESULT(WINAPI*)(HMIXEROBJ, UINT*, DWORD), MMSYSERR_ERROR)(obj,
                                                                                           mixerId,
                                                                                           flags);
}

extern "C" __declspec(dllexport) DWORD WINAPI mixerMessage(HMIXER mixer, UINT msg, DWORD_PTR p1,
                                                             DWORD_PTR p2) {
    FORWARD_OR_FAIL(mixerMessage, DWORD(WINAPI*)(HMIXER, UINT, DWORD_PTR, DWORD_PTR), 0u)(mixer,
                                                                                          msg,
                                                                                          p1,
                                                                                          p2);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerOpen(LPHMIXER mixer, UINT device,
                                                             DWORD_PTR callback,
                                                             DWORD_PTR instance, DWORD flags) {
    FORWARD_OR_FAIL(mixerOpen, MMRESULT(WINAPI*)(LPHMIXER, UINT, DWORD_PTR, DWORD_PTR, DWORD),
                    MMSYSERR_ERROR)(mixer, device, callback, instance, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerClose(HMIXER mixer) {
    FORWARD_OR_FAIL(mixerClose, MMRESULT(WINAPI*)(HMIXER), MMSYSERR_ERROR)(mixer);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetDevCapsA(UINT_PTR device,
                                                                    LPMIXERCAPSA caps,
                                                                    UINT cbmxcaps) {
    FORWARD_OR_FAIL(mixerGetDevCapsA, MMRESULT(WINAPI*)(UINT_PTR, LPMIXERCAPSA, UINT),
                    MMSYSERR_ERROR)(device, caps, cbmxcaps);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetDevCapsW(UINT_PTR device,
                                                                    LPMIXERCAPSW caps,
                                                                    UINT cbmxcaps) {
    FORWARD_OR_FAIL(mixerGetDevCapsW, MMRESULT(WINAPI*)(UINT_PTR, LPMIXERCAPSW, UINT),
                    MMSYSERR_ERROR)(device, caps, cbmxcaps);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetLineInfoA(HMIXEROBJ obj,
                                                                     LPMIXERLINEA line,
                                                                     DWORD flags) {
    FORWARD_OR_FAIL(mixerGetLineInfoA, MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERLINEA, DWORD),
                    MMSYSERR_ERROR)(obj, line, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetLineInfoW(HMIXEROBJ obj,
                                                                     LPMIXERLINEW line,
                                                                     DWORD flags) {
    FORWARD_OR_FAIL(mixerGetLineInfoW, MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERLINEW, DWORD),
                    MMSYSERR_ERROR)(obj, line, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetLineControlsA(
    HMIXEROBJ obj, LPMIXERLINECONTROLSA controls, DWORD flags) {
    FORWARD_OR_FAIL(mixerGetLineControlsA,
                    MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERLINECONTROLSA, DWORD),
                    MMSYSERR_ERROR)(obj, controls, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetLineControlsW(
    HMIXEROBJ obj, LPMIXERLINECONTROLSW controls, DWORD flags) {
    FORWARD_OR_FAIL(mixerGetLineControlsW,
                    MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERLINECONTROLSW, DWORD),
                    MMSYSERR_ERROR)(obj, controls, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetControlDetailsA(
    HMIXEROBJ obj, LPMIXERCONTROLDETAILS details, DWORD flags) {
    FORWARD_OR_FAIL(mixerGetControlDetailsA,
                    MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERCONTROLDETAILS, DWORD),
                    MMSYSERR_ERROR)(obj, details, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerGetControlDetailsW(
    HMIXEROBJ obj, LPMIXERCONTROLDETAILS details, DWORD flags) {
    FORWARD_OR_FAIL(mixerGetControlDetailsW,
                    MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERCONTROLDETAILS, DWORD),
                    MMSYSERR_ERROR)(obj, details, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mixerSetControlDetails(
    HMIXEROBJ obj, LPMIXERCONTROLDETAILS details, DWORD flags) {
    FORWARD_OR_FAIL(mixerSetControlDetails,
                    MMRESULT(WINAPI*)(HMIXEROBJ, LPMIXERCONTROLDETAILS, DWORD),
                    MMSYSERR_ERROR)(obj, details, flags);
}

extern "C" __declspec(dllexport) UINT WINAPI midiOutGetNumDevs() {
    FORWARD_OR_FAIL(midiOutGetNumDevs, UINT(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutOpen(LPHMIDIOUT out, UINT device,
                                                               DWORD_PTR callback,
                                                               DWORD_PTR instance,
                                                               DWORD flags) {
    FORWARD_OR_FAIL(midiOutOpen,
                    MMRESULT(WINAPI*)(LPHMIDIOUT, UINT, DWORD_PTR, DWORD_PTR, DWORD),
                    MMSYSERR_ERROR)(out, device, callback, instance, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutClose(HMIDIOUT out) {
    FORWARD_OR_FAIL(midiOutClose, MMRESULT(WINAPI*)(HMIDIOUT), MMSYSERR_ERROR)(out);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutShortMsg(HMIDIOUT out,
                                                                   DWORD msg) {
    FORWARD_OR_FAIL(midiOutShortMsg, MMRESULT(WINAPI*)(HMIDIOUT, DWORD), MMSYSERR_ERROR)(out,
                                                                                        msg);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutLongMsg(HMIDIOUT out,
                                                                  LPMIDIHDR hdr,
                                                                  UINT cbmh) {
    FORWARD_OR_FAIL(midiOutLongMsg, MMRESULT(WINAPI*)(HMIDIOUT, LPMIDIHDR, UINT),
                    MMSYSERR_ERROR)(out, hdr, cbmh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutPrepareHeader(HMIDIOUT out,
                                                                        LPMIDIHDR hdr,
                                                                        UINT cbmh) {
    FORWARD_OR_FAIL(midiOutPrepareHeader, MMRESULT(WINAPI*)(HMIDIOUT, LPMIDIHDR, UINT),
                    MMSYSERR_ERROR)(out, hdr, cbmh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutUnprepareHeader(HMIDIOUT out,
                                                                          LPMIDIHDR hdr,
                                                                          UINT cbmh) {
    FORWARD_OR_FAIL(midiOutUnprepareHeader, MMRESULT(WINAPI*)(HMIDIOUT, LPMIDIHDR, UINT),
                    MMSYSERR_ERROR)(out, hdr, cbmh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutReset(HMIDIOUT out) {
    FORWARD_OR_FAIL(midiOutReset, MMRESULT(WINAPI*)(HMIDIOUT), MMSYSERR_ERROR)(out);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutGetDevCapsA(UINT_PTR device,
                                                                      LPMIDIOUTCAPSA caps,
                                                                      UINT cbmoc) {
    FORWARD_OR_FAIL(midiOutGetDevCapsA, MMRESULT(WINAPI*)(UINT_PTR, LPMIDIOUTCAPSA, UINT),
                    MMSYSERR_ERROR)(device, caps, cbmoc);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutGetDevCapsW(UINT_PTR device,
                                                                      LPMIDIOUTCAPSW caps,
                                                                      UINT cbmoc) {
    FORWARD_OR_FAIL(midiOutGetDevCapsW, MMRESULT(WINAPI*)(UINT_PTR, LPMIDIOUTCAPSW, UINT),
                    MMSYSERR_ERROR)(device, caps, cbmoc);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutGetVolume(HMIDIOUT out,
                                                                    LPDWORD volume) {
    FORWARD_OR_FAIL(midiOutGetVolume, MMRESULT(WINAPI*)(HMIDIOUT, LPDWORD), MMSYSERR_ERROR)(out,
                                                                                           volume);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutSetVolume(HMIDIOUT out,
                                                                    DWORD volume) {
    FORWARD_OR_FAIL(midiOutSetVolume, MMRESULT(WINAPI*)(HMIDIOUT, DWORD), MMSYSERR_ERROR)(out,
                                                                                          volume);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiOutMessage(HMIDIOUT out, UINT msg,
                                                                  DWORD_PTR dw1, DWORD_PTR dw2) {
    FORWARD_OR_FAIL(midiOutMessage, MMRESULT(WINAPI*)(HMIDIOUT, UINT, DWORD_PTR, DWORD_PTR),
                    MMSYSERR_ERROR)(out, msg, dw1, dw2);
}

extern "C" __declspec(dllexport) UINT WINAPI midiInGetNumDevs() {
    FORWARD_OR_FAIL(midiInGetNumDevs, UINT(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInOpen(LPHMIDIIN in, UINT device,
                                                              DWORD_PTR callback,
                                                              DWORD_PTR instance,
                                                              DWORD flags) {
    FORWARD_OR_FAIL(midiInOpen,
                    MMRESULT(WINAPI*)(LPHMIDIIN, UINT, DWORD_PTR, DWORD_PTR, DWORD),
                    MMSYSERR_ERROR)(in, device, callback, instance, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInClose(HMIDIIN in) {
    FORWARD_OR_FAIL(midiInClose, MMRESULT(WINAPI*)(HMIDIIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInStart(HMIDIIN in) {
    FORWARD_OR_FAIL(midiInStart, MMRESULT(WINAPI*)(HMIDIIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInStop(HMIDIIN in) {
    FORWARD_OR_FAIL(midiInStop, MMRESULT(WINAPI*)(HMIDIIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInReset(HMIDIIN in) {
    FORWARD_OR_FAIL(midiInReset, MMRESULT(WINAPI*)(HMIDIIN), MMSYSERR_ERROR)(in);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInPrepareHeader(HMIDIIN in,
                                                                       LPMIDIHDR hdr,
                                                                       UINT cbmh) {
    FORWARD_OR_FAIL(midiInPrepareHeader, MMRESULT(WINAPI*)(HMIDIIN, LPMIDIHDR, UINT),
                    MMSYSERR_ERROR)(in, hdr, cbmh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInUnprepareHeader(HMIDIIN in,
                                                                         LPMIDIHDR hdr,
                                                                         UINT cbmh) {
    FORWARD_OR_FAIL(midiInUnprepareHeader, MMRESULT(WINAPI*)(HMIDIIN, LPMIDIHDR, UINT),
                    MMSYSERR_ERROR)(in, hdr, cbmh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInAddBuffer(HMIDIIN in, LPMIDIHDR hdr,
                                                                   UINT cbmh) {
    FORWARD_OR_FAIL(midiInAddBuffer, MMRESULT(WINAPI*)(HMIDIIN, LPMIDIHDR, UINT), MMSYSERR_ERROR)(
        in, hdr, cbmh);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInGetDevCapsA(UINT_PTR device,
                                                                     LPMIDIINCAPSA caps,
                                                                     UINT cbmic) {
    FORWARD_OR_FAIL(midiInGetDevCapsA, MMRESULT(WINAPI*)(UINT_PTR, LPMIDIINCAPSA, UINT),
                    MMSYSERR_ERROR)(device, caps, cbmic);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInGetDevCapsW(UINT_PTR device,
                                                                     LPMIDIINCAPSW caps,
                                                                     UINT cbmic) {
    FORWARD_OR_FAIL(midiInGetDevCapsW, MMRESULT(WINAPI*)(UINT_PTR, LPMIDIINCAPSW, UINT),
                    MMSYSERR_ERROR)(device, caps, cbmic);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI midiInMessage(HMIDIIN in, UINT msg,
                                                                 DWORD_PTR dw1, DWORD_PTR dw2) {
    FORWARD_OR_FAIL(midiInMessage, MMRESULT(WINAPI*)(HMIDIIN, UINT, DWORD_PTR, DWORD_PTR),
                    MMSYSERR_ERROR)(in, msg, dw1, dw2);
}

extern "C" __declspec(dllexport) HMMIO WINAPI mmioOpenA(LPSTR fileName, LPMMIOINFO info,
                                                          DWORD openFlags) {
    FORWARD_OR_FAIL(mmioOpenA, HMMIO(WINAPI*)(LPSTR, LPMMIOINFO, DWORD), nullptr)(fileName, info,
                                                                                 openFlags);
}

extern "C" __declspec(dllexport) HMMIO WINAPI mmioOpenW(LPWSTR fileName, LPMMIOINFO info,
                                                          DWORD openFlags) {
    FORWARD_OR_FAIL(mmioOpenW, HMMIO(WINAPI*)(LPWSTR, LPMMIOINFO, DWORD), nullptr)(fileName, info,
                                                                                  openFlags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioClose(HMMIO hmmio, UINT flags) {
    FORWARD_OR_FAIL(mmioClose, MMRESULT(WINAPI*)(HMMIO, UINT), MMSYSERR_ERROR)(hmmio, flags);
}

extern "C" __declspec(dllexport) LONG WINAPI mmioRead(HMMIO hmmio, HPSTR buffer, LONG count) {
    FORWARD_OR_FAIL(mmioRead, LONG(WINAPI*)(HMMIO, HPSTR, LONG), static_cast<LONG>(-1))(hmmio,
                                                                                        buffer,
                                                                                        count);
}

extern "C" __declspec(dllexport) LONG WINAPI mmioWrite(HMMIO hmmio, const char* buffer,
                                                         LONG count) {
    FORWARD_OR_FAIL(mmioWrite, LONG(WINAPI*)(HMMIO, const char*, LONG), static_cast<LONG>(-1))(
        hmmio, buffer, count);
}

extern "C" __declspec(dllexport) LONG WINAPI mmioSeek(HMMIO hmmio, LONG offset, int origin) {
    FORWARD_OR_FAIL(mmioSeek, LONG(WINAPI*)(HMMIO, LONG, int), static_cast<LONG>(-1))(hmmio,
                                                                                      offset,
                                                                                      origin);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioGetInfo(HMMIO hmmio, LPMMIOINFO info,
                                                               UINT flags) {
    FORWARD_OR_FAIL(mmioGetInfo, MMRESULT(WINAPI*)(HMMIO, LPMMIOINFO, UINT), MMSYSERR_ERROR)(
        hmmio, info, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioSetInfo(HMMIO hmmio, LPCMMIOINFO info,
                                                               UINT flags) {
    FORWARD_OR_FAIL(mmioSetInfo, MMRESULT(WINAPI*)(HMMIO, LPCMMIOINFO, UINT), MMSYSERR_ERROR)(
        hmmio, info, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioFlush(HMMIO hmmio, UINT flags) {
    FORWARD_OR_FAIL(mmioFlush, MMRESULT(WINAPI*)(HMMIO, UINT), MMSYSERR_ERROR)(hmmio, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioAdvance(HMMIO hmmio, LPMMIOINFO info,
                                                               UINT flags) {
    FORWARD_OR_FAIL(mmioAdvance, MMRESULT(WINAPI*)(HMMIO, LPMMIOINFO, UINT), MMSYSERR_ERROR)(
        hmmio, info, flags);
}

extern "C" __declspec(dllexport) LRESULT WINAPI mmioSendMessage(HMMIO hmmio, UINT msg, LPARAM p1,
                                                                  LPARAM p2) {
    FORWARD_OR_FAIL(mmioSendMessage, LRESULT(WINAPI*)(HMMIO, UINT, LPARAM, LPARAM),
                    static_cast<LRESULT>(-1))(hmmio, msg, p1, p2);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioDescend(HMMIO hmmio, LPMMCKINFO chunkInfo,
                                                               const MMCKINFO* parentInfo,
                                                               UINT flags) {
    FORWARD_OR_FAIL(mmioDescend, MMRESULT(WINAPI*)(HMMIO, LPMMCKINFO, const MMCKINFO*, UINT),
                    MMSYSERR_ERROR)(hmmio, chunkInfo, parentInfo, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioAscend(HMMIO hmmio, LPMMCKINFO chunkInfo,
                                                              UINT flags) {
    FORWARD_OR_FAIL(mmioAscend, MMRESULT(WINAPI*)(HMMIO, LPMMCKINFO, UINT), MMSYSERR_ERROR)(
        hmmio, chunkInfo, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioCreateChunk(HMMIO hmmio,
                                                                   LPMMCKINFO chunkInfo,
                                                                   UINT flags) {
    FORWARD_OR_FAIL(mmioCreateChunk, MMRESULT(WINAPI*)(HMMIO, LPMMCKINFO, UINT), MMSYSERR_ERROR)(
        hmmio, chunkInfo, flags);
}

extern "C" __declspec(dllexport) FOURCC WINAPI mmioStringToFOURCCA(LPCSTR str, UINT flags) {
    FORWARD_OR_FAIL(mmioStringToFOURCCA, FOURCC(WINAPI*)(LPCSTR, UINT), static_cast<FOURCC>(0))(
        str, flags);
}

extern "C" __declspec(dllexport) FOURCC WINAPI mmioStringToFOURCCW(LPCWSTR str, UINT flags) {
    FORWARD_OR_FAIL(mmioStringToFOURCCW, FOURCC(WINAPI*)(LPCWSTR, UINT), static_cast<FOURCC>(0))(
        str, flags);
}

extern "C" __declspec(dllexport) LPMMIOPROC WINAPI mmioInstallIOProcA(FOURCC fcc,
                                                                        LPMMIOPROC proc,
                                                                        DWORD flags) {
    FORWARD_OR_FAIL(mmioInstallIOProcA, LPMMIOPROC(WINAPI*)(FOURCC, LPMMIOPROC, DWORD), nullptr)(
        fcc, proc, flags);
}

extern "C" __declspec(dllexport) LPMMIOPROC WINAPI mmioInstallIOProcW(FOURCC fcc,
                                                                        LPMMIOPROC proc,
                                                                        DWORD flags) {
    FORWARD_OR_FAIL(mmioInstallIOProcW, LPMMIOPROC(WINAPI*)(FOURCC, LPMMIOPROC, DWORD), nullptr)(
        fcc, proc, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioRenameA(LPCSTR fileName, LPCSTR newFileName,
                                                               const MMIOINFO* info, DWORD flags) {
    FORWARD_OR_FAIL(mmioRenameA, MMRESULT(WINAPI*)(LPCSTR, LPCSTR, const MMIOINFO*, DWORD),
                    MMSYSERR_ERROR)(fileName, newFileName, info, flags);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI mmioRenameW(LPCWSTR fileName, LPCWSTR newFileName,
                                                               const MMIOINFO* info, DWORD flags) {
    FORWARD_OR_FAIL(mmioRenameW, MMRESULT(WINAPI*)(LPCWSTR, LPCWSTR, const MMIOINFO*, DWORD),
                    MMSYSERR_ERROR)(fileName, newFileName, info, flags);
}

extern "C" __declspec(dllexport) UINT WINAPI joyGetNumDevs() {
    FORWARD_OR_FAIL(joyGetNumDevs, UINT(WINAPI*)(), 0u)();
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joyGetPos(UINT id, LPJOYINFO info) {
    FORWARD_OR_FAIL(joyGetPos, MMRESULT(WINAPI*)(UINT, LPJOYINFO), MMSYSERR_ERROR)(id, info);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joyGetPosEx(UINT id, LPJOYINFOEX info) {
    FORWARD_OR_FAIL(joyGetPosEx, MMRESULT(WINAPI*)(UINT, LPJOYINFOEX), MMSYSERR_ERROR)(id, info);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joyGetDevCapsA(UINT_PTR id, LPJOYCAPSA caps,
                                                                  UINT cbjc) {
    FORWARD_OR_FAIL(joyGetDevCapsA, MMRESULT(WINAPI*)(UINT_PTR, LPJOYCAPSA, UINT), MMSYSERR_ERROR)(
        id, caps, cbjc);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joyGetDevCapsW(UINT_PTR id, LPJOYCAPSW caps,
                                                                  UINT cbjc) {
    FORWARD_OR_FAIL(joyGetDevCapsW, MMRESULT(WINAPI*)(UINT_PTR, LPJOYCAPSW, UINT), MMSYSERR_ERROR)(
        id, caps, cbjc);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joySetCapture(HWND hwnd, UINT id,
                                                                 UINT period,
                                                                 BOOL changed) {
    FORWARD_OR_FAIL(joySetCapture, MMRESULT(WINAPI*)(HWND, UINT, UINT, BOOL), MMSYSERR_ERROR)(
        hwnd, id, period, changed);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joyReleaseCapture(UINT id) {
    FORWARD_OR_FAIL(joyReleaseCapture, MMRESULT(WINAPI*)(UINT), MMSYSERR_ERROR)(id);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joySetThreshold(UINT id, UINT threshold) {
    FORWARD_OR_FAIL(joySetThreshold, MMRESULT(WINAPI*)(UINT, UINT), MMSYSERR_ERROR)(id, threshold);
}

extern "C" __declspec(dllexport) MMRESULT WINAPI joyGetThreshold(UINT id,
                                                                   LPUINT threshold) {
    FORWARD_OR_FAIL(joyGetThreshold, MMRESULT(WINAPI*)(UINT, LPUINT), MMSYSERR_ERROR)(id,
                                                                                    threshold);
}

extern "C" __declspec(dllexport) UINT WINAPI mmsystemGetVersion() {
    FORWARD_OR_FAIL(mmsystemGetVersion, UINT(WINAPI*)(), 0u)();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    switch (reason) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(module);
            g_shutdown = false;
            g_selfModule = module;
            g_workerThread = CreateThread(nullptr, 0, RuntimeBootstrapThread, nullptr, 0, nullptr);
            break;

        case DLL_PROCESS_DETACH:
            g_shutdown = true;
            if (g_workerThread) {
                WaitForSingleObject(g_workerThread, 3000);
                CloseHandle(g_workerThread);
                g_workerThread = nullptr;
            }
            UninstallInt3Hook(g_hookActivate);
            UninstallInt3Hook(g_hookDeactivate);
            UninstallInt3Hook(g_hookInit);
            UninstallInt3Hook(g_hookGridMateSend);
            UninstallInt3Hook(g_hookGridMateReceive);

            if (g_int3VehHandle) {
                RemoveVectoredExceptionHandler(g_int3VehHandle);
                g_int3VehHandle = nullptr;
            }
            if (g_realWinMm) {
                FreeLibrary(g_realWinMm);
                g_realWinMm = nullptr;
            }
            if (g_logFile != INVALID_HANDLE_VALUE) {
                CloseHandle(g_logFile);
                g_logFile = INVALID_HANDLE_VALUE;
            }
            if (g_bulkJsonFile != INVALID_HANDLE_VALUE) {
                {
                    std::lock_guard lock(g_bulkJsonMutex);
                    FlushBulkJsonStagingLocked();
                }
                CloseHandle(g_bulkJsonFile);
                g_bulkJsonFile = INVALID_HANDLE_VALUE;
            }

            // Giải phóng console khi unload DLL
            if (g_consoleEnabled) {
                FreeConsole();
            }
            break;

        default:
            break;
    }

    return TRUE;
}
