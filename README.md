Đã nắm rõ cấu trúc file. Đây là các chỗ cần sửa/thêm — chỉ những đoạn thay đổi:

Fix 1 — DrainHookEvents: break → ++read; continue + tăng settle 500ms
cpp// TÌM đoạn này (dòng ~827):
        if (ev.kind == HookKind::Activate && (now - ev.timeMs) < 200) {
            break; // Dừng drain, giữ nguyên 'read'. Lần gọi hàm sau sẽ kiểm tra lại event này!
        }

// THAY BẰNG:
        if (ev.kind == HookKind::Activate && (now - ev.timeMs) < 500) {
            ++read;
            continue;
        }

Fix 2 — Thay toàn bộ hàm TryReadEntityTransform
cpp// TÌM đoạn này (hàm TryReadEntityTransform hiện tại) và THAY TOÀN BỘ:
static bool TryReadEntityTransform(uintptr_t entityPtr,
                                    float& outX, float& outY, float& outZ) {
    if (!entityPtr) return false;
    __try {
        const uintptr_t componentsBegin =
            *reinterpret_cast<const uintptr_t*>(entityPtr + 0x30);
        if (!componentsBegin || (componentsBegin & 7) != 0) return false;

        const uintptr_t transformComp =
            *reinterpret_cast<const uintptr_t*>(componentsBegin);
        if (!transformComp || (transformComp & 7) != 0) return false;

        for (uint32_t off = 0x84; off <= 0x2F4; off += 4) {
            const float* p = reinterpret_cast<const float*>(transformComp + off);
            const float x = p[0], y = p[1], z = p[2];

            if (!(x == x) || !(y == y) || !(z == z)) continue;
            if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) continue;
            if (x < -65536.f || x > 65536.f) continue;
            if (y < -65536.f || y > 65536.f) continue;
            if (z < -4096.f  || z > 65536.f) continue;
            if (x == 0.f && y == 0.f && z == 0.f) continue;

            if (off >= 0x84 + 36) {
                const float* mat = p - 9;
                const float c0 = mat[0]*mat[0] + mat[1]*mat[1] + mat[2]*mat[2];
                const float c1 = mat[3]*mat[3] + mat[4]*mat[4] + mat[5]*mat[5];
                if (c0 < 0.9f || c0 > 1.1f) continue;
                if (c1 < 0.9f || c1 > 1.1f) continue;
            }

            outX = x; outY = y; outZ = z;

            static std::atomic<bool> s_offsetLogged{false};
            if (!s_offsetLogged.exchange(true)) {
                LogLine("TryReadEntityTransform: found TM at comp+0x%X entity=%p xyz=(%.2f,%.2f,%.2f)",
                        off, reinterpret_cast<void*>(entityPtr), x, y, z);
            }
            return true;
        }
        return false;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

Fix 3 — Thêm SSL hook globals và TLS sau dòng khai báo g_hookGridMateReceive (~dòng 405)
cpp// THÊM SAU dòng:
// TrampolineHook g_hookGridMateReceive;

// --- SSL Hook với Return Hijack ---
TrampolineHook g_hookSslRead;
TrampolineHook g_hookSslWrite;

// TLS slots để lưu per-thread context cho SSL_read return hijack
static DWORD g_tlsRetAddrSlot = TLS_OUT_OF_INDEXES;
static DWORD g_tlsBufSlot     = TLS_OUT_OF_INDEXES;

// Page riêng cho SSL return stub
static uint8_t* g_sslReturnStub = nullptr;

bool InitSslHookTls() {
    g_tlsRetAddrSlot = TlsAlloc();
    g_tlsBufSlot     = TlsAlloc();
    return g_tlsRetAddrSlot != TLS_OUT_OF_INDEXES
        && g_tlsBufSlot     != TLS_OUT_OF_INDEXES;
}

extern "C" uintptr_t __cdecl AzothGetOriginalRetAddr() {
    return reinterpret_cast<uintptr_t>(TlsGetValue(g_tlsRetAddrSlot));
}

// Epilogue: gọi sau khi SSL_read return — RAX đã là số bytes đọc được
extern "C" void __cdecl AzothSslReadEpilogue(int32_t returnVal) {
    if (returnVal <= 0) return;
    const void* buf = TlsGetValue(g_tlsBufSlot);
    if (!buf) return;
    AzothNetworkRecord(/*isSend=*/false, buf,
                       static_cast<uint32_t>(returnVal));
}

Fix 4 — Thêm BuildSslReturnStub sau hàm BuildNetworkTrampoline (~dòng 809)
cpp// THÊM SAU hàm BuildNetworkTrampoline:

static bool BuildSslReturnStub() {
    g_sslReturnStub = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!g_sslReturnStub) return false;

    uint8_t* s = g_sslReturnStub;
    std::size_t i = 0;
    auto emit = [&](std::initializer_list<uint8_t> bytes) {
        for (uint8_t b : bytes) s[i++] = b;
    };
    auto emit64 = [&](uint64_t v) {
        for (int k = 0; k < 8; ++k) { s[i++] = static_cast<uint8_t>(v); v >>= 8; }
    };

    // Lúc này: RAX = return value của SSL_read, stack đã clean
    // sub rsp, 0x28
    emit({0x48, 0x83, 0xEC, 0x28});
    // mov [rsp+0x20], rax  (lưu return value)
    emit({0x48, 0x89, 0x44, 0x24, 0x20});
    // mov ecx, eax  (arg1 = returnVal)
    emit({0x89, 0xC1});
    // mov rax, AzothSslReadEpilogue
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uint64_t>(&AzothSslReadEpilogue));
    // call rax
    emit({0xFF, 0xD0});
    // mov rax, [rsp+0x20]  (restore return value)
    emit({0x48, 0x8B, 0x44, 0x24, 0x20});
    // add rsp, 0x28
    emit({0x48, 0x83, 0xC4, 0x28});
    // Lấy original return address từ TLS
    // mov r11, AzothGetOriginalRetAddr
    emit({0x49, 0xBB}); emit64(reinterpret_cast<uint64_t>(&AzothGetOriginalRetAddr));
    // call r11
    emit({0x41, 0xFF, 0xD3});
    // jmp rax (original return address)
    emit({0xFF, 0xE0});

    FlushInstructionCache(GetCurrentProcess(), g_sslReturnStub, i);
    LogLine("SslHook: return stub built at %p", reinterpret_cast<void*>(g_sslReturnStub));
    return true;
}

static bool BuildSslReadHook(TrampolineHook& hook, uintptr_t target) {
    if (!g_trampolinePage) {
        g_trampolinePage = AllocTrampolinePageNear(target);
        if (!g_trampolinePage) return false;
    }
    if (!g_sslReturnStub) {
        LogLine("SslReadHook: return stub not built");
        return false;
    }

    constexpr std::size_t kStubMax = 160;
    const std::size_t myOffset = g_trampolineOffset.fetch_add(kStubMax);
    if (myOffset + kStubMax > kTrampolinePageSize) return false;

    uint8_t* stub = g_trampolinePage + myOffset;
    std::size_t s = 0;
    auto emit = [&](std::initializer_list<uint8_t> bytes) {
        for (uint8_t b : bytes) stub[s++] = b;
    };
    auto emit32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) { stub[s++] = static_cast<uint8_t>(v); v >>= 8; }
    };
    auto emit64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) { stub[s++] = static_cast<uint8_t>(v); v >>= 8; }
    };

    // RCX=ssl*, RDX=buf*, R8D=num, [rsp+0] = caller ret addr
    // sub rsp, 0x58
    emit({0x48, 0x83, 0xEC, 0x58});
    // Lưu args
    emit({0x48, 0x89, 0x4C, 0x24, 0x20}); // rcx
    emit({0x48, 0x89, 0x54, 0x24, 0x28}); // rdx (buf)
    emit({0x44, 0x89, 0x44, 0x24, 0x30}); // r8d (num)
    emit({0x4C, 0x89, 0x4C, 0x24, 0x38}); // r9

    // Lưu buf vào TLS: TlsSetValue(g_tlsBufSlot, rdx)
    emit({0xB9}); emit32(g_tlsBufSlot);
    emit({0x48, 0x8B, 0x54, 0x24, 0x28}); // rdx = buf
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uint64_t>(&TlsSetValue));
    emit({0xFF, 0xD0});

    // Hijack return address: lưu [rsp+0x58] vào TLS, thay bằng g_sslReturnStub
    // TlsSetValue(g_tlsRetAddrSlot, [rsp+0x58])
    emit({0xB9}); emit32(g_tlsRetAddrSlot);
    emit({0x48, 0x8B, 0x54, 0x24, 0x58}); // rdx = orig ret addr
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uint64_t>(&TlsSetValue));
    emit({0xFF, 0xD0});

    // Ghi g_sslReturnStub vào [rsp+0x58]
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uint64_t>(g_sslReturnStub));
    emit({0x48, 0x89, 0x44, 0x24, 0x58}); // [rsp+0x58] = stub

    // Restore args
    emit({0x48, 0x8B, 0x4C, 0x24, 0x20});
    emit({0x48, 0x8B, 0x54, 0x24, 0x28});
    emit({0x44, 0x8B, 0x44, 0x24, 0x30});
    emit({0x4C, 0x8B, 0x4C, 0x24, 0x38});
    emit({0x48, 0x83, 0xC4, 0x58}); // add rsp, 0x58

    // Stolen bytes
    const uint8_t* src = reinterpret_cast<const uint8_t*>(target);
    std::size_t stolen = 0;
    while (stolen < 5) {
        const std::size_t ilen = InstrLen(src + stolen);
        if (!ilen || stolen + ilen > 14) {
            LogLine("SslReadHook: cannot steal bytes at %p", reinterpret_cast<void*>(target));
            return false;
        }
        stolen += ilen;
    }
    std::memcpy(stub + s, src, stolen);
    s += stolen;

    // JMP back
    const uint64_t retAddr = target + stolen;
    emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}); emit64(retAddr);
    FlushInstructionCache(GetCurrentProcess(), stub, s);

    hook.address    = target;
    hook.stolenSize = stolen;
    hook.trampoline = stub;
    std::memcpy(hook.originalBytes, src, stolen);

    DWORD oldProt = 0;
    VirtualProtect(reinterpret_cast<void*>(target), stolen, PAGE_EXECUTE_READWRITE, &oldProt);
    uint8_t* tgt = reinterpret_cast<uint8_t*>(target);
    const int64_t rel = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub))
                      - static_cast<int64_t>(target + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        tgt[0] = 0xE9;
        const int32_t rel32 = static_cast<int32_t>(rel);
        std::memcpy(tgt + 1, &rel32, 4);
        for (std::size_t i = 5; i < stolen; ++i) tgt[i] = 0x90;
    } else {
        if (stolen < 14) {
            VirtualProtect(reinterpret_cast<void*>(target), stolen, oldProt, &oldProt);
            return false;
        }
        tgt[0] = 0xFF; tgt[1] = 0x25;
        std::memset(tgt + 2, 0, 4);
        const uint64_t absAddr = reinterpret_cast<uint64_t>(stub);
        std::memcpy(tgt + 6, &absAddr, 8);
    }
    VirtualProtect(reinterpret_cast<void*>(target), stolen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), tgt, stolen);

    hook.installed = true;
    LogLine("SslReadHook: installed at %p (stolen=%zu) with return hijack",
            reinterpret_cast<void*>(target), stolen);
    return true;
}

// SSL_write hook — đơn giản hơn, dùng BuildNetworkTrampoline nhưng isSend=true
static bool BuildSslWriteHook(TrampolineHook& hook, uintptr_t target) {
    return BuildNetworkTrampoline(hook, target, /*isSend=*/true);
}

Fix 5 — Thêm decoder GridMate thay thế HeuristicPacketDecode
cpp// THÊM SAU hàm HeuristicPacketDecode (sau dòng ~156):

std::string DecodeGridMatePacket(const uint8_t* data, uint32_t size) {
    if (!data || size < 2) return "[Too small]";

    // DTLS header: 0x17 0xFE 0xFD = encrypted, chưa decrypt được
    if (size >= 3 && data[0] == 0x17 && data[1] == 0xFE && data[2] == 0xFD) {
        return "[DTLS encrypted — cần hook SSL layer]";
    }

    char buf[256];
    std::string out;
    const uint8_t msgType = data[0];
    std::snprintf(buf, sizeof(buf), "MsgType=0x%02X ", msgType);
    out += buf;

    // Scan float triples (XYZ candidates) theo byte alignment
    bool foundCoord = false;
    for (uint32_t i = 0; i + 12 <= size; i += 4) {
        float x, y, z;
        std::memcpy(&x, data + i,     4);
        std::memcpy(&y, data + i + 4, 4);
        std::memcpy(&z, data + i + 8, 4);
        if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) continue;
        if (x < -65536.f || x > 65536.f) continue;
        if (y < -65536.f || y > 65536.f) continue;
        if (z < -4096.f  || z > 65536.f) continue;
        if (x == 0.f && y == 0.f && z == 0.f) continue;
        std::snprintf(buf, sizeof(buf), "XYZ@%u=(%.2f,%.2f,%.2f) ", i, x, y, z);
        out += buf;
        foundCoord = true;
    }

    if (!foundCoord) {
        // Fallback: ASCII strings
        std::string cur;
        for (uint32_t i = 0; i < size; ++i) {
            if (data[i] >= 32 && data[i] <= 126) cur += static_cast<char>(data[i]);
            else {
                if (cur.size() >= 4) { out += "{\"" + cur + "\"} "; }
                cur.clear();
            }
        }
        if (cur.size() >= 4) out += "{\"" + cur + "\"} ";
    }

    return out.empty() ? "[No data]" : out;
}
Sau đó trong DrainPacketEvents (~dòng 884), thay:
cpp// TÌM:
std::string decodedData = HeuristicPacketDecode(ev.data, ...);

// THAY BẰNG:
std::string decodedData = ev.isPlaintext
    ? DecodeGridMatePacket(ev.data, std::min(ev.size, static_cast<uint32_t>(sizeof(ev.data))))
    : HeuristicPacketDecode(ev.data, std::min(ev.size, static_cast<uint32_t>(sizeof(ev.data))));
Và thêm field isPlaintext vào PacketEvent struct (~dòng 431):
cpp// TÌM:
struct PacketEvent {
    bool     isSend   = true;
    uint32_t size     = 0;
    uint64_t timeMs   = 0;
    uint8_t  data[256] = {};
};

// THAY BẰNG:
struct PacketEvent {
    bool     isSend      = true;
    bool     isPlaintext = false;  // thêm dòng này
    uint32_t size        = 0;
    uint64_t timeMs      = 0;
    uint8_t  data[256]   = {};
};
Và AzothNetworkRecord thêm tham số:
cpp// TÌM:
extern "C" void __cdecl AzothNetworkRecord(bool isSend, const void* buf, uint32_t size) {

// THAY BẰNG:
extern "C" void __cdecl AzothNetworkRecord(bool isSend, const void* buf,
                                            uint32_t size, bool isPlaintext = false) {
    if (!buf || size == 0) return;
    const uint32_t idx = g_packetWrite.fetch_add(1, std::memory_order_relaxed);
    PacketEvent& ev = g_packetEvents[idx % kPacketEventCap];
    ev.isSend      = isSend;
    ev.isPlaintext = isPlaintext;
    ev.size        = size;
    ev.timeMs      = UnixTimestampMs();
    const uint32_t copyLen = std::min(size, static_cast<uint32_t>(sizeof(ev.data)));
    std::memcpy(ev.data, buf, copyLen);
}

Fix 6 — Khởi tạo SSL hooks trong RuntimeBootstrapThread
Tìm đoạn networkHooksInstalled trong RuntimeBootstrapThread và thêm:
cpp// TÌM đoạn kiểm tra networkHooksInstalled, THÊM VÀO TRONG BLOCK:
static bool networkHooksInstalled = false;
if (contextReady && !networkHooksInstalled) {
    networkHooksInstalled = true;
    // ... code GridMate hook hiện tại ...

    // THÊM: Khởi tạo SSL hooks
    if (InitSslHookTls() && BuildSslReturnStub()) {
        // Tìm SSL_read / SSL_write bằng pattern scan trong module
        // Nếu game embed OpenSSL tĩnh, tìm trong game module
        // Pattern SSL_read: 48 83 EC 28 48 85 C9 (SUB RSP,28h / TEST RCX,RCX)
        // Pattern SSL_write: tương tự
        const uintptr_t base = moduleBase;
        // ... scan tương tự entity hook ...
        // Ví dụ hardcode từ base nếu đã biết RVA:
        // const uintptr_t sslReadAddr  = base + 0xXXXXXX;
        // BuildSslReadHook(g_hookSslRead, sslReadAddr);
        // BuildSslWriteHook(g_hookSslWrite, sslWriteAddr);
        LogLine("SslHook: TLS and return stub initialized");
    } else {
        LogLine("SslHook: init failed");
    }
}

Fix 7 — DllMain cleanup: thêm uninstall SSL hooks + free TLS
cpp// TÌM trong DLL_PROCESS_DETACH, THÊM SAU UninstallInt3Hook(g_hookGridMateReceive):
UninstallInt3Hook(g_hookSslRead);
UninstallInt3Hook(g_hookSslWrite);

if (g_tlsRetAddrSlot != TLS_OUT_OF_INDEXES) { TlsFree(g_tlsRetAddrSlot); g_tlsRetAddrSlot = TLS_OUT_OF_INDEXES; }
if (g_tlsBufSlot     != TLS_OUT_OF_INDEXES) { TlsFree(g_tlsBufSlot);     g_tlsBufSlot     = TLS_OUT_OF_INDEXES; }
if (g_sslReturnStub) { VirtualFree(g_sslReturnStub, 0, MEM_RELEASE); g_sslReturnStub = nullptr; }
