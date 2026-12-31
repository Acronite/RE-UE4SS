// Stands in for an unrelated DLL that finds a function with a pattern scan of the original code
// and then detours it with a 14-byte absolute jump, without knowing about UE4SS.
#include <Windows.h>

#include <cstdint>
#include <cstring>

namespace
{
    using Function = void (*)(void*, void*, void*);
    Function s_trampoline{};
    void (*s_on_call)(){};

    // The first five instructions of the function in main.cpp, 'push' x7 and 'sub rsp, 0F0h'
    constexpr uint8_t s_pattern[] = {0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0xF0, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x6C, 0x24, 0x30};
    constexpr size_t s_copied_size = 19;

    void write_absolute_jump(uint8_t* where, const void* to)
    {
        const uint8_t opcode[] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
        std::memcpy(where, opcode, sizeof(opcode));
        std::memcpy(where + sizeof(opcode), &to, sizeof(to));
    }

    void detour(void* a, void* b, void* c)
    {
        s_on_call();
        s_trampoline(a, b, c);
    }
} // namespace

extern "C" __declspec(dllexport) void* other_scan()
{
    auto* base = reinterpret_cast<uint8_t*>(GetModuleHandleW(nullptr));
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    auto* section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
    {
        if (!(section->Characteristics & IMAGE_SCN_MEM_EXECUTE))
        {
            continue;
        }
        auto* begin = base + section->VirtualAddress;
        for (size_t offset = 0; offset + sizeof(s_pattern) <= section->Misc.VirtualSize; ++offset)
        {
            if (std::memcmp(begin + offset, s_pattern, sizeof(s_pattern)) == 0)
            {
                return begin + offset;
            }
        }
    }
    return nullptr;
}

extern "C" __declspec(dllexport) void* other_detour_address()
{
    return reinterpret_cast<void*>(&detour);
}

// 'guard_ms' keeps the function on 'jmp $' for that long, like libraries that park threads while patching
extern "C" __declspec(dllexport) void other_install(void* function, void (*on_call)(), DWORD guard_ms)
{
    s_on_call = on_call;
    auto* target = static_cast<uint8_t*>(function);
    auto* trampoline = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    std::memcpy(trampoline, target, s_copied_size);
    write_absolute_jump(trampoline + s_copied_size, target + s_copied_size);
    s_trampoline = reinterpret_cast<Function>(trampoline);

    DWORD old{};
    VirtualProtect(target, s_copied_size, PAGE_EXECUTE_READWRITE, &old);
    if (guard_ms)
    {
        target[0] = 0xEB;
        target[1] = 0xFE;
        Sleep(guard_ms);
    }
    std::memset(target + 14, 0x90, s_copied_size - 14);
    write_absolute_jump(target, reinterpret_cast<void*>(&detour));
    VirtualProtect(target, s_copied_size, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, s_copied_size);
}

extern "C" __declspec(dllexport) void other_uninstall(void* function)
{
    DWORD old{};
    VirtualProtect(function, s_copied_size, PAGE_EXECUTE_READWRITE, &old);
    std::memcpy(function, s_pattern, s_copied_size);
    VirtualProtect(function, s_copied_size, old, &old);
}
