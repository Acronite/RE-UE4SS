#include <Windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <ASMHelper/JumpTracer.hpp>
#include <HookTargetResolver.hpp>
#include <ProcessEventPointerSwap.hpp>
#include <polyhook2/Detour/x64Detour.hpp>

using namespace RC;
using namespace std::chrono_literals;

// A function with the same kind of prologue as UObject::ProcessEvent, inside of the executable image
extern "C" void fake_process_event(void*, void*, void*);
extern "C" void fake_process_event_body(void* a, void* b, void* c);
asm(R"(
    .text
    .p2align 4
    .globl fake_process_event
fake_process_event:
    .byte 0x40, 0x55
    .byte 0x56, 0x57
    .byte 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
    .byte 0x48, 0x81, 0xEC, 0xF0, 0x00, 0x00, 0x00
    .byte 0x48, 0x8D, 0x6C, 0x24, 0x30
    call fake_process_event_body
    addq $0xF0, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbp
    ret
    .p2align 4
)");

namespace
{
    int s_failures{};
    std::string s_calls{};
    bool s_verbose{};

    void check(bool condition, const std::string& what)
    {
        std::printf("  %s %s\n", condition ? "ok  " : "FAIL", what.c_str());
        s_failures += !condition;
    }

    // Reads through a volatile pointer so the compiler can't assume which function is called
    void call_game_function()
    {
        void (*volatile function)(void*, void*, void*) = &fake_process_event;
        s_calls.clear();
        function(reinterpret_cast<void*>(1), reinterpret_cast<void*>(2), reinterpret_cast<void*>(3));
    }

    struct OtherModule
    {
        HMODULE handle{LoadLibraryW(L"other_module.dll")};
        void* (*scan)() = reinterpret_cast<void* (*)()>(GetProcAddress(handle, "other_scan"));
        void* (*detour_address)() = reinterpret_cast<void* (*)()>(GetProcAddress(handle, "other_detour_address"));
        void (*install)(void*, void (*)(), DWORD) = reinterpret_cast<void (*)(void*, void (*)(), DWORD)>(GetProcAddress(handle, "other_install"));
        void (*uninstall)(void*) = reinterpret_cast<void (*)(void*)>(GetProcAddress(handle, "other_uninstall"));
    };

    void on_other_call()
    {
        s_calls += "other ";
    }

    // Installs a detour the same way as TDetourInstance in the Unreal submodule
    uint64_t s_our_trampoline{};
    void our_detour(void* a, void* b, void* c)
    {
        s_calls += "ue4ss ";
        reinterpret_cast<void (*)(void*, void*, void*)>(s_our_trampoline)(a, b, c);
    }
    auto install_our_detour(void* address) -> std::unique_ptr<PLH::x64Detour>
    {
        auto detour = std::make_unique<PLH::x64Detour>(reinterpret_cast<uint64_t>(address), reinterpret_cast<uint64_t>(&our_detour), &s_our_trampoline);
        return detour->hook() ? std::move(detour) : nullptr;
    }

    auto make_request() -> HookTargetRequest
    {
        HookTargetRequest request{};
        request.get_entry = [] {
            return reinterpret_cast<void*>(&fake_process_event);
        };
        // The executable is 'the game' in these tests, so UE4SS can't also be the executable
        request.own_module_address = reinterpret_cast<const void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep"));
        request.log = [](HookTargetRequest::LogLevel, const std::wstring& message) {
            if (s_verbose)
            {
                std::printf("       | %ls\n", message.c_str());
            }
        };
        return request;
    }

    struct CodePage
    {
        uint8_t* data{static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE))};
        CodePage()
        {
            std::memset(data, 0x90, 0x3000);
        }
        ~CodePage()
        {
            VirtualFree(data, 0, MEM_RELEASE);
        }
        void write(size_t offset, std::initializer_list<int> bytes)
        {
            for (auto byte : bytes)
            {
                data[offset++] = static_cast<uint8_t>(byte);
            }
        }
        template <typename T>
        void put(size_t offset, T value)
        {
            std::memcpy(data + offset, &value, sizeof(value));
        }
    };

    void test_tracer()
    {
        std::puts("jump formats");
        CodePage page{};
        auto* code = page.data;
        auto* target = code + 0x800;
        const auto lands_on = [&](void* expected, const char* what) {
            const auto trace = ASM::trace_jumps(code);
            check(trace.is_resolved() && trace.target == expected, what);
        };
        const auto stops_with = [&](ASM::JumpTraceStatus expected, const char* what) {
            check(ASM::trace_jumps(code).status == expected, what);
        };

        lands_on(code, "no jump");

        page.write(0, {0xFF, 0x25, 0, 0, 0, 0});
        page.put(6, target);
        lands_on(target, "jmp [rip+0] with the target behind it isn't resolved to entry+6");

        page.write(0, {0xFF, 0x25});
        page.put<int32_t>(2, 0x400 - 6);
        page.put(0x400, target);
        lands_on(target, "jmp [rip+x] with a pointer slot elsewhere");

        page.write(0, {0xE9});
        page.put<int32_t>(1, 0x200 - 5);
        page.write(0x200, {0xFF, 0x25, 0, 0, 0, 0});
        page.put(0x206, target);
        lands_on(target, "jmp rel32 to a relay with jmp [rip+0]");

        page.write(0, {0xEB, 0x7E});
        page.write(0x80, {0xE9});
        page.put<int32_t>(0x81, 0x800 - 0x85);
        lands_on(target, "jmp rel8 to jmp rel32");

        page.write(0, {0x48, 0xB8});
        page.put(2, target);
        page.write(10, {0xFF, 0xE0});
        lands_on(target, "mov rax, imm64; jmp rax");

        page.write(0, {0x49, 0xBB});
        page.put(2, target);
        page.write(10, {0x41, 0xFF, 0xE3});
        lands_on(target, "mov r11, imm64; jmp r11");

        page.write(0, {0x48, 0xB8});
        page.put(2, target);
        page.write(10, {0x50, 0xC3});
        lands_on(target, "mov rax, imm64; push rax; ret");

        page.write(10, {0x90, 0x90});
        lands_on(code, "mov rax, imm64 without a jump is normal code");

        const auto address = reinterpret_cast<uint64_t>(target);
        page.write(0, {0x68});
        page.put<uint32_t>(1, static_cast<uint32_t>(address));
        page.write(5, {0xC7, 0x44, 0x24, 0x04});
        page.put<uint32_t>(9, static_cast<uint32_t>(address >> 32));
        page.write(13, {0xC3});
        lands_on(target, "push imm32; mov [rsp+4], imm32; ret");

        page.write(0, {0x48, 0x8D, 0x64, 0x24, 0x80, 0x50, 0x48, 0xB8});
        page.put(8, target);
        page.write(16, {0x48, 0x87, 0x04, 0x24, 0xC2, 0x80, 0x00});
        lands_on(target, "PolyHook in-place");

        page.write(0, {0xEB, 0xFE});
        stops_with(ASM::JumpTraceStatus::Cycle, "jmp $ is reported as a loop");
        page.write(0, {0xCC});
        stops_with(ASM::JumpTraceStatus::Breakpoint, "int3 is reported as a breakpoint");
        page.write(0, {0xFF, 0xE0});
        stops_with(ASM::JumpTraceStatus::Unsupported, "jmp rax is reported as unsupported");
        page.write(0, {0xFF, 0x25, 0, 0, 0, 0});
        page.put<uint64_t>(6, 0x10);
        stops_with(ASM::JumpTraceStatus::Unreadable, "a half-written pointer doesn't crash");
        static uint8_t s_data[64]{};
        page.put(6, &s_data[0]);
        stops_with(ASM::JumpTraceStatus::NotExecutable, "a jump to data is refused");
        check(ASM::trace_jumps(nullptr).status == ASM::JumpTraceStatus::Unreadable, "nullptr doesn't crash");

        DWORD old{};
        page.write(0x1FFE, {0xEB, 0x00});
        VirtualProtect(code + 0x2000, 0x1000, PAGE_NOACCESS, &old);
        // Wine can read these pages with ReadProcessMemory, and refuses them because they aren't executable
        const auto status = ASM::trace_jumps(code + 0x1FFE).status;
        check(status == ASM::JumpTraceStatus::Unreadable || status == ASM::JumpTraceStatus::NotExecutable, "a jump to an inaccessible page is refused");
        VirtualProtect(code + 0x2000, 0x1000, PAGE_EXECUTE_READWRITE, &old);
    }

    void test_other_module_first(OtherModule& other)
    {
        std::puts("the other module detours first, then UE4SS");
        auto* game_function = reinterpret_cast<void*>(&fake_process_event);
        check(other.scan() == game_function, "the other module finds the original code");
        other.install(game_function, &on_other_call, 0);
        call_game_function();
        check(s_calls == "other game ", "the other detour works alone: " + s_calls);

        const auto target = resolve_hook_target(make_request());
        // v4.0.0 used entry+6 here, which is the pointer that 'jmp [rip+0]' reads. Hooking that either
        // failed or overwrote the pointer, depending on what its bytes happen to decode to.
        check(target.address == other.detour_address(), "the target is the other detour");
        check(target.is_detoured && !target.is_hooked_by_us, "it's reported as detoured by another module");

        uint8_t patch_before[19]{};
        std::memcpy(patch_before, game_function, sizeof(patch_before));
        if (auto detour = install_our_detour(target.address); detour)
        {
            call_game_function();
            check(s_calls == "ue4ss other game ", "both detours and the game function run once: " + s_calls);
            check(std::memcmp(patch_before, game_function, sizeof(patch_before)) == 0, "the jump of the other module is untouched");

            auto request = make_request();
            request.own_module_address = reinterpret_cast<const void*>(&our_detour);
            check(resolve_hook_target(request).is_hooked_by_us, "resolving again sees our own detour");

            detour->unHook();
            call_game_function();
            check(s_calls == "other game ", "the other detour still works after ours is removed: " + s_calls);
        }
        else
        {
            check(false, "install our detour");
        }

        other.uninstall(game_function);
    }

    void test_ue4ss_first(OtherModule& other)
    {
        std::puts("UE4SS detours first");
        auto* game_function = reinterpret_cast<void*>(&fake_process_event);
        const auto target = resolve_hook_target(make_request());
        check(target.address == game_function && !target.is_detoured, "the target is the function itself");
        if (auto detour = install_our_detour(target.address); detour)
        {
            call_game_function();
            check(s_calls == "ue4ss game ", "our detour works: " + s_calls);
            check(other.scan() == nullptr, "a later scan for the original code fails, like '[Offsets] Not loaded' in the logs");
            detour->unHook();
            check(other.scan() == game_function, "the original code is back after unhooking");
        }
        else
        {
            check(false, "install our detour");
        }
    }

    void test_patch_in_progress(OtherModule& other)
    {
        std::puts("the other module is writing its patch while UE4SS looks");
        auto* game_function = reinterpret_cast<void*>(&fake_process_event);
        std::thread patcher{[&] {
            std::this_thread::sleep_for(15ms);
            other.install(game_function, &on_other_call, 400);
        }};
        std::this_thread::sleep_for(50ms);
        check(ASM::trace_jumps(game_function).status == ASM::JumpTraceStatus::Cycle, "the function is parked on 'jmp $' right now");
        const auto target = resolve_hook_target(make_request());
        patcher.join();
        check(target.address == other.detour_address(), "the target is the finished detour");
        other.uninstall(game_function);

        auto request = make_request();
        request.settle_timeout = 200ms;
        DWORD old{};
        VirtualProtect(game_function, 2, PAGE_EXECUTE_READWRITE, &old);
        std::memcpy(game_function, "\xEB\xFE", 2);
        const auto stuck = resolve_hook_target(request);
        std::memcpy(game_function, "\x40\x55", 2);
        VirtualProtect(game_function, 2, old, &old);
        check(!stuck.address, "no target if the patch never finishes");
    }

    void test_wait_for_module(OtherModule& other)
    {
        std::puts("UE4SS waits for the other module");
        auto* game_function = reinterpret_cast<void*>(&fake_process_event);
        std::atomic<void*> scan_result{};
        std::thread late_module{[&] {
            // The other module needs about 340 ms for its scan in the logs
            std::this_thread::sleep_for(340ms);
            scan_result = other.scan();
            other.install(game_function, &on_other_call, 0);
        }};
        auto request = make_request();
        request.wait_for_module = L"other_module.dll";
        request.wait_timeout = 5000ms;
        const auto start = std::chrono::steady_clock::now();
        const auto target = resolve_hook_target(request);
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
        late_module.join();
        check(scan_result == game_function, "the other module still finds the original code");
        check(target.address == other.detour_address(), "the target is the other detour");
        check(elapsed < 2000ms, "it doesn't wait longer than needed (" + std::to_string(elapsed.count()) + " ms)");
        if (auto detour = install_our_detour(target.address); detour)
        {
            call_game_function();
            check(s_calls == "ue4ss other game ", "both detours and the game function run once: " + s_calls);
            detour->unHook();
        }
        else
        {
            check(false, "install our detour");
        }
        other.uninstall(game_function);

        request.wait_for_module = L"not_there.dll";
        request.wait_timeout = 300ms;
        check(resolve_hook_target(request).address == game_function, "it continues without the module after the timeout");
        request.wait_for_module = L"other_module.dll";
        check(resolve_hook_target(request).address == game_function, "it continues if the module never detours the function");
    }

    uint64_t s_swap_trampoline{};
    void swap_detour(void* a, void* b, void* c)
    {
        s_calls += "ue4ss ";
        reinterpret_cast<void (*)(void*, void*, void*)>(s_swap_trampoline)(a, b, c);
    }

    void test_pointer_swap(OtherModule& other)
    {
        std::puts("pointer swap leaves the other module untouched");
        auto* game_function = reinterpret_cast<void*>(&fake_process_event);
        other.install(game_function, &on_other_call, 0);

        uint8_t game_before[19]{};
        uint8_t foreign_before[32]{};
        std::memcpy(game_before, game_function, sizeof(game_before));
        std::memcpy(foreign_before, other.detour_address(), sizeof(foreign_before));

        const auto jump = inspect_foreign_jump(game_function);
        check(jump.kind == ForeignJumpKind::AbsoluteIndirect, "the other module's jump is recognised as FF 25 00 00 00 00");
        check(jump.target == other.detour_address(), "the inspected target is the other module's handler");

        const auto swap = install_process_event_pointer_swap(game_function);
        check(swap.installed, "the pointer swap installs");
        check(swap.original_target == other.detour_address(), "the saved original target is the other handler");
        check(std::memcmp(foreign_before, other.detour_address(), sizeof(foreign_before)) == 0, "the other module's handler bytes are unchanged");
        check(std::memcmp(game_before, game_function, 6) == 0, "the FF 25 opcode at ProcessEvent is unchanged");
        check(std::memcmp(static_cast<uint8_t*>(game_function) + 6, &swap.stub, sizeof(swap.stub)) == 0, "ProcessEvent+6 now points at the UE4SS bridge");
        check(verify_process_event_pointer_swap(), "the verifier sees the bridge");

        call_game_function();
        check(s_calls == "other game ", "without a detour the bridge still calls the other handler: " + s_calls);

        auto detour = std::make_unique<PLH::x64Detour>(reinterpret_cast<uint64_t>(swap.hook_target),
                                                       reinterpret_cast<uint64_t>(&swap_detour),
                                                       &s_swap_trampoline);
        check(detour->hook(), "UE4SS can detour the bridge");
        call_game_function();
        check(s_calls == "ue4ss other game ", "callbacks fire and the original target is called: " + s_calls);
        check(std::memcmp(foreign_before, other.detour_address(), sizeof(foreign_before)) == 0, "hooking the bridge still leaves the other module unchanged");

        detour->unHook();
        check(uninstall_process_event_pointer_swap(), "the original pointer is restored");
        check(std::memcmp(game_before, game_function, 14) == 0, "ProcessEvent's 14-byte jump is restored");
        call_game_function();
        check(s_calls == "other game ", "the other detour still works after the swap is removed: " + s_calls);
        other.uninstall(game_function);

        uint8_t e9_before[8]{};
        DWORD old{};
        VirtualProtect(game_function, 8, PAGE_EXECUTE_READWRITE, &old);
        std::memcpy(e9_before, game_function, sizeof(e9_before));
        static_cast<uint8_t*>(game_function)[0] = 0xE9;
        const auto other_shape = inspect_foreign_jump(game_function);
        check(other_shape.kind == ForeignJumpKind::Other, "an E9 jump is reported as a different shape");
        const auto refused = install_process_event_pointer_swap(game_function);
        check(!refused.installed, "pointer swap refuses a jump that is not FF 25 00 00 00 00");
        std::memcpy(game_function, e9_before, sizeof(e9_before));
        VirtualProtect(game_function, 8, old, &old);
    }
} // namespace

extern "C" void fake_process_event_body(void* a, void* b, void* c)
{
    const bool intact = a == reinterpret_cast<void*>(1) && b == reinterpret_cast<void*>(2) && c == reinterpret_cast<void*>(3);
    s_calls += intact ? "game " : "game(bad params) ";
}

int main(int argc, char**)
{
    s_verbose = argc > 1;
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    OtherModule other{};
    if (!other.handle)
    {
        std::puts("other_module.dll is missing");
        return 1;
    }
    test_tracer();
    test_other_module_first(other);
    test_ue4ss_first(other);
    test_patch_in_progress(other);
    test_wait_for_module(other);
    test_pointer_swap(other);
    std::printf("\n%s (%d failed)\n", s_failures ? "FAILED" : "PASSED", s_failures);
    return s_failures != 0;
}
