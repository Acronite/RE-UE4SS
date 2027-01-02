#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <format>
#include <mutex>
#include <thread>

#include <ProcessEventPointerSwap.hpp>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <intrin.h>

namespace RC
{
    namespace
    {
        using ProcessEventFn = void (*)(void*, void*, void*);

        std::mutex s_mutex{};
        std::atomic<bool> s_installed{false};
        std::atomic<bool> s_verify_stop{true};
        std::thread s_verify_thread{};
        PointerSwapLog s_verify_log{};

        void* s_entry{};
        void* s_slot{};
        ProcessEventFn s_original{};
        uint64_t s_original_bits{};
        uint8_t s_foreign_prologue[32]{};
        size_t s_foreign_prologue_size{};
        void* s_foreign_target{};

        auto module_from_address(const void* address) -> HMODULE
        {
            HMODULE module{};
            if (!address)
            {
                return nullptr;
            }
            if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                    static_cast<LPCWSTR>(address),
                                    &module))
            {
                return nullptr;
            }
            return module;
        }

        auto read_bytes(const void* address, void* buffer, size_t size) -> bool
        {
            SIZE_T read{};
            return ReadProcessMemory(GetCurrentProcess(), address, buffer, size, &read) && read == size;
        }

        auto protect_slot(void* slot, DWORD* old_protect_first, DWORD* old_protect_second, void** second_page) -> bool
        {
            auto* start = static_cast<uint8_t*>(slot);
            auto* first_page = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(start) & ~uintptr_t{0xFFF});
            auto* last_byte = start + sizeof(uint64_t) - 1;
            auto* last_page = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(last_byte) & ~uintptr_t{0xFFF});
            *second_page = last_page != first_page ? last_page : nullptr;
            if (!VirtualProtect(first_page, 0x1000, PAGE_EXECUTE_READWRITE, old_protect_first))
            {
                return false;
            }
            if (*second_page && !VirtualProtect(*second_page, 0x1000, PAGE_EXECUTE_READWRITE, old_protect_second))
            {
                DWORD ignored{};
                VirtualProtect(first_page, 0x1000, *old_protect_first, &ignored);
                return false;
            }
            return true;
        }

        auto restore_slot_protect(void* slot, DWORD old_protect_first, DWORD old_protect_second, void* second_page) -> void
        {
            auto* first_page = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(slot) & ~uintptr_t{0xFFF});
            DWORD ignored{};
            VirtualProtect(first_page, 0x1000, old_protect_first, &ignored);
            if (second_page)
            {
                VirtualProtect(second_page, 0x1000, old_protect_second, &ignored);
            }
        }

        // The pointer at ProcessEvent+6 is usually not 8-byte aligned, so a plain
        // store is not guaranteed to be observed atomically. A locked compare-exchange
        // is used even when the address is unaligned.
        auto atomic_exchange_u64(void* slot, uint64_t desired, uint64_t expected) -> uint64_t
        {
            auto* bits = static_cast<volatile long long*>(slot);
            return static_cast<uint64_t>(_InterlockedCompareExchange64(bits, static_cast<long long>(desired), static_cast<long long>(expected)));
        }

        // A locked read-modify-write needs a writable page. After the swap the
        // ProcessEvent page is restored to its original protection, which is
        // usually execute-read, so the verifier reads the pointer instead.
        auto atomic_load_u64(void* slot) -> uint64_t
        {
            uint64_t value{};
            if (!read_bytes(slot, &value, sizeof(value)))
            {
                return 0;
            }
            return value;
        }

        auto log_line(const PointerSwapLog& log, const std::wstring& message) -> void
        {
            if (log)
            {
                log(message);
            }
        }

        auto bytes_to_hex(const uint8_t* bytes, size_t size) -> std::wstring
        {
            std::wstring result{};
            for (size_t i = 0; i < size; ++i)
            {
                result += std::format(L"{}{:02X}", i == 0 ? L"" : L" ", bytes[i]);
            }
            return result;
        }
    } // namespace

    auto parse_process_event_foreign_detour_mode(const std::wstring& value) -> ProcessEventForeignDetourMode
    {
        std::wstring lowered = value;
        std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](wchar_t c) {
            return static_cast<wchar_t>(std::towlower(c));
        });
        if (lowered == L"followanddetour" || lowered == L"follow")
        {
            return ProcessEventForeignDetourMode::FollowAndDetour;
        }
        if (lowered == L"skip")
        {
            return ProcessEventForeignDetourMode::Skip;
        }
        return ProcessEventForeignDetourMode::PointerSwap;
    }

    auto process_event_foreign_detour_mode_name(ProcessEventForeignDetourMode mode) -> const wchar_t*
    {
        switch (mode)
        {
        case ProcessEventForeignDetourMode::FollowAndDetour:
            return L"FollowAndDetour";
        case ProcessEventForeignDetourMode::Skip:
            return L"Skip";
        case ProcessEventForeignDetourMode::PointerSwap:
        default:
            return L"PointerSwap";
        }
    }

    auto inspect_foreign_jump(void* entry) -> ForeignJumpInfo
    {
        ForeignJumpInfo info{};
        info.entry = entry;
        if (!entry)
        {
            return info;
        }
        info.first_size = 0;
        uint8_t bytes[16]{};
        if (!read_bytes(entry, bytes, sizeof(bytes)))
        {
            return info;
        }
        std::memcpy(info.first_bytes, bytes, sizeof(bytes));
        info.first_size = sizeof(bytes);

        if (bytes[0] == 0xFF && bytes[1] == 0x25 && bytes[2] == 0 && bytes[3] == 0 && bytes[4] == 0 && bytes[5] == 0)
        {
            uint64_t target{};
            std::memcpy(&target, bytes + 6, sizeof(target));
            info.kind = ForeignJumpKind::AbsoluteIndirect;
            info.pointer_slot = static_cast<uint8_t*>(entry) + 6;
            info.target = reinterpret_cast<void*>(static_cast<uintptr_t>(target));
            return info;
        }

        const bool other_jump = bytes[0] == 0xE9 || bytes[0] == 0xEB || (bytes[0] == 0xFF && bytes[1] == 0x25) ||
                                (bytes[0] == 0x48 && bytes[1] == 0xB8) || (bytes[0] == 0x49 && bytes[1] == 0xBB);
        if (other_jump)
        {
            info.kind = ForeignJumpKind::Other;
        }
        return info;
    }

    extern "C" __declspec(noinline) void process_event_pointer_swap_bridge(void* context, void* function, void* parms)
    {
        // Keep a real frame so PolyHook can detour this function. The original
        // target is the other module's handler, which then calls the real ProcessEvent.
        auto* original = s_original;
        if (original)
        {
            original(context, function, parms);
        }
    }

    auto process_event_pointer_swap_bridge_address() -> void*
    {
        return reinterpret_cast<void*>(&process_event_pointer_swap_bridge);
    }

    auto install_process_event_pointer_swap(void* entry, PointerSwapLog log) -> PointerSwapInstallResult
    {
        PointerSwapInstallResult result{};
        std::lock_guard lock{s_mutex};

        const auto jump = inspect_foreign_jump(entry);
        if (jump.kind != ForeignJumpKind::AbsoluteIndirect || !jump.target || !jump.pointer_slot)
        {
            log_line(log, L"Pointer swap refused: ProcessEvent does not start with FF 25 00 00 00 00");
            return result;
        }

        auto* own_module = module_from_address(reinterpret_cast<const void*>(&process_event_pointer_swap_bridge));
        auto* target_module = module_from_address(jump.target);
        auto* entry_module = module_from_address(entry);
        if (!target_module || target_module == entry_module || target_module == own_module)
        {
            log_line(log, L"Pointer swap refused: the jump target is not in another module");
            return result;
        }

        if (s_installed.load(std::memory_order_acquire) && s_entry == entry)
        {
            result.installed = true;
            result.hook_target = process_event_pointer_swap_bridge_address();
            result.original_target = reinterpret_cast<void*>(s_original);
            result.stub = result.hook_target;
            log_line(log, L"Pointer swap is already installed");
            return result;
        }

        s_foreign_prologue_size = 0;
        if (read_bytes(jump.target, s_foreign_prologue, sizeof(s_foreign_prologue)))
        {
            s_foreign_prologue_size = sizeof(s_foreign_prologue);
        }
        s_foreign_target = jump.target;
        s_original = reinterpret_cast<ProcessEventFn>(jump.target);
        s_original_bits = reinterpret_cast<uint64_t>(jump.target);
        s_entry = entry;
        s_slot = jump.pointer_slot;

        DWORD old_first{};
        DWORD old_second{};
        void* second_page{};
        if (!protect_slot(s_slot, &old_first, &old_second, &second_page))
        {
            log_line(log, std::format(L"Pointer swap failed: VirtualProtect({}) failed with {}", s_slot, GetLastError()));
            s_original = nullptr;
            return result;
        }

        const auto desired = reinterpret_cast<uint64_t>(process_event_pointer_swap_bridge_address());
        const auto previous = atomic_exchange_u64(s_slot, desired, s_original_bits);
        restore_slot_protect(s_slot, old_first, old_second, second_page);
        FlushInstructionCache(GetCurrentProcess(), entry, 14);

        if (previous != s_original_bits)
        {
            log_line(log,
                     std::format(L"Pointer swap failed: ProcessEvent+6 changed while it was being written (expected {}, found {})",
                                 reinterpret_cast<void*>(s_original_bits),
                                 reinterpret_cast<void*>(previous)));
            s_original = nullptr;
            s_installed.store(false, std::memory_order_release);
            return result;
        }

        uint8_t foreign_now[32]{};
        if (s_foreign_prologue_size && read_bytes(s_foreign_target, foreign_now, s_foreign_prologue_size) &&
            std::memcmp(foreign_now, s_foreign_prologue, s_foreign_prologue_size) != 0)
        {
            log_line(log, L"Pointer swap warning: the foreign handler bytes changed during installation");
        }

        uint8_t opcode[6]{};
        if (!read_bytes(entry, opcode, sizeof(opcode)) || opcode[0] != 0xFF || opcode[1] != 0x25)
        {
            log_line(log, L"Pointer swap warning: the FF 25 opcode at ProcessEvent is no longer intact");
        }

        s_installed.store(true, std::memory_order_release);
        result.installed = true;
        result.hook_target = process_event_pointer_swap_bridge_address();
        result.original_target = jump.target;
        result.stub = result.hook_target;
        log_line(log,
                 std::format(L"Swapped ProcessEvent+6 from {} to UE4SS bridge {}. Foreign handler bytes were not modified. Opcode bytes: {}",
                             jump.target,
                             result.stub,
                             bytes_to_hex(jump.first_bytes, 6)));
        return result;
    }

    auto uninstall_process_event_pointer_swap() -> bool
    {
        stop_process_event_pointer_swap_verifier();
        std::lock_guard lock{s_mutex};
        if (!s_installed.load(std::memory_order_acquire) || !s_slot)
        {
            return false;
        }

        DWORD old_first{};
        DWORD old_second{};
        void* second_page{};
        if (!protect_slot(s_slot, &old_first, &old_second, &second_page))
        {
            return false;
        }
        const auto desired = s_original_bits;
        const auto expected = reinterpret_cast<uint64_t>(process_event_pointer_swap_bridge_address());
        const auto previous = atomic_exchange_u64(s_slot, desired, expected);
        restore_slot_protect(s_slot, old_first, old_second, second_page);
        FlushInstructionCache(GetCurrentProcess(), s_entry, 14);

        s_installed.store(false, std::memory_order_release);
        s_original = nullptr;
        return previous == expected;
    }

    auto verify_process_event_pointer_swap(PointerSwapLog log) -> bool
    {
        if (!s_installed.load(std::memory_order_acquire) || !s_slot)
        {
            return false;
        }
        const auto current = atomic_load_u64(s_slot);
        const auto expected = reinterpret_cast<uint64_t>(process_event_pointer_swap_bridge_address());
        if (current == expected)
        {
            uint8_t opcode[6]{};
            if (s_entry && read_bytes(s_entry, opcode, sizeof(opcode)) && (opcode[0] != 0xFF || opcode[1] != 0x25))
            {
                log_line(log, L"ProcessEvent no longer starts with FF 25; another module may have rewritten the prologue");
                return false;
            }
            if (s_foreign_target && s_foreign_prologue_size)
            {
                uint8_t now[32]{};
                if (read_bytes(s_foreign_target, now, s_foreign_prologue_size) && std::memcmp(now, s_foreign_prologue, s_foreign_prologue_size) != 0)
                {
                    log_line(log, L"The foreign ProcessEvent handler bytes changed after the pointer swap");
                    return false;
                }
            }
            return true;
        }
        log_line(log,
                 std::format(L"ProcessEvent+6 no longer points at the UE4SS bridge (expected {}, found {}). Another module may have overwritten the pointer",
                             reinterpret_cast<void*>(expected),
                             reinterpret_cast<void*>(current)));
        return false;
    }

    auto start_process_event_pointer_swap_verifier(int64_t interval_ms, PointerSwapLog log) -> void
    {
        stop_process_event_pointer_swap_verifier();
        if (interval_ms <= 0 || !s_installed.load(std::memory_order_acquire))
        {
            return;
        }
        s_verify_log = std::move(log);
        s_verify_stop.store(false, std::memory_order_release);
        s_verify_thread = std::thread([interval_ms] {
            while (!s_verify_stop.load(std::memory_order_acquire))
            {
                const auto slice = std::min<int64_t>(interval_ms, 200);
                for (int64_t waited = 0; waited < interval_ms && !s_verify_stop.load(std::memory_order_acquire); waited += slice)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds{slice});
                }
                if (s_verify_stop.load(std::memory_order_acquire))
                {
                    break;
                }
                verify_process_event_pointer_swap(s_verify_log);
            }
        });
        log_line(s_verify_log, std::format(L"Watching ProcessEvent+6 every {} ms to confirm it still targets the UE4SS bridge", interval_ms));
    }

    auto stop_process_event_pointer_swap_verifier() -> void
    {
        s_verify_stop.store(true, std::memory_order_release);
        if (s_verify_thread.joinable())
        {
            s_verify_thread.join();
        }
        s_verify_log = {};
    }

    auto process_event_pointer_swap_is_installed() -> bool
    {
        return s_installed.load(std::memory_order_acquire);
    }
} // namespace RC
