#pragma once

#include <cstdint>
#include <functional>
#include <string>

namespace RC
{
    enum class ProcessEventForeignDetourMode
    {
        PointerSwap,
        FollowAndDetour,
        Skip,
    };

    auto parse_process_event_foreign_detour_mode(const std::wstring& value) -> ProcessEventForeignDetourMode;
    auto process_event_foreign_detour_mode_name(ProcessEventForeignDetourMode mode) -> const wchar_t*;

    enum class ForeignJumpKind
    {
        None,
        AbsoluteIndirect, // FF 25 00 00 00 00 <8-byte ptr>
        Other,            // E9 rel32, FF 25 with a non-zero displacement, etc.
    };

    struct ForeignJumpInfo
    {
        ForeignJumpKind kind{ForeignJumpKind::None};
        void* entry{};
        void* target{};
        void* pointer_slot{};
        uint8_t first_bytes[16]{};
        size_t first_size{};
    };

    // Inspects the first instruction of a function. Never writes and never faults.
    auto inspect_foreign_jump(void* entry) -> ForeignJumpInfo;

    using PointerSwapLog = std::function<void(const std::wstring&)>;

    struct PointerSwapInstallResult
    {
        bool installed{};
        void* hook_target{};     // UE4SS detours this bridge, never the foreign module
        void* original_target{}; // the pointer that was in the slot
        void* stub{};            // same as hook_target; written into ProcessEvent+6
    };

    // Bridge that ProcessEvent is redirected to. After UE4SS installs its usual
    // ProcessEvent detour on this function, pre/post callbacks run, then the
    // saved original target (the other module's handler) is called.
    extern "C" void process_event_pointer_swap_bridge(void* context, void* function, void* parms);

    auto process_event_pointer_swap_bridge_address() -> void*;

    // Atomically replaces the 8-byte pointer at entry+6. Leaves the 6-byte
    // 'jmp [rip+0]' and every byte of the foreign module unchanged.
    auto install_process_event_pointer_swap(void* entry, PointerSwapLog log = {}) -> PointerSwapInstallResult;

    auto uninstall_process_event_pointer_swap() -> bool;

    // Returns true if the slot still points at our bridge. Logs if it does not.
    auto verify_process_event_pointer_swap(PointerSwapLog log = {}) -> bool;

    auto start_process_event_pointer_swap_verifier(int64_t interval_ms, PointerSwapLog log = {}) -> void;
    auto stop_process_event_pointer_swap_verifier() -> void;

    auto process_event_pointer_swap_is_installed() -> bool;
} // namespace RC
