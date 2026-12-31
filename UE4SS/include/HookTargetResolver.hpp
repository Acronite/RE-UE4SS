#pragma once

#include <chrono>
#include <functional>
#include <string>

#include <ASMHelper/JumpTracer.hpp>

namespace RC
{
    // Works out where to install a detour on a function that another module may already have detoured,
    // or may be detouring right now. Doesn't write to the function and doesn't depend on Unreal.
    struct HookTargetRequest
    {
        enum class LogLevel
        {
            Info,
            Warning,
            Error,
        };

        // Returns the address that callers of the function use, before any jumps are followed.
        // It's called again for every sample, because it might be read from a vtable that is being changed.
        std::function<void*()> get_entry{};

        // Code in the module that contains this address is ours. Defaults to the module that contains the resolver.
        const void* own_module_address{};

        // File name of a module that must be given the chance to detour the function first. Empty to not wait.
        std::wstring wait_for_module{};
        std::chrono::milliseconds wait_timeout{};

        // The function is considered settled after this many identical samples in a row
        uint32_t settle_samples{4};
        std::chrono::milliseconds sample_interval{20};
        std::chrono::milliseconds settle_timeout{3000};

        std::function<void(LogLevel, const std::wstring&)> log{};
    };

    struct HookTarget
    {
        // Where to install the detour, or nullptr if there's no address that is safe to hook
        void* address{};
        ASM::JumpTrace trace{};
        // Another module is already in the chain
        bool is_detoured{};
        // The chain ends in our own detour, so there's nothing left to do
        bool is_hooked_by_us{};
    };

    auto resolve_hook_target(const HookTargetRequest& request) -> HookTarget;

    // 'module.dll+0x1234 (0x7ff...)', or only the address if it doesn't belong to a module
    auto describe_code_address(const void* address) -> std::wstring;
} // namespace RC
