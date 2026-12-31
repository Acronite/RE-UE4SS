#include <algorithm>
#include <array>
#include <cwctype>
#include <format>
#include <optional>
#include <string_view>
#include <thread>

#include <HookTargetResolver.hpp>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace RC
{
    namespace
    {
        using Level = HookTargetRequest::LogLevel;
        using Clock = std::chrono::steady_clock;

        auto module_from_address(const void* address) -> HMODULE
        {
            HMODULE module{};
            if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                    static_cast<LPCWSTR>(address),
                                    &module))
            {
                return nullptr;
            }
            return module;
        }

        auto module_file_name(HMODULE module) -> std::wstring
        {
            std::array<wchar_t, 1024> buffer{};
            const auto length = GetModuleFileNameW(module, buffer.data(), static_cast<DWORD>(buffer.size()));
            const std::wstring_view path{buffer.data(), length};
            const auto separator = path.find_last_of(L"\\/");
            return std::wstring{separator == path.npos ? path : path.substr(separator + 1)};
        }

        auto status_to_string(ASM::JumpTraceStatus status) -> const wchar_t*
        {
            switch (status)
            {
            case ASM::JumpTraceStatus::Resolved:
                return L"resolved";
            case ASM::JumpTraceStatus::Unreadable:
                return L"unreadable memory";
            case ASM::JumpTraceStatus::NotExecutable:
                return L"memory that isn't executable";
            case ASM::JumpTraceStatus::Unsupported:
                return L"a jump with a target that is only known at runtime";
            case ASM::JumpTraceStatus::Cycle:
                return L"jumps that form a loop";
            case ASM::JumpTraceStatus::TooDeep:
                return L"too many jumps";
            case ASM::JumpTraceStatus::Breakpoint:
                return L"a breakpoint";
            }
            return L"unknown";
        }

        auto kind_to_string(ASM::JumpKind kind) -> const wchar_t*
        {
            switch (kind)
            {
            case ASM::JumpKind::Relative:
                return L"jmp rel";
            case ASM::JumpKind::Indirect:
                return L"jmp [rip+x]";
            case ASM::JumpKind::Register:
                return L"mov reg, imm64; jmp reg";
            case ASM::JumpKind::PushRet:
                return L"push; ret";
            case ASM::JumpKind::Call:
                return L"call";
            }
            return L"unknown";
        }

        // Everything that has to stay the same for a while before we trust it
        struct Sample
        {
            ASM::JumpTrace trace{};
            std::array<uint8_t, 24> entry_bytes{};
            size_t entry_size{};

            auto operator==(const Sample& other) const -> bool
            {
                if (trace.entry != other.trace.entry || trace.target != other.trace.target || trace.status != other.trace.status ||
                    trace.hop_count != other.trace.hop_count || entry_size != other.entry_size || entry_bytes != other.entry_bytes)
                {
                    return false;
                }
                return std::equal(trace.hops.begin(), trace.hops.begin() + trace.hop_count, other.trace.hops.begin(), [](const auto& a, const auto& b) {
                    return a.address == b.address && a.destination == b.destination && a.kind == b.kind;
                });
            }
        };

        auto take_sample(const HookTargetRequest& request) -> Sample
        {
            Sample sample{};
            auto* entry = request.get_entry();
            sample.entry_size = ASM::read_code(entry, sample.entry_bytes.data(), sample.entry_bytes.size());
            sample.trace = ASM::trace_jumps(entry);
            return sample;
        }

        auto bytes_to_string(const Sample& sample) -> std::wstring
        {
            std::wstring result{};
            for (size_t i = 0; i < std::min<size_t>(sample.entry_size, 16); ++i)
            {
                result += std::format(L"{}{:02X}", i == 0 ? L"" : L" ", sample.entry_bytes[i]);
            }
            return result;
        }

        auto passes_through_module(const ASM::JumpTrace& trace, HMODULE module) -> bool
        {
            if (!module)
            {
                return false;
            }
            if (module_from_address(trace.entry) == module)
            {
                return true;
            }
            return std::any_of(trace.hops.begin(), trace.hops.begin() + trace.hop_count, [&](const ASM::JumpHop& hop) {
                return module_from_address(hop.destination) == module;
            });
        }

        // Leaves the function alone until the other module has detoured it, so that a pattern scan
        // by that module finds the original code.
        auto wait_for_other_module(const HookTargetRequest& request, const std::function<void(Level, const std::wstring&)>& log) -> void
        {
            log(Level::Info,
                std::format(L"Waiting up to {} ms for '{}' to detour the function first", request.wait_timeout.count(), request.wait_for_module));

            const auto start = Clock::now();
            const auto elapsed = [&] {
                return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
            };
            bool was_loaded{};
            while (true)
            {
                auto* module = GetModuleHandleW(request.wait_for_module.c_str());
                if (module && !was_loaded)
                {
                    was_loaded = true;
                    log(Level::Info, std::format(L"'{}' is loaded at {} after {} ms", request.wait_for_module, static_cast<const void*>(module), elapsed()));
                }
                if (module)
                {
                    const auto trace = ASM::trace_jumps(request.get_entry());
                    // The detour can also be code that was generated at runtime, which doesn't belong to any module
                    const auto ends_in_generated_code = trace.is_resolved() && trace.hop_count > 0 && !module_from_address(trace.target);
                    if (passes_through_module(trace, module) || ends_in_generated_code)
                    {
                        log(Level::Info, std::format(L"'{}' has detoured the function after {} ms", request.wait_for_module, elapsed()));
                        return;
                    }
                }
                if (Clock::now() - start >= request.wait_timeout)
                {
                    log(Level::Warning,
                        std::format(L"Stopped waiting after {} ms, '{}' {}. If it looks for the original code after this it might not find it",
                                    elapsed(),
                                    request.wait_for_module,
                                    was_loaded ? L"is loaded but hasn't detoured the function" : L"was never loaded"));
                    return;
                }
                std::this_thread::sleep_for(request.sample_interval);
            }
        }
    } // namespace

    auto describe_code_address(const void* address) -> std::wstring
    {
        if (auto* module = module_from_address(address); module)
        {
            const auto offset = reinterpret_cast<uintptr_t>(address) - reinterpret_cast<uintptr_t>(module);
            return std::format(L"{}+0x{:X} ({})", module_file_name(module), offset, address);
        }
        return std::format(L"{} (not in a module)", address);
    }

    auto resolve_hook_target(const HookTargetRequest& request) -> HookTarget
    {
        const std::function<void(Level, const std::wstring&)> log = [&](Level level, const std::wstring& message) {
            if (request.log)
            {
                request.log(level, message);
            }
        };

        auto* own_module = module_from_address(request.own_module_address ? request.own_module_address : reinterpret_cast<const void*>(&resolve_hook_target));

        HookTarget result{};

        if (!request.wait_for_module.empty() && request.wait_timeout.count() > 0)
        {
            wait_for_other_module(request, log);
        }

        // Another thread may be in the middle of writing a jump, so only accept a result that stays the same for a while
        const auto start = Clock::now();
        const auto needed_samples = std::max(request.settle_samples, 1u);
        auto sample = take_sample(request);
        uint32_t identical_samples{1};
        uint32_t changes{};
        while (identical_samples < needed_samples || !sample.trace.is_resolved())
        {
            if (Clock::now() - start >= request.settle_timeout)
            {
                break;
            }
            std::this_thread::sleep_for(request.sample_interval);
            const auto next_sample = take_sample(request);
            if (next_sample == sample)
            {
                ++identical_samples;
            }
            else
            {
                ++changes;
                identical_samples = 1;
                sample = next_sample;
            }
        }

        const auto& trace = sample.trace;
        result.trace = trace;

        log(Level::Info, std::format(L"Entry point is {}, bytes: {}", describe_code_address(trace.entry), bytes_to_string(sample)));
        if (changes > 0)
        {
            log(Level::Info, std::format(L"The entry point was modified {} time(s) while it was being inspected", changes));
        }
        for (size_t i = 0; i < trace.hop_count; ++i)
        {
            const auto& hop = trace.hops[i];
            log(Level::Info,
                std::format(L"  {} -> {} [{}]", describe_code_address(hop.address), describe_code_address(hop.destination), kind_to_string(hop.kind)));
        }

        if (!trace.is_resolved())
        {
            log(Level::Error,
                std::format(L"Not usable: {} leads to {}. The function won't be hooked", describe_code_address(trace.target), status_to_string(trace.status)));
            return result;
        }
        if (identical_samples < needed_samples)
        {
            log(Level::Error, L"Not usable: the entry point kept changing. The function won't be hooked");
            return result;
        }

        auto* target_module = module_from_address(trace.target);
        result.address = trace.target;
        result.is_hooked_by_us = trace.hop_count > 0 && target_module && target_module == own_module;
        result.is_detoured = trace.hop_count > 0 && target_module != module_from_address(trace.entry);
        return result;
    }
} // namespace RC
