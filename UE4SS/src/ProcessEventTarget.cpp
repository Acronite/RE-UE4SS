#include <algorithm>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <DynamicOutput/DynamicOutput.hpp>
#include <Helpers/String.hpp>
#include <HookTargetResolver.hpp>
#include <ProcessEventPointerSwap.hpp>
#include <ProcessEventTarget.hpp>
#include <SigScanner/SinglePassSigScanner.hpp>
#include <Signatures.hpp>
#include <UE4SSProgram.hpp>
#include <Unreal/UObject.hpp>
#include <Unreal/UObjectGlobals.hpp>

namespace RC
{
    namespace
    {
        struct EntryOverride
        {
            void* address{};
            const CharType* source{};
        };

        struct CoreModule
        {
            uint8_t* base{};
            uintptr_t size{};

            auto contains(const void* address) const -> bool
            {
                return reinterpret_cast<uintptr_t>(address) - reinterpret_cast<uintptr_t>(base) < size;
            }
        };

        auto get_core_scan_target() -> ScanTarget
        {
            return SigScannerStaticData::m_is_modular ? ScanTarget::CoreUObject : ScanTarget::MainExe;
        }

        // The module that contains UObject. This is the game executable unless the game is built modularly.
        auto get_core_module() -> CoreModule
        {
            const auto& module = SigScannerStaticData::m_modules_info.array[static_cast<size_t>(get_core_scan_target())];
            return {static_cast<uint8_t*>(module.lpBaseOfDll), module.SizeOfImage};
        }

        // Accepts both an address and an offset from the start of the module, because an address isn't
        // the same for every launch and there's no way for a signature script to find the base of the module.
        auto to_absolute_address(uintptr_t address_or_rva) -> void*
        {
            const auto module = get_core_module();
            if (address_or_rva < module.size)
            {
                return module.base + address_or_rva;
            }
            return reinterpret_cast<void*>(address_or_rva);
        }

        auto find_vtable_entry() -> void**
        {
            using namespace Unreal;

            const auto offset = UObject::VTableLayoutMap.find(STR("ProcessEvent"));
            if (offset == UObject::VTableLayoutMap.end() || offset->second == 0)
            {
                Output::send<LogLevel::Warning>(STR("[ProcessEvent] The vtable layout for this engine version has no ProcessEvent\n"));
                return nullptr;
            }

            // The default object of UObject itself, because derived classes can override ProcessEvent (AActor does)
            auto* object = UObjectGlobals::StaticFindObject<UObject*>(nullptr, nullptr, STR("/Script/CoreUObject.Default__Object"));
            if (!object)
            {
                Output::send<LogLevel::Warning>(STR("[ProcessEvent] Was unable to find '/Script/CoreUObject.Default__Object'\n"));
                return nullptr;
            }

            auto* vtable = *reinterpret_cast<uint8_t**>(object);
            return reinterpret_cast<void**>(vtable + offset->second);
        }

        auto find_entry_with_lua_script(const std::filesystem::path& working_directory) -> void*
        {
            auto script = working_directory / "UE4SS_Signatures" / "ProcessEvent.lua";
            if (!std::filesystem::exists(script))
            {
                return nullptr;
            }

            void* found_address{};
            try
            {
                std::vector<SignatureContainer> signature_containers{};
                scan_from_lua_script(
                        script,
                        signature_containers,
                        [&](void* address) {
                            found_address = to_absolute_address(reinterpret_cast<uintptr_t>(address));
                            return DidLuaScanSucceed::Yes;
                        },
                        [](DidLuaScanSucceed) {});
                if (!signature_containers.empty())
                {
                    SinglePassScanner::SignatureContainerMap container_map{};
                    container_map.emplace(get_core_scan_target(), std::move(signature_containers));
                    SinglePassScanner::start_scan(container_map);
                }
            }
            catch (const std::exception& e)
            {
                Output::send<LogLevel::Error>(STR("[ProcessEvent] ProcessEvent.lua failed: {}\n"), ensure_str(e.what()));
                return nullptr;
            }

            if (!found_address)
            {
                Output::send<LogLevel::Error>(STR("[ProcessEvent] ProcessEvent.lua didn't find an address. If another module detours "
                                                  "ProcessEvent then the start of the function can't be used in the signature\n"));
            }
            return found_address;
        }

        auto find_entry_override(const std::filesystem::path& working_directory) -> std::optional<EntryOverride>
        {
            const auto usable = [](void* address, const CharType* source) {
                if (ASM::is_executable(address))
                {
                    return true;
                }
                Output::send<LogLevel::Error>(STR("[ProcessEvent] Ignoring {}, {} isn't executable\n"), source, describe_code_address(address));
                return false;
            };

            constexpr auto setting_source = STR("the ProcessEventAddressRVA setting");
            if (const auto rva = UE4SSProgram::settings_manager.Hooks.ProcessEventAddressRVA; rva != 0)
            {
                const auto module = get_core_module();
                if (rva < 0 || rva >= static_cast<int64_t>(module.size))
                {
                    Output::send<LogLevel::Error>(STR("[ProcessEvent] Ignoring {}, 0x{:X} is outside of the module (size 0x{:X})\n"),
                                                  setting_source,
                                                  rva,
                                                  module.size);
                }
                else if (auto* address = to_absolute_address(static_cast<uintptr_t>(rva)); usable(address, setting_source))
                {
                    return EntryOverride{address, setting_source};
                }
            }

            constexpr auto lua_source = STR("UE4SS_Signatures/ProcessEvent.lua");
            if (auto* address = find_entry_with_lua_script(working_directory); address && usable(address, lua_source))
            {
                return EntryOverride{address, lua_source};
            }

            return std::nullopt;
        }

        auto log_resolver_message(HookTargetRequest::LogLevel level, const std::wstring& message) -> void
        {
            switch (level)
            {
            case HookTargetRequest::LogLevel::Info:
                Output::send(STR("[ProcessEvent] {}\n"), message);
                break;
            case HookTargetRequest::LogLevel::Warning:
                Output::send<LogLevel::Warning>(STR("[ProcessEvent] {}\n"), message);
                break;
            case HookTargetRequest::LogLevel::Error:
                Output::send<LogLevel::Error>(STR("[ProcessEvent] {}\n"), message);
                break;
            }
        }
    } // namespace

    auto setup_process_event_target(const std::filesystem::path& working_directory) -> void
    {
        auto& process_event = Unreal::UObject::ProcessEventInternal;
        const auto& settings = UE4SSProgram::settings_manager.Hooks;

        if (!settings.HookUObjectProcessEvent)
        {
            Output::send(STR("[ProcessEvent] Not looked up because HookUObjectProcessEvent = 0. Mods can't hook ProcessEvent\n"));
            return;
        }

        auto** vtable_entry = find_vtable_entry();
        const auto entry_override = find_entry_override(working_directory);

        HookTargetRequest request{};
        if (entry_override)
        {
            Output::send(STR("[ProcessEvent] Using {}\n"), entry_override->source);
            if (vtable_entry && *vtable_entry != entry_override->address)
            {
                Output::send<LogLevel::Warning>(STR("[ProcessEvent] The vtable of UObject has {} instead\n"), describe_code_address(*vtable_entry));
            }
            request.get_entry = [address = entry_override->address] {
                return address;
            };
        }
        else if (vtable_entry)
        {
            Output::send(STR("[ProcessEvent] Using the vtable of UObject\n"));
            request.get_entry = [vtable_entry] {
                return *static_cast<void* volatile*>(vtable_entry);
            };
        }
        else
        {
            Output::send<LogLevel::Warning>(STR("[ProcessEvent] Keeping the address that was found while initializing: {}\n"),
                                            describe_code_address(process_event.get_function_address()));
            return;
        }

        request.wait_for_module = settings.ProcessEventWaitForModule;
        request.wait_timeout = std::chrono::milliseconds{std::clamp<int64_t>(settings.ProcessEventWaitTimeoutMs, 0, 600'000)};
        request.log = &log_resolver_message;

        const auto target = resolve_hook_target(request);
        const auto mode = parse_process_event_foreign_detour_mode(settings.ProcessEventForeignDetourMode);
        Output::send(STR("[ProcessEvent] Foreign detour mode is {}\n"), process_event_foreign_detour_mode_name(mode));

        auto refuse_hook = [&](const CharType* reason) {
            process_event.assign_address(static_cast<void*>(nullptr));
            Output::send<LogLevel::Warning>(STR("[ProcessEvent] {}\n"), reason);
        };

        if (target.trace.entry)
        {
            const auto jump = inspect_foreign_jump(target.trace.entry);
            const bool target_in_other_module = jump.target && describe_code_address(jump.target).find(L"(not in a module)") == std::wstring::npos &&
                                                !get_core_module().contains(jump.target);

            if (jump.kind == ForeignJumpKind::AbsoluteIndirect && jump.target == process_event_pointer_swap_bridge_address())
            {
                process_event.assign_address(process_event_pointer_swap_bridge_address());
                Output::send(STR("[ProcessEvent] ProcessEvent+6 already points at the UE4SS bridge {}\n"),
                             describe_code_address(process_event_pointer_swap_bridge_address()));
                return;
            }
            if (jump.kind == ForeignJumpKind::AbsoluteIndirect && target_in_other_module)
            {
                Output::send(STR("[ProcessEvent] ProcessEvent starts with FF 25 00 00 00 00 and points at {}\n"), describe_code_address(jump.target));
                if (mode == ProcessEventForeignDetourMode::Skip)
                {
                    refuse_hook(STR("Skip mode: ProcessEvent will not be hooked"));
                    return;
                }
                if (mode == ProcessEventForeignDetourMode::PointerSwap)
                {
                    const auto swap = install_process_event_pointer_swap(target.trace.entry, [](const std::wstring& message) {
                        Output::send(STR("[ProcessEvent] {}\n"), message);
                    });
                    if (!swap.installed)
                    {
                        refuse_hook(STR("Pointer swap failed, so ProcessEvent will not be hooked and the other module was left unchanged"));
                        return;
                    }
                    process_event.assign_address(swap.hook_target);
                    Output::send(STR("[ProcessEvent] Hook target is the UE4SS bridge {}, original target remains {}\n"),
                                 describe_code_address(swap.hook_target),
                                 describe_code_address(swap.original_target));
                    start_process_event_pointer_swap_verifier(settings.ProcessEventPointerVerifyIntervalMs, [](const std::wstring& message) {
                        Output::send<LogLevel::Warning>(STR("[ProcessEvent] {}\n"), message);
                    });
                    return;
                }
                Output::send(STR("[ProcessEvent] FollowAndDetour: UE4SS will hook the other module's handler so that both run\n"));
            }
            else if (jump.kind == ForeignJumpKind::Other && target.is_detoured)
            {
                Output::send<LogLevel::Warning>(
                        STR("[ProcessEvent] Another module detoured ProcessEvent with a jump that is not FF 25 00 00 00 00 (bytes: {:02X} {:02X} {:02X} {:02X}). Falling back to Skip so that module is not patched\n"),
                        jump.first_bytes[0],
                        jump.first_bytes[1],
                        jump.first_bytes[2],
                        jump.first_bytes[3]);
                refuse_hook(STR("ProcessEvent will not be hooked"));
                return;
            }
        }

        if (target.is_hooked_by_us)
        {
            Output::send(STR("[ProcessEvent] Already hooked by UE4SS\n"));
            return;
        }
        if (target.is_detoured || (target.address && !get_core_module().contains(target.trace.entry)))
        {
            if (mode == ProcessEventForeignDetourMode::Skip)
            {
                refuse_hook(STR("Skip mode: ProcessEvent is already detoured and will not be hooked"));
                return;
            }
            Output::send(STR("[ProcessEvent] Already detoured by another module, UE4SS will hook that detour so that both run\n"));
        }

        // A null address makes hooking fail with a clear message, instead of writing to code that isn't the start of a function
        process_event.assign_address(target.address);
        if (target.address)
        {
            Output::send(STR("[ProcessEvent] Hook target is {}\n"), describe_code_address(target.address));
        }
    }
} // namespace RC
