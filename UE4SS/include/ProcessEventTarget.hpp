#pragma once

#include <filesystem>

namespace RC
{
    // Works out which address the UObject::ProcessEvent detour has to be installed at and assigns it to
    // 'UObject::ProcessEventInternal'. Must be called after Unreal is initialized, and before anything
    // registers a ProcessEvent callback because that is what installs the detour.
    auto setup_process_event_target(const std::filesystem::path& working_directory) -> void;
} // namespace RC
