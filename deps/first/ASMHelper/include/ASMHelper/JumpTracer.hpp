#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include <ASMHelper/Common.hpp>

namespace RC::ASM
{
    // The instruction (or short instruction sequence) that transferred control from one address to the next.
    enum class JumpKind : uint8_t
    {
        // jmp rel8 / jmp rel32
        Relative,
        // jmp qword ptr [rip+disp32], the target is the pointer stored in the slot.
        // With a displacement of zero the slot is right behind the instruction, which is the common 14-byte absolute jump.
        Indirect,
        // mov r64, imm64 followed by a jump to that register
        Register,
        // The target is put on the stack and reached with a ret
        PushRet,
        // call rel32 / call qword ptr [rip+disp32]
        Call,
    };

    enum class JumpTraceStatus : uint8_t
    {
        // 'target' is the first address that isn't a jump
        Resolved,
        // The code or the pointer slot of a jump couldn't be read
        Unreadable,
        // A jump leads to memory that isn't executable
        NotExecutable,
        // A jump with a target that is only known at runtime, for example 'jmp rax'
        Unsupported,
        // The jumps lead back to an address that was already visited, for example 'jmp $'.
        // Some hooking libraries park threads this way while they write a patch.
        Cycle,
        TooDeep,
        // The code starts with int3. Some hooking libraries put one there while they write a patch.
        Breakpoint,
    };

    struct JumpHop
    {
        void* address{};
        void* destination{};
        JumpKind kind{};
    };

    struct JumpTrace
    {
        static constexpr size_t max_hops = 16;

        void* entry{};
        // The last address that was reached. Only usable as the address of a function if 'status' is 'Resolved'.
        void* target{};
        JumpTraceStatus status{};
        size_t hop_count{};
        std::array<JumpHop, max_hops> hops{};

        auto is_resolved() const -> bool
        {
            return status == JumpTraceStatus::Resolved;
        }
    };

    enum class FollowCalls
    {
        No,
        Yes,
    };

    // Follows the jumps at the start of a function until it reaches code that isn't a jump.
    // Never faults and never writes. The function may be patched by another thread at the same time,
    // so a caller that cares about that has to trace more than once and compare the results.
    RC_ASM_API auto trace_jumps(void* function_ptr, FollowCalls follow_calls = FollowCalls::No) -> JumpTrace;

    // Copies up to 'size' bytes without faulting. Returns the number of bytes copied from the start.
    RC_ASM_API auto read_code(const void* address, void* buffer, size_t size) -> size_t;

    RC_ASM_API auto is_executable(const void* address) -> bool;
} // namespace RC::ASM
