#include <algorithm>
#include <cstring>
#include <optional>

#include <ASMHelper/JumpTracer.hpp>
#include <Zydis/Zydis.h>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

namespace RC::ASM
{
    namespace
    {
        constexpr size_t s_page_size = 0x1000;

        // Long enough for the longest sequence in 'decode_absolute_sequence'
        constexpr size_t s_code_window = 32;

        struct DecodedJump
        {
            uintptr_t destination{};
            JumpKind kind{};
        };

        auto read_u64(const uint8_t* bytes) -> uint64_t
        {
            uint64_t value{};
            std::memcpy(&value, bytes, sizeof(value));
            return value;
        }

        // Absolute jumps that take more than one instruction, as written by the common hooking libraries
        auto decode_absolute_sequence(const uint8_t* code, size_t size) -> std::optional<DecodedJump>
        {
            const auto matches = [&](size_t offset, std::initializer_list<uint8_t> bytes) {
                return offset + bytes.size() <= size && std::equal(bytes.begin(), bytes.end(), code + offset);
            };

            // mov r64, imm64
            if (size >= 10 && (code[0] == 0x48 || code[0] == 0x49) && (code[1] & 0xF8) == 0xB8)
            {
                const auto reg = static_cast<uint8_t>(code[1] & 7);
                const auto destination = static_cast<uintptr_t>(read_u64(code + 2));
                const auto jmp_reg = static_cast<uint8_t>(0xE0 | reg);
                const auto push_reg = static_cast<uint8_t>(0x50 | reg);
                if (code[0] == 0x48)
                {
                    if (matches(10, {0xFF, jmp_reg}))
                    {
                        return DecodedJump{destination, JumpKind::Register};
                    }
                    if (matches(10, {push_reg, 0xC3}))
                    {
                        return DecodedJump{destination, JumpKind::PushRet};
                    }
                }
                else
                {
                    if (matches(10, {0x41, 0xFF, jmp_reg}))
                    {
                        return DecodedJump{destination, JumpKind::Register};
                    }
                    if (matches(10, {0x41, push_reg, 0xC3}))
                    {
                        return DecodedJump{destination, JumpKind::PushRet};
                    }
                }
            }

            // push imm32 ; mov dword ptr [rsp+4], imm32 ; ret
            if (size >= 14 && code[0] == 0x68 && matches(5, {0xC7, 0x44, 0x24, 0x04}) && code[13] == 0xC3)
            {
                uint32_t low{};
                uint32_t high{};
                std::memcpy(&low, code + 1, sizeof(low));
                std::memcpy(&high, code + 9, sizeof(high));
                return DecodedJump{static_cast<uintptr_t>(static_cast<uint64_t>(high) << 32 | low), JumpKind::PushRet};
            }

            // push rax ; mov rax, imm64 ; xchg [rsp], rax ; ret
            if (size >= 16 && matches(0, {0x50, 0x48, 0xB8}) && matches(11, {0x48, 0x87, 0x04, 0x24, 0xC3}))
            {
                return DecodedJump{static_cast<uintptr_t>(read_u64(code + 3)), JumpKind::PushRet};
            }

            // lea rsp, [rsp-0x80] ; push rax ; mov rax, imm64 ; xchg [rsp], rax ; ret 0x80
            if (size >= 23 && matches(0, {0x48, 0x8D, 0x64, 0x24, 0x80, 0x50, 0x48, 0xB8}) && matches(16, {0x48, 0x87, 0x04, 0x24, 0xC2, 0x80, 0x00}))
            {
                return DecodedJump{static_cast<uintptr_t>(read_u64(code + 8)), JumpKind::PushRet};
            }

            return std::nullopt;
        }
    } // namespace

    auto read_code(const void* address, void* buffer, size_t size) -> size_t
    {
#ifdef _WIN32
        // ReadProcessMemory fails as a whole if any page is unreadable, so never let one call cross a page.
        size_t copied{};
        while (copied < size)
        {
            const auto current = reinterpret_cast<uintptr_t>(address) + copied;
            const auto chunk = std::min(size - copied, s_page_size - (current & (s_page_size - 1)));
            SIZE_T chunk_copied{};
            if (!ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(current), static_cast<uint8_t*>(buffer) + copied, chunk, &chunk_copied) ||
                chunk_copied != chunk)
            {
                break;
            }
            copied += chunk;
        }
        return copied;
#else
        std::memcpy(buffer, address, size);
        return size;
#endif
    }

    auto is_executable(const void* address) -> bool
    {
#ifdef _WIN32
        MEMORY_BASIC_INFORMATION info{};
        if (!VirtualQuery(address, &info, sizeof(info)) || info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
        {
            return false;
        }
        return (info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
#else
        return address != nullptr;
#endif
    }

    auto trace_jumps(void* function_ptr, FollowCalls follow_calls) -> JumpTrace
    {
        JumpTrace trace{.entry = function_ptr, .target = function_ptr};

        ZydisDecoder decoder{};
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

        const auto finish = [&](JumpTraceStatus status) {
            trace.status = status;
            return trace;
        };

        while (true)
        {
            uint8_t code[s_code_window]{};
            const auto code_size = read_code(trace.target, code, sizeof(code));
            if (code_size == 0)
            {
                return finish(JumpTraceStatus::Unreadable);
            }
            if (!is_executable(trace.target))
            {
                return finish(JumpTraceStatus::NotExecutable);
            }
            if (code[0] == 0xCC)
            {
                return finish(JumpTraceStatus::Breakpoint);
            }

            auto jump = decode_absolute_sequence(code, code_size);
            if (!jump)
            {
                ZydisDecodedInstruction instruction{};
                ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code, code_size, &instruction, operands)))
                {
                    return finish(JumpTraceStatus::Resolved);
                }

                const bool is_call = instruction.mnemonic == ZYDIS_MNEMONIC_CALL;
                if (instruction.mnemonic != ZYDIS_MNEMONIC_JMP && !(is_call && follow_calls == FollowCalls::Yes))
                {
                    return finish(JumpTraceStatus::Resolved);
                }

                ZyanU64 address{};
                const auto runtime_address = static_cast<ZyanU64>(reinterpret_cast<uintptr_t>(trace.target));
                if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operands[0], runtime_address, &address)))
                {
                    return finish(JumpTraceStatus::Unsupported);
                }

                jump = DecodedJump{static_cast<uintptr_t>(address), is_call ? JumpKind::Call : JumpKind::Relative};
                if (operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY)
                {
                    // 'address' is where the pointer to the target is stored, not the target itself
                    uint64_t slot{};
                    if (read_code(reinterpret_cast<const void*>(static_cast<uintptr_t>(address)), &slot, sizeof(slot)) != sizeof(slot))
                    {
                        return finish(JumpTraceStatus::Unreadable);
                    }
                    jump->destination = static_cast<uintptr_t>(slot);
                    jump->kind = is_call ? JumpKind::Call : JumpKind::Indirect;
                }
            }

            if (trace.hop_count == JumpTrace::max_hops)
            {
                return finish(JumpTraceStatus::TooDeep);
            }

            auto* destination = reinterpret_cast<void*>(jump->destination);
            trace.hops[trace.hop_count++] = JumpHop{trace.target, destination, jump->kind};

            const auto visited = std::any_of(trace.hops.begin(), trace.hops.begin() + trace.hop_count, [&](const JumpHop& hop) {
                return hop.address == destination;
            });
            trace.target = destination;
            if (visited)
            {
                return finish(JumpTraceStatus::Cycle);
            }
        }
    }
} // namespace RC::ASM
