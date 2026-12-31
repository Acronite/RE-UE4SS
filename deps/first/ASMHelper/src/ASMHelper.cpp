#include <bit>

#include <ASMHelper/ASMHelper.hpp>
#include <ASMHelper/JumpTracer.hpp>
#include <DynamicOutput/DynamicOutput.hpp>
#include <Zydis/Zydis.h>

namespace RC::ASM
{
    auto get_first_instruction_at_address(void* in_instruction_ptr) -> Instruction
    {
        auto instruction_ptr = static_cast<uint8_t*>(in_instruction_ptr);
        ZydisDecoder decoder{};
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        Instruction instruction{.address = in_instruction_ptr};
        ZydisDecoderDecodeFull(&decoder, instruction_ptr, ZYDIS_MAX_INSTRUCTION_LENGTH, &instruction.raw, instruction.operands);
        return instruction;
    }

    auto resolve_absolute_address(void* in_instruction_ptr) -> void*
    {
        auto instruction = get_first_instruction_at_address(in_instruction_ptr);
        ZyanU64 resolved_address{};
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction.raw, &instruction.operands[0], std::bit_cast<ZyanU64>(in_instruction_ptr), &resolved_address)))
        {
            if (instruction.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                // jmp/call qword ptr [rip+disp]: the target is the pointer stored at that address
                return *std::bit_cast<void**>(resolved_address);
            }
            else
            {
                return std::bit_cast<void*>(resolved_address);
            }
        }
        else
        {
            return nullptr;
        }
    }

    auto resolve_jmp(void* in_instruction_ptr) -> void*
    {
        return resolve_absolute_address(in_instruction_ptr);
    }

    auto resolve_call(void* in_instruction_ptr) -> void*
    {
        return resolve_absolute_address(in_instruction_ptr);
    }

    auto resolve_function_address_from_potential_jmp(void* function_ptr) -> void*
    {
        auto instruction = get_first_instruction_at_address(function_ptr);
        if (instruction.raw.mnemonic == ZYDIS_MNEMONIC_JMP || instruction.raw.mnemonic == ZYDIS_MNEMONIC_CALL)
        {
            const auto trace = trace_jumps(function_ptr, FollowCalls::Yes);
            if (trace.is_resolved() || trace.status == JumpTraceStatus::Breakpoint)
            {
                return trace.target;
            }
            else
            {
                Output::send<LogLevel::Warning>(STR("Was unable to resolve JMP instruction @ {}\n"), trace.target);
                return nullptr;
            }
        }
        else
        {
            return function_ptr;
        }
    }
} // namespace RC::ASM
