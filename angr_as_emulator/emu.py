import angr
import sys


def print_eip(state):
    print(f"EIP : {hex(state.solver.eval(state.regs.eip))}")

def print_context(state):
    print(f"EIP : {hex(state.solver.eval(state.regs.eip))}")
    print(f"ESI : {hex(state.solver.eval(state.regs.esi))}")
    print(f"EDX : {hex(state.solver.eval(state.regs.edx))}")
    print(f"ECX : {hex(state.solver.eval(state.regs.ecx))}")
    print(f"ESP : {hex(state.solver.eval(state.regs.esp))}")
    print(f"EBP : {hex(state.solver.eval(state.regs.ebp))}")
    print(f"EBX : {hex(state.solver.eval(state.regs.ebx))}")
    print(f"EAX : {hex(state.solver.eval(state.regs.eax))}")
    print(f"EDI : {hex(state.solver.eval(state.regs.edi))}")
    print("\n")


def emulate(start, end, fpath, hook_func=print_context, silent=True):
    proj = angr.Project(fpath, auto_load_libs=False)
    s = proj.factory.full_init_state() # important to fill out globals and such pretty pretty sure
    s.regs.eip = start
    s.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)
    s.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)

    proj.hook(end, hook_func)
    
    simgr = proj.factory.simulation_manager(s)
    s = simgr.active[0]

    block = proj.factory.block(end)
    bb_start = block.addr
    bb_end = block.addr + block.size

    while True:
        #print(len(simgr.active))
        # Print context for each basic block
        if silent == False:
            print_context(s)
            #print_eip(s)
            # Check if target address reached
        if bb_start <= s.addr <= bb_end:
            print_eip(s)
            print(f"Target address reached!")
            break
        succ = s.step().successors
        #print(len(succ)) # verifying its not doing any actual symex, just emulating, only one state at a time
        s = succ[0]
    buf = s.memory.load(s.solver.eval(s.regs.edi), 67)
    payload = s.solver.eval(buf, cast_to=bytes)
    print(payload)


def hook_func(state):
    print_context(state)
    #buf = state.memory.load(state.solver.eval(state.regs.edi), 67)
    #payload = state.solver.eval(buf, cast_to=bytes)
    #print(payload)


def main():
    if len(sys.argv) < 2:
        print("Usage: script.py target_file")
        sys.exit(1)
    fpath = sys.argv[1]
    #emu_start = 0x40535C
    #emu_end = 0x04053B2
    #emulate(emu_start, emu_end, fpath, hook_func, silent=False)

if __name__ == "__main__":
    main()