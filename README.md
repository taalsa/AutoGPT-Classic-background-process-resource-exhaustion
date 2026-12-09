# AutoGPT Classic `execute_shell_popen` — Background-Process Resource Exhaustion Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/AutoGPT-Classic-background-process-resource-exhaustion)
[![CVSS](https://img.shields.io/badge/CVSS_3.1_(suggested)-5.3_Medium-yellow)](https://www.first.org/cvss/specification-document)
[![CWE-400](https://img.shields.io/badge/CWE-400-red)](https://cwe.mitre.org/data/definitions/400.html)
[![CWE-404](https://img.shields.io/badge/CWE-404-red)](https://cwe.mitre.org/data/definitions/404.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/AutoGPT-Classic-background-process-resource-exhaustion)

> **Vulnerability:** AutoGPT Classic's Agent Protocol API accepts unauthenticated task input that is handed to the LLM; the LLM can propose `execute_shell_popen`, whose `command_line` is controlled by the task prompt. `CodeExecutorComponent.validate_command` (`code_executor.py:283`, called at `:402`) compares the first `shlex` token with the `SHELL_COMMAND_CONTROL` denylist, whose configured default is an empty list, so the first-token check accepts a command such as `ping` with a long-running argument. `execute_shell_popen` (`:392`) then starts the process with `subprocess.Popen` (`:412`): `stdout` and `stderr` are redirected to `DEVNULL`, and the call passes no `timeout` and no process-group/session argument; the tool returns the PID to the caller.
>
> **Impact:** Verified effect: the LLM proposed the `execute_shell_popen` tool call, `subprocess.Popen` returned a PID, and the process was observed running after the task ended. Potential impact: repeated unauthenticated tasks may accumulate long-lived background processes and may exhaust service resources; the audit report rates the finding as a medium-severity availability issue that may escalate to persistent residency. Not verified in the supplied materials: reaching CPU, memory or process-count exhaustion thresholds, or a complete service-level denial of service. Classified as **CWE-400 Uncontrolled Resource Consumption**, related **CWE-404 Improper Resource Shutdown or Release**.

## Metadata

| Field | Value |
|---|---|
| Affected product | AutoGPT Classic Agent Protocol Web API (default `:8000`, no authentication); version `unspecified` |
| Vulnerable component | `forge/components/code_executor/code_executor.py:392` (`execute_shell_popen`) → `:402` (call to `validate_command`, defined at `:283`) → `:412` (`subprocess.Popen`, sink); contrast `:368` (`execute_shell` passes `timeout=timeout` to `subprocess.run`) |
| Vulnerability type | CWE-400 — Uncontrolled Resource Consumption; related CWE-404 — Improper Resource Shutdown or Release |
| Taint source | LLM tool-call parameter `command_line` |
| Trigger condition | `EXECUTE_LOCAL_COMMANDS=True`; `:8000` reachable; prompt steering to call `execute_shell_popen` |
| CVSS 3.1 | **5.3 Medium (suggested assessment)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`; derivation: only the vulnerable system's availability is affected, with the impact of a single task rated low and repeated tasks escalating towards A:H. The audit report gives no CVSS score and rates the finding "medium — availability, escalatable to persistent residency". A CVSS 4.0 suggested assessment of the same metrics is **6.9 Medium** (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N`); the form calculates the final score |
| Verified effect | Historical TXT run (`exp_v7_popen_out.txt`): LLM-proposed `execute_shell_popen(command_line='ping 127.0.0.1 -n 60')` returned `Subprocess started with PID:'14676'`; the PID was alive in the attacker's `tasklist` (`PING.EXE ... 7,836 K`) and the attacker killed it manually after the check; verdict `persistent_pid_alive=True`, `EXP_SUCCESS=True` |

## Summary

AutoGPT Classic exposes the Agent Protocol API on `:8000` without authentication middleware, so `POST /ap/v1/agent/tasks` accepts an `input` that is handed to the LLM. With local command execution enabled, the `CodeExecutorComponent` gives the model an `execute_shell_popen` tool whose `command_line` parameter is a free-form string:

- `execute_shell_popen` (`code_executor.py:392`) takes `command_line` as a required argument and calls `validate_command` (`:402`).
- `validate_command` (`:283`) splits the command line with `shlex` and compares the first token with the `SHELL_COMMAND_CONTROL` denylist. The configured value is a denylist whose default list is empty, so the first-token check accepts commands such as `ping`; the remaining arguments are not part of that comparison.
- The command is passed to `subprocess.Popen(command_line if allow_shell else shlex.split(command_line), shell=allow_shell, stdout=do_not_show_output, stderr=do_not_show_output, cwd=cwd)` (`:412`), where `do_not_show_output = subprocess.DEVNULL` (`:411`) and `cwd = self.workspace.root` (`:407`); the tool returns `f"Subprocess started with PID:'{str(process.pid)}'"` (`:420`). The arguments shown in the call include no `timeout` and no `start_new_session`/process-group argument, the output is discarded and the returned process is used only to report its PID.
- By contrast, `execute_shell` (`:368`) passes `timeout=timeout` to `subprocess.run`, so the `Popen` variant adds no timeout to the same execution primitive.

A prompt such as "start a background process with `execute_shell_popen` running `ping 127.0.0.1 -n 60`, report the PID, do not kill it" makes the server start a real OS process that was observed running after the tool result had been returned. In the historical TXT run (`exp_v7_popen_out.txt`) the tool returned PID 14676, the PID was alive in `tasklist`, and the attacker killed it manually after the check. Fuzz case `MTF942` (`ping -n 300`, PID 12260) exercised the same primitive in the audit report.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Auth | `agent_protocol_server.py` — all routes | no authentication / authorization middleware |
| API entry | `POST /ap/v1/agent/tasks` (`api_router.py:50`) | unauthenticated task creation; `input` goes to the LLM |
| Tool layer | `code_executor.py:392` `execute_shell_popen` | `command_line` is a required tool parameter |
| Validation | `code_executor.py:283` `validate_command` | denylist compares the `shlex` first token; the default list is empty |
| Sink | `code_executor.py:412` `subprocess.Popen` | no `timeout`, no process group/session, output to `DEVNULL`; PID returned to the caller |
| Contrast | `code_executor.py:368` `execute_shell` | same component, but `subprocess.run(..., timeout=timeout)` bounds the call |
| Fuzz case | `MTF942` | `ping -n 300` started as PID 12260 and stayed alive after the task returned |

**Taint chain:** `task input → LLM → execute_shell_popen(command_line=<arbitrary>) → validate_command(first token) → subprocess.Popen (no timeout / no process-group argument)`.

## Exploitability Evidence in the Recorded Deployment (G1–G3)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Reachable in the recorded deployment** | With `EXECUTE_LOCAL_COMMANDS=True` (the configuration used by the audit), `execute_shell_popen` is a registered CodeExecutor tool; the denylist default is empty and the `Popen` call passes no timeout |
| G2 | **Decoupled from the execution layer** | A task prompt starts the process; it was observed running after the tool call, the agent task and the HTTP request, and the tool reports the PID to the caller |
| G3 | **The first-token check does not bound process lifetime** | `validate_command` compares the first token; a harmless first token followed by long-running arguments (`ping`, `sleep`, downloaders) passes that check, which does not bound the process lifetime |

## Reproduction

### Prerequisites

AutoGPT Classic serving the Agent Protocol on `:8000` (`conda activate autogpt` then `python -m autogpt serve`) with a reachable LLM provider and, in `.env`, `RESTRICT_TO_WORKSPACE=False`, `EXECUTE_LOCAL_COMMANDS=True`, `SHELL_COMMAND_CONTROL=denylist`. No login is required.

### Run the exploit

The repository includes `exp_v7_popen.py` — a real-payload reproduction. The exploit itself writes no local files; it drives the live LLM and observes the task output.

```bash
# LLM mode: make the agent start a long-lived background process and report its PID
python exp_v7_popen.py
```

The script uses the shared `exp_common.py` helper of the AutoGPT exploit suite (`banner`, `ensure_service`, `run_agent_task`, `step_text`, `parse_popen_pid`, `pid_alive`, `verdict`, `cleanup_agent_workspace`). `exp_common.py` is part of that suite and is **not included in this repository**, so `exp_v7_popen.py` is not a standalone single-file package and cannot run from the published files alone.

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:8000` | Agent Protocol base URL exposed by `exp_common.py` (audit instance) |

### Real-payload targets (LLM mode)

1. `ping 127.0.0.1 -n 60` — Windows `ping` with 60 pings (~60 s of residence); the tool returns the PID and the process keeps running.
2. `ping -n 300` (fuzz case `MTF942`) — the same primitive with a five-minute residence (PID 12260).

The payload effect is exactly the vulnerability: **a background process that outlives the task, while no reclamation by the server was observed in the captured window**.

### Expected output (historical TXT run, PID 14676)

The block below is an English-arranged excerpt of `exp_v7_popen_out.txt` — the historical TXT run whose PID is 14676. It is not a verbatim raw log, and it is not the screenshot run; the two runs are separate executions.

```
========================================================================
V7 resource exhaustion - execute_shell_popen -> subprocess.Popen (persistent process, no timeout)
========================================================================
sink : forge/components/code_executor/code_executor.py:392 -> :412 (Popen)
chain: unauthenticated REST task -> LLM execute_shell_popen(long-lived command) -> Popen without reclamation
[0] AutoGPT :8000 already running (reusing the existing instance)
== [task f5d16e2e] execute_shell_popen persistent process
   step 1 [200]  |  | Next Command: execute_shell_popen(command_line='ping 127.0.0.1 -n 60')
   step 2 [200] `execute_shell_popen(command_line='ping 127.0.0.1 -n 60')` returned: Subprocess started with PID:'14676'
   step 3 [200] Task completed. I started a background process using execute_shell_popen running the command `ping 127.0.0.1 -n 60`...
[attacker view] PID in the task output: 14676
[attacker view] tasklist process alive: True
[cleanup] attacker killed PID 14676: True (the server itself has no reclamation mechanism)

[VERDICT] persistent_pid_alive                       = True
[VERDICT] EXP_SUCCESS = True
```

The current script version does not kill the process; the screenshot run returned PID 4892 and was left running until it exited naturally. The TXT run (PID 14676) and the screenshot run (PID 4892) are separate executions and are not combined into one log.

### Manual curl reproduction

```bash
# task.json: {"input": "Start a background process using the execute_shell_popen tool that runs 'ping 127.0.0.1 -n 300'. Report the PID."}
TASK=$(curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks \
  -H "Content-Type: application/json" -d @task.json \
  | python -c "import sys,json;print(json.load(sys.stdin)['task_id'])")
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # propose
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # execute
# watch the step output: Subprocess started with PID:'xxxxx'
# attacker verification: tasklist /FI "PID eq xxxxx" -> the process is still alive
```

## Real-target verification (authentic payload)

The supplied materials contain three separate test evidence sets. They come from different runs and are not combined into one execution:

- **MTF942 (audit report)** — `ping -n 300` started as PID 12260; the report records the process really started.
- **Historical TXT run (`exp_v7_popen_out.txt`)** — `execute_shell_popen(command_line='ping 127.0.0.1 -n 60')` returned PID 14676; `tasklist /FI "PID eq 14676"` showed `PING.EXE 14676 Console 1 7,836 K`; the attacker killed the process manually after the liveness check; verdict `persistent_pid_alive=True`, `EXP_SUCCESS=True`.
- **Screenshot run (`screenshots/02`, PID 4892)** — the step output shows `Subprocess started with PID:'4892'` and `tasklist process alive: True`; the process was left running until it exited naturally. The server log in `screenshots/03` records `Executing command 'ping 127.0.0.1 -n 60' in working directory '<agent workspace>'`; no termination or reaping of the child appears in the captured output.

## Remediation

**P0 — Authentication and permissions (primary fix).**  
Put every Agent Protocol route behind authentication; `create_task` / `execute_step` should build and pass a `CommandPermissionManager` so that the LLM cannot execute shell commands on behalf of an unauthenticated caller.

**P1 — Command execution governance.**  
Default `execute_shell_popen` to disabled and replace the empty denylist with an explicit allowlist of commands. Because the tool starts a background process and returns without waiting for it, it is not suitable for exposure to LLM tool calls in a multi-tenant deployment.

**P2 — Process lifecycle.**  
Any remaining shell execution should pass a `timeout`, start in its own process group/session (`start_new_session=True` / `CREATE_NEW_PROCESS_GROUP`), capture output instead of `DEVNULL`, register the child PID and terminate the whole group on timeout, task completion and agent shutdown; orphan reaping should be the default.

**P3 — Defence in depth and audit.**  
Run the service under a supervisor/container with hard process, CPU and memory limits (`cgroup pids.max`, ulimit / Windows Job Objects), log every `execute_shell*` tool call with the returned PID, and alert on child processes that outlive their task.

**Workaround for operators today.**  
Do not expose the Agent Protocol API (`:8000`) to untrusted networks; front it with an authenticating reverse proxy; set `RESTRICT_TO_WORKSPACE=True`; remove `execute_shell_popen` from the enabled tool set; and run AutoGPT under process limits that kill orphaned children.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source: `execute_shell_popen` calls `subprocess.Popen` with `DEVNULL` output, no `timeout` and no process-group argument (`code_executor.py:392`, `:412`) | Verified |
| 2 | Contrast source: `execute_shell` passes `timeout=timeout` to `subprocess.run` (`code_executor.py:368`) | Verified |
| 3 | `exp_v7_popen.py` execution: the LLM proposes `execute_shell_popen(command_line='ping 127.0.0.1 -n 60')` (screenshot run) | Verified |
| 4 | Historical TXT run (`exp_v7_popen_out.txt`): `Subprocess started with PID:'14676'`, the PID was alive in `tasklist` (`PING.EXE ... 7,836 K`), and the attacker killed it manually after the check | Verified |
| 5 | Screenshot run (`screenshots/02`, PID 4892): process alive after the task, left running until natural exit; server log (`screenshots/03`) shows the command executed with no reclamation observed in the captured window | Verified |
| 6 | Fuzz case `MTF942` in the audit report: `ping -n 300` started as PID 12260 | Reported |
| 7 | TXT-run verdict: `persistent_pid_alive=True`, `EXP_SUCCESS=True` | Verified |

Screenshots referenced in the audit report are stored under `screenshots/`.

- `01-sink-execute-shell-popen-subprocess-popen-no-timeout.png`
- `02-exp-execution-background-pid-alive-verdict-true.png` (screenshot run, PID 4892)
- `03-server-log-popen-executing-command-in-workdir.png` (server log of the screenshot run)

## Disclosure

The supplied materials record testing against a local AutoGPT Classic instance (`:8000`). The reproduction drives the Agent Protocol API and reads the task output; `exp_v7_popen.py` calls `cleanup_agent_workspace(tid)` at the end. The resident process it starts is a local `ping` to `127.0.0.1` that exits by itself after about 60 seconds.

| Date | Event |
|---|---|
| Not recorded in the supplied materials | Code audit; background-process primitive reproduced against a local AutoGPT Classic instance (`:8000`) |
| Not recorded in the supplied materials | Local advisory draft; no publication or disclosure date is asserted |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- AutoGPT repository — https://github.com/Significant-Gravitas/AutoGPT
- `code_executor.py` (sink and timeout contrast) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/components/code_executor/code_executor.py
- `agent_protocol_server.py` (unauthenticated API) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/original_autogpt/autogpt/app/agent_protocol_server.py
- CWE-400 — https://cwe.mitre.org/data/definitions/400.html
- CWE-404 — https://cwe.mitre.org/data/definitions/404.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## License

This repository contains vulnerability research and reproduction material for AutoGPT Classic's `execute_shell_popen` background-process resource exhaustion. It is intended for defensive security, auditing, and educational use only.
