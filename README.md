# AutoGPT-Classic-background-process-resource-exhaustion
AutoGPT Classic's unauthenticated Agent Protocol tasks let the LLM call execute_shell_popen, whose subprocess.Popen call gets no timeout or process-group setting. Long-lived processes outlive the request and no reclamation was observed, so repeated tasks can exhaust the host (CWE-400).
