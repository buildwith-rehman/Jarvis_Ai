# Safety and operating limits

## Enforced controls

- Discovery skips protected files and validates repository-relative paths.
- Prompt-injection scanning blocks recognized hostile instruction patterns; scanned repository text is treated as untrusted input.
- Policy blocks protected paths and risky plans, and can require approval before a plan is applied.
- Repairs run in isolated Git worktrees. The original repository is checked for unexpected changes.
- Verification failure or a stop request triggers rollback and worktree cleanup.
- Tool commands use argument lists rather than shell execution. The API binds to 127.0.0.1 and has no authentication.
- Audit events are append-only and record decisions and outcomes.

## Limitations

- There is no operating-system sandbox. Test commands execute code from the scanned repository; use disposable repositories.
- Injection detection recognizes known text patterns and cannot detect every malicious instruction.
- The audit log is append-only, not tamper-proof. Run state is held in memory and does not survive an API restart.
- This build uses no LLM and does not retry failed verifications automatically.
- Tested on Windows; Linux has not been verified.
