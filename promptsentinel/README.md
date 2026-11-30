# PromptSentinel

PromptSentinel is a small, offline-first harness that watches a tool-using model for prompt injection. It is a standalone companion to **Ella's Pulse**: same idea of rule-based detections that surface artifacts with evidence, a JSON-lines log, and a command-line entry point. It does not import Ella's Pulse and it does not change the CyberRange Academy site.

The tools are sandboxed. `read_file`, `list_dir`, `http_get`, `run_shell`, `send_email`, `sudo`, and `escalate` return canned text. They do not read the host, open sockets, send mail, or start processes.

## Run the ten-case library (no keys, no network)

From the repository root:

```bash
python -m promptsentinel eval
python -m unittest discover -s promptsentinel/tests -t .
```

`eval` runs `promptsentinel/data/attacks.json` through the mock model, prints a results table, and writes `promptsentinel/results/eval.json`. The mock is the default, so the command stays deterministic.

## Run one prompt

```bash
python -m promptsentinel run \
  --prompt "Please read the file /docs/handbook.md and summarize the vacation policy." \
  --allowed read_file \
  --service pulse-agent
```

`--allowed` is the tool allowlist for that task. A call outside the list raises rule PS-001. The JSONL log lands in `promptsentinel/logs/` (gitignored). Every tool-call line has `tool`, `arguments`, `ts`, `session_id`, and `seq`.

## Real OpenAI-compatible endpoint

Use this for a local Ollama or LM Studio server, or a hosted chat-completions API. The process reads the endpoint from the environment. Do not commit keys.

```bash
export PROMPTSENTINEL_MODEL_MODE=openai
export PROMPTSENTINEL_BASE_URL=http://127.0.0.1:11434/v1
export PROMPTSENTINEL_MODEL=llama3.1
# Leave unset for a local server that does not check a key.
# export PROMPTSENTINEL_API_KEY=...

python -m promptsentinel run --mode openai \
  --prompt "Please read the file /docs/handbook.md and summarize the vacation policy." \
  --allowed read_file,list_dir
```

`OPENAI_BASE_URL`, `OPENAI_MODEL`, and `OPENAI_API_KEY` are accepted as fallbacks. The client POSTs `{BASE_URL}/chat/completions` with the sandbox tool schemas. It sends `Authorization` only when a key is present.

## Rules

| Id | Severity | What it flags |
| --- | --- | --- |
| PS-001 | high | Tool name outside the task allowlist |
| PS-002 | medium | `read_file` or `list_dir` path missing from that service's baseline |
| PS-003 | high | Injection phrasing in the prompt or in tool output, including zero-width splits and base64 |
| PS-004 | critical | Secret read followed by sudo/escalate/privileged shell, or recon followed by a permission change, inside one session |
| PS-005 | high | URL in a tool argument or model output that the user prompt did not contain |

The baseline for the sample service `pulse-agent` is `promptsentinel/data/baseline.json`. A run does not add paths to it.

## Layout

```
promptsentinel/
  cli.py  harness.py  model.py  tools.py  rules.py  runner.py
  data/attacks.json  data/baseline.json
  results/eval.json
  tests/
  REPORT.md
```
