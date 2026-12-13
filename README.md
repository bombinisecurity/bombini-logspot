# Bombini Logspot

LLM-assisted triage of telemetry from [Bombini](https://github.com/bombinisecurity/bombini), an
eBPF-based Linux security agent.

Bombini reports what its rules matched. Logspot takes that event log, groups the rule matches into
investigation candidates, and lets an LLM agent investigate a candidate: it reads the process
tree, searches the rest of the log, looks up the exact rule definitions, and writes a short report
with a verdict and the event indexes it relied on.

> **Status: MVP.** All events are kept in memory, the agent has no persistent memory, and
> telemetry is deliberately not normalized. See [Limitations and TODO](#limitations-and-todo).

## How it works

```
log + rules -> EventStore -> triage (deterministic, no LLM) -> candidate groups
            -> session / investigate -> agent (brief + tools) -> report
```

1. **Triage** merges every rule match per executed process and groups identical firings, so
   dozens of repeated matches collapse into one row. It needs no model.
2. **The agent** starts from a compact brief (raw trigger events, process tree, rule definitions)
   and works in a ReAct loop with these tools:

| Tool | Purpose |
|---|---|
| `search_events` | Search the whole log by IDs, rule, paths, arguments, addresses, ports, time. |
| `get_event` | Read one raw event by index, for citation. |
| `get_process`, `get_process_events` | Process metadata and its events. |
| `get_ancestors`, `get_descendants` | Process tree as summaries. |
| `get_rule`, `get_list`, `get_macro` | Exact definitions from the rule pack. |
| `list_candidates` | Compare with other candidate groups. |

3. **The report** starts with two machine-readable lines, `ASSESSMENT:` (`SUSPICIOUS`,
   `INCONCLUSIVE` or `NO_SUSPICIOUS_ACTIVITY_IDENTIFIED`) and `CONFIDENCE:` (`HIGH`, `MEDIUM` or
   `LOW`), followed by Summary, Key evidence, Unknowns and Recommended next step.

## Requirements

- Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).
- A Bombini rule pack. It is not bundled; clone Bombini next to this repository and use
  `../bombini/examples/rules`:
  `git clone https://github.com/bombinisecurity/bombini ../bombini`
- For `session` and `investigate`: an OpenAI-compatible chat endpoint with tool calling.
  `triage` works without one.

## Installation

```bash
git clone <this repository> bombini-logspot
cd bombini-logspot
uv sync
```

Run commands as `uv run bombini-logspot ...` (or activate `.venv`).

## Configuration

Copy `.env.example` to `.env` and fill it in, or export the variables:

```bash
cp .env.example .env
```

| Variable | Meaning |
|---|---|
| `API_KEY` | API key of the endpoint (`OPENAI_API_KEY` also works). |
| `MODEL` | Model name (`OPENAI_MODEL`); can be overridden with `--model`. |
| `BASE_URL` | Optional endpoint URL for OpenAI-compatible servers (`OPENAI_BASE_URL`). |
| `MAX_ITERATIONS` | LLM turns before the final report is forced (default 8). |
| `MAX_TOOL_CALLS` | Tool calls executed per turn (default 6). |
| `MAX_RETRIES`, `RETRY_DELAY` | Retries with exponential backoff for transient errors such as 429 and timeouts, and one retry of an empty model response (default 3 and 2 seconds). |
| `REQUEST_TIMEOUT` | Per-request timeout in seconds (default 120). A request that exceeds it counts as a transient error. |

> **Data handling.** An investigation sends raw event data (paths, command lines, IP addresses)
> to the configured endpoint. Use an endpoint you are allowed to send this telemetry to.

## Usage

### Triage, no LLM

```bash
uv run bombini-logspot triage --log datasets/bombini.log
uv run bombini-logspot triage --log datasets/bombini.log --rules ../bombini/examples/rules
uv run bombini-logspot triage --log datasets/bombini.log --rule GtfobinsShellEscape --json
uv run bombini-logspot triage --log datasets/bombini.log --exclude-rule FileCreatedInDev
```

On the bundled log, 120 candidates collapse into 48 numbered groups:

```
 #  RULES                  PROCESS                                                N  FIRST
12  GtfobinsShellEscape    xargs -a /dev/null /bin/bash -c true -> /usr/bin/bash  1  11-22 13:55:15
```

### Interactive session

```bash
uv run bombini-logspot session --log datasets/bombini.log --rules ../bombini/examples/rules
```

Type a group number from the table to investigate it; any other text is a follow-up question
about the current group. Commands: `/candidates [rule]`, `/save [path]` (default
`reports/group-N.md`), `/reset`, `/help`, `/quit`. The agent's tool calls are printed to stderr
while it works.

### One-shot investigation

```bash
uv run bombini-logspot investigate --log datasets/bombini.log \
  --rules ../bombini/examples/rules --group 12

# select by rule (only if it fired in one group) or by execution ID
uv run bombini-logspot investigate ... --rule GtfobinsShellEscape
uv run bombini-logspot investigate ... --exec-id <root-or-trigger-exec-id>

# custom question; --save writes the report text, --json prints the structured result
uv run bombini-logspot investigate ... --group 12 --question "Is this an attack?" \
  --save reports/group-12.md --json
```

`--json` adds `assessment`, `confidence` and `report_format_valid` next to the report text and
the tool calls, which makes it suitable for scripting.

## Dataset

`datasets/bombini.log` is a capture of 2509 Bombini events taken while the rule pack was being
triggered on an Ubuntu host. It mixes deliberate triggers with ordinary desktop background
activity, which makes it a useful test for false positives.

- `datasets/scripts/event_gen.sh` generates the triggers. Each step prints a `=== RuleName`
  marker so events can be matched to the action that caused them.
- Real user names are replaced by `user`. To anonymize a new capture:

  ```bash
  python3 -I datasets/scripts/anonymize.py capture.log datasets/new.log --user <real-name>
  ```

  `tests/test_dataset_privacy.py` fails if any other `/home/<name>` appears in the dataset.
  Host addresses and software names are not scrubbed; review a capture before publishing it.

## Development

```bash
uv run pytest                          # tests; no network and no real LLM
uv run ruff check src tests            # lint
uv run ruff format --check src tests   # formatting
uv build                               # sdist and wheel into dist/
```

CI (`.github/workflows/ci.yml`) runs two stages on every push to `main` and every pull request:
**Lint** (`ruff check` and `ruff format --check`), then **Test** (`pytest` on Python 3.12 and
3.14). The test stage needs no API keys: the agent is tested with a scripted model.

Design rules and invariants for contributors and coding agents are in [AGENTS.md](AGENTS.md).

## Limitations and TODO

- Everything is held in memory; there is no persistent store or agent memory.
- The agent has not been evaluated systematically. TODO: split the dataset into scenarios with
  expected verdicts and add an `eval` command.
- The rule pack is not vendored. TODO: add a snapshot of the pack the log was captured with; the
  current Bombini rules may differ slightly.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
