# AGENTS.md

Guidance for AI coding agents and contributors working in this repository.

## Purpose

Bombini Logspot is an LLM-assisted triage tool for telemetry produced by
[Bombini](https://github.com/bombinisecurity/bombini), an eBPF-based Linux security agent.

It reads a Bombini JSONL event log and a Bombini rule pack, turns rule matches into investigation
candidates, groups identical firings, and lets a ReAct agent investigate a chosen candidate with
tools over the log. Every investigation ends in a report that starts with a machine-readable
verdict (`ASSESSMENT` / `CONFIDENCE`) and cites event indexes as evidence.

Current scope is an MVP: all events live in memory, the agent has no persistent memory, and
telemetry is deliberately not normalized.

```
log + rules -> EventStore -> triage (deterministic) -> groups
            -> session / investigate -> Investigator (brief + tools) -> report
```

## Project map

| Path | What lives there |
|---|---|
| `src/bombini_logspot/ingestion/` | `jsonl.py`: JSONL loader; errors carry the line number. |
| `src/bombini_logspot/storage/` | `event_store.py`: `EventStore` keeps raw events plus indexes by `exec_id`, `parent_exec_id`, rule and PID, process blocks (including ones seen only in `parent` blocks), ancestors/descendants, and `resolve_exec_id`. |
| `src/bombini_logspot/detection/` | `triage.py`: `build_candidates` (one candidate per executed process) and `group_candidates` (exact grouping of identical firings). |
| `src/bombini_logspot/rules/` | `catalog.py`: `RuleCatalog` loads Bombini rule YAML (rules, lists, macros) as configuration. |
| `src/bombini_logspot/investigation/` | `brief.py` starting context; `tools.py` plain-Python tools (`InvestigationTools`); `langchain_tools.py` thin `@tool` wrappers; `investigator.py` ReAct loop, budget and retries; `prompts.py` system prompt; `report.py` verdict parser; `context.py` legacy context builder superseded by `brief.py` (only its tests use it). |
| `src/bombini_logspot/llm.py` | `create_llm()`: the only place a `ChatOpenAI` is built. |
| `src/bombini_logspot/presentation.py` | Text formatting of the triage table. |
| `src/bombini_logspot/session.py` | Interactive REPL (`Session`). |
| `src/bombini_logspot/cli.py` | `argparse` CLI: `triage`, `session`, `investigate`. `main.py` only re-exports `cli.main` for the console script. |
| `tests/` | pytest suite. Helpers: `helpers.py` (event builders), `synthetic.py` (small hand-made log), `fake_llm.py` (`ScriptedChatModel`), `dataset.py` (cached real log). `fixtures/rules/` holds a minimal rule pack. |
| `datasets/` | `bombini.log` (captured Bombini events, anonymized), `scripts/event_gen.sh`, which triggers the example rule pack on a Linux host, and `scripts/anonymize.py`, which replaces real user names with `user`. |
| `pyproject.toml`, `uv.lock` | Dependencies, console script, pytest and ruff configuration. |
| `README.md`, `.env.example` | User-facing documentation and the template for the LLM environment variables. |
| `.github/workflows/ci.yml` | GitHub Actions: `lint` (ruff check and format check), then `test` (pytest, Python 3.12 and 3.14). |

The Bombini rule pack is not part of this repository. Commands below assume a sibling checkout of
the Bombini repository at `../bombini` (rules in `../bombini/examples/rules`).

## Architecture rules

- **Layering.** `ingestion`, `storage`, `rules` and `presentation` import nothing from the
  package. `detection` imports `storage`. `investigation` imports `detection`, `rules` and
  `storage`. `session` imports `investigation` and `presentation`. `cli` may import everything.
  Lower layers never import higher ones.
- **Raw telemetry.** Events are stored as the parsed dicts, with no normalization schema. Overview
  tools return compact projections; `get_event` returns the raw event.
- **Process identity.** A process is identified by `exec_id`, never by PID. PID is used only to
  resolve a pre-exec clone to the image it executes (`EventStore.resolve_exec_id`). Triage and the
  tools must both go through that method.
- **Triage is code, not LLM.** It is deterministic and cheap. Grouping uses an exact key (rule
  set, `binary_path`, `args`, `BprmCheck` target). `--exclude-rule` removes the rule from a
  candidate; it does not drop a candidate that fired other rules.
- **Tools.** Logic lives in `InvestigationTools`. `langchain_tools.py` stays a thin wrapper; its
  docstrings are the schema the model sees, so keep them accurate.
- **Agent loop.** The ReAct loop is hand-written in `Investigator`. `langgraph` is a declared
  dependency but is not used. The model is injected as a `BaseChatModel`.
- **Starting context.** `build_brief` assembles it deterministically and it is sent as JSON in the
  first user message. Everything else comes from tools.
- **Rule semantics.** The catalog returns definitions as configuration. Code never evaluates rule
  predicates.
- **REPL.** `Session` depends on the `InvestigatorLike` protocol and injected input/output, so it
  is tested without an LLM.
- **Memory.** In-memory only: no database, cache or persisted agent memory. Conversation history
  lives in the session; reports are written to Markdown only on request.
- **Output streams.** Reports and JSON go to stdout; tool trace and warnings go to stderr, so
  `--json` output stays parseable.
- **Configuration.** Flags with environment fallbacks: `API_KEY`, `MODEL`, `BASE_URL` (with
  `OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL` aliases), `MAX_ITERATIONS`,
  `MAX_TOOL_CALLS`, `MAX_RETRIES`, `RETRY_DELAY`, `REQUEST_TIMEOUT`. `.env` is loaded with
  `python-dotenv`.

## Hard invariants

- **Never normalize, rewrite or reorder telemetry.** `EventStore.events` is append-only. An
  event's index is its citation ID in briefs, tool results and reports. Tools are read-only.
- **Rule names are signals, not verdicts.** Do not encode severity or rule meaning in code or
  prompts. Rule semantics come only from the catalog.
- **Tool results are bounded.** Every list-returning tool validates `limit`/`offset` and reports
  `truncated` and `next_offset`. Invalid arguments raise `ValueError`; the investigator turns any
  tool exception into an `{"error": ...}` tool message, so a tool must never end the loop.
- **Do not name a tool parameter `args`.** LangChain reserves it (hence `process_args`).
- **Report header contract.** A report starts with `ASSESSMENT:` (`SUSPICIOUS`, `INCONCLUSIVE`,
  `NO_SUSPICIOUS_ACTIVITY_IDENTIFIED`) and `CONFIDENCE:` (`HIGH`, `MEDIUM`, `LOW`). Change
  `prompts.py`, `report.py`, `tests/test_prompts.py` and `tests/test_report.py` together.
- **Budget exhaustion still yields a report.** After the last iteration the model is called once
  more with tools disabled (`hit_limit`). Retries cover only transient LLM errors (429, 5xx,
  timeouts) and only the failed call; collected history is never discarded. `Investigator` is the
  only retry layer (the OpenAI client is created with `max_retries=0` and an explicit request
  timeout), so a retry is always visible in the trace.
- **An empty model response is never a report.** A response with no text and no tool calls is
  retried once, then raises `EmptyResponseError`.
- **Tests are hermetic.** No network, no live LLM (use `ScriptedChatModel`), no dependence on
  `.env` or on the sibling Bombini checkout.
- **The dataset contract is pinned.** `tests/test_dataset_contract.py` fixes the numbers for
  `datasets/bombini.log`: 2509 events, 1328 processes, 29 trigger rules, 120 candidates, 48
  groups. If they change, triage behaviour or the dataset changed: update the tests in the same
  change and say why.
- **No secrets, no real host data in new captures.** `.env` is gitignored; never commit or print
  API keys. Captured logs contain real host identifiers (home paths, user names, IP addresses);
  scrub them before adding a new capture or publishing one. Use `datasets/scripts/anonymize.py`
  for user names; `tests/test_dataset_privacy.py` guards home directories. IP addresses and
  software names are not scrubbed automatically.
- **Python 3.12 or newer.** Follow the ruff configuration in `pyproject.toml` (line length 100,
  including the `S` security rules; `tests/**` may use `assert` and temp-style paths).

## Feedback loop

Run from the repository root. Prefix commands with `uv run`; it also keeps `.venv` in sync with
`uv.lock`.

```bash
uv sync                                          # install dependencies, including the dev group
uv run pytest                                    # full suite (about 2 seconds)
uv run pytest tests/test_triage.py -k pre_exec   # one file or expression
uv run ruff check src tests                      # lint
uv run ruff check --fix src tests                # lint with autofix
uv run ruff format --check src tests             # formatting check
uv run ruff format src tests                     # apply formatting
uv build                                         # sdist and wheel into dist/
```

Notes:

- Before finishing a change, `uv run pytest`, `uv run ruff check src tests` and
  `uv run ruff format --check src tests` must all be clean.
- `uv build` writes to `dist/`, which is gitignored.
- pytest prints deprecation warnings from the `langsmith` dependency; they are not from this code.

Smoke test without an LLM:

```bash
uv run bombini-logspot triage --log datasets/bombini.log
uv run bombini-logspot triage --log datasets/bombini.log --rule GtfobinsShellEscape --json
uv run bombini-logspot triage --log datasets/bombini.log --rules ../bombini/examples/rules
```

With an LLM (needs `API_KEY` and `MODEL`, optionally `BASE_URL`, in the environment or `.env`).
These are not covered by the tests, which use a scripted model:

```bash
uv run bombini-logspot session --log datasets/bombini.log --rules ../bombini/examples/rules
uv run bombini-logspot investigate --log datasets/bombini.log \
  --rules ../bombini/examples/rules --group 12 --json
```

In `session`, type a group number from the table to investigate it; any other text is a follow-up
question. Commands: `/candidates [rule]`, `/save [path]`, `/reset`, `/help`, `/quit`.
