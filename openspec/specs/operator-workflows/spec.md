# operator-workflows Specification

## Purpose

Describe how operators use the `triage`, `investigate`, and `session` commands, configure the chat endpoint, and receive command output.

## Requirements

### Requirement: Provide the triage command without requiring a model or rule catalog

The CLI MUST provide a `triage` command that requires an event-log path, accepts an optional rule-pack path, and does not create or call a language model. It MUST support text-table output by default and JSON output when `--json` is supplied. Rule filters and candidate formation MUST follow the triage capability.

#### Scenario: Run triage without a rule pack or model

- **GIVEN** a valid event log and no rule-pack path or model credentials
- **WHEN** the operator runs `triage`
- **THEN** candidates are produced without a language-model call or rule catalog

#### Scenario: Select text or JSON triage output

- **GIVEN** a valid event log
- **WHEN** the operator runs `triage` with or without `--json`
- **THEN** the command prints the triage table or a JSON summary and group list to standard output

#### Scenario: Return a nonzero status when no candidates remain

- **GIVEN** the event log contains no candidates or the selected filters remove all candidates
- **WHEN** triage completes
- **THEN** it prints the empty result and returns status code 1

### Requirement: Select and run a one-shot investigation

The `investigate` command MUST require a log, rule-pack directory, and exactly one group selector: group number, execution ID, or rule name. A rule selector MUST resolve only when it matches one group. The command MUST accept an optional question and support text or JSON output and optional report saving.

#### Scenario: Select an investigation by group, execution ID, or unique rule

- **GIVEN** the requested selector identifies one candidate group
- **WHEN** the operator runs `investigate`
- **THEN** that group is investigated

#### Scenario: Reject ambiguous or missing group selection

- **GIVEN** a rule matches multiple groups or the selector matches no group
- **WHEN** the operator runs `investigate`
- **THEN** the command reports the selection error to standard error and returns status code 2

#### Scenario: Pass a custom investigation question

- **GIVEN** the operator supplies `--question` or `-q`
- **WHEN** the selected group is investigated
- **THEN** the question is passed to the investigator

#### Scenario: Print structured investigation output

- **GIVEN** the operator supplies `--json`
- **WHEN** the investigation completes
- **THEN** standard output contains JSON with the selected group, parsed assessment and confidence when available, report text, iteration count, tool calls, and budget status

#### Scenario: Save a one-shot report

- **GIVEN** the operator supplies `--save` with a path
- **WHEN** the investigation completes
- **THEN** the report text is written to that path and the command reports the save location

### Requirement: Run an interactive investigation session

The `session` command MUST require a log and rule-pack directory, display the triage table, and accept group numbers, follow-up text, and session commands. Session history and the current group MUST be held in memory for the active session. `--report-dir` MUST set the directory used for default report saves; its default is `reports`.

#### Scenario: Select a group and ask a follow-up question

- **GIVEN** the operator selects a valid group number and then enters ordinary text
- **WHEN** the session processes those inputs
- **THEN** it starts an investigation for the group and submits the text as a follow-up in that investigation history

#### Scenario: Ask a question before selecting a group

- **GIVEN** no group has been selected in the session
- **WHEN** the operator enters ordinary text
- **THEN** the session asks the operator to select a group first

#### Scenario: List candidates with an optional rule filter

- **GIVEN** the operator enters `/candidates` with or without a rule name
- **WHEN** the session handles the command
- **THEN** it displays all groups or groups containing that rule, and reports when none match

#### Scenario: Save the latest report

- **GIVEN** a report is available and the operator enters `/save` with or without a path
- **WHEN** the session handles the command
- **THEN** it saves the report to the supplied path or to `reports/group-N.md` by default

#### Scenario: Reset or exit the session

- **GIVEN** the operator enters `/reset`, `/quit`, or `/exit`
- **WHEN** the session handles the command
- **THEN** `/reset` clears the current investigation state and `/quit` or `/exit` ends the session

#### Scenario: Handle help, unknown groups, and unknown commands

- **GIVEN** the operator requests `/help`, selects an unavailable group, or enters an unknown slash command
- **WHEN** the session handles the input
- **THEN** it displays the corresponding help or error message and continues the session unless an exit command was entered

#### Scenario: Stop on end of input or interruption

- **GIVEN** the input stream reaches EOF or raises `KeyboardInterrupt`
- **WHEN** the session is waiting for input
- **THEN** the session exits cleanly

### Requirement: Resolve chat endpoint configuration

When an LLM-backed command runs, the system MUST load `.env` when available and use `API_KEY`, `MODEL`, and optional `BASE_URL`, with `OPENAI_API_KEY`, `OPENAI_MODEL`, and `OPENAI_BASE_URL` as aliases. An explicit `--model` MUST take precedence over model environment values. Missing API key or model MUST produce a clear configuration error.

#### Scenario: Use primary configuration variables and explicit model override

- **GIVEN** primary endpoint variables are set and an explicit model option is supplied
- **WHEN** the LLM client is created
- **THEN** the supplied model, API key, and optional base URL configure the chat endpoint

#### Scenario: Fall back to OpenAI-compatible aliases

- **GIVEN** primary variables are unset and the corresponding `OPENAI_*` aliases are set
- **WHEN** the LLM client is created
- **THEN** the alias values configure the endpoint

#### Scenario: Reject missing API key or model

- **GIVEN** either the API key or model is unavailable from primary or alias variables
- **WHEN** an LLM-backed command creates the client
- **THEN** a configuration error identifies the missing setting

#### Scenario: Use the default timeout for invalid or non-positive values

- **GIVEN** `REQUEST_TIMEOUT` is unset, invalid, or non-positive
- **WHEN** the LLM client is created
- **THEN** the request timeout is 120 seconds

### Requirement: Configure chat request timeout and client retries

The chat client MUST use a positive `REQUEST_TIMEOUT` value or default to 120 seconds. It MUST use zero temperature and disable client-side retries because the Investigator handles retries.

#### Scenario: Configure timeout and retry behavior

- **GIVEN** a valid request timeout is configured or the default is used
- **WHEN** the chat client is created
- **THEN** it uses that timeout, zero temperature, and zero client-side retries

### Requirement: Apply environment fallbacks to agent command options

The `session` and `investigate` commands MUST accept options for iteration limit, per-turn tool-call limit, model, retries, and retry delay. The iteration, tool-call, retry, and retry-delay options MUST use their corresponding environment variables as fallbacks and the implemented defaults when those values are absent or unparsable.

#### Scenario: Use environment values for agent options

- **GIVEN** valid `MAX_ITERATIONS`, `MAX_TOOL_CALLS`, `MAX_RETRIES`, and `RETRY_DELAY` values are set
- **WHEN** an LLM-backed command is parsed without corresponding command-line options
- **THEN** those environment values are used

#### Scenario: Prefer command-line model over environment model

- **GIVEN** a model is configured in the environment and `--model` is supplied
- **WHEN** an LLM-backed command runs
- **THEN** the command-line model is used

### Requirement: Keep command output streams and exit statuses usable for automation

The CLI MUST write triage tables, one-shot reports, and JSON payloads to standard output. One-shot warnings, tool traces, and top-level command errors MUST go to standard error so JSON output remains parseable. Interactive session messages MUST use the session output callback, which defaults to standard output; tool traces remain on standard error. Top-level command errors MUST return status code 2, and a top-level keyboard interruption MUST return status code 130.

#### Scenario: Keep one-shot JSON output separate from diagnostics

- **GIVEN** a one-shot investigation produces JSON and a warning or tool trace
- **WHEN** the command runs
- **THEN** JSON is written to standard output and diagnostics are written to standard error

#### Scenario: Send interactive messages through the session output callback

- **GIVEN** the interactive session displays a report, warning, or input response
- **WHEN** the session handles it
- **THEN** the text is sent through its configured output callback

#### Scenario: Return a clean error status

- **GIVEN** a command fails because of an invalid input or runtime error
- **WHEN** the CLI handles the exception
- **THEN** it prints an error to standard error and returns status code 2

#### Scenario: Return an interruption status

- **GIVEN** the CLI receives a top-level keyboard interruption
- **WHEN** the command is interrupted
- **THEN** it writes an interruption message to standard error and returns status code 130
