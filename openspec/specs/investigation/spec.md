# investigation Specification

## Purpose

Provide a deterministic starting brief and bounded read-only tools for examining a triage group, then run a tool-using model loop that returns a report and preserves conversation state for follow-up.

## Requirements

### Requirement: Build a starting brief for a group

The system MUST build the starting brief from the first candidate in a group. The brief MUST include group metadata, candidate identifiers and event indexes, root process summary, trigger events, ancestor and descendant summaries, available rule definitions, missing rule names, referenced lists, rule frequencies, and log summary. It MUST identify trigger events recorded on pre-exec clones.

#### Scenario: Include candidate evidence and context

- **GIVEN** a group has a representative candidate with events, process context, and triggered rules
- **WHEN** a brief is built
- **THEN** it includes the candidate root, trigger indexes and events, process context, rules, rule frequencies, and log counts

#### Scenario: Report missing definitions and referenced lists

- **GIVEN** some trigger rules are absent from the catalog and available rule definitions reference catalog lists
- **WHEN** a brief is built
- **THEN** absent rules are listed as missing and referenced lists are included

#### Scenario: Mark pre-exec trigger identifiers

- **GIVEN** a candidate's trigger execution ID differs from its canonical root execution ID
- **WHEN** a brief is built
- **THEN** the brief notes that the trigger was recorded on a pre-exec clone and identifies the related execution ID

### Requirement: Bound starting brief collections

The brief MUST include at most 10 trigger events, 20 descendants, and 10 similar execution IDs. It MUST report omitted counts for each bounded collection.

#### Scenario: Bound starting evidence and report omissions

- **GIVEN** trigger events, descendants, or similar group members exceed the brief limits
- **WHEN** a brief is built
- **THEN** only the bounded number is included and the omitted count is reported

### Requirement: Provide read-only event and process investigation tools

The system MUST expose the tools `search_events`, `get_event`, `get_process`, `get_process_events`, `get_ancestors`, `get_descendants`, `get_rule`, `get_list`, `get_macro`, and `list_candidates` for event, process, catalog, and candidate investigation.

Investigation tools MUST identify processes by execution ID. PID MAY be used as an event search filter but MUST NOT be treated as process identity. Tools that resolve a pre-exec clone MUST use the telemetry-corpus resolver.

#### Scenario: Retrieve raw event evidence by index

- **GIVEN** a valid event index
- **WHEN** the event is retrieved
- **THEN** the raw event and its index are returned

#### Scenario: Report an event index outside the log

- **GIVEN** an event index is negative or outside the event store
- **WHEN** the event is retrieved
- **THEN** the result indicates that the event was not found

#### Scenario: Resolve pre-exec process lookups

- **GIVEN** a requested process execution ID is a pre-exec clone with a resolved executed image
- **WHEN** process metadata or descendant information is requested
- **THEN** the result identifies the requested and resolved execution IDs and marks the pre-exec relationship

#### Scenario: Keep clone event results scoped to the requested execution ID

- **GIVEN** process events are requested for a pre-exec clone execution ID
- **WHEN** the process-event tool returns results
- **THEN** it returns events indexed to that requested ID and reports the resolved execution ID and canonical event total separately

### Requirement: Preserve event indexes as evidence references

Investigation briefs and event-returning tools MUST expose the original telemetry event indexes. The investigation instructions MUST require significant factual claims in reports to cite event indexes from the brief or tool results, or cite a retrieved rule definition.

#### Scenario: Preserve the original index in brief and tool evidence

- **GIVEN** an event is included in a brief or investigation tool result
- **WHEN** its evidence index is read
- **THEN** it is the event's original telemetry-corpus index

#### Scenario: Instruct the model to cite significant claims

- **GIVEN** the investigation system prompt is supplied to the model
- **WHEN** the model is instructed to produce a report
- **THEN** it is told to support significant factual claims with event indexes or retrieved rule definitions

### Requirement: Search events using supported filters

Event search MUST support exact identifiers and event types, case-insensitive substring filters for binary, path, and arguments, address and port matches, timestamp bounds, and combinations of filters. Path search MUST match hook paths, BprmCheck target binaries, and process arguments.

#### Scenario: Search with exact and substring filters

- **GIVEN** a log contains events matching supplied exact and substring filters
- **WHEN** events are searched
- **THEN** only events satisfying every supplied filter are returned with their original event indexes

#### Scenario: Find a path present only in command arguments

- **GIVEN** a path occurs in a process command line but not in a hook path
- **WHEN** events are searched by that path
- **THEN** the matching event is returned

### Requirement: Bound investigation tool results

Tool results MUST retain event indexes where applicable and report totals and pagination state. Process-event pages MUST accept limits from 1 to 100 (default 50); search pages from 1 to 200 (default 50); descendant pages from 1 to 500 (default 100); and candidate pages from 1 to 200 (default 20). Offsets MUST be non-negative integers. Tool process depth MUST be from 1 to 10. Search ports MUST be integers from 0 to 65535.

#### Scenario: Paginate bounded list results

- **GIVEN** a search, process-event, descendant, or candidate-list result exceeds the requested page
- **WHEN** the tool is called with an offset and limit
- **THEN** it reports total, offset, returned count, whether results are truncated, and `next_offset` when more results remain

#### Scenario: Reject invalid bounded-tool arguments

- **GIVEN** a pagination, depth, event index type, or port argument is outside the tool's accepted range or type
- **WHEN** the tool is invoked
- **THEN** it raises `ValueError`

### Requirement: Expose catalog lookup and candidate-list tools

The investigation layer MUST expose `get_rule`, `get_list`, and `get_macro` tools that use the loaded rule-catalog definitions. A successful lookup MUST return a `found` status and the definition; a missing lookup MUST return `found: false` and the requested name. The layer MUST expose `list_candidates` to return grouped candidates, optionally filtered by exact rule membership. Rule definition uniqueness and lookup semantics MUST follow the rule-catalog capability.

#### Scenario: Return catalog definitions through investigation tools

- **GIVEN** a rule, list, or macro is present in the catalog
- **WHEN** its investigation lookup tool is invoked by name
- **THEN** the tool returns `found: true` and the matching definition

#### Scenario: Report a missing catalog definition through the tool envelope

- **GIVEN** a rule, list, or macro is absent from the catalog
- **WHEN** its investigation lookup tool is invoked by name
- **THEN** the tool returns `found: false` and the requested name

#### Scenario: Filter grouped candidates by exact rule membership

- **GIVEN** grouped candidates are available and a rule filter is supplied
- **WHEN** candidate groups are listed
- **THEN** only groups containing that exact rule are returned with group and root execution identifiers
- **AND** each returned group retains its full rule set

### Requirement: Run a tool-using investigation and preserve history

The system MUST send the system prompt and a user message containing the task and JSON starting brief to the injected chat model. It MUST execute known tool calls and return results or errors to the model. Tool exceptions MUST become error results so the loop can continue. The result MUST include report text, tool-call records, conversation messages, and limit status. Follow-up investigation MUST continue from supplied conversation messages.

#### Scenario: Investigate a group with a tool call and report

- **GIVEN** the model requests a registered investigation tool and then returns text
- **WHEN** a group is investigated
- **THEN** the tool result is added to the conversation and the final text is returned as the report with iterations, tool calls, and messages

#### Scenario: Return tool errors to the model

- **GIVEN** a requested tool is unknown or raises an exception
- **WHEN** the tool call is handled
- **THEN** an error result is recorded and sent back to the model as a tool message

#### Scenario: Continue an existing investigation

- **GIVEN** prior investigation messages and a follow-up question
- **WHEN** the investigation continues
- **THEN** the question is appended to the existing conversation and the resulting messages retain the prior history

### Requirement: Enforce investigation budgets

The investigator MUST enforce configured iteration and per-turn tool-call limits. When the per-turn limit is exceeded, unexecuted tool calls MUST receive paired error messages. Invalid iteration, tool-call, retry count, and retry delay configuration MUST raise `ValueError`.

#### Scenario: Enforce per-turn tool-call limit

- **GIVEN** the model requests more tools in one turn than the configured maximum
- **WHEN** the tool calls are handled
- **THEN** only the allowed number are executed and remaining requests receive paired error messages

#### Scenario: Reject invalid investigation budgets

- **GIVEN** an iteration, tool-call, retry count, or retry delay is outside its accepted range
- **WHEN** an Investigator is configured
- **THEN** initialization raises `ValueError`

### Requirement: Produce a final report after iteration exhaustion

When the configured iteration limit is reached, the system MUST make one final model call with tools disabled and request a report using collected evidence.

#### Scenario: Produce a final report after iteration exhaustion

- **GIVEN** the configured iteration limit is reached while the model is requesting tools
- **WHEN** the investigation continues
- **THEN** one final call is made without tools and the result indicates that the limit was reached

### Requirement: Retry transient and empty model responses within the configured budget

The system MUST retry transient model errors using exponential backoff up to the configured retry count. It MUST NOT retry non-transient model errors. A response with neither text nor tool calls MUST be retried at most once when retries are enabled and MUST raise `EmptyResponseError` if it remains empty.

#### Scenario: Retry a transient model error with backoff

- **GIVEN** a model call fails with a recognized transient error and retries remain
- **WHEN** the investigator invokes the model
- **THEN** it waits using exponential backoff and retries the failed call

#### Scenario: Do not retry a non-transient error

- **GIVEN** a model call fails with a non-transient error
- **WHEN** the investigator invokes the model
- **THEN** the error is raised without retrying

#### Scenario: Reject a persistently empty response

- **GIVEN** the model returns no text and no tool calls after the permitted empty-response retry
- **WHEN** the response is handled
- **THEN** the investigator raises `EmptyResponseError` instead of treating it as a report

### Requirement: Instruct the agent to ground assessments in evidence

The investigation system prompt MUST instruct the model to treat raw telemetry as primary evidence, use exact retrieved rule definitions, and treat rule names as signals rather than proof. It MUST prohibit inferring missing rule semantics, fabricating evidence or process relationships, and changing the meaning of telemetry values.

#### Scenario: Do not infer rule meaning from its name

- **GIVEN** a triggered rule definition is missing from the catalog
- **WHEN** the investigation system prompt is supplied
- **THEN** it instructs the model to report the missing definition and not infer its predicate from the rule name

#### Scenario: Require indexed evidence and distinguish observation from inference

- **GIVEN** the investigation system prompt is supplied
- **WHEN** the model is instructed to assess activity
- **THEN** it is instructed to cite significant factual claims with event indexes or retrieved rule definitions and distinguish observed, inferred, and unknown information

### Requirement: Instruct the agent to produce the report contract

The investigation system prompt MUST instruct the model to return only the report and begin with `ASSESSMENT:` and `CONFIDENCE:` lines using the supported verdict and confidence values. It MUST specify Summary, Key evidence, Unknowns, and Recommended next step sections, require prose in the user's language, and keep the header keywords in English.

#### Scenario: Require the report header and sections

- **GIVEN** the investigation system prompt is supplied for report generation
- **WHEN** the model is instructed to finish an investigation
- **THEN** it is told to begin with the two supported header lines and use the four specified report sections

#### Scenario: Match the user's language while preserving contract tokens

- **GIVEN** the user asks an investigation question in a language other than English
- **WHEN** the report instructions are supplied
- **THEN** they require prose in the user's language while keeping header keywords in English and telemetry values unchanged

### Requirement: Parse machine-readable assessment and confidence lines

The parser MUST recognize standalone assessment and confidence lines anywhere in a report, including after a preamble. It MUST accept the supported verdict and confidence values case-insensitively and tolerate the implemented Markdown decorations. The non-raising parser MUST return no assessment for missing or invalid values, while the strict parser MUST raise `ValueError`.

#### Scenario: Parse case-insensitive and Markdown-decorated lines

- **GIVEN** a report contains supported assessment and confidence lines with case variation or Markdown decoration
- **WHEN** it is parsed
- **THEN** normalized verdict and confidence values are returned

#### Scenario: Find assessment lines after a preamble

- **GIVEN** a report has preamble text before valid assessment and confidence lines
- **WHEN** it is parsed
- **THEN** the assessment and confidence values are returned

#### Scenario: Reject a missing or invalid report header

- **GIVEN** a report lacks either header or contains an unsupported value
- **WHEN** it is parsed
- **THEN** the non-raising parser returns no assessment and the strict parser raises `ValueError`
