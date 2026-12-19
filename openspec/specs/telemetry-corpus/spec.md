# telemetry-corpus Specification

## Purpose

Load Bombini JSONL event logs and provide an in-memory indexed view of their events and process relationships while preserving event content and ordering.

## Requirements

### Requirement: Load JSONL event objects in file order

The system MUST read UTF-8 JSON Lines files as JSON objects, skip blank lines, preserve the order and content of loaded objects, and return an empty list for an empty file. If a nonblank line contains invalid JSON or valid JSON that is not an object, the system MUST raise `ValueError` identifying that physical line number.

#### Scenario: Load objects and skip blank lines

- **GIVEN** a UTF-8 JSONL file containing JSON objects separated by blank lines
- **WHEN** the file is loaded
- **THEN** the blank lines are skipped and the objects are returned in their original order with their content preserved

#### Scenario: Load an empty file

- **GIVEN** an empty JSONL file
- **WHEN** the file is loaded
- **THEN** the result is an empty list

#### Scenario: Reject invalid JSON with its physical line number

- **GIVEN** a JSONL file containing invalid JSON on a nonblank line
- **WHEN** the file is loaded
- **THEN** loading raises `ValueError` identifying the physical line number

#### Scenario: Reject a JSON value that is not an object

- **GIVEN** a JSONL file containing valid JSON that is not an object
- **WHEN** the file is loaded
- **THEN** loading raises `ValueError` identifying the physical line number

#### Scenario: Preserve Unicode event content

- **GIVEN** a JSONL event containing Unicode text
- **WHEN** the file is loaded
- **THEN** the text is preserved in the returned event

### Requirement: Preserve event order and index events

The system MUST retain added events in insertion order. It MUST index event positions by non-empty process execution ID, non-empty parent execution ID, non-empty rule name, and PID when the PID is not `None`. Event lookup methods MUST return matching events in ingestion order and return an empty list when there are no matches.

#### Scenario: Index events added individually or in a batch

- **GIVEN** events are added to the store individually or through a batch
- **WHEN** event indexes are inspected
- **THEN** each applicable execution ID, parent execution ID, PID, and rule maps to the positions of its events in the stored event sequence

#### Scenario: Look up events by process, PID, and rule

- **GIVEN** multiple events are indexed for a process execution ID, PID, or rule
- **WHEN** the corresponding event lookup is performed
- **THEN** matching events are returned in ingestion order
- **AND** a lookup with no matches returns an empty list

### Requirement: Preserve event indexes as evidence identifiers across capabilities

The zero-based position of an event in the loaded log MUST remain its event index through storage, triage candidates, investigation briefs, and investigation tool results. Those indexes MUST refer to the same event in the original ingestion order.

#### Scenario: Carry an event index from telemetry into investigation evidence

- **GIVEN** an event at a known position in the loaded log is included in a candidate or investigation result
- **WHEN** triage or investigation exposes that event's index
- **THEN** the index identifies the same event at the same position in the original log

### Requirement: Resolve process metadata by execution ID

The system MUST return the preferred process block for an execution ID, preferring a non-cloned process block over a cloned block. When no process block is available, it MUST fall back to a matching `parent` block recorded on an event. It MUST return `None` when neither block is known.

#### Scenario: Prefer the non-cloned process block

- **GIVEN** the store has cloned and non-cloned process blocks with the same execution ID
- **WHEN** process metadata is requested for that execution ID
- **THEN** the non-cloned process block is returned

#### Scenario: Use a parent block as fallback metadata

- **GIVEN** an execution ID appears in an event's `parent` block but has no process block of its own
- **WHEN** process metadata is requested for that execution ID
- **THEN** the parent block is returned

#### Scenario: Return no metadata for an unknown execution ID

- **GIVEN** an execution ID has no process block or matching parent block
- **WHEN** process metadata is requested
- **THEN** the result is `None`

### Requirement: Resolve pre-exec clones to matching executed images

Process identity MUST be based on execution ID, not PID. PID MUST be used only as part of pre-exec clone resolution through this capability's resolver. The system MUST resolve an execution ID that has no `ProcessExec` event to the first later `ProcessExec` event with the same PID and parent execution ID, when such an event occurs before a `ProcessExit` for that PID. Otherwise, it MUST return the original execution ID. An execution ID that already has a `ProcessExec` event MUST resolve to itself.

#### Scenario: Resolve a clone to its later execution

- **GIVEN** an execution ID has no `ProcessExec` event
- **AND** a later `ProcessExec` has the same PID and parent execution ID
- **AND** no `ProcessExit` for that PID occurs first
- **WHEN** the execution ID is resolved
- **THEN** the later execution ID is returned

#### Scenario: Keep an already executed process ID

- **GIVEN** an execution ID has a `ProcessExec` event
- **WHEN** it is resolved
- **THEN** the same execution ID is returned

#### Scenario: Keep the clone ID when no matching execution is found

- **GIVEN** no later `ProcessExec` matches both the clone's PID and parent execution ID
- **WHEN** the clone's execution ID is resolved
- **THEN** the original execution ID is returned

#### Scenario: Stop resolution at process exit

- **GIVEN** a `ProcessExit` for the clone's PID occurs before a later `ProcessExec`
- **WHEN** the clone's execution ID is resolved
- **THEN** the original execution ID is returned

#### Scenario: Leave an unknown execution ID unchanged

- **GIVEN** the store has no events for an execution ID
- **WHEN** it is resolved
- **THEN** the original execution ID is returned

### Requirement: Traverse process ancestry with a depth limit

The system MUST return known ancestors from nearest parent outward, stopping at the requested maximum depth. It MUST use parent-block metadata when available, stop when the next parent is unknown, and avoid repeating execution IDs. A negative depth MUST raise `ValueError`.

#### Scenario: Return ancestors up to the depth limit

- **GIVEN** known process metadata forms an ancestor chain
- **WHEN** ancestors are requested with a maximum depth
- **THEN** they are returned from nearest parent outward up to that depth
- **AND** a depth of zero returns an empty list

#### Scenario: Include a parent known only from a parent block

- **GIVEN** a child refers to a parent whose metadata is available only in the child's `parent` block
- **WHEN** ancestors are requested
- **THEN** that parent is included in the result

#### Scenario: Stop at an unknown or repeated ancestor

- **GIVEN** ancestry reaches an unknown process or a process already visited in the traversal
- **WHEN** ancestors are requested
- **THEN** traversal stops without adding an unknown or repeated execution ID

#### Scenario: Reject a negative ancestor depth

- **GIVEN** a negative maximum depth
- **WHEN** ancestors are requested
- **THEN** the system raises `ValueError`

### Requirement: Traverse process descendants breadth-first with a depth limit

The system MUST return descendants breadth-first, without duplicate execution IDs, up to the requested maximum depth. A depth of zero MUST return an empty list, and a negative depth MUST raise `ValueError`.

#### Scenario: Return descendants breadth-first up to the depth limit

- **GIVEN** a process has multiple child and grandchild processes
- **WHEN** descendants are requested with a maximum depth
- **THEN** descendants are returned breadth-first up to that depth
- **AND** a depth of zero returns an empty list

#### Scenario: Do not repeat descendant execution IDs

- **GIVEN** multiple events refer to the same child execution ID
- **WHEN** descendants are requested
- **THEN** that execution ID appears only once

#### Scenario: Reject a negative descendant depth

- **GIVEN** a negative maximum depth
- **WHEN** descendants are requested
- **THEN** the system raises `ValueError`
