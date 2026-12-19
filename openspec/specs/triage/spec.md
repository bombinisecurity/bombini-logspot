# triage Specification

## Purpose

Turn rule-bearing telemetry into process-anchored investigation candidates and exact groups that can be inspected without calling a language model.

## Requirements

### Requirement: Build candidates from rule-bearing process events

The system MUST create one candidate for each process execution that has one or more rule-bearing events with a process execution ID. A candidate MUST collect the matching trigger event indexes, distinct trigger rules, trigger execution IDs, related process IDs, and event indexes for the root process and the configured ancestor and descendant context. Candidates MUST be ordered by their first trigger event index, with root execution ID as the tie-breaker.

#### Scenario: Merge rule matches for one process

- **GIVEN** multiple rule-bearing events resolve to the same process execution
- **WHEN** candidates are built
- **THEN** one candidate contains all trigger event indexes and distinct trigger rules for that process

#### Scenario: Re-anchor a pre-exec trigger on its executed image

- **GIVEN** a rule-bearing event belongs to a pre-exec clone
- **AND** the event store resolves that clone to a later executed image
- **WHEN** candidates are built
- **THEN** the candidate root is the executed image
- **AND** the original trigger execution ID and trigger event index remain represented in the candidate

#### Scenario: Keep a clone ID when it does not resolve to an executed image

- **GIVEN** a rule-bearing clone has no matching later execution
- **WHEN** candidates are built
- **THEN** the candidate root remains the clone execution ID

#### Scenario: Ignore events without a rule or process execution ID

- **GIVEN** an event has no rule or has no process execution ID
- **WHEN** candidates are built
- **THEN** that event does not create a candidate or appear as a trigger

#### Scenario: Include bounded process context

- **GIVEN** the candidate root has known ancestors and descendants
- **WHEN** candidates are built with ancestor and descendant depth limits
- **THEN** the candidate contains the process IDs and event indexes for the root, triggers, and related processes within those limits

#### Scenario: Reject negative process-context depths

- **GIVEN** either configured depth is negative
- **WHEN** candidates are built
- **THEN** the system raises `ValueError`

### Requirement: Use canonical execution IDs for candidate identity

Candidate formation MUST use the telemetry-corpus resolver for pre-exec clone IDs and MUST NOT merge processes by PID. All candidate event indexes MUST retain their original telemetry-corpus meaning.

#### Scenario: Do not merge distinct executions by PID

- **GIVEN** rule-bearing events share a PID but have distinct canonical execution IDs
- **WHEN** candidates are built
- **THEN** the events remain in candidates identified by their canonical execution IDs

#### Scenario: Retain original event indexes on candidates

- **GIVEN** a rule-bearing event occurs at a known position in the telemetry corpus
- **WHEN** a candidate is built for that event
- **THEN** the trigger event index remains that original position

### Requirement: Group only exact matching firings

The system MUST group candidates by the exact combination of sorted trigger rule set, trigger process `binary_path`, trigger process `args`, and `process_event.binary` target. It MUST NOT normalize these values.

#### Scenario: Group candidates with identical firing fields

- **GIVEN** candidates have the same trigger rules, binary path, arguments, and target binary
- **WHEN** candidates are grouped
- **THEN** they appear in one group and the group count equals the number of member candidates

#### Scenario: Keep candidates separate when an exact key field differs

- **GIVEN** candidates differ in trigger rule set, binary path, arguments, or target binary
- **WHEN** candidates are grouped
- **THEN** they appear in separate groups

#### Scenario: Preserve argument distinctions without normalization

- **GIVEN** candidates have different argument strings
- **WHEN** they are grouped
- **THEN** they are not combined even if their commands might otherwise appear equivalent

### Requirement: Preserve group members and blocked state

Each group MUST retain its member candidates. A group's blocked state MUST be true if any member trigger event is blocked.

#### Scenario: Merge blocked state across group members

- **GIVEN** at least one member trigger event is marked blocked
- **WHEN** candidates are grouped
- **THEN** the group's blocked state is true

### Requirement: Select representative metadata and order groups

Each group MUST use representative metadata from the first matching candidate in the ordered candidate input. In the standard triage flow, candidates are ordered by first trigger event index and then root execution ID. Groups MUST receive one-based indexes after sorting by representative timestamp and rules.

#### Scenario: Sort and number groups

- **GIVEN** candidates produce groups with different representative timestamps or rule sets
- **WHEN** groups are returned
- **THEN** groups are sorted by representative timestamp and then rules and numbered consecutively starting at one

### Requirement: Filter candidate rules without discarding other signals

When triage applies rule filters, an include filter MUST retain a candidate only if it has at least one included rule. An exclude filter MUST remove excluded rules from each candidate while retaining the candidate if other rules remain. Candidates with no remaining rules MUST be removed. Grouping MUST operate on the filtered trigger rules.

#### Scenario: Include candidates that match any requested rule

- **GIVEN** one or more include rules are selected
- **WHEN** candidates are filtered
- **THEN** only candidates with at least one selected rule remain

#### Scenario: Exclude a rule but retain other rules on the candidate

- **GIVEN** a candidate has both an excluded rule and another trigger rule
- **WHEN** candidates are filtered
- **THEN** the excluded rule is removed and the candidate remains with its other trigger rule

#### Scenario: Remove a candidate when all its rules are excluded

- **GIVEN** all rules on a candidate are excluded
- **WHEN** candidates are filtered
- **THEN** that candidate is removed

### Requirement: Present groups as a text triage table

The system MUST present group indexes, rules, process descriptions, member counts, and first-seen timestamps in the text triage table. It MUST display a blocked column when at least one group is blocked and indicate empty results when no groups are present.

#### Scenario: Display groups and blocked status

- **GIVEN** groups are available and at least one is blocked
- **WHEN** the text triage table is formatted
- **THEN** the table includes group details and a blocked column

#### Scenario: Display an empty triage result

- **GIVEN** no groups are available
- **WHEN** the text triage table is formatted
- **THEN** it states that no candidates were found
