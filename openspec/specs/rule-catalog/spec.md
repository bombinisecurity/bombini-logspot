# rule-catalog Specification

## Purpose

Load Bombini rule-pack YAML as configuration and provide lookup access to rules, lists, and macros without evaluating rule predicates.

## Requirements

### Requirement: Load YAML rule-pack files from a directory

The system MUST load YAML and YML files from the supplied directory in filename order, excluding files named `config.yaml` or `config.yml` case-insensitively. An empty YAML document MUST be skipped. A missing or non-directory path MUST raise `NotADirectoryError`. A non-mapping YAML document MUST raise `ValueError` identifying the source file.

#### Scenario: Load supported files in deterministic order

- **GIVEN** a directory contains YAML/YML rule-pack files and a config file
- **WHEN** the catalog is loaded
- **THEN** YAML/YML files are processed in filename order and the config file is excluded

#### Scenario: Skip an empty YAML document

- **GIVEN** a rule-pack file contains an empty YAML document
- **WHEN** the catalog is loaded
- **THEN** the document contributes no rules, lists, or macros

#### Scenario: Reject a path that is not a directory

- **GIVEN** the supplied rule-pack path does not identify a directory
- **WHEN** the catalog is loaded
- **THEN** loading raises `NotADirectoryError`

#### Scenario: Reject a non-mapping YAML document

- **GIVEN** a YAML file has a top-level value that is not a mapping
- **WHEN** the catalog is loaded
- **THEN** loading raises `ValueError` identifying the source file

### Requirement: Preserve rule, list, and macro definitions as configuration

The system MUST retain rule fields `name`, `hook`, `scope`, `event`, hook enabled state, sandbox configuration, and source filename. It MUST retain list and macro definitions with their source filename. Rule definitions MUST be exposed as configuration; the catalog MUST NOT evaluate their predicates.

#### Scenario: Load a rule with its hook configuration and source

- **GIVEN** a YAML hook section contains a named rule
- **WHEN** the catalog is loaded
- **THEN** the rule is available with its hook, scope, event, hook enabled state, sandbox configuration, and source filename

#### Scenario: Load lists and macros

- **GIVEN** a YAML document defines lists and macros
- **WHEN** the catalog is loaded
- **THEN** their original definitions and source filenames are available through the catalog

#### Scenario: Reject a malformed rule entry

- **GIVEN** a hook's rules contain a non-mapping entry or a mapping without a `rule` field
- **WHEN** the catalog is loaded
- **THEN** loading raises `ValueError` identifying the source file and hook

### Requirement: Look up rules by exact name

The system MUST report whether a rule name exists and return a unique matching definition. A missing name MUST return no definition. If a name occurs more than once in the loaded catalog, single-rule lookup MUST raise `ValueError` for ambiguity. Multi-rule lookup MUST preserve the requested name order and omit missing names.

#### Scenario: Look up a unique rule and a missing rule

- **GIVEN** the catalog contains a unique rule and does not contain another requested name
- **WHEN** rule existence and lookup are requested
- **THEN** the unique definition is returned and the missing lookup returns no definition

#### Scenario: Reject ambiguous single-rule lookup

- **GIVEN** multiple loaded definitions have the same rule name
- **WHEN** that name is looked up as a single rule
- **THEN** the system raises `ValueError` indicating ambiguity

#### Scenario: Preserve requested order in multi-rule lookup

- **GIVEN** multiple rule names are requested in an order that differs from file order and one name is missing
- **WHEN** matching rules are retrieved
- **THEN** found definitions follow the requested name order and the missing name is omitted

### Requirement: Expose loaded lists and macros

The system MUST make the loaded list and macro definitions available to callers in their loaded order.

#### Scenario: Retrieve loaded list and macro definitions

- **GIVEN** the catalog has loaded list and macro definitions
- **WHEN** the corresponding collection is requested
- **THEN** the loaded definitions are returned
