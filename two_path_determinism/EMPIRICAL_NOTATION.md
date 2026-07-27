# Empirical Walkthrough: Notation Reference

This page explains the lookup expression printed under each step of the
walkthrough, for example:

```
TABLE_A [type=_FLR] [definition =~ CVE.Description] .{Member Class}
```

Each expression is a record of what the step asked and where the answer had to
come from. Reading it left to right gives the table consulted, the filters
applied, and the field selected. Nothing in a walkthrough may return a value
that is absent from the table named in its expression.

## 1. The closed tables

The derivation reads from eight closed vocabulary tables. They are
transcriptions of the vocabulary tables of NIST SP 800-231; the transcription
adds nothing and removes nothing, so every value a step can return already
exists in the standard. The lettering follows the empirical procedure's own
inventory, which reserves no TABLE_F.

| Table | Contents |
|---|---|
| `TABLE_A` | BF class types and their member classes, including the failure classes under `_FLR` |
| `TABLE_B` | BF operations per class. One operation name belongs to exactly one class, which is the orthogonality property |
| `TABLE_C` | Bug values: code bugs and specification bugs |
| `TABLE_D` | Fault and error values with their type dimension: Name, Data, Type, Address, Size |
| `TABLE_E` | Final-error values and the security-failure classes they lead to |
| `TABLE_G` | Operation-attribute values: Mechanism, Source Code, Execution Space |
| `TABLE_H` | Operand-attribute values across the eight operand facets: Name Kind, Name State, Data Kind, Data State, Type Kind, Address Kind, Address State, Size Kind |

## 2. The operators

| Symbol | Name | Meaning |
|---|---|---|
| `[...]` | filter | Restricts the table to the rows matching the condition inside the brackets. `[type=_FLR]` keeps only the failure classes. |
| `=` | exact match | A deterministic symbolic comparison against a closed value. No model is involved and the result is reproducible by construction. |
| `=~` | semantic inference match | The evidence does not state the value literally, so the step decides which closed-menu entry the evidence implies. This is the only place a model is consulted. |
| `.{Field}` | selection | Names the field the step returns, for example `.{Member Class}` or `.{Operation}`. |
| `∪` | union | Both tables are searched as one menu, for example `(TABLE_C ∪ TABLE_D)` when the cause may be a bug or a fault. |

Worked reading of the example at the top of this page: take `TABLE_A`, keep
only the rows whose type is `_FLR`, choose the rows whose definition the CVE
description implies, and return the member class.

## 3. Deterministic and model steps

Every step is labelled `deterministic` or `llm`, and the difference is exactly
which operator it uses.

- A `deterministic` step uses `=` only. It is a lookup or a set membership
  test against the closed tables. The stopping test, which asks whether the
  cause is a bug, is one of these: a bug is an improper operation and ends the
  chain, while a fault is an improper operand and points one link further
  back.
- An `llm` step uses `=~`. It presents the complete legal menu, constrains
  decoding to that menu, and runs at temperature zero. The step selects among
  vocabulary entries and cannot introduce a value from outside them.

## 4. The step labels

| Label | Question it answers |
|---|---|
| `FAILURE-LOOKUP` | Which failure classes does this CVE lead to? |
| `CONSEQUENCE-LOOKUP` | Which error enters this link? At the sink this is the final error; behind the sink it is the promoted cause of the link ahead, which is a deterministic step. |
| `CLASS-LOOKUP` | Which class produces that error? At the sink the final-error category pins the class deterministically. |
| `OPERATION-LOOKUP` | Which operation of that class does the evidence show? |
| `CAUSE-LOOKUP` | Was the operation misled by a bug or by a fault, and which value? |
| `OP-ATTR-LOOKUP` | Which Mechanism, Source Code, and Execution Space apply? |
| `OPN-ATTR-TYPE-LOOKUP` | Which operand facets carry the defect? |
| `OPN-ATTR-VAL-LOOKUP` | Which value does each of those facets take? |
| `STOPPING-TEST` | Bug, so the chain is complete, or fault, so climb one link. |
| `CROSSING-NOTE` | The promoted fault belongs to a different class type, which the standard permits as a meaningful value propagation. |

## 5. The stopping point

Every model answer also reports a stopping point: the evidence it read, the
last line it accounted for there, and a short verbatim anchor at that point.
The walkthrough records it, advances a per-evidence high-water mark, and
states the accounted-for region back to the model on the next step. This is
what stops the derivation from re-reading the same code and re-deriving a
weakness it has already produced. The cursor only moves forward: a later step
that reports an earlier line does not rewind it.

## 6. Reading a chain

The walk runs backward. It starts at the observable failure, fills one
weakness per link, and terminates at the root bug. The chain is displayed
root first, which is the direction the vulnerability actually propagates:

```
root bug  ->  ...  ->  sink weakness  ->  failure
```
