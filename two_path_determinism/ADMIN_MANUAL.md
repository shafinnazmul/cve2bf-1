# cve2bf Administrator Manual

This manual walks a system administrator through every functionality of the
cve2bf application, from the browser and from the terminal, and then lists
every API endpoint together with the files and resources it touches, in the
order it touches them. It is served inside the application at `/manual`, and
this source file, `ADMIN_MANUAL.md`, is the downloadable copy.

## 1. What this application is

cve2bf is a FastAPI application built around one research question: how
deterministically can a CVE be mapped into a NIST Bugs Framework (BF,
SP 800-231) weakness chain? The application carries that question through a
three-stage workflow. Stage one produces, for any CVE, an empty
candidate-slots form: the checklist of every BF dimension a mapping must
decide. Stage two asks the configured vLLM model to fill that form, using the
CVE's advisory and fix-code evidence, and stores every fill as its own run so
repeated fills can be compared. Stage three generates BF chains from filled
forms and measures how identical the chains for the same inputs are. Around
that workflow sit a knowledge-graph explorer over the verified catalogue, an
original single-request chain generator, and a set of terminal scripts for
batch work.

## 2. Starting and stopping

The application is a single uvicorn process started from the codebase
directory.

```bash
uvicorn app:app --reload
```

The interface then lives at the address uvicorn prints, normally the
following, and every page of the application is reachable from the
navigation bar at the top of any page.

```text
http://127.0.0.1:8000/
```

Stop the process with Ctrl+C in the terminal that runs it. Configuration is
read once at startup and again on every reload, so a configuration change
takes effect after a restart or a reload.

## 3. Configuration

Every setting has a built-in default and can be overridden in three layers.
The precedence, highest first, is: an environment variable, then any `*.toml`
file in the external directory `~/.cve2bf/`, then the bundled
`configs/config.toml`, then the built-in default. Reading the TOML files
needs Python 3.11 or later, or the `tomli` package; without a parser the
files are skipped and the other layers still apply. The full effective
configuration, with secrets masked, is visible at any time at `/config`.

The settings an administrator most often touches:

| Setting | Default | Meaning |
|---|---|---|
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_MODE` | the bundled vLLM endpoint | where model calls go |
| `EVIDENCE_FETCH_ENABLED` | true | whether the app fetches advisories and fix code live |
| `FILL_USE_EVIDENCE`, `CHAIN_USE_EVIDENCE` | true | whether slot filling and chain generation include the fetched evidence bundle in their prompts; false reproduces the earlier record-metadata-only condition |
| `SLOTS_CORPUS_DIR` | `~/.cve2bf/cves` | the local pinned CVE corpus; when the record is not there, the app falls back to the raw GitHub mirror |
| `SLOTS_OUTPUT_DIR` | `slots_out` | where empty forms are stored |
| `FILL_OUTPUT_DIR` | `slots_filled` | where fill runs are stored |
| `CHAINS_OUTPUT_DIR` | `chains_out` | where cumulative chain files are stored |
| `NVD_API_KEY`, `GITHUB_TOKEN` | empty | credentials for polite evidence fetching |
| `RUN_MODE` | `ADMIN` | interface audience: `ADMIN` shows run identifiers, content hashes, and timestamps on the web pages; `USER` hides them (the underlying files are unchanged) |
| `EVIDENCE_CHAINS_OUTPUT_DIR` | `evidence_chains_out` | where evidence-based chains are stored (the second chain path) |
| `UI_SHOW_STEP_QUERY`, `UI_SHOW_STEP_MODE`, `UI_SHOW_STEP_LAYER`, `UI_SHOW_SESSION_ID`, `UI_SHOW_EVIDENCE_DETAILS`, `UI_SHOW_STOPPING_POINT` | true | per-element disclosure gates for the Empirical Walkthrough; see below |
| `NAV_SHOW_HOME`, `NAV_SHOW_SLOTS`, `NAV_SHOW_FILL`, `NAV_SHOW_CHAINS`, `NAV_SHOW_EMPIRICAL`, `NAV_SHOW_NOTATION`, `NAV_SHOW_MANUAL`, `NAV_SHOW_GLOSSARY`, `NAV_SHOW_DOCS` | true | one key per navigation entry; a false value removes that entry from every page |

### 3.1 Disclosure gates for the USER role

The walkthrough prints the internal derivation as it runs: the lookup
expression behind each step, whether the step was deterministic or a model
call, the layer it belongs to, the session identifier, and the point in the
evidence the model stopped reading. An administrator is entitled to all of
it. A normal user may not need it, and the lookup expression in particular
discloses how the derivation is implemented.

Each of those elements therefore has its own key. The keys take effect under
`RUN_MODE = "USER"` only; under `ADMIN` every element renders regardless of
the keys. Every key defaults to true, so the shipped interface is unchanged
and an administrator opts out one element at a time rather than opting in.

| Key | Hides, under USER |
|---|---|
| `UI_SHOW_STEP_QUERY` | the lookup expression, for example `TABLE_A [type=_FLR] [definition =~ CVE.Description] .{Member Class}`, and its link to the notation reference |
| `UI_SHOW_STEP_MODE` | the `deterministic` or `llm` badge on each step |
| `UI_SHOW_STEP_LAYER` | the `S<n>` layer marker on each step |
| `UI_SHOW_SESSION_ID` | the session identifier beside the CVE |
| `UI_SHOW_EVIDENCE_DETAILS` | the per-type evidence detail panel, and the route that serves it |
| `UI_SHOW_STOPPING_POINT` | the evidence cursor line under each model step |

The gate is enforced on the route as well as in the page, so hiding the
evidence detail also closes
`GET /empirical/session/{sid}/evidence/details`, which answers 403 while the
key is false. Hiding an element never removes anything from the stored
files: the audit trail and the session state keep every field.

### 3.2 Navigation visibility

Each navigation entry has one key, read by the single navigation builder, so
a hidden entry disappears from every page at once. All default true. The
navigation is styled once, in `static/styles.css`; no page carries navigation
CSS of its own.

For reproducible experiment runs, place a pinned checkout of the CVE corpus
at the default location so record reads are local and byte-stable.

```bash
git clone https://github.com/CVEProject/cvelistV5.git
cd cvelistV5 && git checkout 2a924567a8ba7f4c4c7f64e9e264233050de48c0
mkdir -p ~/.cve2bf && cp -r cves ~/.cve2bf/cves
```

## 4. The functionalities, one by one

The navigation bar orders the three workflow stages first, then the framing
pages. Each subsection below gives the browser path and, where one exists,
the terminal path to the same work.

### 4.1 Explorer (the home page)

The home page renders the verified CVE-to-BF catalogue as an interactive
knowledge graph: pick a CVE in the sidebar, inspect its weakness chain, its
graph neighborhood, and any node's details, or run a read-only SPARQL query.
It also hosts the original single-request generator, which asks the model for
a fresh chain for one CVE with full evidence, verification, and journey
logging. There is no terminal equivalent of the explorer itself; the
generator's batch counterpart is the baseline runner below.

### 4.2 Candidate Slots (stage one)

The Candidate Slots page generates and browses the empty per-CVE forms. In
the browser, open the page, enter a CVE identifier, and press Generate; the
form renders as a table of the 22 registry dimensions with their allowed
values, and a download link serves the JSON. The page's second tab lists the
1000 preselected CVEs of the sampling run with each one's generation status,
and the third tab lists every generated form.

From the terminal, the same generation runs in deterministic batches over the
preselected list, skipping CVEs already generated.

```bash
python run_slot_generation.py 25
```

### 4.3 LLM Slot Filling (stage two)

The Fill page sends an empty form to the model and stores the returned
answers. In the browser, enter one CVE and press the fill button, or paste up
to 50 CVEs in the batch tab. Every fill run is stored under its own run
identifier, never overwriting an earlier run, because the determinism
experiment compares repeated fills of the same form. The run view shows each
filled axis with a domain check that flags any value outside the pinned BF
taxonomy, and the runs tab lists every recorded run with its model,
temperature, and check results.

The page's Fill determinism tab measures the BF-specification determinism of
the filled forms: every CVE with at least 2 stored fill runs is scored for
whole-matrix agreement, per-slot stability (ranked most to least stable), a
chance-corrected Fleiss-style kappa per slot, and the chain-impact
association (how often chains diverge when a slot disagrees versus when it
agrees).

The model receives the CVE's record metadata and, when evidence is enabled,
the fetched bundle: the NVD advisory, referenced advisory pages, and the fix
code, whose patch shows the code with the bug and the code as fixed. The
prompt never contains a BF chain or any answer-shaped material. There is no
separate terminal script for filling; the batch endpoint serves that role and
is scriptable with curl.

```bash
curl -s -X POST http://127.0.0.1:8000/fill/batch -H 'Content-Type: application/json' -d '{"cves":["CVE-2014-0160","CVE-2022-34835"]}'
```

### 4.4 Chains and Identicality (stage three)

The Chains page generates BF chains from a CVE's slot document and measures
identicality. Each generated chain is appended to the CVE's cumulative
chains file under its slot-matrix, so repeated generations for the same
matrix accumulate side by side. The page renders the chains grouped by
matrix, and its dashboard shows the identicality metrics per CVE and per
batch, with the charts the metrics feed.

From the terminal, generation and measurement run over files and ranges.

```bash
python run_chain_generation.py slots_out/candidate_slots_CVE-2014-0160.json --repeat 3
python run_identicality.py --out-json results/identicality.json --out-csv results/identicality.csv
```

### 4.5 Empirical Walkthrough (the step-wise derivation)

The Empirical Walkthrough page runs the backward BF chain derivation of
the derivation algorithm one step at a time, so a person can watch the
procedure end to end. It is the automated counterpart of the manual drill:
the same lookups, in the same order, performed by the application.

The page has four stages, in order.

1. **CVE.** Enter an identifier and start a session. The session holds the
   evidence, the layers derived so far, the audit trail, and the evidence
   cursor.
2. **Evidence.** Collect the bundle. Each evidence type appears as a pill
   with its count. Selecting a pill opens the identity behind that count;
   the `fetch failures` pill names the source, the URL, the reason, and the
   detail of each failed attempt. Nothing is fetched again to show the
   detail, and the bundle is the contamination-stripped one the derivation
   itself received.
3. **Step-wise derivation.** Each click of the next-step button executes
   exactly one step and appends a panel; the `Execute all remaining steps`
   button beside it runs every remaining step to completion, appending each
   panel as it lands, with both buttons held disabled until the run ends. The panel names the step, its layer, and whether it was
   deterministic or a model call, and it carries the lookup expression, the
   result, the justification, and the evidence cursor. Panels are collapsible
   and coloured by lookup type. The notation reference explains the
   expression.
4. **Generated full chain.** The chain, root first, rendered in the same
   visual language as the explorer's model view: one row of cause, operation,
   and consequence boxes per weakness, propagate notes between links, the
   failure card, and the tag legend, headed by the verification banner. The
   raw chain-and-verification JSON stays available under a collapsed panel.

A deterministic step is a lookup or a set membership test against the closed
vocabulary and never calls the model. A model step presents the complete
legal menu, constrains decoding to it, and runs at temperature zero, so it
selects among vocabulary entries and cannot introduce a value from outside
them.

**The evidence cursor.** Every model answer also reports where it stopped
reading: the evidence key, the last line accounted for, and a short verbatim
anchor. The session keeps a per-evidence high-water mark that only moves
forward, and states the accounted-for region back to the model on the next
step, together with the weaknesses already derived. Without that, the model
re-reads the same bundle at every layer and re-derives the weakness it just
produced, which shows up as a duplicated class in the chain. The cursor is
carried as stated context; the evidence itself is never truncated, because a
weakness upstream may legitimately need an earlier region to justify it.

The walkthrough writes journey events like the rest of the pipeline. To read
a run afterwards, filter the journey log for the `empirical_llm_request`,
`empirical_llm_response`, and `empirical_step` stages; the step events carry
the cursor.

### 4.6 The baseline runner

The baseline runner replays the original generator over the verified
catalogue for regression measurement, writing its results under the results
directory.

```bash
python run_baseline.py
```

### 4.7 Pipeline recipes from the terminal (both paths)

The whole experiment re-runs from the terminal with one command per path,
or one command for everything. The runner shells out to the step scripts in
the documented order and prints each command before running it.

```bash
# path one (dimension-mediated): fill forms, generate chains, measure
python run_pipeline.py --path dimension --rounds 5 --top-up

# path two (evidence-based): generate evidence chains, measure
python run_pipeline.py --path evidence --rounds 5 --top-up

# both paths end to end, 102 fresh CVEs, plus the cross-path comparison
python run_pipeline.py --path both --cves 102 --rounds 5 --top-up

# show every per-CVE top-up plan without running anything
python run_pipeline.py --path both --rounds 5 --top-up --plan

# scope the whole experiment to the first 100 draw-list CVEs at 3 rounds:
# the LLM steps top up only those CVEs, and every metric is computed over
# exactly those 100 CVEs and their first 3 stored rounds
python run_pipeline.py --path both --exp-cves 100 --rounds 3 --top-up

# recompute the metrics only, over the first 50 CVEs and their first 2
# rounds, without generating anything new
python run_fill_identicality.py --metric-cves 50 --metric-rounds 2
python run_identicality.py --metric-cves 50 --metric-rounds 2
python run_identicality.py --chains-dir evidence_chains_out --metric-cves 50 --metric-rounds 2
python run_cross_similarity.py --metric-cves 50 --metric-rounds 2
```

The metric scope is independent of what exists on disk: `--metric-cves N`
scores the first N CVEs in draw-list order however many forms were
generated, and `--metric-rounds R` scores the first R stored rounds per CVE
however many rounds have finished. Rounds beyond R and CVEs beyond N stay
stored and untouched; they are simply excluded from the computation.

### 4.7.1 Reconciliation and self-healing

The runner starts every pipeline invocation with a reconcile stage
(`run_reconcile.py`), which rebuilds the slot and fill indexes from the
files on disk. The files are the source of truth: an index entry whose file
was deleted is dropped (so the CVE becomes eligible for regeneration), an
untracked file is adopted, and a file that fails its prerequisites (broken
JSON, identity mismatch, or a CVE outside the pinned draw list) is reported.
Reconciliation never creates or edits a data document; new content only ever
comes from the generation steps, which fetch the real CVE record from the
pinned corpus or the public mirror and call the model.

```bash
# report divergences without changing anything
python run_reconcile.py --check

# rebuild the indexes from disk (the default)
python run_reconcile.py

# additionally move invalid files into a _purged quarantine folder
python run_reconcile.py --purge

# or delete them outright
python run_reconcile.py --purge --delete
```

If a candidate-slots file is deleted, nothing blocks: the fill and
evidence-chain steps regenerate the missing empty form on the fly from the
pinned CVE record, persist it, and proceed, and the reconcile stage keeps
the index consistent either way.

Every step script the runner calls remains individually usable, so any
single stage can still be re-run by hand with the commands of the sections
above; directory overrides (`--corpus-dir`, `--slots-dir`, `--fills-dir`,
`--chains-dir`, `--evidence-chains-dir`) and `--verbose --debug` are
forwarded to every step that accepts them.

### 4.8 The administrator pages

The Admin Manual page serves this document, and the Glossary page defines
every term, label, and field a user meets on the web pages and in the
generated files. The Notation page explains the lookup expressions the
walkthrough prints: what each closed table holds, and what `=`, `=~`, and
`.{...}` assert. The API Docs page is FastAPI's interactive OpenAPI browser,
where every endpoint below can be exercised directly.

## 5. API reference, with resources in order of access

Conventions: paths under `data/` and the output directories are relative to
the codebase directory unless configured otherwise; "startup state" means
the in-memory catalogue and RDF graphs loaded once at application start from
`CATALOGUE_PATH`, `rdf_out/cve2bf.ttl`, and `rdf_out/shapes_bf.ttl`; network
resources are named explicitly. Every endpoint reads the configuration that
was resolved at startup.

### Core application

| Endpoint | Purpose | Files and resources, in order of access |
|---|---|---|
| `GET /` | the explorer page | 1. in-memory page template, with the shared navigation injected |
| `GET /cves` | list catalogue CVEs | 1. startup state (catalogue loaded from `CATALOGUE_PATH`) |
| `GET /chain/{cve_id}` | one catalogue chain | 1. startup state (catalogue) |
| `GET /graph/{cve_id}` | one CVE's graph neighborhood | 1. startup state (RDF store from `rdf_out/cve2bf.ttl`) |
| `GET /node/{value}` | one node's details | 1. startup state (RDF store) |
| `GET /sparql` | read-only SPARQL query | 1. startup state (RDF store) |
| `POST /generate` | model-generate a chain for one CVE | 1. startup state (catalogue entry, cleaned); 2. per-CVE evidence bundle: the NVD API, then referenced advisory hosts, then the fix code from the code host, cached in memory per `EVIDENCE_CACHE_TTL`; 3. exemplar chains from the catalogue; 4. the vLLM endpoint at `LLM_BASE_URL`, in a feedback loop up to `FEEDBACK_MAX_ROUNDS`; 5. the verifier and the SHACL shapes (`rdf_out/shapes_bf.ttl`); 6. writes: journey log under `LOG_DIR`, a reject record to `REJECT_LOG` on rejection, a diagnosis report under `DIAGNOSIS_DIR` when enabled |
| `GET /rejects` | recent rejected generations | 1. `REJECT_LOG` (JSONL file) |
| `GET /config` | effective configuration, masked | 1. in-memory resolved configuration |

### Candidate slots router (`/slots`)

| Endpoint | Purpose | Files and resources, in order of access |
|---|---|---|
| `POST /slots/generate` | build one empty form | 1. `data/candidate_slots.json` (the pinned registry); 2. `data/cwe_to_bf_family_crosswalk.csv`; 3. the CVE record: `SLOTS_CORPUS_DIR/<year>/<bucket>xxx/<CVE>.json` when present, else the raw GitHub mirror of `CVEProject/cvelistV5`; 4. writes `SLOTS_OUTPUT_DIR/candidate_slots_<CVE>.json` and updates `SLOTS_OUTPUT_DIR/_index.json` |
| `GET /slots/cve/{cve_id}` | one stored form | 1. `SLOTS_OUTPUT_DIR/candidate_slots_<CVE>.json` |
| `GET /slots/cve/{cve_id}/download` | the form as a file | 1. the same file, served as a download |
| `GET /slots/preselected` | the 1000 preselected CVEs | 1. `data/draw_list.csv`; 2. `SLOTS_OUTPUT_DIR/_index.json` for generation flags |
| `GET /slots/generated` | index of generated forms | 1. `SLOTS_OUTPUT_DIR/_index.json` |
| `GET /slots/ui` | the page | 1. in-memory page template plus shared navigation |

### Fill router (`/fill`)

| Endpoint | Purpose | Files and resources, in order of access |
|---|---|---|
| `POST /fill/generate` | model-fill one form | 1. the stored empty form from `SLOTS_OUTPUT_DIR`, or, when absent, the form is generated first (registry, crosswalk, corpus record, exactly as `POST /slots/generate`); 2. `data/candidate_slots.json` for the fill schema; 3. when `FILL_USE_EVIDENCE` and `EVIDENCE_FETCH_ENABLED` are true, the evidence bundle: the NVD API, referenced advisory hosts, and the fix code, cached per CVE; 4. the vLLM endpoint at `LLM_BASE_URL`; 5. writes `FILL_OUTPUT_DIR/filled_<run_id>.json` and updates `FILL_OUTPUT_DIR/_fills_index.json` |
| `POST /fill/batch` | fill up to 50 CVEs | the `POST /fill/generate` sequence, once per CVE, sequential |
| `GET /fill/cve/{cve_id}` | runs for one CVE | 1. `FILL_OUTPUT_DIR/_fills_index.json` |
| `GET /fill/runs` | all fill runs | 1. `FILL_OUTPUT_DIR/_fills_index.json` |
| `GET /fill/run/{run_id}` | one filled document | 1. `FILL_OUTPUT_DIR/filled_<run_id>.json` |
| `GET /fill/run/{run_id}/download` | the document as a file | 1. the same file, served as a download |
| `GET /fill/identicality` | fill-level determinism metrics | 1. every `FILL_OUTPUT_DIR/filled_*.json` (grouped by CVE); 2. with impact on, every `CHAINS_OUTPUT_DIR/cve-*-chains.json`; metrics computed in memory |
| `GET /fill/ui` | the page | 1. in-memory page template plus shared navigation |

### Chains router (`/chains`)

| Endpoint | Purpose | Files and resources, in order of access |
|---|---|---|
| `POST /chains/generate` | generate chain(s) from a CVE's slot document | 1. the slot document in `SLOTS_OUTPUT_DIR` (generate it first if absent); 2. when `CHAIN_USE_EVIDENCE` and `EVIDENCE_FETCH_ENABLED` are true, the evidence bundle, as above; 3. the vLLM endpoint (or the deterministic mock when requested); 4. the verifier over the produced chain; 5. appends to `CHAINS_OUTPUT_DIR/cve-<id>-chains.json` under the matching slot-matrix |
| `GET /chains/list` | all cumulative chain files | 1. `CHAINS_OUTPUT_DIR/cve-*-chains.json`, headers only |
| `GET /chains/cve/{cve_id}` | one CVE's chains | 1. `CHAINS_OUTPUT_DIR/cve-<id>-chains.json` |
| `GET /chains/cve/{cve_id}/download` | the chains file | 1. the same file, served as a download |
| `GET /chains/identicality` | identicality metrics | 1. every (or the named) `CHAINS_OUTPUT_DIR/cve-*-chains.json`, metrics computed in memory |
| `POST /chains/generate_evidence` | chain(s) from evidence (the second path) | 1. the CVE record and evidence bundle; 2. the model (or the mock); stores each run in the cumulative evidence-chains file |
| `GET /chains/cross_similarity` | per-CVE similarity of the two pinned chain paths | 1. every `CHAINS_OUTPUT_DIR/*-chains.json`; 2. every `EVIDENCE_CHAINS_OUTPUT_DIR/*-evidence-chains.json`; pins one chain per path (modal-then-medoid) and compares |
| `GET /chains/ui` | the page | 1. in-memory page template plus shared navigation |

### Empirical walkthrough router (`/empirical`)

| Endpoint | Purpose | Files and resources, in order of access |
|---|---|---|
| `GET /empirical/ui` | the walkthrough page | 1. the shared navigation and `static/styles.css` |
| `POST /empirical/session` | open a session for one CVE | 1. the identifier is validated; nothing is fetched yet |
| `POST /empirical/session/{sid}/evidence` | collect the evidence bundle | 1. the evidence module fetches the advisory, the fix code, and the referenced pages; 2. contamination is stripped; 3. the summary is returned |
| `GET /empirical/session/{sid}/evidence/details` | the identity behind each evidence pill | 1. the stored, already-stripped bundle; nothing is fetched. Answers 403 when `UI_SHOW_EVIDENCE_DETAILS` is false under USER |
| `POST /empirical/session/{sid}/step` | execute the next step | 1. the closed vocabulary; 2. for a model step, the constrained oracle, carrying the derivation progress and the evidence cursor; 3. the audit record and journey event |
| `GET /empirical/session/{sid}` | full session state | 1. the session: layers, audit trail, `evidence_cursor`, `cursor_history` |
| `GET /empirical/session/{sid}/chain` | the chain, root first | 1. the derived layers; 2. the verifier, once the derivation is complete |
| `GET /empirical/notation` | the notation reference, rendered | 1. `EMPIRICAL_NOTATION.md`, converted to HTML at request time, with the shared navigation |

### Manual router (`/manual`)

| Endpoint | Purpose | Files and resources, in order of access |
|---|---|---|
| `GET /manual` | this manual, rendered | 1. `ADMIN_MANUAL.md`, converted to HTML at request time, with the shared navigation |
| `GET /manual/download` | this manual, as a file | 1. `ADMIN_MANUAL.md`, served as a download |
| `GET /glossary` | the glossary, rendered | 1. `GLOSSARY.md`, converted to HTML at request time, with the shared navigation |
| `GET /glossary/download` | the glossary, as a file | 1. `GLOSSARY.md`, served as a download |

### Terminal scripts

Pipeline scripts take directory arguments (`--corpus-dir`, `--slots-dir`,
`--fills-dir`, `--chains-dir`, `--evidence-chains-dir`) so a run is described
by its command line rather than by environment variables; an omitted argument
keeps the configured default. The three multi-round generating scripts
(`run_slot_filling.py`, `run_chain_generation.py`, `run_evidence_chain.py`)
also accept `--top-up` and `--plan`: with `--top-up` the round or repeat count
is read as a per-unit TARGET, and only the shortfall (the target minus the
outputs already stored for that unit) is generated, so a run interrupted by
timeouts is completed by re-running the same command; `--plan` prints the
shortfall and exits without generating. The unit is the CVE for filling and
for evidence chains, and the slot-matrix for slots-based chains.

| Script | Purpose | Files and resources, in order of access |
|---|---|---|
| `run_slot_generation.py N` | next N empty forms from the preselected 1000 | 1. `data/draw_list.csv`; 2. `SLOTS_OUTPUT_DIR/_index.json` for resume state; 3. per CVE, the `POST /slots/generate` sequence; 4. appends `SLOTS_OUTPUT_DIR/batch_log.jsonl` |
| `run_slot_filling.py [--all-generated \| --cve ... \| --from-draw N] [--rounds R] [--limit N] [--mock]` | batch-fill forms, R independent rounds per CVE (R>=2 for determinism) | 1. the target CVEs (generated index, an explicit list, or the draw list); 2. per CVE per round, the `POST /fill/generate` sequence, storing each fill separately; 3. appends `FILL_OUTPUT_DIR/fill_log.jsonl` |
| `run_chain_generation.py paths [--repeat k] [--mock] [--no-verify] [--temperature t]` | chains from slot documents, empty or filled | 1. each named slot document (a directory picks up both `candidate_slots_*` empty forms and `filled_*` filled forms; a filled form conditions the chain on the model's slot answers); 2. evidence bundle and the model (or the mock); 3. the verifier unless disabled; 4. appends to the CVE's cumulative chains file, grouped by slot-matrix |
| `run_identicality.py [--chains-dir d] [--cve id ...] [--out-json f] [--out-csv f] [--exclude-mock]` | identicality metrics over chains files | 1. the chains directory; 2. writes the JSON and CSV outputs when named |
| `run_fill_identicality.py [--fills-dir d] [--chains-dir d] [--cve id ...] [--out-json f] [--out-csv f] [--no-impact]` | fill-level determinism metrics over stored fill runs | 1. the fills directory; 2. the chains directory for the impact association unless disabled; 3. writes the JSON and CSV outputs when named |
| `run_evidence_chain.py [--all-generated \| --cve ... \| --from-draw N] [--rounds R] [--limit N] [--mock] [--corpus-dir d] [--slots-dir d] [--evidence-chains-dir d]` | evidence-based chains, R rounds per CVE | 1. the target CVEs and their evidence; 2. the model (or mock); 3. appends the cumulative evidence-chains file and `evidence_chain_log.jsonl` |
| `run_cross_similarity.py [--fills-dir d] [--chains-dir d] [--evidence-chains-dir d] [--slots-chain-source all-chains\|pinned-fill] [--out-json f] [--out-csv f] [--pins-out f]` | pin one chain per path per CVE and compare | 1. the two chain directories (and the fills directory under pinned-fill); 2. writes the per-CVE table, summary, and pin selections |
| `run_baseline.py` | replay the original generator over the catalogue | 1. the catalogue; 2. per CVE, the full `POST /generate` sequence; 3. writes under `RESULTS_DIR` |
| `run_pipeline.py --path {dimension\|evidence\|both} [--cves N] [--rounds R] [--exp-cves N] [--metric-cves N] [--metric-rounds R] [--top-up] [--plan] [--mock] [--no-reconcile] [--purge-invalid] [dir overrides] [--results-dir d] [--keep-going]` | the whole experiment for either chain-generation path, or both plus the cross-path comparison, as one command | 1. shells out to the step scripts above in the documented order, printing each command; 2. writes the metric outputs under the results directory |
| `run_reconcile.py [--check] [--purge] [--delete] [--slots-dir d] [--fills-dir d]` | rebuild the slot and fill indexes from the files on disk, report divergences, and optionally quarantine files that fail their prerequisites | 1. treats the stored files as the source of truth; 2. never creates or edits a data document |

## 6. Data directories at a glance

| Directory | Content |
|---|---|
| `data/` | the pinned research inputs: the dimension registry, the crosswalk, the 1000-CVE draw list, the exclusion set, and the selection provenance |
| `slots_out/` | empty forms, their index, and the batch log |
| `slots_filled/` | fill runs and their index |
| `chains_out/` | cumulative per-CVE chains files |
| `rdf_out/` | the catalogue and the RDF graph and shapes the explorer serves |
| `logs/`, `results/` | journey logs, baseline and identicality outputs |

## 7. Troubleshooting

Three checks resolve most issues. First, if generated forms report a
`record_source` on the GitHub mirror when a local corpus is expected,
confirm the corpus really sits at the resolved `SLOTS_CORPUS_DIR` shown at
`/config`, in the `<year>/<bucket>xxx/` layout; on Windows a Git-Bash path is
translated automatically, and a missing file is the usual cause. Second, if
external configuration seems ignored, confirm a TOML parser is available to
the interpreter that runs uvicorn. Third, if fills or chains run without
advisory and code evidence, check `EVIDENCE_FETCH_ENABLED` and the
per-feature switches `FILL_USE_EVIDENCE` and `CHAIN_USE_EVIDENCE` at
`/config`; each run's own provenance block records the evidence condition it
actually ran under, so an already-produced run can always be audited after
the fact.
