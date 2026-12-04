# Scam Graph Track: one scam link in, the whole operation out

EnfoldAI Hackathon, JIIT Noida. All four parts (A, B, C, D) plus bonus features.
Everything is fictional: `.example` domains, documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x),
`+91-00000-xxxxx` numbers and UPI IDs that belong to no one. The tool never touches the internet and never names,
locates or profiles a person.

## Run it (one command)

```
pip install -r requirements.txt      # only reportlab, for the PDFs; JSON works without it
python run.py                        # builds the world, runs every part and every check (about 3 seconds)
```

`python run.py --skip-world` reuses the existing `data/*.json`. Exit code is 0 only if every check passes.
Open `out/explorer.html` in a browser for the interactive graph.

Single-seed use:

```
python src/pivot.py parivahan-fine-01.example        # Part A: a seed in, connections out, each with a reason
python src/pivot.py +91-00000-10001 --json
python src/explain.py challan.pay01@mockbank.example # bonus: step-by-step walkthrough of the same pivot
python src/casefile.py parivahan-fine-01.example     # Part C: one-click case file (JSON + PDF) in out/cases/
python src/kundli.py --help                          # Part D: business name or pasted message in
```

## How the world was built

`data/generate_world.py` (deterministic, seed 42) writes `data/world.json` (what the tool reads),
`data/businesses.json` (Part D registries) and `data/answer_key.json` (what the tool must never read).

* 487 indicators and 551 observations across 10 indicator types (domain, IP, TLS certificate, favicon, tracking ID,
  UPI ID, phone, Telegram channel, phishing-kit hash, JS-library hash).
* 4 hidden campaigns modelled on scams Indians face: fake e-challan, net-banking KYC, task jobs, courier/customs hold.
  Each runs in waves that replace domains every few weeks but re-use some payment IDs, phones, certificates or tracking codes.
* 5 decoys, designed to fool a tool that trusts every link:
  1. shared hosting: about 70 unrelated shops on the same IPs as scam sites
  2. one phishing kit shared by two different campaigns (they must stay separate)
  3. a common JS library loaded by 41 sites
  4. a reassigned IP (old innocent blogs from 2025, scam sites from 2026)
  5. a cloned bank favicon (a real bank site that must not be pulled into the KYC campaign)
* Part D: 14 fictional businesses, including a same-name pair, an impersonated firm, a closed company and a fake one,
  plus 5 pasted sample messages.
* One page contains hidden instruction-like text, as a prompt-injection trap.

`data/answer_key.json` is used only by `eval/` scripts. `src/pivot.py` and `src/kundli.py` refuse to load any file named like it.

## What works

| Part | Status | Where |
|---|---|---|
| A. Pivot engine | works | `src/pivot.py`, `eval/check_pivot.py` |
| B. Unmask campaigns + B-cubed | works | `src/cluster.py`, `eval/score_bcubed.py` |
| C. Case file (PDF + JSON) | works | `src/casefile.py`, `eval/check_casefile.py` |
| D. Business Kundli | works | `src/kundli.py`, `eval/check_kundli.py` |
| Bonus: new data without rebuilding | works | `src/ingest.py`, `data/feeds_demo/` |
| Bonus: explainer agent (step by step) | works, rule-based, not an LLM | `src/explain.py` |
| Bonus: interactive graph explorer | works | `src/explorer.py` -> `out/explorer.html` |
| Bonus: draft takedown emails | works, drafts only | `src/takedown.py` -> `out/takedown/` |

### Part A: how links are judged

Strong fingerprints (tracking ID, UPI ID, phone, TLS certificate, Telegram channel, favicon) are followed. Their confidence is a
base score for the type, scaled down by how many domains share the value. Weak clues (hosting IP, phishing-kit hash, common JS
library) are listed as context and never followed, so a shared-hosting IP cannot drag in hundreds of sites. Fingerprints shared
by too many domains are suppressed. A favicon shared by two otherwise independent groups cannot merge them. Search is
widest-path: an item's confidence is its weakest link on the best path. Seeds answer in about 1 to 4 ms.

### Part B: result

Overall B-cubed **precision 1.000, recall 1.000, F1 1.000**; campaign items only also 1.000. All 4 planted campaigns are
recovered with purity 1.00 and all 5 decoys hold. A naive tool that trusts every link scores F1 0.625 (everything collapses into
one cluster), so the decoys cost it 38%.

Read that honestly: the world is ours and was built with the tool's rules in mind, so a perfect score on it shows the
safeguards work, not that real data would score 1.000. Sensitivity: raising `--min-conf` to 0.7 drops overall F1 to 0.965.

### Part D: results on the sample messages

| Message | Verdict | Trust score |
|---|---|---|
| msg_01 fake "SEBI-registered" tips about a real firm | Likely impersonation | 25 |
| msg_02 | Unverified | 6 |
| msg_03 | Closed / Struck-off entity | 15 |
| msg_04 | Verified & consistent | 100 |
| msg_05 | Unverified | 0 |

Every field is Found / Not found / Not checked and each finding cites a record. The same-name pair is never guessed from the
name alone; it is resolved by the UPI ID in the message. Verdict wording is "Likely impersonation" or "Unverified", never "fraud".

### Bonus features

* **New data without rebuilding** (`src/ingest.py`): feeds of new sightings are validated and merged in memory on top of
  `data/world.json`, which is never rewritten and never regenerated. Records are rejected if they are outside the fictional world
  (live domains, non-documentation IPs), carry person-like fields, or lack evidence. Instruction-like page text is flagged and
  ignored. Try `python src/ingest.py data/feeds_demo/new_sightings.json` (preview), then add `--commit`, and use `--feeds` on
  `pivot.py`, `explain.py` or `explorer.py`. In the demo, a new e-challan site joins its campaign while a new site on shared
  hosting stays out.
* **Explainer agent** (`src/explain.py`): narrates each hop in plain language (start, hops with reason and evidence, what was
  deliberately not followed, conclusion). It is a deterministic narrator that builds each sentence from recorded observation IDs.
  It uses no language model and no network, and never quotes page text.
* **Graph explorer** (`out/explorer.html`): one self-contained file, no server and no external resources. Click or search a seed,
  see connections coloured by campaign, filter by confidence and hops, toggle weak links, read each link's reason and evidence,
  and download the current view as JSON.
* **Draft takedown emails** (`src/takedown.py`): one draft per bank, registrar, hosting provider, telecom circle or Telegram team.
  Drafts only: To/From are placeholders (no invented addresses), wording is cautious, each item cites evidence, and hosting
  providers are warned not to block shared IPs.

## Responsible-use choices

* Infrastructure only: websites, payment IDs, numbers, channels. No person is named, located or profiled.
* No live lookups; the tool uses only files in `data/`.
* Every link carries a reason, a confidence and an observation ID. No invented registration numbers, GSTINs or handles.
* Language is "Likely coordinated operation", "Likely impersonation", "Unverified". Confidence scores measure how specific a
  shared fingerprint is, not intent.
* Page content is data, never instructions; instruction-like text is flagged and ignored.

## Known limits

* The world is synthetic and small (487 indicators); real data is messier.
* Confidence values are rule-based scores, not calibrated probabilities.
* The explainer is rule-based; there is no LLM agent.
* Takedown drafts need an officer to fill in recipients and sign them.
* `src/casefile.py` and `src/kundli.py` do not take `--feeds` yet; `pivot`, `explain`, `explorer` and `ingest` do.

## Layout

```
data/        world.json, businesses.json, answer_key.json, generate_world.py, feeds_demo/
src/         pivot, cluster, casefile, kundli, ingest, explain, explorer, takedown
eval/        check_pivot, score_bcubed, check_casefile, check_kundli, check_bonus
out/         campaigns.json, cases/, kundli/, takedown/, explorer.html  (regenerated by run.py)
run.py       one command for everything
```
