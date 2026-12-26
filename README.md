# HelmVeil

HelmVeil is a de-identification technique that replaces sensitive information in configuration files with pseudonyms before an LLM checks a Helm chart for security misconfigurations. The pseudonyms keep the meaning needed for that check: credential strength, IP subnet relations and the command structure of scripts.

This repository contains the implementation and the dataset used in the experiments. LLM responses, experiment results and the paper draft are not included.

## Usage

Tested with Python 3.12.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

Run the following from `src/`. The input is `{file name: content}`, with the file names `Chart.yaml`, `values.yaml` and `manifests.yaml` (the rendered output).

```python
from proposed import helmveil

files = {'values.yaml': 'db:\n  password: changeme\n  host: 10.1.2.3\n'}
masked, vault = helmveil(files)
print(masked['values.yaml'])                  # content to send to the LLM
print(vault.restore(masked['values.yaml']))   # restore with the vault
```

- `vault` holds the original values, so never send it outside your organization.
- `SALT` in `src/common.py` is a fixed value for reproducing the experiments. Replace it with a private value in real use.

## Files

| File | Description |
|---|---|
| `src/proposed.py` | HelmVeil, the proposed technique |
| `src/baselines.py` | Baselines: unmodified Netconan 0.15.0 (`netconan`) and Netconan extended to Helm charts (`csl_rule`) |
| `src/extra.py` | Additional baseline: default redactors of Troubleshoot 0.135.2 (uses the public binary) |
| `src/common.py` | Position-based edits, YAML traversal, pseudonym vault |
| `src/sample.py` | Sampling of the charts (30 dev, 100 test) |
| `src/label.py` | Ground truth for sensitive information, from the consensus of two LLMs |
| `src/privacy.py` | Evaluation of leakage, over-masking and restoration |
| `src/detect.py` | Misconfiguration detection with Claude Haiku and Sonnet |
| `src/analyze.py`, `src/plot.py` | Confidence intervals and figure |
| `src/llm.py` | `claude` CLI calls and response cache |

## Dataset

| Path | Description |
|---|---|
| `data/test/`, `data/dev/` | 100 evaluation charts and 30 development charts. Each folder has `Chart.yaml`, `values.yaml` and `manifests.yaml` (rendered with Helm 3.16.4) |
| `data/test.json`, `data/dev.json` | Index: chart source, name, length, and whether it contains a Secret |
| `data/test_labels.json`, `data/dev_labels.json` | Sensitive-information ground truth: line, type and value of each item. `consensus` holds the items both models marked; `union` holds the lines at least one of them marked |
| `data/trivy_test/`, `data/trivy_dev/` | Trivy 0.77.0 results on the original charts, used as ground truth for structural misconfigurations |
| `data/neutral_cmds.txt` | Common commands excluded when judging script leakage |

- The charts were sampled from 15,343 charts collected from public repositories (Artifact Hub and The Stack v3). The full collection is not included.
- HelmVeil was developed on the dev charts only. Do not tune a technique on the test charts.
- The files are kept byte-for-byte as used in the experiments, so text inside them is not translated.
- In 14 test charts (004, 007, 017, 038, 039, 048, 050, 053, 060, 063, 083, 087, 094, 099) the chart does not render with its default values. For these, `values.yaml` is a small override file written during collection that fills the required empty values with placeholders (`zzfill` or `{}`). Its first line is a Korean comment meaning "rendering with default values failed -> filled the empty values named in the error with temporary values: <keys>".
- **The charts contain names, e-mail addresses, passwords and private keys written by their authors or generated during rendering, and the label files list these values.** Each chart remains under its own license. Review both points before making this repository public.

## Names in the paper and in the code

| Paper | Condition name in the code | Description |
|---|---|---|
| Original | `raw` (`raw2` for the repeated run) | Original files without de-identification |
| Netconan | `csl_rule` | **Extended version**: Netconan's IP address anonymization plus static rules for Helm charts. Reimplemented from a rule specification; not the code of the original tool |
| Troubleshoot | `ts_json` | Default rules of Troubleshoot 0.135.2 applied to both the YAML and its JSON conversion |
| HelmVeil | `helmveil` | Proposed technique |
| w/o suffix | `hv_nosem` | HelmVeil without the strength suffix |

`netconan` in the code is the unmodified tool. It is not reported in the paper and differs from "Netconan" in the paper.

## Reproducing the experiments

Place the binaries of Troubleshoot 0.135.2 (`support-bundle`), and of Helm 3.16.4 and Trivy 0.77.0 if you rebuild the dataset, at `.tools/support-bundle`, `.tools/helm` and `.tools/trivy`. `detect.py`, `extra.py detect` and `label.py` call an LLM through a logged-in `claude` CLI and consume usage.

```bash
mkdir -p results
.venv/bin/python src/privacy.py test
.venv/bin/python src/detect.py test raw,raw2,netconan,csl_rule,helmveil,hv_nosem
.venv/bin/python src/extra.py privacy test
.venv/bin/python src/extra.py detect test
.venv/bin/python src/analyze.py
.venv/bin/python src/plot.py
```

The dataset is already in `data/`, so the steps below are not needed. They rebuild it from the full collection (a folder with `charts.tsv`) and **overwrite `data/`**.

```bash
.venv/bin/python src/sample.py <collection folder>
mkdir -p data/trivy_test
ls data/test | xargs -I{} sh -c '.tools/trivy config -q --skip-check-update --misconfig-scanners kubernetes --format json data/test/{} > data/trivy_test/{}.json'
.venv/bin/python src/label.py test
```

## Known limitations

- HelmVeil does not hide all sensitive information. In the experiments 10 of 167 credentials remained, one of which was a base64-encoded private key. Run a secret scanner once more before sending the files.
- The host name after `@` in a connection string may remain.
- A base64 value in a Secret may be restored as plaintext.
- The ground truth comes from LLM consensus and was not reviewed by humans.
