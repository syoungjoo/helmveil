# HelmVeil

HelmVeil is a de-identification tool that replaces sensitive information in configuration files with pseudonyms before an LLM checks a Helm chart for security misconfigurations. The pseudonyms keep the meaning needed for that check: credential strength, IP subnet relations and the command structure of scripts.

This repository contains the implementation used in the experiments. The dataset is not included; its sources are listed under [Dataset](#dataset). 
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
| `src/ablation.py` | Additional controls: HelmVeil without the strength suffix under a matched prompt, and a local check without an LLM |
| `src/robustness.py` | Robustness checks without LLM calls (charts with filled values, stricter leakage definition, accuracy of the suffix) |
| `src/analyze.py`, `src/plot.py` | Confidence intervals and figure |
| `src/llm.py` | `claude` CLI calls and response cache |
| `data/neutral_cmds.txt` | List of common shell commands excluded when judging script leakage |

## Dataset

The dataset is not included in this repository. The experiments used 100 evaluation charts and 30 development charts sampled from 15,343 Helm charts collected from these public sources:

- [Artifact Hub](https://artifacthub.io)
- [The Stack v3](https://huggingface.co/datasets/HuggingFaceCode/stack-v3-train)

## Names in the code

| Paper | Condition name in the code | Description |
|---|---|---|
| Original | `raw` (`raw2` for the repeated run) | Original files without de-identification |
| Netconan | `csl_rule` | **Extended version**: Netconan's IP address anonymization plus static rules for Helm charts. Reimplemented from a rule specification; not the code of the original tool |
| Troubleshoot | `ts_json` | Default rules of Troubleshoot 0.135.2 applied to both the YAML and its JSON conversion |
| HelmVeil | `helmveil` | Proposed technique |
| w/o suffix | `hv_nosem_ctl` | HelmVeil without the strength suffix. The prompt differs from `helmveil` only in the description of the suffix |
| Local check | `rule` | No LLM: objects are judged from the pseudonyms in the HelmVeil output |

`hv_nosem` is an earlier version of the ablation whose prompt also omits other parts of the pseudonym description; the paper reports `hv_nosem_ctl` instead. `netconan` in the code is the unmodified tool. It is not reported in the paper and differs from "Netconan" in the paper.

## Reproducing the experiments

Place the binaries of Troubleshoot 0.135.2 (`support-bundle`), Helm 3.16.4 and Trivy 0.77.0 at `.tools/support-bundle`, `.tools/helm` and `.tools/trivy`. `detect.py`, `extra.py detect`, `ablation.py` and `label.py` call an LLM through a logged-in `claude` CLI and consume usage.

First build the dataset in `data/` from a folder of collected charts with an index file `charts.tsv`:

```bash
.venv/bin/python src/sample.py <collection folder>
mkdir -p data/trivy_test
ls data/test | xargs -I{} sh -c '.tools/trivy config -q --skip-check-update --misconfig-scanners kubernetes --format json data/test/{} > data/trivy_test/{}.json'
.venv/bin/python src/label.py test
```

Then run the evaluation:

```bash
mkdir -p results
.venv/bin/python src/privacy.py test
.venv/bin/python src/detect.py test raw,raw2,netconan,csl_rule,helmveil,hv_nosem
.venv/bin/python src/extra.py privacy test
.venv/bin/python src/extra.py detect test
.venv/bin/python src/ablation.py detect test
.venv/bin/python src/analyze.py
.venv/bin/python src/robustness.py
.venv/bin/python src/plot.py
```
