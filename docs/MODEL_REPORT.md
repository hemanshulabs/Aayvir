# Development Model Report

Generated: 2026-12-13T12:47:29.117548+00:00

This report is generated from the model metadata produced by the latest declared
training manifest. Development artifacts do not establish dataset provenance or
production readiness. Only models listed in `config/active_models.yaml` are routed.

## Training and selection procedure

Each family is trained as a binary family-versus-benign classifier. Contracted rows
are cleaned and exact feature/label duplicates removed before a deterministic
stratified train/validation/test split. Class weighting is applied only while fitting
candidate estimators. Candidate algorithms are selected by validation F1, with
validation precision as the tie-breaker; the selected candidate is evaluated once on
the untouched test partition and, when declared, an external dataset. Selection
uses validation F1; within the declared F1 tolerance it prefers the simpler model
and then higher validation precision.

## Family results

| Family | Selected algorithm | Validation P / F1 | Test P / F1 | External P / F1 | External source | Gate | Runtime status |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| reconnaissance_scanning | hist_gradient_boosting | 0.9363 / 0.9406 | 0.9378 / 0.9400 | 0.8142 / 0.8712 | unsw_nb15 | passed | active_development |
| brute_force | hist_gradient_boosting | 0.9780 / 0.9849 | 0.9768 / 0.9856 | 0.1836 / 0.0010 | cse_cic_ids2018 | failed | inactive |
| dos | hist_gradient_boosting | 0.8687 / 0.7521 | 0.8812 / 0.7649 | 0.7362 / 0.7246 | unsw_nb15 | passed | active_development |
| ddos | logistic_regression | 0.9995 / 0.9998 | 0.9997 / 0.9999 | 0.8752 / 0.8595 | cic_ids2017 | passed | active_development |
| web_attacks | hist_gradient_boosting | 0.2357 / 0.3769 | 0.2031 / 0.3242 | 0.5670 / 0.5923 | cse_cic_ids2018 | failed | inactive |
| botnet | hist_gradient_boosting | 0.8796 / 0.9326 | 0.8506 / 0.9145 | 0.0000 / 0.0000 | cse_cic_ids2018 | failed | inactive |
| infiltration | decision_tree | 0.3036 / 0.4125 | 0.2993 / 0.4076 | 0.0002 / 0.0004 | cic_ids2017 | failed | inactive |
| exploitation | hist_gradient_boosting | 0.9293 / 0.9303 | 0.9275 / 0.9287 | 0.7834 / 0.8507 | unsw_nb15 | passed | active_development |

## Candidate benchmark results

Candidate metrics below use validation partitions only. Test metrics are not used
to select the algorithm.

### reconnaissance_scanning

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.2892 | 0.9925 | 0.4479 |
| decision_tree | 0.8677 | 0.9842 | 0.9223 |
| random_forest | 0.7653 | 0.9786 | 0.8589 |
| hist_gradient_boosting | 0.9363 | 0.9450 | 0.9406 |

Selected: `hist_gradient_boosting`. Candidate gate: passed. Runtime status: `active_development`.

Training source: `data/raw/OneDrive_1_30-09-2026/UNSW_NB15_training-set.csv`  
SHA-256: `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA`  
Source provenance verified: `False`  
Train / validation / test rows: 28047 / 9350 / 9350

External evaluation source: `data/raw/OneDrive_1_30-09-2026/UNSW_NB15_testing-set.csv`  SHA-256: `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559`  Exact contracted overlap removed: 1532 rows.

### brute_force

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.4143 | 0.9581 | 0.5784 |
| decision_tree | 0.9467 | 0.9966 | 0.9710 |
| random_forest | 0.9473 | 0.9953 | 0.9707 |
| hist_gradient_boosting | 0.9780 | 0.9919 | 0.9849 |

Selected: `hist_gradient_boosting`. Candidate gate: failed. Runtime status: `inactive`.

Training source: `data/raw/MachineLearningCSV/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv`  
SHA-256: `52B8692AE8C7D2ED04671FE2B98335693C0A92C7AB157D8C8B534D6523080851`  
Source provenance verified: `False`  
Train / validation / test rows: 188169 / 62723 / 62724

Activation gate reasons: external precision below threshold; external F1 below threshold.

External evaluation source: `data/raw/cse-cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`  SHA-256: `ACFF8BC61376EE031D80878EE6099E0B1A87A1BD711D8068298421418C9F8147`  Exact contracted overlap removed: 211 rows.

### dos

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.0796 | 0.3424 | 0.1292 |
| decision_tree | 0.3288 | 0.9308 | 0.4860 |
| random_forest | 0.3134 | 0.9654 | 0.4732 |
| hist_gradient_boosting | 0.8687 | 0.6630 | 0.7521 |

Selected: `hist_gradient_boosting`. Candidate gate: passed. Runtime status: `active_development`.

Training source: `data/raw/OneDrive_1_30-09-2026/UNSW_NB15_training-set.csv`  
SHA-256: `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA`  
Source provenance verified: `False`  
Train / validation / test rows: 26476 / 8826 / 8826

External evaluation source: `data/raw/OneDrive_1_30-09-2026/UNSW_NB15_testing-set.csv`  SHA-256: `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559`  Exact contracted overlap removed: 1508 rows.

### ddos

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.9995 | 1.0000 | 0.9998 |
| decision_tree | 0.9999 | 0.9999 | 0.9999 |
| random_forest | 0.9999 | 1.0000 | 1.0000 |
| hist_gradient_boosting | 0.9999 | 1.0000 | 0.9999 |

Selected: `logistic_regression`. Candidate gate: passed. Runtime status: `active_development`.

Training source: `data/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv`  
SHA-256: `A5F4A1C2689E0AA6566C03A58466DE9C407C0BE0CBD3CC69306544026611BE04`  
Source provenance verified: `False`  
Train / validation / test rows: 207023 / 69008 / 69008

External evaluation source: `data/raw/MachineLearningCSV/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`  SHA-256: `6FF1580F5F81C0AE28A26F7631721018577F5F7C5E0FEAC28B795FCFE7B411EE`  Exact contracted overlap removed: 17 rows.

### web_attacks

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.0036 | 0.7121 | 0.0071 |
| decision_tree | 0.0305 | 0.9394 | 0.0590 |
| random_forest | 0.0440 | 0.9545 | 0.0842 |
| hist_gradient_boosting | 0.2357 | 0.9394 | 0.3769 |

Selected: `hist_gradient_boosting`. Candidate gate: failed. Runtime status: `inactive`.

Training source: `data/raw/cse-cic-ids2018/Thursday-22-02-2018_TrafficForML_CICFlowMeter.kaggle.csv`  
SHA-256: `DA33C927018274F9D49B145BAA00E4CE0526C25B3B890B34C489E247B5E24544`  
Source provenance verified: `False`  
Train / validation / test rows: 439425 / 146476 / 146476

Activation gate reasons: internal precision below threshold; internal F1 below threshold; external precision below threshold; external F1 below threshold.

External evaluation source: `data/raw/cse-cic-ids2018/Friday-23-02-2018_TrafficForML_CICFlowMeter.csv`  SHA-256: `D0A7F5059D9823B6E9B392B759E306481A3502D190DEA7A1B5502AE079EA069B`  Exact contracted overlap removed: 68117 rows.

### botnet

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.0166 | 0.9962 | 0.0327 |
| decision_tree | 0.8590 | 0.9887 | 0.9193 |
| random_forest | 0.8590 | 0.9887 | 0.9193 |
| hist_gradient_boosting | 0.8796 | 0.9925 | 0.9326 |

Selected: `hist_gradient_boosting`. Candidate gate: failed. Runtime status: `inactive`.

Training source: `data/raw/MachineLearningCSV/MachineLearningCVE/Friday-WorkingHours-Morning.pcap_ISCX.csv`  
SHA-256: `53A41C24D570EA83B7AC55B2E94DF94E7A8216AEB80A2AF0246B6BC8BB543000`  
Source provenance verified: `False`  
Train / validation / test rows: 87090 / 29030 / 29030

Activation gate reasons: external precision below threshold; external F1 below threshold.

External evaluation source: `data/raw/cse-cic-ids2018/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv`  SHA-256: `D96F38E7496ABA83475031E6FB8C6FDF1ABF6AA1B71325A917798F3C7DE93DE1`  Exact contracted overlap removed: 1498 rows.

### infiltration

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.2574 | 0.8262 | 0.3925 |
| decision_tree | 0.3036 | 0.6433 | 0.4125 |
| random_forest | 0.3388 | 0.5192 | 0.4100 |
| hist_gradient_boosting | 0.8821 | 0.0763 | 0.1405 |

Selected: `decision_tree`. Candidate gate: failed. Runtime status: `inactive`.

Training source: `data/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`  
SHA-256: `B0534C5D7D8B41E03DF71C6966C995D116A8ED28E61F377C8B14CDF5D28F4EDF`  
Source provenance verified: `False`  
Train / validation / test rows: 135114 / 45038 / 45039

Activation gate reasons: internal precision below threshold; internal F1 below threshold; external precision below threshold; external F1 below threshold.

External evaluation source: `data/raw/MachineLearningCSV/MachineLearningCVE/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`  SHA-256: `6BCDA3857C2504676034E3EA57762D38393CC734CB377A726BD5CB153961B1B5`  Exact contracted overlap removed: 907 rows.

### exploitation

| Candidate | Validation precision | Validation recall | Validation F1 |
| --- | ---: | ---: | ---: |
| logistic_regression | 0.3791 | 0.4603 | 0.4158 |
| decision_tree | 0.6781 | 0.9594 | 0.7946 |
| random_forest | 0.6876 | 0.9816 | 0.8087 |
| hist_gradient_boosting | 0.9293 | 0.9313 | 0.9303 |

Selected: `hist_gradient_boosting`. Candidate gate: passed. Runtime status: `active_development`.

Training source: `data/raw/OneDrive_1_30-09-2026/UNSW_NB15_training-set.csv`  
SHA-256: `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA`  
Source provenance verified: `False`  
Train / validation / test rows: 36054 / 12018 / 12018

External evaluation source: `data/raw/OneDrive_1_30-09-2026/UNSW_NB15_testing-set.csv`  SHA-256: `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559`  Exact contracted overlap removed: 1505 rows.

## Interpretation and limitations

- These are binary family-versus-benign models, not a single calibrated eight-class model.
- Scores from independently trained family models may not be comparable across families.
- A high score on one held-out capture does not establish performance on live or novel traffic.
- All artifacts remain development-only while source acquisition provenance is unverified.
- Families without an external evaluation remain inactive under the current gate.
- Scenarios in this project vary flow features in simulation and do not emit attack traffic.
