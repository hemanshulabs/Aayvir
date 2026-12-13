# External model evaluation

All eight saved development families now have a measured result on a separate capture or test split. The table includes the newest available cross-capture evidence. Model activation still follows the thresholds in `config/model_validation.yaml`.

| Family | External evidence | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: |
| Reconnaissance | [ToN-IoT scanning](../reports/reconnaissance_scanning-ton-iot.json) | 0.0045 | 0.0036 | 0.0040 |
| Brute force | [CSE-CIC-IDS2018, February 14](../reports/brute-force-cse-2018.json) | 0.0906 | 0.0006 | 0.0011 |
| DoS | [ToN-IoT DoS](../reports/dos-ton-iot.json) | 0.0440 | 0.0623 | 0.0515 |
| DDoS | [CIC-DDoS2019 Portmap](../reports/ddos-cic-ddos2019-portmap.json) | 0.0697 | 0.0577 | 0.0632 |
| DDoS | [ToN-IoT DDoS](../reports/ddos-ton-iot.json) | 0.0473 | 0.0639 | 0.0544 |
| Web attacks | [CSE-CIC-IDS2018, February 22](../reports/web-attacks-cse-2018.json) | 0.0104 | 0.0912 | 0.0187 |
| Web attacks | [ToN-IoT XSS](../reports/web_attacks-ton-iot.json) | 0.9883 | 0.0495 | 0.0943 |
| Botnet | [CTU-13 scenario 11](../reports/ctu13-botnet-scenario-11.json) | 0.0000 | 0.0000 | 0.0000 |
| Infiltration | [CIC-IDS2017, recorded development run](MODEL_REPORT.md) | 0.0002 | 0.4722 | 0.0004 |
| Exploitation | [CIC-IDS2017 Heartbleed subset](../reports/exploitation-cic-ids2017-heartbleed.json) | 0.00002 | 0.2727 | 0.00003 |

The exploitation check includes 11 Heartbleed positives. The ToN-IoT web check covers XSS. The Portmap result covers one attack subtype. The same DDoS artifact scored 0.8595 F1 on the original CIC-IDS2017 gate, so it remains available for the development demo. Its external performance varies substantially by capture.

## Retraining

Four development candidates were trained using the original algorithm selection rule. Candidate selection used the training dataset's validation split. External evaluation used CIC-IDS2017. All four remain inactive after failing the configured external gate.

| Family | Training corpus | Internal F1 | External precision | External F1 |
| --- | --- | ---: | ---: | ---: |
| Brute force | CSE-CIC-IDS2018 February 14 | 0.9986 | 0.0310 | 0.0065 |
| DoS | ToN-IoT | 0.9857 | 0.0449 | 0.0365 |
| Reconnaissance | ToN-IoT | 0.9921 | 0.0210 | 0.0402 |
| Web attacks | ToN-IoT | 0.9806 | 0.0586 | 0.1103 |

The [dataset inventory](DATASET_INVENTORY.md) records the sources and checksums. Use `scripts/evaluate_saved_model.py --help` to reproduce the saved-model evaluations. The evaluator removes exact contracted feature-and-label overlap with the training source before computing metrics.

## Pooled capture experiment

The eight `dev-20261213-pooled.1` candidates were trained on multiple development captures. Algorithm selection used the worst F1 across validation folds that each excluded an entire development capture. The final fit gave each sampled source and class equal weight. A separate holdout was scored after selection. Exact shared feature vectors were removed from each evaluation partition even when the labels differed.

| Family | Holdout | Positives | Worst validation F1 | Holdout precision | Holdout F1 |
| --- | --- | ---: | ---: | ---: | ---: |
| Reconnaissance | [ToN-IoT scanning](../reports/pooled-reconnaissance_scanning.json) | 4,420 | 0.0004 | 0.1899 | 0.3137 |
| Brute force | [ToN-IoT password proxy](../reports/pooled-brute_force.json) | 15,218 | 0.0004 | 0.9044 | 0.1568 |
| DoS | [CSE-CIC-IDS2018 February 15](../reports/pooled-dos.json) | 50,397 | 0.0043 | 0.1941 | 0.2647 |
| DDoS | [CIC-DDoS2019 Portmap](../reports/pooled-ddos.json) | 970 | 0.0215 | 0.0484 | 0.0663 |
| Web attacks | [CSE-CIC-IDS2018 February 23](../reports/pooled-web_attacks.json) | 304 | 0.0077 | 0.0188 | 0.0370 |
| Botnet | [CTU-13 scenario 7](../reports/pooled-botnet.json) | 63 | 0.0067 | 0.0759 | 0.1058 |
| Infiltration | [CSE-CIC-IDS2018 February 28](../reports/pooled-infiltration.json) | 41,469 | 0.0005 | 0.1109 | 0.1234 |
| Exploitation | [CIC-IDS2017 Heartbleed](../reports/pooled-exploitation.json) | 11 | 0.7459 | 0.0001 | 0.0001 |

Some holdouts were used to score earlier models. The new models used them only for the listed holdout scores. The ToN-IoT password category is broader than brute force and is ineligible for activation evidence. Several tests cover a single subtype or a small positive class.

All eight candidates failed the unchanged 0.70 precision and F1 requirements. The original DDoS demo model remains the only active model. Reproduce the experiment with `scripts/train_capture_candidates.py` and `config/capture_validation.yaml`. Use a new candidate version and output paths for a new run.
