# Dataset source inventory

This inventory records the six named source datasets and the evidence available in
this checkout. The original local files and their checksums are recorded in
[`DATASET_MANIFEST.md`](DATASET_MANIFEST.md). Release matches below identify files by
content. The original acquisition dates and archive receipts for older local copies remain unknown.

| Dataset | Maintainer / source | Version or release | Published file names / organization | License and use notes |
| --- | --- | --- | --- | --- |
| CIC-IDS2017 | [Canadian Institute for Cybersecurity (CIC), UNB](https://www.unb.ca/cic/datasets/ids-2017.html) | 2017 collection; the source page does not identify a numbered release | Official page offers `GeneratedLabelledFlows.zip` and `MachineLearningCSV.zip`; weekday captures/flows are also described. Exact downloaded members pending. | Publicly available for research; source page requests citation of its paper. Confirm terms for chosen distribution before redistribution. |
| CSE-CIC-IDS2018 | [CSE and CIC, UNB (AWS source)](https://www.unb.ca/cic/datasets/ids-2018.html) | 2018 collection; no numbered release stated | AWS bucket `s3://cse-cic-ids2018/`; organized by day, with PCAPs, host logs, and per-machine CSV feature files. Exact downloaded members pending. | Page permits redistribution, republication, and mirroring with dataset citation and a link to the AWS dataset page. |
| CIC-DDoS2019 | [CIC, UNB dataset page](https://www.unb.ca/cic/datasets/ddos-2019.html) | 2019 collection | Publisher lists labeled CICFlowMeter CSVs, PCAPs and host logs. Its download form requests contact details and returned a server error on 2026-12-13. | UNB permits use and redistribution with citation of the dataset and associated paper. |
| UNSW-NB15 | [UNSW Canberra, UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | UNSW-NB15; page last updated 2021-06-02 | Page names `UNSW-NB15_1.csv` through `_4.csv`, `UNSW-NB15_GT.csv`, `UNSW-NB15_LIST_EVENTS.csv`, `UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`, and `UNSW-NB15_features.csv`, among other raw artifacts. Exact acquired set pending. | Free use for academic research; commercial use requires agreement with the authors. Cite the listed papers. |
| CTU-13 | [Stratosphere Laboratory dataset page](https://www.stratosphereips.org/datasets-ctu13), [CTU archive index](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/) | CTU-13, 13 scenarios | The maintainer publishes bidirectional flow records. Acquire the labeled flow files for analysis and verify whether they can provide the required directional features. The index also lists a separate executable archive. | The CTU archive index lists CC BY. Cite the source when using the flow records. |
| ToN-IoT | [UNSW Canberra, UNSW Research](https://research.unsw.edu.au/projects/toniot-datasets) | ToN-IoT collection; page last updated 2021-06-02 | Heterogeneous raw and processed network, telemetry, Linux, and Windows data; formats include CSV, PCAP, Zeek logs, TXT and BLG. Record only the subset/files actually acquired. | Free use for academic research; commercial use requires asking the author. Cite the listed papers. |

## Local file manifest

| Dataset | Files found under `data/raw/` | Version / source archive | SHA-256 | Size (bytes) | Schema |
| --- | --- | --- | --- | ---: | --- |
| CIC-IDS2017 | Eight MachineLearningCVE weekday CSVs | Local copy; acquisition archive/date unknown | Per-file values in `DATASET_MANIFEST.md` | 884,645,759 total | 79 columns; `Label`; contract-compatible |
| CSE-CIC-IDS2018 | Two CICFlowMeter day CSVs under `data/` | Local copy; acquisition archive/date unknown | Per-file values in `DATASET_MANIFEST.md` | 436,736,531 total | 80 columns; `Label`; contract-compatible |
| CIC-DDoS2019 | `data/raw/CIC-DDoS2019/03-11-Portmap.csv` | March 11 Portmap flow file from the [Kaggle mirror](https://www.kaggle.com/datasets/rodrigorosasilva/cic-ddos2019-30gb-full-dataset-csv-files), acquired 2026-12-13 | `D0148DA21F3C645B32B21B59386721EDDD497A16E3DE4E2950391E575FCA2E28` | 78,611,080 | CICFlowMeter columns and `Label`, containing BENIGN and Portmap |
| UNSW-NB15 | Officially named training/testing CSVs | Local copy; acquisition archive/date unknown | Per-file values in `DATASET_MANIFEST.md` | 47,673,818 total | 45 columns; `attack_cat` and binary `label`; contract-compatible |
| CTU-13 | `data/raw/CTU-13/capture20110818-2.binetflow.2format` | Official scenario 11 directional flow export, acquired 2026-12-13 | `A78E3A297FD07FE4B9A076A93C94B06732679947D96179EBE662CEC4339374FC` | 26,305,153 | CSV with direction-specific packet and byte counts, `Dur`, and `Label` |
| ToN-IoT | `data/raw/ton-iot/train_test_network.kaggle.csv` | Train Test Network subset from the [Kaggle mirror](https://www.kaggle.com/datasets/arnobbhowmik/ton-iot-network-dataset), acquired 2026-12-13. The file MD5 matches the [Zenodo copy](https://zenodo.org/records/21997233). | `26DDC513552DE36DE6428B2E578EFAED2B57504C716DFBA847CC0109A64E1974` | 29,902,775 | 211,043 network flow rows with binary `label`, attack `type`, and directional packet and byte counts |

### Release identity checks

Using 16 MiB parts, the local February 21 and March 1 CSE-CIC-IDS2018 files
matched the multipart ETags and lengths on the [publisher’s AWS bucket](https://registry.opendata.aws/cse-cic-ids2018/).
The February 14 file was downloaded from that bucket on 2026-12-13 and matched
ETag `46c0f45f8e6fe1edf1f08487448c102f-22`, length 358,223,333 bytes and SHA-256
`ACFF8BC61376EE031D80878EE6099E0B1A87A1BD711D8068298421418C9F8147`.
The February 22 file was downloaded from the [Kaggle mirror](https://www.kaggle.com/datasets/solarmainframe/ids-intrusion-csv)
and matched publisher ETag `2bfbfdc038eb59f60bb725d9f3ede5d7-23`, length 382,636,202
bytes and SHA-256 `DA33C927018274F9D49B145BAA00E4CE0526C25B3B890B34C489E247B5E24544`.
All eight CIC-IDS2017 CSVs matched the SHA-256 and byte lengths of the
[pinned CIC-IDS2017 mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/tree/4e9edfa727f800b6f595bc2ee7420527156562b2).
Both UNSW-NB15 CSVs matched the
[pinned UNSW-NB15 mirror](https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/tree/3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0).
That mirror calls the original files `test.csv` and `train.csv` respectively, so the
comparison used bytes rather than names. The [identity report](../reports/legacy-source-identity.json)
records the ten exact matches. These checks document the content identity of
every original CSV in the project manifest. The original download dates and receipts
for the older local copies could not be reconstructed.

The [new capture identity report](../reports/new-capture-source-identity.json)
records publisher ETag matches for the CSE-CIC-IDS2018 February 15, February 23,
February 28 and March 2 CSVs. It also records the SHA-256 and publisher URL for
the [CTU-13 scenario 7](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-48/)
flow export. All five were acquired on 2026-12-13 for capture-level validation.

When files are added, update the detailed manifest from the exact, unmodified downloaded
archives and extracted files. For every file, record its relative path, acquisition
source and date, release/archive identifier (or `not stated`), SHA-256, byte size,
and observed schema. For tabular files, schema means ordered column names and
available types; for PCAP/log or binary files, record format and the applicable
provided schema/documentation instead. Preserve the source archive checksum as well
as extracted-file checksums. Keep these datasets out of Git per
[`CONVENTIONS.md`](CONVENTIONS.md).

## Inspected file schemas, units, and quality caveats

| Dataset | Label column(s) | Key contracted source columns & units | Missing / invalid value markers & caveats |
| --- | --- | --- | --- |
| CIC-IDS2017 | `Label` (79 cols) | `Flow Duration` (microseconds, scaled `1e-6`), `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Flow Packets/s`, `Flow Bytes/s` | Header names contain leading whitespace; `Flow Bytes/s` and `Flow Packets/s` contain `NaN`/`Infinity`; web-attack labels contain non-ASCII replacement characters; `Infiltration` has only 36 rows. |
| CSE-CIC-IDS2018 | `Label` (80 cols; 84 on Thu 22-02 Kaggle copy) | `Flow Duration` (microseconds, scaled `1e-6`), `Tot Fwd Pkts`, `Tot Bwd Pkts`, `TotLen Fwd Pkts`, `TotLen Bwd Pkts`, `Flow Pkts/s`, `Flow Byts/s` | Contains repeated CSV header rows (`Label == "Label"`, 25–33 rows per day); uses source spelling `Infilteration`; `NaN`/`Infinity` in rate columns; `Web` day captures are severely imbalanced (~0.04–0.05% attack prevalence). |
| CIC-DDoS2019 | `Label` (88 cols) | `Flow Duration` (microseconds, scaled `1e-6`), `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Flow Packets/s`, `Flow Bytes/s` | `03-11-Portmap.csv` holds `Portmap` (186,960) and `BENIGN` (4,734); `Infinity`/`NaN` in rate columns; single-subtype capture. |
| UNSW-NB15 | `attack_cat` + binary `label` (45 cols) | `dur` (seconds), `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate` (packets/s), `sbytes+dbytes / dur` (bytes/s) | Zero-duration flows yield `0.0` derived byte rate when finite; 6 categories (`Generic`, `Fuzzers`, `Analysis`, `Backdoor`, `Shellcode`, `Worms`) are strictly held out as `unsupported`. |
| ToN-IoT | `type` + binary `label` (44 cols) | `duration` (seconds), `src_pkts`, `dst_pkts`, `src_bytes`, `dst_bytes`, derived `(src_pkts+dst_pkts)/duration` and `(src_bytes+dst_bytes)/duration` | Dash (`-`) markers appear in optional protocol strings; `password`, `injection`, `mitm`, `backdoor`, `ransomware` are marked `unsupported` in `data_contracts.yaml` to avoid semantic mismatch. |
| CTU-13 | `Label` (33 cols) | `Dur` (seconds), `SrcPkts`, `DstPkts`, `SrcBytes`, `DstBytes`, derived directional packet/byte rates via `aayvir.data.ctu13` | Only `From-Normal` and `From-Botnet` labels (stripped of `flow=` prefix) are retained; background/unknown flows and zero-duration rows are excluded. |

## Provenance and Licensing Audit Findings

1. **Acquisition Chain Verification**:
   - Local files for CIC-IDS2017, CSE-CIC-IDS2018, and UNSW-NB15 match documented schemas and file checksums are recorded in `DATASET_MANIFEST.md`.
   - Saved development models preserve the provenance information recorded when they were trained. The later release identity checks are documented here without rewriting historical metadata.
2. **License Compliance**:
   - **CIC-IDS2017 & CSE-CIC-IDS2018**: Academic research license from UNB/CIC and AWS Open Data. Attribution required; no commercial restriction for evaluation prototypes.
   - **UNSW-NB15**: Permitted for academic evaluation and research with citations; not approved for commercial redistribution.
   - **CIC-DDoS2019** and **ToN-IoT**: The subsets above are available locally. Cite the original dataset creators and the mirrors. ToN-IoT remains subject to the original UNSW terms.
3. **Attack Family Label Decisions & Coverage Matrix**:
   - `reconnaissance_scanning`: Supported by CIC-IDS2017 (`PortScan`), UNSW-NB15 (`Reconnaissance`), and ToN-IoT (`scanning`).
   - `brute_force`: Supported by CIC-IDS2017 (`FTP-Patator`, `SSH-Patator`) and CSE-CIC-IDS2018 (`FTP-BruteForce`, `SSH-Bruteforce`). Note: ToN-IoT `password` mixes password-guessing and broader credential/web behavior and is held out as unsupported.
   - `dos`: Supported by CIC-IDS2017 (`DoS slowloris`, `DoS Slowhttptest`, `DoS Hulk`, `DoS GoldenEye`), CSE-CIC-IDS2018 (`DoS attacks-GoldenEye`, `DoS attacks-Slowloris`), UNSW-NB15 (`DoS`), and ToN-IoT (`dos`).
   - `ddos`: Supported by CIC-IDS2017 (`DDoS`), CSE-CIC-IDS2018 (`DDOS attack-HOIC`, `DDOS attack-LOIC-UDP`), CIC-DDoS2019 (`Portmap` subtype), and ToN-IoT (`ddos`).
   - `web_attacks`: Supported by CIC-IDS2017 (`Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - Sql Injection`), CSE-CIC-IDS2018 (`Brute Force -Web`, `Brute Force -XSS`, `SQL Injection`), and ToN-IoT (`xss` subtype).
   - `botnet`: Supported by CIC-IDS2017 (`Bot`), CSE-CIC-IDS2018 (`Bot`), and CTU-13 (`From-Botnet` vs `From-Normal` bidirectional flows).
   - `infiltration`: Supported by CIC-IDS2017 (`Infiltration`, 36 rows only) and CSE-CIC-IDS2018 (`Infilteration`).
   - `exploitation`: Supported by CIC-IDS2017 (`Heartbleed`, 11 rows only) and UNSW-NB15 (`Exploits`).
4. **Unsupported Label Categories (Strictly Held Out)**:
   - UNSW-NB15 classes `Generic`, `Fuzzers`, `Analysis`, `Backdoor`, `Shellcode`, and `Worms` map to `unsupported` in `config/data_contracts.yaml`.
   - ToN-IoT classes `backdoor`, `injection`, `mitm`, `password`, and `ransomware` map to `unsupported` in `config/data_contracts.yaml`.
   - CTU-13 `Background` / non-explicit labels are excluded by `aayvir.data.ctu13`.
   - The training and evaluation pipeline excludes those rows from the family models.

## CTU-13 scenario 11 evaluation

The [official scenario 11 flow file](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-52/) contains 107,251 records. The evaluation uses `From-Normal` and `From-Botnet` labels after removing the `flow=` prefix. It excludes other labels and rows with invalid counts or zero duration, derives rates from total directional counts divided by duration, and removes exact feature-and-label duplicates and overlaps with the CIC-IDS2017 botnet source. Differences in flow exporters and the substantial zero-duration exclusions limit this measurement to the retained records from one capture.

With the verified capture in place, run `python scripts/evaluate_ctu13_botnet.py --output reports/ctu13-botnet-rerun.json` from the project root. See [the saved evaluation](../reports/ctu13-botnet-scenario-11.json) and Garcia et al., [An empirical comparison of botnet detection methods](https://doi.org/10.1016/j.cose.2014.05.011).
