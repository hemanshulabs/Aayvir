# Data and model plan

The requirement names CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019, UNSW-NB15, CTU-13
and ToN-IoT as sources. Inspect the exact downloads, license/source, labels and schemas
before mapping. Keep each source's cleanup and label mapping separate; do not blindly
concatenate heterogeneous feature spaces.

Planned families: reconnaissance/scanning, brute force, DoS, DDoS, web attacks, botnet,
infiltration and exploitation. For every trained artifact preserve the feature order,
preprocessor, family mapping, dataset/preprocessing/model versions, thresholds, seed and
evaluation metrics. Split before balancing, balance only training data, and leave test data
untouched. Report precision, recall, F1 and confusion matrix alongside accuracy. Dataset
specific mappings remain deliberately unimplemented until real files are inspected.
