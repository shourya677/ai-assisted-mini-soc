# Machine Learning Detection

## Objective

Identify unusual authentication behavior that may not be adequately
represented by fixed rule thresholds.

## Model

The implemented detector uses Isolation Forest, an unsupervised
anomaly detection algorithm.

A trained model is loaded from a trusted joblib artifact.
Uploading a CSV performs inference rather than retraining the model.

## Selected features

- `failure_ratio`
- `failed_attempts`
- `unique_destination_computers`
- `unique_authentication_types`

Authentication records are preprocessed and aggregated into behavioral
windows before model inference.

## Workflow

```mermaid
flowchart TD
    A[Authentication CSV] --> B[Schema validation]
    B --> C[Streaming preprocessing]
    C --> D[Behavioral window aggregation]
    D --> E[Feature engineering]
    E --> F[Isolation Forest inference]
    F --> G[Anomaly alert generation]
    G --> H[SQLite persistence]
    H --> I[Analyst review]
```

## Repeated uploads

The application identifies identical file contents using SHA-256.

A repeated upload can be processed again. Previous successful results
are replaced only after a successful replacement run. Failed processing
must preserve previously successful results.

Concurrent processing of identical file content is prevented.

## Model configuration

Set `SOC_ML_MODEL_PATH` to a compatible trusted model.

The model artifact is excluded from public source publication by default.
Its redistribution rights and training-data provenance require review.

Joblib deserialization can execute code. Never load an untrusted model.

## Validation evidence

A local operational test used the actual configured model to process
60 synthetic authentication records, producing one analyzed window,
one anomaly and one saved alert.

Repeated-upload behavior was also exercised.

An earlier integration test recorded processing of approximately
525 MiB and 5.1 million records. This is historical integration evidence,
not a general performance guarantee.

## Limitations

These tests establish functional inference, not general detection accuracy.

False positives and false negatives remain possible. Analyst review is
required before treating an anomaly as a confirmed security incident.

Model monitoring, drift detection, retraining automation and generative
AI explanations are future work.
