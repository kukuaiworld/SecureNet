# Optional gateway detection

This branch is for evaluation. Existing event producers need no migration. There is no inline blocking. Retrain and validate against the intended application before production. The HTTP detector can miss attacks without lexical indicators and can flag benign punctuation. The infiltration model has low sensitivity, especially on February 28.

## Integration

Send JSON over TLS with X-Source-Key from a trusted backend. POST /api/http/score returns model, score and alert without writing an event. The model scores are uncalibrated. Accepted inputs include:

- {"target":"/search?q=books","form":""}
- {"parameter":"books"}
- {"request":"GET /search?q=books HTTP/1.1\r\nHost: example.invalid\r\n\r\n"}

Supply a single, decoded HTTP message. Headers are discarded and the target and body are analysed. Use URL-encoded forms or JSON. Text parts in multipart messages are best effort. Binary uploads, compressed bodies, header attacks and transport framing are outside scope. Redact cookies, authorization, credentials and personal data upstream. Target and form each have an 8192 character limit. Keep the full JSON below the configured event body limit.

POST /api/events with the existing gateway event fields plus a top-level sample object to enqueue a scored event. Use kind access for HTTP. The existing event target must be a safe route label without raw parameters. Do not put request content in actor, target or context. The server removes sample before persistence and stores the detector result in context.detection. The worker adds a signal on positive predictions. Ordinary events, Windows agent uploads and dashboard contracts are unchanged. Resend the same event ID only for identical input. The stored comparison uses the detector result, not the original sample.

For kind flow, supply sample.rows with 96 consecutive CIC measurements in chronological order including the current flow, plus sample.extra with the current flow's 33 extra measurements. Follow FLOW_FIELDS and CIC_EXTRA in request_model.py, including microsecond timing and binary flags. Reset capture history on discontinuities. Do not invent missing values or send Windows snapshots as CIC flows. No sensor is automatically configured to forward these samples. This is a separate optional classifier. The previous offline v6 router is a comparison baseline and is not shipped as a live sensor.

## Evaluation

On 2,293 held-out normalized paths/requests from the synthetic AI WAF dataset (split by path, 605 positive requests), the local v8 comparator had 1,578 false alarms and 33 misses. The new model had 73 false alarms and 210 misses. Precision 84.40%, recall 65.29%, F1 73.63%, accuracy 87.66%. The same examples were used for this comparison. Error analysis used the broader collection during development. It is not a blind production estimate.

Before adapting to AI WAF, the cross-source development test on 10,555 normalized requests yielded 65.77% precision, 67.77% recall and 66.76% F1. The shipped model uses other paths from this source in training and validation. New independent real-application validation is still required. Do not compare these slices directly. Synthetic labels are not analyst verdicts.

On CIC-IDS2018 development blocks, replaying the union of archived v6 alerts and specialist alerts increased recall from 0.61% to 7.99% on February 28 and from 59.13% to 64.53% on March 1. False alarms increased by 605 and 387 respectively. The specialist alone detected 177 of 2,291 and 3,501 of 12,135 positives. These are two-day development splits after error analysis, not independent unseen captures. History is taken in CSV order and may mix hosts. No labels, IPs or dates enter the prediction features.

## Reproduction

Use Python 3.12 with project requirements, xgboost 3.0.5 and pyarrow 20.0.0 for training. Runtime uses JSON trees without additional dependencies. See ml9/sources.json for archive paths and SHA-256 fingerprints. SecureAI-SE HTTP Attack Requests (CC BY 4.0) uses modified CSIC envelopes. Contributions here include normalization, feature extraction and training. Other inputs include CSIC 2010, HTTPParams, the SQL and XSS datasets by Syed Saqlain Hussain, Fwaf queries, notesbymuneeb AI WAF and CIC-IDS2018. Review data licenses before redistribution. No raw records are included.

Run training from the backend directory in a training checkout. Training replaces candidate JSON files. Use a directory DATA with the subpaths listed in the manifest. The optional archived v6 baseline arrays are local diagnostics and are not required for specialist training.

    python -m ml9.http_train DATA
    python -m ml9.http_train DATA --test
    python -m ml9.prepare_flows DATA
    python -m ml9.infiltration_train DATA
    python -m pytest -q test_detection9.py

For a local Windows soak install psutil and from the repository root run python backend/windows_soak.py --seconds 3600. Results are aggregate counters in models/windows-soak.json. No addresses or raw network traffic are persisted. This tests device scoring stability, not detection accuracy, delivery or uptime of a remote deployment.
