# MANTIS CTI

**A threat intelligence workspace for tracing a finding back to the evidence behind it.**

## Why I built it

A list of suspicious domains or file hashes can leave an analyst with more questions than answers. Where did each value come from? Did cleaning the text change it? What needs a second look before anyone shares it?

I wanted to keep that context available from the first pass over a document through analyst review and export.

## Follow a finding

Consider a report with irregular spacing, invisible characters, and a URL. Cleaning the prose makes it easier to read, but rewriting the URL could change the evidence.

| Stage | What MANTIS does |
| --- | --- |
| Preserve | Keeps the original text and source details alongside a normalized copy. |
| Extract | Identifies structured values such as domains, URLs, and hashes while preserving their context. |
| Review | Applies scoring and handling rules. Analysts can inspect findings, review alerts, and track related cases. |
| Share | Exports structured intelligence in STIX format with handling markings. |

A score helps prioritize review. The original source gives the analyst a way to check the finding before acting on it.

## Inside the project

The FastAPI service stores records in PostgreSQL. The web dashboard provides views for findings, cases, alerts, and audit history. The test suite covers text normalization, evidence handling, review rules, and API workflows.

## Development setup

Use Python 3.13, PostgreSQL and Node.js 22. Start in the repository root.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest -q
```

Create a local PostgreSQL database and a role that can create tables in it. Configure these values in your shell or local secret manager.

| Setting | Purpose |
| --- | --- |
| MANTIS_PG_HOST | PostgreSQL host |
| MANTIS_PG_PORT | Database port, default 5434 |
| MANTIS_PG_DBNAME | Database name, default mantis_cti |
| MANTIS_PG_USER | Database role |
| MANTIS_PG_PASSWORD | Password for that role |

Run `MANTIS_MONITORING_ENABLED=false python main.py` for local review with the background scheduler disabled. The API listens on 127.0.0.1:8787. In another terminal, run the following commands.

```sh
cd frontend
npm ci
npm run dev
```

Open the local Vite URL. Use `npm run build` to compile the UI. Keep database credentials and operational data local. Model-based analysis is optional and disabled by default. The source distribution includes Python record definitions and test fixtures. Model weights, saved sessions, and collected datasets are excluded.
