# MANTIS CTI

A threat intelligence workspace for reviewing findings, tracing evidence back to the original source, and exporting structured STIX data. The Python API stores records in PostgreSQL and the Vite frontend presents cases, alerts, and findings.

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
