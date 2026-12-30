# Elastic AssetWatch

AssetWatch monitors log delivery in **Elasticsearch 9.0.0 and later**. Each monitored feed pairs an asset with an expected dataset, an exact sender identity, and an inactivity threshold.

## Run on your network

AssetWatch supports Python 3.10–3.14 on Windows, Linux, and macOS. Run the commands from the project directory.

### Windows (Command Prompt)

If you already have an active virtual environment, skip the first two commands.

```bat
python -m venv env
call env\Scripts\activate.bat
python -m pip install -r req.txt
python manage.py migrate
python manage.py collectstatic --noinput
```

For a new installation, run `python manage.py createsuperuser` once. To run the web app locally during development, use `python manage.py runserver 127.0.0.1:8000`. For LAN testing, set the host address first. Replace the example IP with your computer's LAN address.

```bat
set "ASSETWATCH_ALLOWED_HOSTS=localhost,127.0.0.1,192.168.1.20"
python manage.py runserver 192.168.1.20:8000
```

Open a second terminal in the same project directory, activate the same environment, and run `python manage.py sync_logs`. Keep that terminal open for scheduled checks and **Sync now**. For a single check with the continuous worker stopped, use `python manage.py sync_logs --once`.

### Linux, macOS, or WSL

Run the launcher from the repository root on the host computer.

```bash
./run.sh
```

The launcher prepares a Python environment, installs dependencies, applies database migrations, and prompts you to create an administrator on first run. It starts the web app and sync worker in the same terminal. Open the **AssetWatch LAN** URL printed by the launcher from a device that can reach the host. Press **Ctrl+C** to stop both processes.

Set the host's network IPv4 address and TCP port explicitly if automatic detection chooses the wrong interface or you need another port.

```bash
ASSETWATCH_LAN_IP=192.168.1.20 ASSETWATCH_PORT=8080 ./run.sh
```

TCP port 8000 is the default. If a host firewall blocks access, allow that port from the intended client network. The launcher serves HTTP on the selected network address and loopback. For public access, use the HTTPS deployment instructions below.

Use **Dark mode** on the sign-in page or in the app header to switch themes. Your browser remembers the choice, and light mode is the default.

## Run locally for development

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r req.txt
python manage.py migrate
python manage.py createsuperuser
python manage.py collectstatic --noinput
python manage.py runserver 127.0.0.1:8000
```

In a second terminal, activate the same environment and start the worker.

```bash
source .venv/bin/activate
python manage.py sync_logs
```

Open the [local sign-in page](http://127.0.0.1:8000/login/) and enter the administrator credentials. To run a single sync, stop the continuous worker and run `python manage.py sync_logs --once`.

## Configure monitoring

1. Open **Connection settings** and enter the Elasticsearch URL and the API key's `encoded` value. The key needs `read` access to the target indices or data streams. Provide the PEM certificate chain if you use a private CA. **Test saved connection** checks the Elasticsearch connection and version. Certificate verification is enabled by default. **Skip TLS certificate verification** accepts unverified certificates and skips hostname checks. Use your CA certificate for verified connections to a private cluster. [Requests TLS verification](https://requests.readthedocs.io/en/stable/user/advanced/#ssl-cert-verification)
2. Open **Datasets → Discover from Elasticsearch**. Choose a data stream, index, or alias, then choose the entire source or an exact dataset value. AssetWatch fills in the source and filter and suggests timestamp and sender fields from the mappings. The list shows up to 100 values per field observed in the last seven days. The Elasticsearch API key needs `view_index_metadata` for [source discovery](https://www.elastic.co/docs/api/elasticsearch/v9/operation/operation-indices-resolve-index) in addition to its `read` privilege. Use **Add manually** for custom index patterns or filter fields.
3. Open **Discovery** to import log senders. Choose the same existing asset when you import additional datasets that belong to it. Use **New asset** for a sender that has yet to produce a log. On the asset page, use **Add dataset monitor** to define each expected feed with its exact sender identity.
4. Select **Sync now** or enable **Scheduled sync**. A manual sync scans the full configured lookback. Check **Datasets** for missing sender or timestamp fields and the number of matches. New senders are listed in **Discovery** unless you enable **Automatically import senders** for the dataset. Auto-import reuses an existing asset when exactly one monitored asset of the same collection type already has that identity. Ambiguous identities stay in Discovery. The default interval is five minutes. **Log feeds** lists the delivery status and latest log per monitored feed. In **Alerts**, operators can acknowledge an incident and export a CSV for the technical team.

| Example | Index pattern | Sender identity field | Filter |
| --- | --- | --- | --- |
| Windows logs through Elastic Agent | `logs-*` | `host.name` or `elastic_agent.id` | `data_stream.dataset` equals `system.security`, depending on your deployment |
| Syslog from a firewall | `logs-firewall-*` | `source.ip` if it identifies the original sender | Set according to your mapping and data stream |
| Several sources on one domain controller | One dataset per channel or integration | The domain controller's identity in that dataset | An exact dataset value or a dedicated index pattern |

New datasets default to `@timestamp`, which measures event time. Late events can fall outside the lookback window. Choose `event.ingested` to track arrival time if your ingest pipeline populates it. For Syslog behind a shared relay or collector, choose a field that identifies the original device.

## Troubleshoot a manual sync

- **Sync now** queues a request for the worker. Start the worker with `python manage.py sync_logs` or use the combined launcher on Linux or macOS. If you start them separately, set the same `ASSETWATCH_DATA_DIR` in both terminals.
- The dashboard reports whether a request is waiting for the worker, which dataset is being checked, and the first error from the last run. **Datasets → Last check** has the result for each dataset.
- The worker prints the scan type, Elasticsearch connection result, each dataset check, and a final summary. For a terminal-only run, stop the continuous worker and execute `python manage.py sync_logs --once` in your activated environment. This exits with an error status if any check fails.

## Sync and alert behavior

- The initial check uses the configured discovery lookback, which defaults to 168 hours. Later checks resume from the last successful check with a 10-minute overlap. After a longer interruption, the configured lookback limits how far the app searches back.
- Elasticsearch calculates the latest timestamp per sender using [Point in Time](https://www.elastic.co/docs/api/elasticsearch/v9/operation/operation-open-point-in-time) and a [composite aggregation](https://www.elastic.co/docs/reference/aggregations/search-aggregations-bucket-composite-aggregation). AssetWatch stores the resulting timestamps in SQLite. An incomplete search or permission error makes the dataset's status unknown and leaves existing alert history intact.
- A successful check opens one alert per feed after the inactivity threshold. A newly configured feed with no received logs gets a grace period starting when its monitor is created. A fresh log resolves the alert automatically, and the incident remains in history. Detection time depends on the inactivity threshold and sync interval.
- Run one sync worker per data directory. Connection settings, inventory, and alert history are stored in SQLite.

## Accounts and roles

| Role | Permissions |
| --- | --- |
| `read` | View the dashboard, assets, datasets, discovery, and alerts. Export CSV and change your own password. |
| `write` | All read permissions, plus editing inventory and datasets, importing senders, requesting syncs, and acknowledging alerts. |
| `admin` | All write permissions, plus configuring the connection and managing user accounts. |

The initial superuser can create, disable, and manage ordinary user accounts from **Users**.

## Deploy on a Unix server with HTTPS

Run the web app and sync worker as separate services under a dedicated service account. After `migrate` and `collectstatic`, launch the web app with `gunicorn --bind 127.0.0.1:8000 assetwatch.wsgi:application` and the worker with `python manage.py sync_logs`. Both processes need the same environment and data directory. Put an HTTPS reverse proxy in front of Gunicorn and restrict access to Gunicorn to the proxy. The proxy must set `X-Forwarded-Proto` itself and replace any incoming value for that header.

| Environment variable | Purpose |
| --- | --- |
| `ASSETWATCH_ALLOWED_HOSTS` | Comma-separated hostname allowlist. |
| `ASSETWATCH_CSRF_ORIGINS` | Comma-separated trusted origins, for example `https://assetwatch.example.org`. |
| `ASSETWATCH_HTTPS=1` | Secure cookies for HTTPS deployments behind the configured proxy. |
| `ASSETWATCH_DATA_DIR` | Persistent directory for SQLite and the installation key. Defaults to `var/`. |
| `ASSETWATCH_SECRET_KEY` | Optional persistent secret. Takes precedence over the `secret-key` file. |
| `ASSETWATCH_TIME_ZONE` | Display time zone. Defaults to `Asia/Tehran`. |

Use SQLite's backup command to back up the database. Keep an independent secure copy of the installation key or configured `ASSETWATCH_SECRET_KEY`. Restoring stored API keys requires both the database and that key.

## Run tests

```bash
python manage.py check
python manage.py test
```
