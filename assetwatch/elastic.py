import json
import re
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

import requests
from cryptography.fernet import InvalidToken


class ElasticError(Exception):
    def __init__(self, message, error_type=""):
        super().__init__(message)
        self.error_type = error_type


def parse_date(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


class Elastic:
    def __init__(self, base_url, credential, ca_path):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.verify = ca_path or True
        self.session.headers.update({"Accept": "application/json", "kbn-xsrf": "assetwatch"})
        if credential:
            self.session.headers["Authorization"] = f"ApiKey {credential}"

    def request(self, method, path, **kwargs):
        try:
            response = self.session.request(
                method, self.base_url + path, timeout=(5, 40), allow_redirects=False, **kwargs,
            )
        except requests.RequestException as exc:
            raise ElasticError(f"Unable to connect to the service ({type(exc).__name__})") from exc
        if not 200 <= response.status_code < 300:
            error_type = ""
            with suppress(ValueError, AttributeError):
                value = response.json().get("error", {}).get("type", "")
                if isinstance(value, str) and re.fullmatch(r"[a-z_]{1,80}", value):
                    error_type = value
            detail = f" ({error_type})" if error_type else ""
            raise ElasticError(f"Service returned HTTP {response.status_code}{detail}", error_type)
        try:
            body = response.json()
        except ValueError as exc:
            raise ElasticError("The response was not valid JSON.") from exc
        if not isinstance(body, dict):
            raise ElasticError("The service returned an unexpected response structure.")
        return body, response.headers

    def version(self):
        body, headers = self.request("GET", "/")
        version = str(body.get("version", {}).get("number", ""))
        if headers.get("X-Elastic-Product") != "Elasticsearch" or not re.match(r"^(9|[1-9][0-9]+)\.", version):
            raise ElasticError("The service must be Elasticsearch version 9 or later.")
        return version

    def observations(self, dataset, start, end):
        filters = [
            {"range": {dataset.time_field: {"gte": start.isoformat(), "lte": end.isoformat()}}},
            {"exists": {"field": dataset.identity_field}},
        ]
        if dataset.filter_value:
            filters.append({"term": {dataset.filter_field: dataset.filter_value}})
        index = quote(dataset.index_pattern, safe="*,-_.")
        try:
            pit, _ = self.request("POST", f"/{index}/_pit", params={
                "keep_alive": "2m", "allow_partial_search_results": "false",
            })
        except ElasticError as exc:
            if exc.error_type == "index_not_found_exception":
                return
            raise
        pit_id = pit["id"]
        composite = {
            "size": 500,
            "sources": [{"identity": {"terms": {"field": dataset.identity_field}}}],
        }
        try:
            while True:
                result, _ = self.request("POST", "/_search", params={"allow_partial_search_results": "false"}, json={
                    "size": 0, "track_total_hits": False, "timeout": "30s",
                    "pit": {"id": pit_id, "keep_alive": "2m"},
                    "query": {"bool": {"filter": filters}},
                    "aggs": {"assets": {"composite": composite, "aggs": {
                        "last": {"max": {"field": dataset.time_field}},
                    }}},
                })
                pit_id = result.get("pit_id", pit_id)
                if result.get("timed_out") or result.get("_shards", {}).get("failed"):
                    raise ElasticError("The search returned incomplete results. Kept the previous delivery status.")
                groups = result["aggregations"]["assets"]
                for bucket in groups["buckets"]:
                    identity = str(bucket["key"]["identity"])
                    if 0 < len(identity) <= 255:
                        yield identity, datetime.fromtimestamp(bucket["last"]["value"] / 1000, tz=timezone.utc)
                after = groups.get("after_key")
                if not after or not groups["buckets"]:
                    break
                if after == composite.get("after"):
                    raise ElasticError("Log search pagination stopped unexpectedly.")
                composite["after"] = after
        finally:
            with suppress(ElasticError):
                self.request("DELETE", "/_pit", json={"id": pit_id})

    def agents(self):
        page, count, after = 1, 0, None
        while True:
            params = {"perPage": 100, "showInactive": "true", "showAgentless": "false"}
            if after:
                params["searchAfter"] = json.dumps(after)
            else:
                params["page"] = page
            result, _ = self.request("GET", "/api/fleet/agents", params=params)
            items = result["items"]
            yield from items
            count += len(items)
            if count >= int(result["total"]):
                break
            if not items:
                raise ElasticError("The Fleet response did not include the full agent list.")
            cursor = result.get("nextSearchAfter")
            if cursor == after and cursor:
                raise ElasticError("Fleet pagination stopped unexpectedly.")
            after = cursor
            page += 1


@contextmanager
def clients(connection):
    with TemporaryDirectory(prefix="assetwatch-ca-") as directory:
        ca_path = None
        if connection.ca_pem:
            ca_path = Path(directory) / "ca.pem"
            ca_path.write_text(connection.ca_pem)
        elastic, kibana = None, None
        try:
            elastic = Elastic(connection.elastic_url, connection.credential("elastic"), ca_path)
            if connection.kibana_url:
                kibana = Elastic(connection.kibana_url, connection.credential("kibana"), ca_path)
            yield elastic, kibana
        except InvalidToken as exc:
            raise ElasticError("Unable to decrypt the saved API keys. Enter and save them again.") from exc
        finally:
            for client in (elastic, kibana):
                if client:
                    client.session.close()
