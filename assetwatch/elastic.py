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


class Elastic:
    def __init__(self, base_url, credential, verify=True):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.verify = verify
        self.session.headers.update({"Accept": "application/json"})
        if credential:
            self.session.headers["Authorization"] = f"ApiKey {credential}"

    def request(self, method, path, **kwargs):
        try:
            response = self.session.request(
                method, self.base_url + path, timeout=(5, 40), allow_redirects=False, **kwargs,
            )
        except requests.exceptions.SSLError as exc:
            raise ElasticError("Elasticsearch TLS connection failed. Check the server certificate and CA settings.") from exc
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

    def _empty_search_probe(self, dataset, pit_id, term, time_range):
        result, _ = self.request("POST", "/_search", params={"allow_partial_search_results": "false"}, json={
            "size": 0, "track_total_hits": 1, "timeout": "30s",
            "pit": {"id": pit_id, "keep_alive": "2m"},
            "query": term or {"match_all": {}},
            "aggs": {
                "with_timestamp": {"filter": {"exists": {"field": dataset.time_field}}},
                "in_window": {"filter": time_range},
            },
        })
        return result

    def _explain_empty_search(self, dataset, result):
        self._check_search(result)
        if not result["hits"]["total"]["value"]:
            return
        stats = result["aggregations"]
        if not stats["with_timestamp"]["doc_count"]:
            raise ElasticError(f"Matching documents have no value for timestamp field {dataset.time_field}. Check the mapping or use @timestamp.")
        if stats["in_window"]["doc_count"]:
            raise ElasticError(f"Logs exist in the window, but no usable sender was found in {dataset.identity_field}. Check the sender field and its mapping.")

    @staticmethod
    def _check_search(result):
        if result.get("timed_out") or result.get("_shards", {}).get("failed"):
            raise ElasticError("The search returned incomplete results. Kept the previous delivery status.")

    def observations(self, dataset, start, end, diagnose=False):
        time_range = {"range": {dataset.time_field: {"gte": start.isoformat(), "lte": end.isoformat()}}}
        filters = [time_range, {"exists": {"field": dataset.identity_field}}]
        term = {"term": {dataset.filter_field: dataset.filter_value}} if dataset.filter_value else None
        if term:
            filters.append(term)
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
                self._check_search(result)
                groups = result["aggregations"]["assets"]
                for bucket in groups["buckets"]:
                    identity = str(bucket["key"]["identity"])
                    if 0 < len(identity) <= 255:
                        yield identity, datetime.fromtimestamp(bucket["last"]["value"] / 1000, tz=timezone.utc)
                if diagnose and "after" not in composite and not groups["buckets"]:
                    probe = self._empty_search_probe(dataset, pit_id, term, time_range)
                    pit_id = probe.get("pit_id", pit_id)
                    self._explain_empty_search(dataset, probe)
                after = groups.get("after_key")
                if not after or not groups["buckets"]:
                    break
                if after == composite.get("after"):
                    raise ElasticError("Log search pagination stopped unexpectedly.")
                composite["after"] = after
        finally:
            with suppress(ElasticError):
                self.request("DELETE", "/_pit", json={"id": pit_id})


@contextmanager
def elastic_client(connection):
    with TemporaryDirectory(prefix="assetwatch-ca-") as directory:
        verify = not connection.skip_tls_verification
        if verify and connection.ca_pem:
            ca_file = Path(directory) / "ca.pem"
            ca_file.write_text(connection.ca_pem)
            verify = str(ca_file)
        try:
            credential = connection.credential()
        except InvalidToken as exc:
            raise ElasticError("Unable to decrypt the saved API key. Enter and save it again.") from exc
        client = Elastic(connection.elastic_url, credential, verify=verify)
        with client.session:
            yield client
