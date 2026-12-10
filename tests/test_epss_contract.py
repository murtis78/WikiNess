"""Historical EPSS transport and parsing contracts, using synthetic responses."""

import httpx
import pytest

from wikiness.ingest import epss


def test_targeted_queries_preserve_scores_across_batches(monkeypatch):
    identifiers = ["CVE-2099-3001", "CVE-2099-3002", "CVE-2099-3003"]
    batches = []

    def respond(request):
        batch = request.url.params["cve"].split(",")
        batches.append(batch)
        return httpx.Response(200, json={
            "data": [{"cve": cve, "epss": "0.12", "percentile": "0.25"} for cve in batch],
        })

    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(epss.httpx, "Client", lambda **kwargs: client)
    monkeypatch.setattr(epss, "EPSS_BATCH_SIZE", 2)

    assert epss.fetch_epss_scores(identifiers) == dict.fromkeys(identifiers, (0.12, 0.25))
    assert batches == [identifiers[:2], identifiers[2:]]


def test_invalid_record_does_not_discard_valid_scores():
    rows = [
        {"epss": "0.99", "percentile": "0.99"},
        {"cve": "CVE-2099-3001", "epss": None, "percentile": "0.50"},
        {"cve": "CVE-2099-3002", "epss": "n/a", "percentile": "0.50"},
        {"cve": "CVE-2099-3003", "epss": "0.25"},
        {"cve": "CVE-2099-3004", "epss": "0", "percentile": "0.01"},
    ]
    assert epss.parse_epss_response({"data": rows}) == {"CVE-2099-3004": (0.0, 0.01)}


def test_access_denied_is_reported_by_adapter(monkeypatch):
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(403)))
    monkeypatch.setattr(epss.httpx, "Client", lambda **kwargs: client)

    with pytest.raises(httpx.HTTPStatusError) as error:
        epss.fetch_epss_scores(["CVE-2099-3001"])
    assert error.value.response.status_code == 403
