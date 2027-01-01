"""Tests for the in-memory investigation store."""
from netsentinel.investigation_store import InvestigationStore


def test_investigation_store_retrieval():
    store = InvestigationStore()

    result = {"records": [{"protocol": "TCP"}]}

    investigation_id = store.put(result)

    assert store.get(investigation_id) == result
    assert store.get("invalid-id") is None


def test_investigation_store_expiration():
    now = [100.0]

    store = InvestigationStore(
        ttl_seconds=10,
        clock=lambda: now[0],
    )

    investigation_id = store.put({"records": []})

    now[0] = 111.0

    assert store.get(investigation_id) is None


def test_investigation_store_capacity():
    store = InvestigationStore(max_entries=1)

    first = store.put({"records": [1]})
    second = store.put({"records": [2]})

    assert store.get(first) is None
    assert store.get(second) == {"records": [2]}


def test_investigation_store_removal():
    store = InvestigationStore()

    investigation_id = store.put({"records": []})

    store.remove(investigation_id)

    assert store.get(investigation_id) is None