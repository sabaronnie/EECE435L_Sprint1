"""Asset Management: inventory rules, caching and invalidation, and status codes."""

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

import cache
from database import assets as asset_table
from errors import ApiError
from service_registry import ASSETS_URL, USERS_URL
from services import assets_management
import validation


def asset_data(owner_id, /, **changes):
    return {
        "asset_name": "Web Server", "asset_type": "Server", "ip_address": "192.0.2.20",
        "department": "IT", "owner_id": owner_id, "criticality_level": "Low", **changes,
    }


def update_data(owner_id, /, **changes):
    return {
        "asset_name": "Renamed", "owner_id": owner_id, "department": "IT",
        "criticality_level": "Critical", "status": "Active", **changes,
    }


# Validation and inventory rules

@pytest.mark.parametrize("address", ["", "999.1.1.1", "fe80::1%eth0", "example.com", 5])
def test_invalid_ip_addresses_are_rejected(address):
    with pytest.raises(ApiError):
        validation.asset_ip({"ip_address": address})


def test_ipv6_addresses_are_normalized():
    assert validation.asset_ip({"ip_address": "2001:0DB8::0001"}) == "2001:db8::1"


@pytest.mark.parametrize("length, valid", [(1, True), (120, True), (121, False)])
def test_name_length_boundaries(length, valid):
    data = asset_data(1, asset_name="x" * length)
    if valid:
        assert validation.asset_creation(data)["asset_name"] == "x" * length
    else:
        with pytest.raises(ApiError, match="1 to 120"):
            validation.asset_creation(data)


@pytest.mark.parametrize("owner", [0, -1, True, "1", None, 1.5])
def test_owner_must_be_a_positive_integer(owner):
    with pytest.raises(ApiError, match="positive integer"):
        validation.owner_id({"owner_id": owner})


def test_create_rejects_an_unknown_owner(ctx, admin):
    with pytest.raises(ApiError, match="owner does not exist") as error:
        assets_management.create_asset(asset_data(999), admin.user)
    assert error.value.code == 400


def test_missing_asset_raises_not_found(ctx):
    with pytest.raises(ApiError) as error:
        assets_management.get_asset(999)
    assert error.value.code == 404


def test_create_update_and_delete(admin, make_asset, assert_error):
    path = f"{ASSETS_URL}/{make_asset()['asset_id']}"
    response = admin.put(path, json=update_data(admin.id))
    assert response.get_json()["asset"]["criticality_level"] == "Critical"
    assert admin.delete(path).status_code == 200
    assert_error(admin.get(path), 404)


def test_linked_asset_cannot_be_deleted(admin, make_asset, make_incident, assert_error):
    asset = make_asset()
    make_incident(asset_id=asset["asset_id"])
    assert_error(admin.delete(f"{ASSETS_URL}/{asset['asset_id']}"), 409, "still linked")


def test_search_filters_are_combined(admin, make_asset):
    make_asset()
    make_asset(asset_name="Payroll Database", asset_type="Database", ip_address="192.0.2.11")
    response = admin.get(f"{ASSETS_URL}/search?asset_name=PAYROLL&asset_type=Database")
    assert [asset["asset_name"] for asset in response.get_json()["assets"]] == ["Payroll Database"]
    response = admin.get(f"{ASSETS_URL}/search?ip_address=192.0.2.10")
    assert [asset["asset_name"] for asset in response.get_json()["assets"]] == ["Payroll Server"]


def test_ip_search_uses_its_index(run_sql):
    plan = run_sql("EXPLAIN QUERY PLAN " + asset_table.ASSET_SELECT
                   + " WHERE a.ip_address = '192.0.2.1' ORDER BY a.asset_id")
    assert any("idx_assets_ip" in row["detail"] for row in plan)


# Caching

def test_repeated_reads_hit_the_cache_without_querying(admin, make_asset, monkeypatch):
    make_asset()
    first = admin.get(ASSETS_URL)
    assert first.headers["X-Cache"] == "MISS"
    monkeypatch.setattr(asset_table, "get_assets", lambda: pytest.fail("the database was queried"))
    second = admin.get(ASSETS_URL)
    assert second.headers["X-Cache"] == "HIT"
    assert second.get_json() == first.get_json()


def test_different_searches_have_separate_entries(admin, make_asset):
    make_asset()
    path = f"{ASSETS_URL}/search"
    assert admin.get(f"{path}?department=Finance").get_json()["assets"]
    other = admin.get(f"{path}?department=Legal")
    assert other.headers["X-Cache"] == "MISS" and other.get_json()["assets"] == []


def test_every_asset_change_invalidates_the_cache(admin, make_asset):
    def statuses():
        return [admin.get(ASSETS_URL).headers["X-Cache"] for _ in range(2)]

    path = f"{ASSETS_URL}/{make_asset()['asset_id']}"
    assert statuses() == ["MISS", "HIT"]
    make_asset(asset_name="Second")
    assert statuses() == ["MISS", "HIT"]
    admin.get(path)
    assert admin.put(path, json=update_data(admin.id)).status_code == 200
    assert statuses() == ["MISS", "HIT"]
    assert admin.get(path).get_json()["asset"]["asset_name"] == "Renamed"
    assert admin.delete(path).status_code == 200
    assert statuses() == ["MISS", "HIT"]


def test_renaming_an_owner_invalidates_cached_assets(admin, make_asset):
    make_asset()
    admin.get(ASSETS_URL)
    admin.put(f"{USERS_URL}/{admin.id}", json={
        "full_name": "New Name", "email": "admin@example.com", "department": "Security",
    })
    assert admin.get(ASSETS_URL).get_json()["assets"][0]["owner_name"] == "New Name"


def test_related_records_are_never_stale(admin, make_asset, make_incident):
    asset = make_asset()
    path = f"{ASSETS_URL}/{asset['asset_id']}"
    assert admin.get(path).get_json()["asset"]["related_incident_ids"] == []
    incident = make_incident(asset_id=asset["asset_id"])
    response = admin.get(path)
    assert response.headers["X-Cache"] == "HIT"
    assert response.get_json()["asset"]["related_incident_ids"] == [incident["incident_id"]]


def test_cached_data_is_still_protected(admin, regular, client, make_asset, assert_error):
    make_asset()
    admin.get(ASSETS_URL)
    assert_error(client.get(ASSETS_URL), 401)
    assert_error(regular.get(ASSETS_URL), 403)


def test_entries_expire(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(cache.time, "monotonic", lambda: now[0])
    store = cache.LocalStore()
    store.set("key", "value", ex=10)
    now[0] = 109.9
    assert store.get("key") == "value"
    now[0] = 110.0
    assert store.get("key") is None


def test_local_store_evicts_the_oldest_entries():
    store = cache.LocalStore()
    for number in range(cache.MAX_LOCAL_ENTRIES + 1):
        store.set(str(number), "value")
    assert store.get("0") is None
    assert store.get(str(cache.MAX_LOCAL_ENTRIES)) == "value"


def test_read_racing_with_an_update_cannot_store_an_old_value(ctx):
    def slow_load():
        # An update commits and invalidates after this reader saw the old data.
        cache.invalidate("race")
        return "old"

    assert cache.cached("race", "key", 60, slow_load) == "old"
    assert cache.cached("race", "key", 60, lambda: "new") == "new"


def test_cache_failure_falls_back_to_the_database(admin, make_asset, monkeypatch):
    class BrokenStore:
        def get(self, *_args, **_options):
            raise RedisConnectionError("down")
        set = get

    monkeypatch.setattr(cache, "_store", BrokenStore)
    make_asset()  # Changes must also succeed when invalidation fails.
    response = admin.get(ASSETS_URL)
    assert response.status_code == 200 and len(response.get_json()["assets"]) == 1
    assert response.headers["X-Cache"] == "BYPASS"


def test_zero_ttl_turns_the_cache_off(app, admin, make_asset):
    app.config["ASSET_CACHE_TTL_SECONDS"] = 0
    make_asset()
    assert [admin.get(ASSETS_URL).headers["X-Cache"] for _ in range(2)] == ["BYPASS", "BYPASS"]


def test_error_status_codes(app, admin, regular, check_failures, assert_error):
    assert_error(admin.post(ASSETS_URL, json={"asset_name": "Only a name"}), 400, "Missing required fields")
    assert_error(admin.get(f"{ASSETS_URL}/search"), 400)
    assert_error(regular.get(ASSETS_URL), 403)
    assert_error(admin.get(f"{ASSETS_URL}/999"), 404, "Asset not found")
    app.config["ASSET_CACHE_TTL_SECONDS"] = 0  # Make every request reach the database.
    check_failures(ASSETS_URL, "assets")
