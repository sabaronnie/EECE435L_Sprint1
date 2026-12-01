"""Profiling workload: search assets by IP address."""

from flask import current_app

import seed as data
from database import assets
from services import assets_management

SERVICE = "Asset Management"
WORKLOAD = "50 exact IP address searches among 20,000 assets, with the cache turned off"
OPTIMIZATION = (
    "Add an index on assets(ip_address). Sprint I read the whole table for every IP address search."
)


def seed(db):
    # Every run must reach the database, or the cache would hide the cost of the query.
    current_app.config["ASSET_CACHE_TTL_SECONDS"] = 0
    data.add_users(db, 1)
    data.add_assets(db, 20000)


def restore_baseline(db):
    db.execute("DROP INDEX idx_assets_ip")


def run():
    return [assets_management.search_assets({"ip_address": data.asset_ip(number)})
            for number in range(1, 20001, 400)]


def profiled_functions():
    return [assets_management.search_assets, assets.search_assets]
