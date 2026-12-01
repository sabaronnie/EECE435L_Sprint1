"""Profiling workload: list every user."""

import seed as data
from database import get_db
from database.connection import fetch_dicts
from database.users import UserRepository, public_user
from services import users_management

SERVICE = "Users and Identity Management"
WORKLOAD = "List 5,000 users"
OPTIMIZATION = (
    "Select only the public columns and build each dictionary straight from the cursor. Sprint I loaded "
    "every column, including password hashes, and then looked up each field by name for every user."
)


def seed(db):
    data.add_users(db, 5000)


def sprint1_list_users():
    users = get_db().execute(UserRepository.SELECT + " ORDER BY u.user_id").fetchall()
    return [public_user(user) for user in users]


def restore_baseline(_db):
    users_management.list_users = sprint1_list_users


def run():
    return users_management.list_users()


def profiled_functions():
    if users_management.list_users is sprint1_list_users:
        return [sprint1_list_users, public_user]
    return [users_management.list_users, UserRepository.all_public, fetch_dicts]
