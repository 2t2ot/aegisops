"""Pre-seeded credential configuration (v16.2.0).

Replaces registration guessing: the user supplies the two accounts
(owner + attacker) up front — either username/password pairs for
accounts that already exist on their staging target, or ready bearer
tokens. AegisOps never invents accounts, never registers users, and
never tries credential lists.

Config shapes (dict, JSON file, or environment):

    {
      "owner":    {"username": "alice", "password": "..."},
      "attacker": {"username": "bob",   "password": "..."},
      "login_path": "/login",          # optional
      "login_style": "json"            # optional: json|form
    }

    {
      "owner":    {"bearer_token": "..."},
      "attacker": {"bearer_token": "..."}
    }

Environment (prefix AEGISOPS_):
    AEGISOPS_OWNER_USERNAME / AEGISOPS_OWNER_PASSWORD
    AEGISOPS_ATTACKER_USERNAME / AEGISOPS_ATTACKER_PASSWORD
    AEGISOPS_OWNER_TOKEN / AEGISOPS_ATTACKER_TOKEN
    AEGISOPS_LOGIN_PATH / AEGISOPS_LOGIN_STYLE

Secrets are never logged: repr/str are redacted, and validation errors
name fields, never values.
"""
import json
import os
from dataclasses import dataclass

from . import idor

_ROLES = ("owner", "attacker")


class CredentialConfigError(ValueError):
    """Config is missing/invalid; message names fields, never values."""


@dataclass
class SeededAccount:
    role: str
    username: str = ""
    password: str = ""
    bearer_token: str = ""

    def __repr__(self):
        kind = "bearer" if self.bearer_token else "password"
        return f"SeededAccount(role={self.role!r}, kind={kind}, secret=<redacted>)"

    __str__ = __repr__


@dataclass
class CredentialConfig:
    owner: SeededAccount
    attacker: SeededAccount
    login_path: str = "/login"
    login_style: str = "json"

    def __repr__(self):
        return (f"CredentialConfig(owner={self.owner!r}, "
                f"attacker={self.attacker!r}, "
                f"login_path={self.login_path!r}, "
                f"login_style={self.login_style!r})")

    __str__ = __repr__


def _parse_account(role, raw):
    if not isinstance(raw, dict):
        raise CredentialConfigError(
            f"{role}: must be an object with username+password or bearer_token")
    token = raw.get("bearer_token") or raw.get("token") or ""
    username = raw.get("username") or ""
    password = raw.get("password") or ""
    if token:
        return SeededAccount(role=role, username=username,
                             bearer_token=str(token))
    if username and password:
        return SeededAccount(role=role, username=str(username),
                             password=str(password))
    raise CredentialConfigError(
        f"{role}: supply bearer_token, or both username and password "
        "(pre-seeded accounts; AegisOps does not register users)")


def from_dict(raw):
    if not isinstance(raw, dict):
        raise CredentialConfigError("credential config must be a JSON object")
    accounts = {}
    for role in _ROLES:
        if role not in raw:
            raise CredentialConfigError(
                f"missing '{role}' account: confirmation needs an owner "
                "and an attacker, both pre-seeded by you")
        accounts[role] = _parse_account(role, raw[role])
    style = str(raw.get("login_style") or "json").lower()
    if style not in ("json", "form"):
        raise CredentialConfigError("login_style must be 'json' or 'form'")
    return CredentialConfig(
        owner=accounts["owner"], attacker=accounts["attacker"],
        login_path=str(raw.get("login_path") or "/login"),
        login_style=style)


def from_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError as e:
        raise CredentialConfigError(f"cannot read credential file: {e}")
    except json.JSONDecodeError as e:
        raise CredentialConfigError(f"credential file is not valid JSON: {e}")
    return from_dict(raw)


def from_env(env=None):
    env = os.environ if env is None else env
    raw = {}
    for role in _ROLES:
        prefix = f"AEGISOPS_{role.upper()}_"
        entry = {}
        if env.get(prefix + "TOKEN"):
            entry["bearer_token"] = env[prefix + "TOKEN"]
        if env.get(prefix + "USERNAME"):
            entry["username"] = env[prefix + "USERNAME"]
        if env.get(prefix + "PASSWORD"):
            entry["password"] = env[prefix + "PASSWORD"]
        if entry:
            raw[role] = entry
    if env.get("AEGISOPS_LOGIN_PATH"):
        raw["login_path"] = env["AEGISOPS_LOGIN_PATH"]
    if env.get("AEGISOPS_LOGIN_STYLE"):
        raw["login_style"] = env["AEGISOPS_LOGIN_STYLE"]
    if not raw:
        raise CredentialConfigError(
            "no AEGISOPS_OWNER_*/AEGISOPS_ATTACKER_* variables set")
    return from_dict(raw)


def load(source=None, env=None):
    """source: dict | path to JSON file | None (environment)."""
    if isinstance(source, CredentialConfig):
        return source
    if isinstance(source, dict):
        return from_dict(source)
    if isinstance(source, str) and source:
        return from_file(source)
    return from_env(env)


def build_pool(base_url, config):
    """AccountPool pre-seeded with owner+attacker. Bearer accounts skip
    login entirely; password accounts log in with the supplied pair.
    Returns (pool, owner_account, attacker_account)."""
    config = load(config)
    pool = idor.AccountPool(base_url, login_path=config.login_path,
                            login_style=config.login_style)
    built = {}
    for seeded in (config.owner, config.attacker):
        acct = pool.add(seeded.username or seeded.role,
                        seeded.password, role=seeded.role)
        if seeded.bearer_token:
            acct.token = seeded.bearer_token
        built[seeded.role] = acct
    return pool, built["owner"], built["attacker"]
