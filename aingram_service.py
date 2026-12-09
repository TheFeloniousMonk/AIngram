"""AIngram service layer: policy-checked operations over the core.

The MCP server and the admin CLI both go through here. Every function takes
an open connection; writes run in one BEGIN IMMEDIATE transaction, so the
daily cap and the chain head are read and used atomically.

Ids may be given as a unique prefix of at least ID_PREFIX_MIN hex characters.
Responses use SHORT_ID characters, which keeps boot and recall cheap.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import math
import re
import secrets
from datetime import datetime, timezone

import admin_auth
import aingram_core as core
from aingram_policy import Policy, PolicyError, canonical_ctx, parse_policy

SHORT_ID = 12
ID_PREFIX_MIN = 8
PREFIX_RE = re.compile(r"^[0-9a-f]{%d,64}$" % ID_PREFIX_MIN)
SECRET_PREFIX = "aig_"
SECRET_RE = re.compile(r"^aig_[A-Za-z0-9_-]{43}$")
LAST_USED_RESOLUTION_S = 60
POLICY_APPROVE_PREFIX = '{"action":"policy.approve"'


class ServiceError(core.AIngramError):
    """A refusal or bad request. The message is safe to show the caller."""


def short(entry_id: str | None) -> str | None:
    return entry_id[:SHORT_ID] if entry_id else None


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def head(conn) -> dict:
    """The chain head, in every response. `id` is short for display; `id_full` is the exact
    entry hash, for anchoring a check (has anyone written since? is this the entry I saw?)."""
    seq, entry_id = core._head(conn)
    return {"seq": seq, "id": short(entry_id), "id_full": entry_id}


def resolve_id(conn, ref: str) -> str:
    """Full id for a full id or unique prefix."""
    if not isinstance(ref, str) or not PREFIX_RE.match(ref):
        raise ServiceError(f"ids are {ID_PREFIX_MIN}-64 lowercase hex characters")
    rows = conn.execute("SELECT id FROM entries WHERE id >= ? AND id < ? LIMIT 2",
                        (ref, ref + "g")).fetchall()
    if not rows:
        raise ServiceError(f"no entry {ref}")
    if len(rows) > 1:
        raise ServiceError(f"id prefix {ref} is ambiguous; give more characters")
    return rows[0]["id"]


def _entry(conn, entry_id: str):
    return conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()


# Live = not redacted and not retired by a later entry. Indexed (entries_supersedes).
LIVE = ("{t}.redacted_at IS NULL AND NOT EXISTS "
        "(SELECT 1 FROM entries s WHERE s.supersedes = {t}.id)")
SCAN_PAGE = 200
SCAN_MAX = 5000  # rows examined per recall, whatever the filters drop
RANK_POOL = 100  # most relevant query matches re-ranked by salience
# Field weights for query relevance, in entries_fts column order: keywords are
# chosen to be found and the excerpt is the clue, so a word there counts more
# than the same word in the subject or deep in a long body.
FIELD_WEIGHTS = {"subject": 2.0, "excerpt": 3.0, "keywords": 4.0, "body": 1.0}
BM25 = f"bm25(entries_fts, {', '.join(str(w) for w in FIELD_WEIGHTS.values())})"


def _visible(conn, policy: Policy, voice: str, ref: str):
    """The entry row for ref if this voice may read it. Unreadable and missing
    entries get the identical refusal, so nothing reveals what exists."""
    row = _entry(conn, resolve_id(conn, ref))
    if not policy.check_read(voice, row["subject"]):
        raise ServiceError(f"no entry {ref}")
    return row


def _readable_ids(conn, policy: Policy, voice: str, ids) -> list[str]:
    out = []
    for entry_id in ids:
        row = conn.execute("SELECT subject FROM entries WHERE id = ?", (entry_id,)).fetchone()
        if row is not None and policy.check_read(voice, row["subject"]):
            out.append(short(entry_id))
    return out


# Imported entries carry their original date in entry_dates. Views show and order by it;
# the chain's ts (when the entry entered this log) is untouched.
DATES_JOIN = "LEFT JOIN entry_dates d ON d.entry_id = e.id"
WHEN = "COALESCE(d.dated || 'T00:00:00.000000Z', e.ts)"  # order by this, newest first


def _dated(row) -> str | None:
    return row["dated"] if "dated" in row.keys() else None


def _tail_item(row) -> dict:
    """A boot tail line. Every tail entry is the booting voice's own, so no voice field,
    and the day is enough to place it."""
    out = {"id": short(row["id"]), "subject": row["subject"], "kind": row["kind"],
           "date": _dated(row) or row["ts"][:10], "excerpt": row["excerpt"],
           "body_chars": len(row["body"] or "")}
    if row["untrusted_ctx"]:
        out["untrusted_ctx"] = row["untrusted_ctx"]
    return out


def _hit(row, faded: bool = False) -> dict:
    out = {"id": short(row["id"]), "subject": row["subject"], "kind": row["kind"],
           "ts": row["ts"][:19] + "Z", "voice": row["voice"], "excerpt": row["excerpt"]}
    if _dated(row):
        out["dated"] = _dated(row)  # originally written then; ts is when it entered this log
    if row["untrusted_ctx"]:
        out["untrusted_ctx"] = row["untrusted_ctx"]
    if faded:
        out["faded"] = True
    return out


# ---------------------------------------------------------------- keys

def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def new_secret(prefix: str = SECRET_PREFIX) -> str:
    return prefix + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def mint_key_in_tx(conn, voice: str, label: str) -> tuple[str, str]:
    """Create a bearer key. Returns (key_id, secret); only the secret's hash is stored."""
    if voice != "code":
        raise ServiceError("only code keys are minted here; the brain is granted by wallet sign-in")
    key_id = f"k_{voice}_{secrets.token_hex(4)}"
    secret = new_secret()
    core.add_key(conn, key_id=key_id, voice=voice, secret_hash=hash_secret(secret), label=label)
    return key_id, secret


def authenticate(conn, secret: str, now: datetime | None = None):
    """The key row for a bearer secret, or None if unknown, revoked, or not an MCP voice."""
    if not isinstance(secret, str) or not SECRET_RE.match(secret):
        return None
    row = conn.execute("SELECT * FROM keys WHERE secret_hash = ?", (hash_secret(secret),)).fetchone()
    if row is None or row["revoked_at"] is not None or row["voice"] not in ("brain", "code"):
        return None
    touch_key(conn, row["key_id"], now, row["last_used_at"])
    return row


_UNKNOWN = object()


def touch_key(conn, key_id: str, now: datetime | None = None, last=_UNKNOWN) -> None:
    """Record use, at most once per LAST_USED_RESOLUTION_S, so reads rarely take the write lock."""
    now = _now(now)
    if last is _UNKNOWN:
        row = conn.execute("SELECT last_used_at FROM keys WHERE key_id = ?", (key_id,)).fetchone()
        last = row["last_used_at"] if row else None
    if last is None or (now - datetime.strptime(last, "%Y-%m-%dT%H:%M:%S.%fZ")
                        .replace(tzinfo=timezone.utc)).total_seconds() > LAST_USED_RESOLUTION_S:
        conn.execute("UPDATE keys SET last_used_at = ? WHERE key_id = ?", (_iso(now), key_id))


ADMIN_KEY_ID = "k_admin"


def ensure_admin_key(conn, admin_address: str) -> str:
    """The key row admin redactions are recorded under. It has no secret, so it can never authenticate."""
    if conn.execute("SELECT 1 FROM keys WHERE key_id = ?", (ADMIN_KEY_ID,)).fetchone() is None:
        core.add_key(conn, key_id=ADMIN_KEY_ID, voice="admin", label=f"admin wallet {admin_address}")
    return ADMIN_KEY_ID


# ---------------------------------------------------------------- policy approval

def store_policy_version(conn, body: str) -> Policy:
    """Validate a policy text and keep it as a candidate for approval.
    Raises PolicyError if it is invalid; nothing is stored then."""
    if not isinstance(body, str):
        raise PolicyError("the policy must be text")
    policy = parse_policy(body.encode("utf-8"))
    conn.execute("INSERT OR IGNORE INTO policy_versions (sha256, body, added_at) VALUES (?,?,?)",
                 (policy.sha256, body, core.utc_now()))
    return policy


def policy_body(conn, sha256: str) -> str | None:
    row = conn.execute("SELECT body FROM policy_versions WHERE sha256 = ?", (sha256,)).fetchone()
    return row["body"] if row else None


def approved_policy_hash(conn, server_name: str, admin_address: str) -> str | None:
    """sha256 of the policy most recently approved by a signed policy.approve.

    Only signed rows count, and "most recent" is the signed Issued time, not row
    order: unsigned rows (done/failed events, log ids) are trivially insertable by
    anyone who can write the file, so they must not be able to pick an older
    approval. Every candidate signature is re-verified, and rows that are not signed
    by this admin for this server are ignored. None if nothing is approved."""
    best = None
    for row in conn.execute(
            "SELECT message, signature FROM admin_log WHERE event = 'authorized' AND action LIKE ?",
            (POLICY_APPROVE_PREFIX + "%",)):
        try:
            action = admin_auth.verify_logged(row["message"], row["signature"], server_name, admin_address)
        except admin_auth.AdminAuthError:
            # Signed for another server name or by another wallet (the admin address or public
            # URL changed): not an approval for this server. The server starts with none, and
            # the current admin approves again on the admin page.
            continue
        issued = admin_auth.parse_message(row["message"])["issued"]
        if best is None or issued > best[0]:
            best = (issued, action.get("sha256"))
    return best[1] if best else None


def policy_approval_marker(conn) -> int:
    """Changes whenever a new policy approval is logged; cheap to poll."""
    row = conn.execute("SELECT MAX(log_id) FROM admin_log WHERE event = 'authorized' AND action LIKE ?",
                       (POLICY_APPROVE_PREFIX + "%",)).fetchone()
    return row[0] or 0


def load_approved_policy(conn, server_name: str, admin_address: str) -> Policy | None:
    """The policy the admin wallet approved last, or None if none has been approved yet.
    Raises PolicyError if an approval does not verify or its text is missing or altered."""
    try:
        approved = approved_policy_hash(conn, server_name, admin_address)
    except admin_auth.AdminAuthError as e:
        raise PolicyError(f"policy approval in admin_log does not verify: {e}") from None
    if approved is None:
        return None
    body = policy_body(conn, approved)
    if body is None:
        raise PolicyError(f"approved policy {approved[:12]} is missing from policy_versions")
    policy = parse_policy(body.encode("utf-8"))
    if policy.sha256 != approved:
        raise PolicyError(f"stored text of policy {approved[:12]} does not match its approved hash")
    return policy


# ---------------------------------------------------------------- salience
# salience = 2^(-days since last reinforced / half-life). Entries with no
# half-life (pinned) never fade. An entry has faded once its salience is below
# policy.fade_below, which happens half-life * log2(1 / fade_below) days after
# its last reinforcement: that date is what SQL compares, so no custom
# function is needed.

def salience_of(last_reinforced_at: str | None, half_life_days: float | None, now: datetime) -> float:
    if not last_reinforced_at or half_life_days is None:
        return 1.0
    days = (now - datetime.strptime(last_reinforced_at, "%Y-%m-%dT%H:%M:%S.%fZ")
            .replace(tzinfo=timezone.utc)).total_seconds() / 86400
    return 2 ** (-max(days, 0.0) / half_life_days)


def fade_factor(policy: Policy) -> float:
    """Half-lives until an entry fades."""
    return math.log2(1 / policy.fade_below)


# Needs `LEFT JOIN salience s ON s.entry_id = e.id`; params (fade_factor, now).
NOT_FADED = ("(s.half_life_days IS NULL OR "
             "julianday(s.last_reinforced_at) + s.half_life_days * ? > julianday(?))")


def reinforce(conn, policy: Policy, entry_id: str, now: datetime | None = None) -> None:
    """Deliberate use: reset the clock and stretch the half-life, up to the cap."""
    conn.execute(
        """UPDATE salience SET last_reinforced_at = ?,
               half_life_days = MIN(half_life_days * ?, ?),
               reinforcements = reinforcements + 1
           WHERE entry_id = ? AND half_life_days IS NOT NULL""",
        (_iso(_now(now)), policy.reinforce_multiplier, policy.half_life_cap_days, entry_id))


# ---------------------------------------------------------------- write / redact

BODY_REQUIRED = ("Nothing written: body is required. The body is the memory and the excerpt is only "
                 "a clue to it. Put the full entry in body, then compress the excerpt from it.")
BODY_IS_EXCERPT = ("Written. Note: the body matches the excerpt exactly. That's fine for a one-line fact. "
                   "If there's more to it (ids, where to look, why it mattered), supersede this entry "
                   "with a fuller body.")
EXCERPT_TOO_LONG = ("Nothing written: excerpt is {n} characters; max {max}. Move the detail into the body. "
                    "The excerpt only needs to point at it.")

def write(conn, policy: Policy, key_id: str, *, subject: str, kind: str, excerpt: str,
          keywords=(), body: str = "", supersedes: str | None = None, refs=(),
          pinned: bool = False, untrusted_ctx: str | list[str] | None = None,
          now: datetime | None = None) -> dict:
    now = _now(now)
    keywords, refs = list(keywords or []), list(refs or [])
    untrusted_ctx, problem = canonical_ctx(untrusted_ctx)
    if problem:
        raise ServiceError(problem)
    if not isinstance(body, str) or not body.strip():
        raise ServiceError(BODY_REQUIRED)
    n = len(core.nfc(excerpt)) if isinstance(excerpt, str) else 0
    if n > core.EXCERPT_MAX:
        raise ServiceError(EXCERPT_TOO_LONG.format(n=n, max=core.EXCERPT_MAX))
    conn.execute("BEGIN IMMEDIATE")
    try:
        voice = core._voice_for(conn, key_id)
        for decision in (policy.check_write(voice, subject, kind, pinned, untrusted_ctx),
                         policy.check_content(excerpt, keywords, body, refs),
                         policy.check_cap(conn, voice, now)):
            if not decision:
                raise ServiceError(decision.reason)
        full_refs = []
        for ref in refs:
            full_refs.append(_visible(conn, policy, voice, ref)["id"])
        full_supersedes = None
        if supersedes:
            target = _visible(conn, policy, voice, supersedes)
            decision = policy.check_supersede(voice, subject, target)
            if not decision:
                raise ServiceError(decision.reason)
            full_supersedes = target["id"]
        result = core._append_in_tx(
            conn, key_id=key_id, subject=subject, kind=kind, excerpt=excerpt, keywords=keywords,
            body=body, supersedes=full_supersedes, refs=full_refs, pinned=pinned,
            untrusted_ctx=untrusted_ctx, ts=_iso(now),
            half_life_days=policy.half_life_for(kind, pinned))
        if "cited_in_refs" in policy.reinforced_by:
            for ref in set(full_refs):
                reinforce(conn, policy, ref, now)
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    out = {"id": short(result["id"]), "seq": result["seq"], "head": head(conn)}
    if core.nfc(body).strip() == core.nfc(excerpt).strip():
        out["note"] = BODY_IS_EXCERPT
    related = _related(conn, policy, voice, result["id"])
    if related:
        out["related"] = related
        out["related_hint"] = RELATED_HINT
    return out


# Connections are the brain's to make: when a new entry shares rare keywords with
# recent entries elsewhere that it doesn't cite, write says so, once, and the brain
# decides whether to write the connection down.
RELATED_HINT = ("These recent entries share rare keywords with this one but aren't in its refs. "
                "If they connect, write the connection as its own entry with refs to each.")
RELATED_DAYS = 14   # how recent, by when each was originally written
RELATED_MIN = 0.6   # keyword link needed: one keyword on just one other entry, or several less rare
RELATED_MAX = 3


def _related(conn, policy: Policy, voice: str, entry_id: str) -> list[dict]:
    cols = "e.*, s.last_reinforced_at AS s_last, s.half_life_days AS s_hl, d.dated AS dated"
    base = f"SELECT {cols} FROM entries e LEFT JOIN salience s ON s.entry_id = e.id {DATES_JOIN} "
    new = conn.execute(base + "WHERE e.id = ?", (entry_id,)).fetchone()
    words = _keywords(new)
    if not words:
        return []
    rarity = _rarity(conn, words)
    reserved = tuple(policy.reserved_kinds)
    cites = set(json.loads(new["refs"] or "[]"))
    rows = conn.execute(
        base + f"WHERE {LIVE.format(t='e')} AND e.kind NOT IN ({','.join('?' * len(reserved))}) "
        f"AND e.id != ? AND e.subject != ? AND julianday({WHEN}) >= julianday(?) - ? "
        f"AND EXISTS (SELECT 1 FROM json_each(e.keywords) k WHERE lower(k.value) IN "
        f"({','.join('?' * len(words))})) LIMIT {NEAR_FETCH}",
        (*reserved, entry_id, new["subject"], new["ts"], RELATED_DAYS, *words)).fetchall()
    found = []
    for r in rows:
        if r["id"] in cites or entry_id in json.loads(r["refs"] or "[]") \
                or not policy.check_read(voice, r["subject"]):
            continue
        shared = sorted(words & _keywords(r))
        link = min(1.0, sum(rarity.get(w, 0.0) for w in shared))
        if link >= RELATED_MIN:
            found.append((link * _time_factor(new, r), r, shared))
    found.sort(key=lambda x: (x[0], x[1]["seq"]), reverse=True)
    return [{"id": short(r["id"]), "subject": r["subject"], "excerpt": r["excerpt"], "shared": shared,
             "days_apart": _days_apart(new, r)} for _, r, shared in found[:RELATED_MAX]]


def redact(conn, policy: Policy, key_id: str, target: str, reason: str) -> dict:
    voice = core._voice_for(conn, key_id)
    row = _visible(conn, policy, voice, target)
    target_id = row["id"]
    decision = policy.check_redact(voice, row)
    if not decision:
        raise ServiceError(decision.reason)
    if not isinstance(reason, str) or not reason.strip():
        raise ServiceError("a redaction needs a reason")

    def within_cap(c):
        decision = policy.check_redact_cap(c, voice)
        if not decision:
            raise ServiceError(decision.reason)

    result = core.redact(conn, target_id=target_id, by_key_id=key_id, reason=reason, guard=within_cap)
    # Anything that leaned on the forgotten entry is flagged for review, never removed automatically.
    flagged = [r["id"] for r in conn.execute(
        """SELECT id FROM entries
           WHERE redacted_at IS NULL AND kind != 'redaction'
             AND (supersedes = ? OR refs LIKE ?) ORDER BY seq""",
        (target_id, f'%"{target_id}"%'))]
    return {"tombstone": short(result["tombstone"]),
            "flagged_for_review": _readable_ids(conn, policy, voice, flagged),
            "head": head(conn)}


# ---------------------------------------------------------------- read / recall

def read(conn, policy: Policy, voice: str, ref: str, now: datetime | None = None) -> dict:
    row = _visible(conn, policy, voice, ref)
    entry_id = row["id"]

    def link(target):  # shown only where it points at something this voice may read
        if target == core.GENESIS:
            return core.GENESIS  # the first entry's prev: the chain starts here, nothing is hidden
        return (_readable_ids(conn, policy, voice, [target]) or [None])[0] if target else None

    superseded_by = _readable_ids(conn, policy, voice, [r[0] for r in conn.execute(
        "SELECT id FROM entries WHERE supersedes = ? ORDER BY seq", (entry_id,))])
    out = {
        "id": entry_id, "seq": row["seq"], "ts": row["ts"], "voice": row["voice"],
        "key_id": row["key_id"], "subject": row["subject"], "kind": row["kind"],
        "pinned": bool(row["pinned"]), "untrusted_ctx": row["untrusted_ctx"],
        "dated": (conn.execute("SELECT dated FROM entry_dates WHERE entry_id = ?", (entry_id,)).fetchone() or [None])[0],
        "prev": link(row["prev_hash"]), "supersedes": link(row["supersedes"]),
        "superseded_by": superseded_by, "refs": _readable_ids(conn, policy, voice, json.loads(row["refs"])),
    }
    if row["redacted_at"] is not None:
        out.update(redacted_at=row["redacted_at"], excerpt=None, keywords=None, body=None)
    else:
        out.update(excerpt=row["excerpt"], keywords=json.loads(row["keywords"]), body=row["body"])
        s = conn.execute("SELECT * FROM salience WHERE entry_id = ?", (entry_id,)).fetchone()
        # Salience as it stood before this read; reading it is what reinforces it.
        out["salience"] = round(salience_of(s and s["last_reinforced_at"], s and s["half_life_days"],
                                            _now(now)), 2)
        if "read" in policy.reinforced_by:
            reinforce(conn, policy, entry_id, now)
    out["head"] = head(conn)
    return out


def _fts_query(query: str) -> str:
    """Treat the query as plain words: each becomes a quoted FTS5 term, so
    operators and stray quotes in user text can never be parsed as syntax.
    Terms are joined with OR: an entry matching most of the words is still found,
    and BM25 ranks entries matching more (and rarer) words higher."""
    words = re.findall(r"\w+", query)
    if not words:
        raise ServiceError("query has no searchable words")
    return " OR ".join('"' + w.replace('"', '""') + '"' for w in words[:32])


def recall(conn, policy: Policy, voice: str, *, subject: str | None = None, query: str | None = None,
           kind: str | None = None, limit: int = 10, now: datetime | None = None) -> dict:
    """Subject mode returns the folded state newest first, faded entries included
    (the fold is the truth about a subject). Query mode ranks full-text matches by
    relevance times salience, so faded entries sink. Faded hits are marked."""
    if (subject is None) == (query is None):
        raise ServiceError("give exactly one of subject or query")
    if not isinstance(limit, int) or limit < 1:
        raise ServiceError("limit must be a positive integer")
    now = _now(now)
    limit = min(limit, policy.limits["recall_max"])
    reserved = tuple(policy.reserved_kinds)
    live = f"{LIVE.format(t='e')} AND e.kind NOT IN ({','.join('?' * len(reserved))})"
    cols = "e.*, s.last_reinforced_at AS s_last, s.half_life_days AS s_hl, d.dated AS dated"
    if subject is not None:
        subtree = subject.endswith("/**")
        base = subject[:-3] if subtree else subject
        if subtree:
            where, args = "(e.subject = ? OR substr(e.subject, 1, ?) = ?)", (base, len(base) + 1, base + "/")
        else:
            where, args = "e.subject = ?", (base,)
        sql = (f"SELECT {cols} FROM entries e LEFT JOIN salience s ON s.entry_id = e.id {DATES_JOIN} "
               f"WHERE {where} AND {live}")
        order = f"{WHEN} DESC, e.seq DESC"
        mode, pool = "subject", limit
    else:
        sql = (f"SELECT {cols}, {BM25} AS rank FROM entries_fts "
               f"JOIN entries e ON e.seq = entries_fts.rowid LEFT JOIN salience s ON s.entry_id = e.id {DATES_JOIN} "
               f"WHERE entries_fts MATCH ? AND {live}")
        args = (_fts_query(query),)
        order = BM25
        # Rank a pool of the most relevant readable matches by relevance x salience.
        mode, pool = "query", max(limit, RANK_POOL)
    args = (*args, *reserved)
    if kind is not None:
        sql, args = sql + " AND e.kind = ?", (*args, kind)
    rows = []
    for offset in range(0, SCAN_MAX, SCAN_PAGE):
        page = conn.execute(f"{sql} ORDER BY {order} LIMIT {SCAN_PAGE} OFFSET {offset}", args).fetchall()
        rows += [r for r in page if policy.check_read(voice, r["subject"])]
        if len(rows) >= pool or len(page) < SCAN_PAGE:
            break
    scored = [(salience_of(r["s_last"], r["s_hl"], now), r) for r in rows[:pool]]
    if mode == "query":
        # bm25() is lower-is-better and negative for matches; -rank is the relevance.
        scored.sort(key=lambda sr: -sr[1]["rank"] * sr[0], reverse=True)
    hits = [_hit(r, faded=sal < policy.fade_below) for sal, r in scored[:limit]]
    out = {"mode": mode, "hits": hits}
    if mode == "query":
        filters = (f"{live} AND e.kind = ?" if kind is not None else live,
                   (*reserved, kind) if kind is not None else reserved)
        out["nearby"] = _nearby(conn, policy, voice, [r for _, r in scored[:limit]], cols, filters, now)
    out["head"] = head(conn)
    return out


# ---------------------------------------------------------------- nearby
# Nearer is richer: alongside query hits, recall lists a few entries linked to the
# strongest hits, by refs, by subject, or by shared keywords, even if they don't
# contain the query's words. Computed at read time; nothing is stored, and being
# listed never reinforces anything (only deliberate use does).

NEAR_SEEDS = 5          # at most this many hits pull neighbours in
NEAR_SEED_MIN = 0.5     # and only hits at least this relevant, relative to the best
NEAR_DECAY = 0.5        # pull lost per step along refs or the subject tree
NEAR_MAX_DISTANCE = 4   # refs 1, same subject 2, parent or child 3, siblings 4
NEAR_BONUS = 0.1        # per further seed an entry is near, as a share of its strongest pull
NEAR_BONUS_MAX = 3      # seeds counted for the bonus
KEYWORD_PULL = 0.5      # a full keyword link pulls like a shared subject
NEARBY_MAX = 3          # entries listed
NEAR_PER_SEED = 50      # neighbours considered per seed, most salient first
NEAR_FETCH = 500        # rows read per kind of link, all seeds together
# Time strengthens a link, never makes one: linked entries written close together
# pull harder, up to +50% on the same day, halving every 3 days apart.
TIME_BOOST = 0.5
TIME_HALF_DAYS = 3.0


def _written(row) -> datetime:
    """When an entry was originally written: its original date if imported, else its ts."""
    return _parse_written(_dated(row), row["ts"][:19])


@functools.lru_cache(maxsize=4096)
def _parse_written(dated: str | None, ts: str) -> datetime:
    if dated:
        return datetime.strptime(dated, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _days_apart(a, b) -> int:
    return abs(_written(a) - _written(b)).days


def _time_factor(a, b) -> float:
    days = abs((_written(a) - _written(b)).total_seconds()) / 86400
    return 1 + TIME_BOOST * 2 ** (-days / TIME_HALF_DAYS)


def _rarity(conn, words) -> dict[str, float]:
    """Rarity of each keyword: 1 / log2(1 + live entries carrying it)."""
    if not words:
        return {}
    words = tuple(words)
    return {word: 1 / math.log2(1 + n) for word, n in conn.execute(
        f"SELECT lower(k.value), COUNT(DISTINCT e.id) FROM entries e, json_each(e.keywords) k "
        f"WHERE {LIVE.format(t='e')} AND lower(k.value) IN ({','.join('?' * len(words))}) "
        f"GROUP BY lower(k.value)", words)}


def _segments(subject: str) -> list[str]:
    return subject.split("/")


def _tree_distance(a: str, b: str) -> int | None:
    """Steps along the subject tree as nearby distance: same subject 2, parent or
    child 3, siblings 4. Different top-level subjects are never near."""
    sa, sb = _segments(a), _segments(b)
    common = 0
    for x, y in zip(sa, sb):
        if x != y:
            break
        common += 1
    if common == 0:
        return None
    d = 2 + (len(sa) - common) + (len(sb) - common)
    return d if d <= NEAR_MAX_DISTANCE else None


def _tree_eligible(row) -> bool:
    """Breadcrumbs are filed by date and one-level subjects say too little, so
    neither is near anything through the tree (refs and keywords still count)."""
    return row["kind"] != "breadcrumb" and "/" in row["subject"]


def _keywords(row) -> set[str]:
    """The brain's own keywords, compared without case. Machine keywords (with a
    colon, like the import's dated: and migrated-from:) never link anything."""
    return {k.lower() for k in json.loads(row["keywords"] or "[]") if ":" not in k}


def _nearby(conn, policy: Policy, voice: str, hit_rows, cols: str, filters, now: datetime) -> list[dict]:
    if not hit_rows:
        return []
    best = max(-r["rank"] for r in hit_rows)
    if best <= 0:
        return []
    seeds = [(r, -r["rank"] / best) for r in hit_rows[:NEAR_SEEDS] if -r["rank"] >= NEAR_SEED_MIN * best]
    excluded = {r["id"] for r in hit_rows}
    live, live_args = filters
    base = f"SELECT {cols} FROM entries e LEFT JOIN salience s ON s.entry_id = e.id {DATES_JOIN} WHERE "

    def fetch(cond: str, args) -> list:
        return conn.execute(f"{base}({cond}) AND {live} LIMIT {NEAR_FETCH}", (*args, *live_args)).fetchall()

    seed_words = set().union(*(_keywords(r) for r, _ in seeds))
    rarity = _rarity(conn, seed_words)

    # Gather every candidate once, one query per kind of link for all seeds together,
    # so the cost doesn't grow with the number of seeds.
    found: dict[str, object] = {}
    n = len(seeds)
    cites_all = sorted(set().union(*(json.loads(s["refs"] or "[]") for s, _ in seeds)))
    if cites_all:
        found.update((r["id"], r) for r in fetch(f"e.id IN ({','.join('?' * len(cites_all))})", cites_all))
    found.update((r["id"], r) for r in fetch(" OR ".join(["e.refs LIKE ?"] * n),
                                             [f'%"{s["id"]}"%' for s, _ in seeds]))
    branches = []
    for s, _ in seeds:
        if _tree_eligible(s):
            # Within two steps: the parent's branch (siblings, children, grandchildren), or the grandparent.
            segs = _segments(s["subject"])
            parent, grand = "/".join(segs[:-1]), "/".join(segs[:-2])
            branches.append((parent, len(parent) + 1, parent + "/", grand))
    if branches:
        found.update((r["id"], r) for r in fetch(
            " OR ".join(["e.subject = ? OR substr(e.subject, 1, ?) = ? OR e.subject = ?"] * len(branches)),
            [a for b in branches for a in b]))
    if seed_words:
        found.update((r["id"], r) for r in fetch(
            f"EXISTS (SELECT 1 FROM json_each(e.keywords) k WHERE lower(k.value) IN "
            f"({','.join('?' * len(seed_words))}))", tuple(seed_words)))
    pool = [r for i, r in found.items() if i not in excluded and policy.check_read(voice, r["subject"])]
    pool.sort(key=lambda r: salience_of(r["s_last"], r["s_hl"], now), reverse=True)

    pulls: dict[str, list] = {}  # entry id -> [(pull, seed, link)], one per seed
    rows: dict[str, object] = {}
    for seed, strength in seeds:
        cites = json.loads(seed["refs"] or "[]")
        words = _keywords(seed)
        considered = 0
        for r in pool:
            if considered >= NEAR_PER_SEED:
                break
            links = []
            if r["id"] in cites or seed["id"] in json.loads(r["refs"] or "[]"):
                links.append((strength, {"via": "refs", "distance": 1}))
            if _tree_eligible(seed) and _tree_eligible(r):
                d = _tree_distance(seed["subject"], r["subject"])
                if d is not None:
                    links.append((strength * NEAR_DECAY ** (d - 1), {"via": "subject", "distance": d}))
            shared = sorted(words & _keywords(r))
            if shared:
                link = min(1.0, sum(rarity.get(w, 0.0) for w in shared))
                links.append((strength * KEYWORD_PULL * link, {"via": "keywords", "shared": shared}))
            if links:
                considered += 1
                pull, link = max(links, key=lambda pl: pl[0])
                pull *= _time_factor(seed, r)
                link = {**link, "days_apart": _days_apart(seed, r)}
                pulls.setdefault(r["id"], []).append((pull, seed, link))
                rows[r["id"]] = r

    ranked = []
    for entry_id, entry_pulls in pulls.items():
        pull, seed, link = max(entry_pulls, key=lambda p: p[0])
        nearness = pull * (1 + NEAR_BONUS * min(len(entry_pulls) - 1, NEAR_BONUS_MAX))
        r = rows[entry_id]
        sal = salience_of(r["s_last"], r["s_hl"], now)
        ranked.append((nearness * sal, sal, r, seed, link))
    ranked.sort(key=lambda x: (x[0], x[2]["seq"]), reverse=True)
    out = []
    for _, sal, r, seed, link in ranked[:NEARBY_MAX]:
        item = _hit(r, faded=sal < policy.fade_below)
        item.update(near=short(seed["id"]), **link)
        out.append(item)
    return out


# ---------------------------------------------------------------- boot

def boot(conn, policy: Policy, voice: str, now: datetime | None = None) -> dict:
    now = _now(now)
    tail_n = policy.boot["recent_tail"]
    reserved = tuple(policy.reserved_kinds)
    live = f"{LIVE.format(t='e')} AND e.kind NOT IN ({','.join('?' * len(reserved))})"
    out: dict = {"voice": voice}

    if voice == "brain":
        state = conn.execute("SELECT last_boot_seq FROM voice_state WHERE voice = 'brain'").fetchone()
        since = (state["last_boot_seq"] if state else None) or 0
        out["core"] = [{"id": short(r["id"]), "subject": r["subject"], "excerpt": r["excerpt"]}
                       for r in conn.execute(
                           f"SELECT e.* FROM entries e WHERE e.voice = 'brain' AND e.pinned = 1 AND {live} "
                           f"ORDER BY e.seq", reserved)]
        # Faded entries drop out of the tail; they stay in the log and in recall.
        out["recent"] = [_tail_item(r) for r in conn.execute(
            f"SELECT e.*, d.dated AS dated FROM entries e LEFT JOIN salience s ON s.entry_id = e.id {DATES_JOIN} "
            f"WHERE e.voice = 'brain' AND e.pinned = 0 AND {live} AND {NOT_FADED} "
            f"ORDER BY {WHEN} DESC, e.seq DESC LIMIT ?", (*reserved, fade_factor(policy), _iso(now), tail_n))]
        out["code_digest"] = _digest(conn, since)
        if policy.boot["redaction_notice"]:
            n = conn.execute("SELECT COUNT(*) FROM entries WHERE kind = 'redaction' AND seq > ?",
                             (since,)).fetchone()[0]
            if n:
                out["redactions"] = f"{n} entr{'y' if n == 1 else 'ies'} redacted since you last woke"
        last_seq, _ = core._head(conn)
        conn.execute(
            """INSERT INTO voice_state (voice, last_boot_at, last_boot_seq) VALUES ('brain', ?, ?)
               ON CONFLICT(voice) DO UPDATE SET last_boot_at = excluded.last_boot_at,
                                                last_boot_seq = excluded.last_boot_seq""",
            (_iso(now), last_seq))
    else:
        out["recent"] = [_tail_item(r) for r in conn.execute(
            f"SELECT e.*, d.dated AS dated FROM entries e LEFT JOIN salience s ON s.entry_id = e.id {DATES_JOIN} "
            f"WHERE e.voice = ? AND {live} AND {NOT_FADED} ORDER BY {WHEN} DESC, e.seq DESC LIMIT ?",
            (voice, *reserved, fade_factor(policy), _iso(now), tail_n))]

    out["writes_left_today"] = policy.headroom(conn, voice, now)
    out["head"] = head(conn)
    return fit_budget(out, policy.boot["token_budget"])


# The server runs no model, so tokens are estimated from the compact JSON the
# client receives. 3.5 characters per token errs on the side of a smaller boot.
CHARS_PER_TOKEN = 3.5


def estimate_tokens(obj) -> int:
    return math.ceil(len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False)) / CHARS_PER_TOKEN)


def fit_budget(out: dict, budget: int) -> dict:
    """The core is the self: boot never drops or trims any part of it. Notices (the
    redaction notice, the Code digest) always stay too. Only the recent tail gives way,
    oldest first, and it may go to zero; `shed` counts what was dropped.

    If the core and notices alone are over budget, boot returns them whole anyway, with an
    empty tail and a core_over_budget warning: a signal to consolidate pinned entries,
    not something to shed at wake-up. The response may exceed the budget then, by design."""
    dropped = 0

    def over() -> bool:
        if dropped:
            out["shed"] = {"tail_dropped": dropped}
        return estimate_tokens(out) > budget

    while over() and out.get("recent"):
        out["recent"].pop()  # newest first, so this drops the oldest
        dropped += 1
    if over():
        core = out.get("core", [])
        out["warnings"] = [{
            "code": "core_over_budget", "core_tokens": estimate_tokens(core), "budget": budget,
            "core_entries": len(core), "message": "Core exceeds boot budget; consolidate pinned entries."}]
    return out


def _digest(conn, since: int) -> str:
    """One line about the code voice's entries since the brain's last boot, counted in SQL."""
    groups = conn.execute(
        """SELECT CASE WHEN instr(subject, '/') > 0 THEN substr(subject, 1, instr(subject, '/') - 1)
                       ELSE subject END AS top, COUNT(*) AS n
           FROM entries WHERE voice = 'code' AND seq > ? GROUP BY top ORDER BY n DESC, top""",
        (since,)).fetchall()
    n = sum(g["n"] for g in groups)
    if not n:
        return "Code logged nothing since you last woke."
    parts = ", ".join(f"{g['top']} ×{g['n']}" for g in groups)
    latest = [short(r[0]) for r in conn.execute(
        "SELECT id FROM entries WHERE voice = 'code' AND seq > ? ORDER BY seq DESC LIMIT 10", (since,))]
    more = f" (latest 10 of {n})" if n > 10 else ""
    return (f"Code logged {n} entr{'y' if n == 1 else 'ies'} since you last woke: {parts}. "
            f"Ids{more}: {' '.join(reversed(latest))}")
