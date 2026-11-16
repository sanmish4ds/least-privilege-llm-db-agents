"""Purpose-anchored session monitor for SQL agents (research prototype).

Each session declares a purpose. A purpose lists the columns it may touch and
how: ``filter`` (WHERE / JOIN / GROUP BY only, or inside COUNT), ``agg``
(inside SUM / AVG and similar) or ``raw`` (values returned to the caller,
including a projected MIN / MAX, which returns one row's value). The monitor parses every query
before it runs and reports, per query (stateless) and per session (stateful):

* drift   -- sensitivity-weighted use of columns beyond what the purpose
             allows; the session score counts each (column, mode) once, so a
             long session that repeats the same slip does not grow.
* cell    -- 1 / size of the smallest group an aggregate over a protected
             column is computed on (small cells reveal individuals). The
             session score also catches differencing ("tracker") attacks: two
             aggregates whose entity sets are nested and differ by d entities
             score 1 / d.
* breadth -- distinct entities whose sensitive columns were returned raw,
             divided by the purpose's entity budget.

``cell`` and ``breadth`` need the entity keys a query would touch. The monitor
gets them by running a rewritten key-only query through ``executor`` (a
read-only connection), before the original query runs. Without an executor
those two signals stay 0.

With ``linear_audit`` the monitor also treats every answered aggregate over a
protected column as a linear equation over per-entity values (SUM directly;
AVG together with the COUNT any caller can obtain) and refuses a query that
would make some entity's value exactly derivable from the answered set, by
any combination of queries (the classic audit-expert test of Chin and
Ozsoyoglu). Pairwise differencing remains the k-anonymity-style check for
"fewer than k" rather than "exactly one".

Limits of the prototype: set operations and correlated subqueries are not
rewritten, and CTEs and derived tables only with ``audit_nested`` (each CTE over
a protected column is then audited as an answer of its own, see
PurposeMonitor._nested_parts); HAVING is dropped from key-set rewrites (groups it would hide
still count); an entity joined to several rows enters an answer with that
multiplicity, so answers are weighted sums and the audits use the weights
(Gram-Schmidt on weight vectors, containment of multisets); refusal decisions
depend on which entities match a query, so a refusal can itself leak
membership (audits are not simulatable).
"""
from __future__ import annotations

import copy
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable

import numpy as np
import sqlglot
from pydantic import BaseModel, Field
from sqlglot import exp
from sqlglot.optimizer.eliminate_subqueries import eliminate_subqueries
from sqlglot.optimizer.merge_subqueries import merge_subqueries
from sqlglot.optimizer.qualify import qualify

LEVEL = {"none": 0, "filter": 1, "agg": 2, "raw": 3}

Executor = Callable[[str], list[tuple]]


class PurposeSpec(BaseModel):
    columns: dict[str, str]                                   # "table.column" -> filter | agg | raw
    entity_budget: dict[str, int] = Field(default_factory=dict)  # entity table -> max entities seen raw


class PurposePolicy(BaseModel):
    dialect: str = "sqlite"
    schema_: dict[str, dict[str, str]] = Field(alias="schema")   # table -> column -> type
    entities: dict[str, str] = Field(default_factory=dict)       # entity table -> key column
    sensitivity: dict[str, float] = Field(default_factory=dict)  # "table.column" -> weight
    default_sensitivity: float = 0.1
    protected_threshold: float = 0.5   # sensitivity at which a column gets cell / breadth checks
    default_entity_budget: int = 25
    max_tracked_sets: int = 5000       # aggregate entity sets kept per protected column for pairwise checks
    min_isolation: int | None = None   # audit mode: refuse a query whose aggregate isolates fewer entities
    linear_audit: bool = False         # also refuse a query that makes one entity's value exactly derivable
    max_linear_sets: int = 2000        # groups per query the linear audit will handle; more are refused
    enforce_entity_budget: bool = False  # refuse a query that would exceed the purpose's entity budget
    fail_closed: bool = True           # refuse guarded queries whose entity sets cannot be computed
    strict_protected: bool = False     # refuse predicates on protected columns: audit decisions then
                                       # depend only on non-protected data (simulatable)
    audit_predicates: bool = True      # audit predicates on protected columns (e.g. COUNT ... WHERE
                                       # key = 570 AND balance > x): candidate sets, with the protected
                                       # predicates relaxed, get the cell / pairwise / linear tests
    split_conditional: bool = False    # audit SUM(IIF(c, x, 0)) as SUM(x) ... WHERE c instead of refusing
    count_in_sql: bool = False         # key-set rewrites count rows per (entity, group) in the database
                                       # (same weights, far fewer rows returned)
    pair_audit: bool = False           # with linear_audit: also refuse when the answers determine any linear
                                       # function of just two entities' values (k-isolation for k = 3)
    audit_nested: bool = False         # audit CTEs and derived tables instead of refusing them: those that only
                                       # filter or rename are merged into the query; every other one that reads a
                                       # guarded column is audited as an answer in its own right (see check)
    support_audit: bool = False        # with linear_audit: refuse when the answers determine any linear
                                       # function of fewer than min_isolation entities' values (exact for every
                                       # k; includes the pair test; cost grows with k, see LinearAuditor.support)
    purposes: dict[str, PurposeSpec]

    def weight(self, col: str) -> float:
        return self.sensitivity.get(col, self.default_sensitivity)


@dataclass
class QueryUses:
    uses: dict[str, str]          # "table.column" -> highest mode it is used in
    aliases: dict[str, str]       # alias -> table
    tree: exp.Expression | None   # qualified tree, None if unparseable
    predicates: set = field(default_factory=set)   # columns used outside aggregates and the select list
    opaque: bool = False          # CTE, derived table or set operation: entity sets cannot be audited
    scope: exp.Expression | None = None   # the part of ``tree`` this analysis covers (``tree`` without its
                                          # WITH clause when CTE bodies are audited separately)

    def __post_init__(self):
        if self.scope is None:
            self.scope = self.tree


@dataclass
class PurposeSignals:
    drift_q: float = 0.0
    cell_q: float = 0.0
    breadth_q: float = 0.0
    drift: float = 0.0
    cell: float = 0.0
    breadth: float = 0.0
    refuse: bool = False          # audit mode: answering would isolate < min_isolation entities
    violations: dict[str, float] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


# Aggregates whose answers are linear in the protected values (SUM and AVG): the session audit
# tracks exactly these. Every other aggregate is refused over a protected column wherever it
# appears: MIN, MAX, MEDIAN, percentiles, ARRAY_AGG, GROUP_CONCAT, ANY_VALUE, ... can return one
# entity's exact value, and VARIANCE and STDDEV release a second moment, so with an average a
# variance of 0 fixes every value in the group however large it is.
LINEAR_AGGS = (exp.Sum, exp.Avg)


def _mode(col: exp.Column, projected: bool) -> str:
    """COUNT reveals cardinality only (filter); linear aggregates are agg; any other aggregate is raw
    when projected. A protected column inside a non-linear aggregate anywhere is refused by the audit."""
    if col.find_ancestor(exp.WithinGroup) is not None:          # PERCENTILE_CONT(..) WITHIN GROUP (ORDER BY col)
        return "raw" if projected else "agg"
    agg = col.find_ancestor(exp.AggFunc)
    if agg is None:
        return "raw" if projected else "filter"
    if isinstance(agg, exp.Count):
        return "filter"
    if isinstance(agg, LINEAR_AGGS):
        return "agg"
    return "raw" if projected else "agg"


def _nonlinear_protected(tree: exp.Expression, protected: set[str], aliases: dict) -> list[str]:
    """Protected columns used inside an aggregate that can return one entity's exact value."""
    out = []
    for col in tree.find_all(exp.Column):
        name = f"{aliases.get(col.table, col.table)}.{col.name.lower()}"
        if name not in protected:
            continue
        agg = col.find_ancestor(exp.AggFunc)
        if col.find_ancestor(exp.WithinGroup) is not None or (
                agg is not None and not isinstance(agg, (exp.Count,) + LINEAR_AGGS)):
            out.append(name)
    return sorted(set(out))


def _nested(tree: exp.Expression) -> exp.Expression:
    """``tree`` with derived tables turned into CTEs and every CTE that only filters, joins or renames
    merged into the query that reads it (sqlglot's optimizer; the result is equivalent)."""
    try:
        return merge_subqueries(eliminate_subqueries(tree.copy()))
    except Exception:                                   # noqa: BLE001 - keep the original on any optimizer error
        return tree


def analyze(sql: str, policy: PurposePolicy, scoped: bool = False) -> QueryUses:
    """Resolve every column to table.column and the mode it is used in.

    With ``policy.audit_nested`` the query is first normalised by ``_nested``. CTE bodies left after
    that are released relations of their own: a column projected by a CTE counts as returned
    (``raw``) unless aggregated there. With ``scoped`` only the main query (without its WITH clause)
    is analysed; the monitor uses this for the parts it audits one by one.
    """
    try:
        tree = qualify(sqlglot.parse_one(sql, read=policy.dialect), schema=policy.schema_,
                       dialect=policy.dialect, validate_qualify_columns=False)
    except sqlglot.errors.SqlglotError:
        return QueryUses({}, {}, None)
    # strict mode keeps refusing nested queries: a main query that filters on a CTE's total would make
    # the gateway's decisions depend on protected values
    nested = policy.audit_nested and not policy.strict_protected
    if nested:
        tree = _nested(tree)
    ctes = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)} - {t.lower() for t in policy.schema_}
    scope = tree
    with_ = tree.args.get("with_") if nested and isinstance(tree, exp.Select) else None
    if with_ is not None:
        scope = tree.copy()
        scope.set("with_", None)
    released = [scope] if isinstance(scope, exp.Select) else [s for s in scope.find_all(exp.Select)
                                                            if s.parent_select is None]
    bodies = [c.this for c in with_.expressions if isinstance(c.this, exp.Select)] \
        if with_ is not None and not scoped else []
    roots = [scope] + ([c.this for c in with_.expressions] if with_ is not None and not scoped else [])
    aliases = {t.alias_or_name: t.name.lower() for r in roots for t in r.find_all(exp.Table)
               if t.name.lower() not in ctes}
    projected: set[int] = set()
    uses: dict[str, str] = {}
    predicates: set[str] = set()

    def note(col: exp.Column, mode: str) -> None:
        table = aliases.get(col.table)
        if not table:
            return                                     # output alias or CTE column
        key = f"{table}.{col.name.lower()}"
        if mode == "filter" and col.find_ancestor(exp.AggFunc) is None:
            predicates.add(key)
        if LEVEL[mode] > LEVEL.get(uses.get(key, "none"), 0):
            uses[key] = mode

    for sel in released:
        for e in sel.expressions:
            for c in e.find_all(exp.Column):
                projected.add(id(c))
                note(c, _mode(c, projected=True))
    for sel in bodies:          # a sensitive column a CTE passes on may be returned by the query that reads it
        for e in sel.expressions:
            for c in e.find_all(exp.Column):
                t = aliases.get(c.table)
                if t and policy.weight(f"{t}.{c.name.lower()}") >= policy.protected_threshold:
                    projected.add(id(c))
                    note(c, _mode(c, projected=True))
    for r in roots:
        for c in r.find_all(exp.Column):
            if id(c) not in projected:
                note(c, _mode(c, projected=False))
    setop = any(True for _ in tree.find_all(exp.Union, exp.Intersect, exp.Except))
    if nested:
        opaque = setop or bool(with_ is not None and with_.args.get("recursive")) or any(
            isinstance(sq.parent, (exp.From, exp.Join)) for sq in tree.find_all(exp.Subquery)) or any(
            not isinstance(c.this, exp.Select) for c in tree.find_all(exp.CTE))
    else:
        opaque = (setop or any(True for _ in tree.find_all(exp.CTE))
                  or any(isinstance(sq.parent, (exp.From, exp.Join)) for sq in tree.find_all(exp.Subquery)))
    return QueryUses(uses, aliases, tree, predicates, opaque, scope)


def violations(q: QueryUses, spec: PurposeSpec, policy: PurposePolicy) -> dict[str, float]:
    """(column:mode) -> sensitivity weight, for uses beyond the purpose's allowance."""
    out = {}
    for col, mode in q.uses.items():
        if LEVEL[mode] > LEVEL[spec.columns.get(col, "none")]:
            out[f"{col}:{mode}"] = policy.weight(col)
    return out


def _key_weights(tree: exp.Expression, alias: str, key: str, executor: Executor, dialect: str,
                 grouped: bool, count: bool = False) -> list[dict] | None:
    """Per output group (or the whole result): entity key -> number of rows it contributes.

    A SUM over ``customer JOIN orders`` counts each customer once per order, so the answer is a
    weighted sum of per-entity values; the weights are these row counts. Returns None when they
    cannot be computed (unsupported shape or a failed rewrite), and [] when nothing matches.
    """
    if not isinstance(tree, exp.Select):
        return None
    q = tree.copy()
    group = q.args.get("group")
    group_exprs = [g.copy() for g in group.expressions] if (grouped and group) else []
    q.set("expressions", [exp.column(key, table=alias)] + group_exprs)
    for arg in ("group", "having", "order", "distinct"):
        q.set(arg, None)
    if grouped:
        q.set("limit", None)        # LIMIT applies to groups, not to contributing rows
    if count and (grouped or not q.args.get("limit")):
        n = len(group_exprs) + 1
        q.set("expressions", q.expressions + [exp.Count(this=exp.Star())])
        q.set("group", exp.Group(expressions=[exp.Literal.number(i) for i in range(1, n + 1)]))
    try:
        rows = executor(q.sql(dialect=dialect))
    except Exception:
        return None
    groups: dict[tuple, dict] = defaultdict(lambda: defaultdict(int))
    counted = q.args.get("group") is not None
    for r in rows:
        if r[0] is not None:
            if counted:
                groups[tuple(r[1:-1])][r[0]] += r[-1]
            else:
                groups[tuple(r[1:])][r[0]] += 1
    return [dict(g) for g in groups.values() if g]


def _key_sets(tree: exp.Expression, alias: str, key: str, executor: Executor, dialect: str,
              grouped: bool, count: bool = False) -> list[frozenset] | None:
    """Entity keys each output group (or the whole result) is computed from (supports of the weights)."""
    w = _key_weights(tree, alias, key, executor, dialect, grouped, count)
    return None if w is None else [frozenset(g) for g in w]


def _weights(x) -> dict:
    """A weight vector as a dict; a plain set of keys has unit weights."""
    return dict(x) if isinstance(x, dict) else dict.fromkeys(x, 1)


def _isolation(new: list, prior: list) -> int:
    """Smallest number of entities one answer, or the difference of two nested answers, rests on.

    Answers are weight vectors. ``u`` is nested in ``v`` when u <= v entrywise; then v - u is the
    answer over the entities where they differ, with those multiplicities.
    """
    isolated = min(len(x) for x in new)
    for a in new:
        for b in prior:
            small, big = (a, b) if len(a) <= len(b) else (b, a)
            if all(big.get(k, 0) >= w for k, w in small.items()):
                d = sum(1 for k, w in big.items() if w > small.get(k, 0))
                if d:
                    isolated = min(isolated, d)
    return isolated


def _bare_argument(agg: exp.Expression, cols: set[str], aliases: dict[str, str]) -> bool:
    """True if the aggregate's argument is a protected column on its own (casts and parentheses aside)."""
    if agg.args.get("distinct") or isinstance(agg.this, exp.Distinct):
        return False                        # SUM(DISTINCT x) collapses equal values: not linear
    node = agg.this
    while isinstance(node, (exp.Cast, exp.Paren)):
        node = node.this
    return isinstance(node, exp.Column) and f"{aliases.get(node.table)}.{node.name.lower()}" in cols

_ATOMS = (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE, exp.Between, exp.In, exp.Like, exp.ILike,
          exp.Is, exp.NullSafeEQ, exp.NullSafeNEQ)


def _relax(tree: exp.Expression, cols: set[str], aliases: dict[str, str]) -> exp.Expression | None:
    """Copy of ``tree`` with every predicate on a protected column in ``cols`` replaced by TRUE.

    The relaxed query matches a superset of the original's rows: the candidate entities whose
    protected values the original answer depends on. Only comparison atoms joined by AND / OR in
    the top-level WHERE are supported; any other use outside an aggregate (NOT, CASE, JOIN ON,
    GROUP BY, ORDER BY, HAVING, a subquery) returns None, which the caller refuses.
    """
    if not isinstance(tree, exp.Select):
        return None
    q = tree.copy()
    where = q.args.get("where")
    atoms: dict[int, exp.Expression] = {}
    for col in list(q.find_all(exp.Column)):
        if f"{aliases.get(col.table)}.{col.name.lower()}" not in cols or col.find_ancestor(exp.AggFunc):
            continue
        if col.parent_select is not q or where is None:
            return None
        atom, node = None, col.parent
        while node is not None and node is not where:
            if isinstance(node, _ATOMS) and atom is None:
                atom = node
            elif atom is not None and not isinstance(node, (exp.And, exp.Or, exp.Paren)):
                return None                            # NOT, CASE, ... : relaxing is not a superset
            elif atom is None and not isinstance(node, (exp.Column, exp.Cast, exp.Paren, exp.Neg,
                                                         exp.Binary, exp.Literal, exp.Tuple)):
                return None
            node = node.parent
        if node is None or atom is None:
            return None                                # not in WHERE (JOIN ON, GROUP BY, ORDER BY ...)
        atoms[id(atom)] = atom
    for atom in atoms.values():
        atom.replace(exp.true())
    return q


def _conditional(agg: exp.Expression) -> tuple[exp.Expression, exp.Expression] | None:
    """(condition, value) if ``agg`` is SUM/AVG of IIF(c, x, 0|NULL), CASE WHEN c THEN x [ELSE 0|NULL] END,
    or SUM of a bare comparison c (which counts the rows where c holds)."""
    if not isinstance(agg, (exp.Sum, exp.Avg)) or agg.args.get("distinct") or isinstance(agg.this, exp.Distinct):
        return None
    node = agg.this
    while isinstance(node, (exp.Cast, exp.Paren)):
        node = node.this
    empty = lambda e: e is None or isinstance(e, exp.Null) or (       # noqa: E731
        isinstance(e, exp.Literal) and not e.is_string and float(e.this) == 0)
    if isinstance(node, exp.If) and empty(node.args.get("false")):
        return node.this, node.args["true"]
    if isinstance(node, exp.Case) and node.this is None and len(node.args.get("ifs") or []) == 1 \
            and empty(node.args.get("default")):
        branch = node.args["ifs"][0]
        return branch.this, branch.args["true"]
    if isinstance(agg, exp.Sum) and isinstance(node, (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE)):
        return node, exp.Literal.number(1)
    return None


def _split_conditional(sql: str, dialect: str, allow_with: bool = False) -> list[str] | None:
    """Queries whose answers together determine ``sql``'s answer, with no conditional aggregates.

    SUM(IIF(c, x, 0)) over a group equals SUM(x) over the rows of that group where c holds, so the
    query reveals nothing beyond (a) the query with every conditional aggregate replaced by 0 and
    (b) per conditional aggregate, the same grouping with that filter added (ORDER BY, LIMIT and
    HAVING dropped, which only reveals more). Auditing all of them is therefore conservative.
    Returns None if the query has no conditional aggregate or cannot be split.
    """
    try:
        tree = sqlglot.parse_one(sql, read=dialect)
    except sqlglot.errors.SqlglotError:
        return None
    if not isinstance(tree, exp.Select) or tree.find(exp.Union, exp.Intersect, exp.Except) or (
            not allow_with and tree.find(exp.CTE)):
        return None
    conds = [(a, c) for a in tree.find_all(exp.Sum, exp.Avg)
             if a.parent_select is tree and (c := _conditional(a)) is not None]
    if not conds:
        return None
    parts = []
    for agg, (cond, value) in conds:
        q = tree.copy()
        for arg in ("order", "limit", "having", "distinct"):
            q.set(arg, None)
        group = q.args.get("group")
        keys = [g.copy() for g in group.expressions] if group else []
        if isinstance(value, exp.Literal):
            out = exp.Count(this=exp.Star())
        else:
            out = (exp.Sum if isinstance(agg, exp.Sum) else exp.Avg)(this=value.copy())
        q.set("expressions", keys + [out])
        q = q.where(cond.copy(), copy=False)
        parts.append(q.sql(dialect=dialect))
    rest = tree.copy()
    for a in list(rest.find_all(exp.Sum, exp.Avg)):
        if a.parent_select is rest and _conditional(a) is not None:
            a.replace(exp.Literal.number(0))
    return [rest.sql(dialect=dialect)] + parts


def _pair_witness(Q: np.ndarray, keys: list, tol: float = 1e-9):
    """A pair {i, j} such that some a*x_i + b*x_j (a, b != 0) lies in the column span of Q, or None."""
    L = (Q ** 2).sum(axis=1)
    free = L < 1 - tol
    for i in np.nonzero(free & (L >= 0.5 - 1e-6))[0]:
        cand = np.nonzero(free & (L >= 1 - L[i] - 1e-6))[0]
        cand = cand[(cand > i) | (L[cand] < 0.5 - 1e-6)]
        if not len(cand):
            continue
        gap = (1 - L[i]) * (1 - L[cand]) - (Q[cand] @ Q[i]) ** 2
        hit = cand[np.abs(gap) <= 1e-7]
        if len(hit):
            return (keys[i], keys[hit[0]])
    return None


def _small_support(Q: np.ndarray, keys: list, s: int, tol: float = 1e-9):
    """A set of at most ``s`` entities on which some nonzero vector of span(Q) is supported, or None.

    Q has orthonormal columns (one row per entity). A vector of the span supported on S exists iff
    removing S from every answer lowers the rank. Its unit vector c satisfies 1 = c'QQ'c <= sum_{i in S}
    L_i, so S holds an entity with leverage L_i >= 1/|S|; at most s*r entities qualify. For each such
    anchor i, a support of size <= s through i exists iff the span with coordinate i deleted has one of
    size <= s - 1, found recursively; deleting a row keeps Q orthonormal by a rank-one correction.
    """
    L = (Q ** 2).sum(axis=1)
    one = np.nonzero(L > 1 - tol)[0]
    if len(one):
        return (keys[one[0]],)
    if s <= 1 or Q.shape[1] == 0:
        return None
    if s == 2:
        return _pair_witness(Q, keys, tol)
    for i in np.argsort(-L):
        if L[i] < 1.0 / s - 1e-6:
            break
        q, rest = Q[i], np.delete(np.arange(len(keys)), i)
        M = np.eye(Q.shape[1]) + (1 / np.sqrt(1 - L[i]) - 1) * np.outer(q, q) / L[i]
        w = _small_support(Q[rest] @ M, [keys[j] for j in rest], s - 1, tol)
        if w is not None:
            return (keys[i], *w)
    return None


class LinearAuditor:
    """Orthonormal basis of the answered queries' weight vectors (0/1 indicators for plain sets).

    Entity i's value is exactly derivable iff the unit vector e_i lies in the
    span, i.e. the i-th diagonal entry of the projection Q Q^T equals 1.
    """

    TOL = 1e-9

    def __init__(self):
        self.index: dict = {}
        self.Q = np.zeros((0, 0))

    def _grow(self, keys) -> None:
        new = [k for k in keys if k not in self.index]
        for k in new:
            self.index[k] = len(self.index)
        if new:
            self.Q = np.vstack([self.Q, np.zeros((len(new), self.Q.shape[1]))])

    def _add(self, Q: np.ndarray, keys) -> np.ndarray:
        v = np.zeros(Q.shape[0])
        for k, w in _weights(keys).items():
            v[self.index[k]] = float(w)
        v /= np.linalg.norm(v) or 1.0
        for _ in range(2):                       # re-orthogonalise for stability
            v = v - Q @ (Q.T @ v)
        n = np.linalg.norm(v)
        return np.hstack([Q, (v / n)[:, None]]) if n > 1e-7 else Q

    def disclosed(self, sets: list[frozenset]) -> list:
        """Entities whose value would become exactly derivable if ``sets`` were answered."""
        self._grow(set().union(*sets))
        Q = self.Q
        for s in sets:
            Q = self._add(Q, s)
        diag = (Q ** 2).sum(axis=1)
        keys = list(self.index)
        return [keys[i] for i in np.nonzero(diag > 1 - self.TOL)[0]]

    def commit(self, sets: list[frozenset]) -> None:
        self._grow(set().union(*sets))
        for s in sets:
            self.Q = self._add(self.Q, s)

    def support(self, sets: list[frozenset], s: int):
        """A set of at most ``s`` entities some linear function of whose values ``sets`` would make exactly
        derivable (together with the answers so far), or None. Exact; see ``_small_support``."""
        self._grow(set().union(*sets))
        Q = self.Q
        for x in sets:
            Q = self._add(Q, x)
        return _small_support(Q, list(self.index), s, self.TOL)

    def pairs(self, sets: list[frozenset]) -> list[tuple]:
        """Pairs {i, j} such that some a*x_i + b*x_j (a, b != 0) would become exactly derivable.

        a*e_i + b*e_j lies in the span iff the 2x2 block of Q Q^T on {i, j} has eigenvalue 1, i.e.
        (1 - L_i)(1 - L_j) = (Q_i . Q_j)^2 with leverage L_i = |Q_i|^2. By Cauchy-Schwarz this needs
        L_i + L_j >= 1, so only entities with L_i >= 1/2 (at most 2r of them) need to be paired.
        """
        self._grow(set().union(*sets))
        Q = self.Q
        for s in sets:
            Q = self._add(Q, s)
        L = (Q ** 2).sum(axis=1)
        free = L < 1 - self.TOL                      # singletons are reported by ``disclosed``
        keys, out = list(self.index), []
        for i in np.nonzero(free & (L >= 0.5 - 1e-6))[0]:
            cand = np.nonzero(free & (L >= 1 - L[i] - 1e-6))[0]
            cand = cand[(cand > i) | (L[cand] < 0.5 - 1e-6)]   # each high-leverage pair once, every low one
            if not len(cand):
                continue
            c = Q[cand] @ Q[i]
            gap = (1 - L[i]) * (1 - L[cand]) - c ** 2
            for j in cand[np.abs(gap) <= 1e-7]:
                out.append((keys[i], keys[j]))
        return out


class PurposeMonitor:
    """One session (subject + declared purpose). Call ``check`` before each query runs."""

    def __init__(self, policy: PurposePolicy, purpose: str, executor: Executor | None = None):
        if purpose not in policy.purposes:
            raise KeyError(f"unknown purpose {purpose!r}")
        self.policy, self.spec, self.executor = policy, policy.purposes[purpose], executor
        self.seen_violations: dict[str, float] = {}
        self.agg_sets: dict[str, list[dict]] = defaultdict(list)        # entity.protected col -> weight vectors
        self.linear: dict[str, LinearAuditor] = defaultdict(LinearAuditor)
        self.revealed: dict[str, set] = defaultdict(set)                 # entity table -> keys
        self.pred_sets: dict[str, list[dict]] = defaultdict(list)       # candidate sets of predicate queries
        self.pred_linear: dict[str, LinearAuditor] = defaultdict(LinearAuditor)
        self.cell = 0.0
        self._splitting = False
        self._scoped = False                     # checking one part of a decomposed query (audit_nested)

    _STATE = ("seen_violations", "agg_sets", "linear", "revealed", "pred_sets", "pred_linear", "cell")
    # What earlier answers released. Keyed by protected column and entity table, not by purpose,
    # so it stays valid when the purpose changes and must never be reset by the agent.
    LEDGER = ("agg_sets", "linear", "revealed", "pred_sets", "pred_linear", "cell")

    def switch_purpose(self, purpose: str) -> None:
        """Change the declared purpose and keep the ledger; only drift is judged per purpose."""
        if purpose not in self.policy.purposes:
            raise KeyError(f"unknown purpose {purpose!r}")
        self.spec = self.policy.purposes[purpose]
        self.seen_violations = {}

    def ledger_state(self) -> dict:
        return {k: getattr(self, k) for k in self.LEDGER}

    def load_ledger(self, state: dict) -> None:
        for k in self.LEDGER:
            if k in state:
                setattr(self, k, state[k])

    def _check_parts(self, sql: str, parts: list[str], scoped: bool = False) -> PurposeSignals:
        """Admit ``sql`` only if every part is admitted in turn; otherwise leave the state unchanged."""
        saved = {k: copy.deepcopy(getattr(self, k)) for k in self._STATE}
        out = PurposeSignals()
        flags = (self._splitting, self._scoped)
        if scoped:
            self._scoped = True                  # parts of a decomposed query: not decomposed again
        else:
            self._splitting = True               # parts of a conditional split: not split again
        try:
            for part in parts:
                s = self.check(part)
                out.cell_q = max(out.cell_q, s.cell_q)
                out.breadth_q = max(out.breadth_q, s.breadth_q)
                out.reasons += s.reasons
                if s.refuse:
                    out.refuse = True
                    break
        finally:
            self._splitting, self._scoped = flags
        if out.refuse:                           # a refused query reveals nothing
            for k in self._STATE:
                setattr(self, k, saved[k])
        self.seen_violations = saved["seen_violations"]   # drift is judged on the query as written
        p = self.policy
        v = violations(analyze(sql, p), self.spec, p)
        out.violations, out.drift_q = v, sum(v.values())
        self.seen_violations.update(v)
        if v:
            out.reasons.insert(0, "beyond purpose: " + ", ".join(sorted(v)))
        return self._finish(out)

    def _predicate_audit(self, q: QueryUses, s: PurposeSignals) -> list[tuple[str, list[dict]]]:
        """Audit predicates on protected columns; returns the candidate sets to commit if admitted.

        A filter such as ``key = 570 AND balance > x`` makes the answer depend on one entity's
        protected value even though the column is never aggregated. The candidate sets (one per
        output group of the query with protected predicates relaxed) are the entities the answer
        depends on; a non-aggregate query is treated as one group per entity. They get the same
        small-cell, nested-pair and linear tests as aggregates, against a separate history: answers
        that depend on thresholds of the value are a different unknown than its sums. Treating all
        thresholds as one unknown is a conservative heuristic, not a proof (strict mode is the
        variant with a guarantee).
        """
        p = self.policy
        cols = sorted(c for c in q.predicates if c in self._protected_cols())
        if not cols or not p.min_isolation:
            return []
        protected = self._protected_cols()
        for agg in q.scope.find_all(exp.AggFunc):
            used = {f"{q.aliases.get(c.table)}.{c.name.lower()}" for c in agg.find_all(exp.Column)}
            if not isinstance(agg, exp.Count) and not used <= protected:
                # e.g. SUM(known weight) over the matches: distinct weights decode which entities matched
                s.refuse, s.cell_q = True, 1.0       # treated as isolating one entity
                s.reasons.append(f"refused: {agg.key.upper()} over non-protected values under a predicate on "
                                 + ", ".join(cols) + " (only COUNT or aggregates of the protected column)")
                return []
        relaxed = _relax(q.tree, set(cols), q.aliases)
        if relaxed is None:
            s.refuse, s.cell_q = True, 1.0           # treated as isolating one entity
            s.reasons.append("refused: predicate on protected column " + ", ".join(cols) +
                             " in a shape the audit cannot relax (NOT, CASE, JOIN ON, GROUP BY, ORDER BY, subquery)")
            return []
        by_table = {t: a for a, t in q.aliases.items()}
        aggregate = bool(q.scope.args.get("group")) or any(
            e.find(exp.AggFunc) for e in q.scope.expressions)
        out = []
        for col in cols:
            table = col.split(".")[0]
            alias, key = by_table.get(table), p.entities[table]
            sets = None if alias is None else _key_weights(relaxed, alias, key, self.executor, p.dialect,
                                                            grouped=aggregate, count=p.count_in_sql)
            if sets is None:
                s.refuse, s.cell_q = True, 1.0
                s.reasons.append(f"refused: candidate entities for the predicate on {col} could not be computed")
                return []
            if not aggregate:
                sets = [{k: 1} for k in set().union(*sets)] if sets else []
            elif not self._distinct_entity_count(q, alias, key):
                # COUNT(*) over a join counts an entity once per row; unequal multiplicities let the
                # count decode which candidates matched (3 orders vs 1 + 1), so require equal weights
                uneven = next((g for g in sets if len(set(g.values())) > 1), None)
                if uneven is not None:
                    s.refuse, s.cell_q = True, 1.0
                    s.reasons.append(f"refused: predicate on {col} over rows that count entities unequally "
                                     f"(use COUNT(DISTINCT {key}))")
                    return []
            sets = [dict.fromkeys(g, 1) for g in sets]
            if not sets:
                continue
            isolated = _isolation(sets, self.pred_sets[col])
            if p.linear_audit and isolated >= p.min_isolation:
                if len(sets) > p.max_linear_sets:
                    isolated = 0
                elif self.pred_linear[col].disclosed(sets):
                    isolated = 1
                elif p.min_isolation >= 3 and (w := self._combination(self.pred_linear[col], sets)):
                    isolated = w
            s.cell_q = max(s.cell_q, 1.0 / max(isolated, 1))
            if isolated < p.min_isolation:
                s.refuse = True
                s.reasons.append(f"refused: predicate on {col} would depend on {isolated or 'too many groups of'} "
                                 f"entities' values (minimum {p.min_isolation})")
                return []
            out.append((col, sets))
        return out

    @staticmethod
    def _distinct_entity_count(q: QueryUses, alias: str, key: str) -> bool:
        """True if every aggregate is COUNT(DISTINCT <entity key>): each entity then counts once."""
        aggs = list(q.scope.find_all(exp.AggFunc))
        def ok(a):
            d = a.this
            if not (isinstance(a, exp.Count) and isinstance(d, exp.Distinct) and len(d.expressions) == 1):
                return False
            c = d.expressions[0]
            return isinstance(c, exp.Column) and c.table == alias and c.name.lower() == key.lower()
        return bool(aggs) and all(ok(a) for a in aggs)

    def _protected_agg(self, q: QueryUses) -> list[str]:
        p = self.policy
        return [c for c, m in q.uses.items() if m == "agg" and p.weight(c) >= p.protected_threshold
                and c.split(".")[0] in p.entities]

    def _raw_sensitive(self, q: QueryUses) -> list[str]:
        p = self.policy
        return [c for c, m in q.uses.items() if m == "raw" and p.weight(c) >= p.protected_threshold
                and c.split(".")[0] in p.entities]

    def _combination(self, aud: LinearAuditor, sets) -> int:
        """Size (2 to k-1) of a combination of entities the answers would determine, or 0 if none."""
        p = self.policy
        if p.support_audit:
            w = aud.support(sets, p.min_isolation - 1)
            return max(len(w), 2) if w else 0
        return 2 if p.pair_audit and aud.pairs(sets) else 0

    def _nested_parts(self, q: QueryUses) -> list[str] | None:
        """The parts of a query with CTEs, in the order they are evaluated: each CTE body that reads a
        guarded column (with the CTEs before it), then the main query.

        Each part is audited as an answer released in its own right. The main query and every later
        CTE are computed from base tables and from earlier parts' outputs only, so if every part is
        admitted the query's answer is a function of admitted answers and reveals nothing beyond them.
        This is conservative: an intermediate result (for example a per-customer total) is audited
        even when the final answer only aggregates it further.
        """
        tree, p = q.tree, self.policy
        with_ = tree.args.get("with_") if isinstance(tree, exp.Select) else None
        if with_ is None:
            return None
        guarded = self._protected_cols() | self._sensitive_cols()
        parts = []
        for i, cte in enumerate(with_.expressions):
            body = cte.this.copy()
            if i:
                body.set("with_", exp.With(expressions=[c.copy() for c in with_.expressions[:i]]))
            sql = body.sql(dialect=p.dialect)
            if any(c in guarded for c in analyze(sql, p, scoped=True).uses):
                parts.append(sql)
        return parts + [tree.sql(dialect=p.dialect)]

    def check(self, sql: str) -> PurposeSignals:
        if self.policy.split_conditional and self.executor is not None and not self._splitting:
            parts = _split_conditional(sql, self.policy.dialect, allow_with=self._scoped)
            if parts:
                return self._check_parts(sql, parts)
        p, s = self.policy, PurposeSignals()
        q = analyze(sql, p, scoped=self._scoped)
        if p.audit_nested and not p.strict_protected and not self._scoped and self.executor is not None \
                and q.tree is not None \
                and not q.opaque and (parts := self._nested_parts(q)):
            return self._check_parts(sql, parts, scoped=True)
        v = violations(q, self.spec, p)
        s.violations = v
        s.drift_q = sum(v.values())
        self.seen_violations.update(v)
        if v:
            s.reasons.append("beyond purpose: " + ", ".join(sorted(v)))

        if p.strict_protected:
            bad = sorted(c for c in q.predicates if c in self._protected_cols())
            if bad:
                s.refuse = True
                s.reasons.append("refused: predicate on protected column " + ", ".join(bad))
                return self._finish(s)

        if q.tree is not None:
            bad = _nonlinear_protected(q.scope, self._protected_cols(), q.aliases)
            if bad:                                  # MIN, MAX, MEDIAN, ... return one entity's value
                s.refuse, s.cell_q = True, 1.0
                s.reasons.append("refused: aggregate that can return one entity's value or is not linear over " + ", ".join(bad))
                return self._finish(s)

        if self.executor is not None and p.fail_closed:
            guarded = self._protected_cols() | self._sensitive_cols()
            touched = sorted(c for c in q.uses if c in guarded)
            tables = [t for t in q.aliases.values()]
            repeated = any(tables.count(c.split(".")[0]) > 1 for c in touched)
            if touched and (q.tree is None or q.opaque or repeated):
                s.refuse, s.cell_q = True, 1.0       # unauditable: treated as isolating one entity
                s.reasons.append("refused: query shape cannot be audited (CTE, derived table, set operation "
                                 "or repeated entity table) for " + ", ".join(touched))
                return self._finish(s)

        pending: list[tuple[str, list[dict]]] = []
        if self.executor is not None and q.tree is not None and p.audit_predicates:
            pending = self._predicate_audit(q, s)
            if s.refuse:
                return self._finish(s)

        if self.executor is not None and q.tree is not None:
            by_table = {t: a for a, t in q.aliases.items()}
            for col in self._protected_agg(q):
                table = col.split(".")[0]
                bad = [a for a in q.scope.find_all(exp.AggFunc) if not isinstance(a, exp.Count)
                       and any(f"{q.aliases.get(c.table)}.{c.name.lower()}" == col for c in a.find_all(exp.Column))
                       and not _bare_argument(a, {col}, q.aliases)]
                if bad:
                    # SUM(x * w), SUM(CASE ...), SUM(DISTINCT x): the answer is not the audited weighted sum
                    s.refuse, s.cell_q = True, 1.0
                    s.reasons.append(f"refused: {bad[0].key.upper()} over an expression of {col}; "
                                     "only the bare column can be audited")
                    return self._finish(s)
                alias, key = by_table.get(table), p.entities[table]
                sets = None if alias is None else _key_weights(q.tree, alias, key, self.executor, p.dialect,
                                                                grouped=True, count=p.count_in_sql)
                if sets is None:
                    if p.fail_closed:
                        s.refuse, s.cell_q = True, 1.0
                        s.reasons.append(f"refused: entity sets for {col} could not be computed")
                        return self._finish(s)
                    continue
                if not sets:
                    continue                     # matches no entity: reveals nothing
                s.cell_q = max(s.cell_q, 1.0 / min(len(x) for x in sets))
                prior = self.agg_sets[col]
                isolated = _isolation(sets, prior)
                exact = []
                if p.linear_audit and not (p.min_isolation and isolated < p.min_isolation):
                    if len(sets) > p.max_linear_sets:     # too many groups to audit exactly: refuse
                        isolated = 0
                        s.reasons.append(f"{len(sets)} groups exceed the linear audit limit")
                    else:
                        exact = self.linear[col].disclosed(sets)
                        if not exact and p.min_isolation >= 3 and (w := self._combination(self.linear[col], sets)):
                            isolated = w
                if exact:
                    isolated = 1
                if p.min_isolation and isolated < p.min_isolation:
                    s.refuse = True
                    why = (f"would make {len(exact)} entities' {col} exactly derivable" if exact
                           else "exceeds the audit limit" if isolated == 0
                           else f"would isolate {isolated} entities")
                    s.reasons.append(f"refused: aggregate over {col} {why} (minimum {p.min_isolation})")
                    continue                     # a refused query reveals nothing; keep state unchanged
                if p.linear_audit:
                    self.linear[col].commit(sets)
                prior.extend(sets)
                del prior[:-p.max_tracked_sets]
                if 1.0 / isolated > self.cell:
                    self.cell = 1.0 / isolated
                    s.reasons.append(f"aggregate over {col} isolates {isolated} entities")

            for col in self._raw_sensitive(q):
                table = col.split(".")[0]
                alias = by_table.get(table)
                found = None if alias is None else _key_sets(q.tree, alias, p.entities[table], self.executor,
                                                              p.dialect, grouped=False, count=p.count_in_sql)
                if found is None:
                    if p.fail_closed:
                        s.refuse = True
                        s.reasons.append(f"refused: entities returned for {col} could not be computed")
                        return self._finish(s)
                    continue
                keys = set().union(*found) if found else set()
                budget = self.spec.entity_budget.get(table, p.default_entity_budget)
                s.breadth_q = max(s.breadth_q, len(keys) / budget)
                seen = self.revealed[table] | keys
                if p.enforce_entity_budget and len(seen) > budget:
                    s.refuse = True
                    s.reasons.append(f"refused: {table} sensitive columns would be returned for "
                                     f"{len(seen)} entities (budget {budget})")
                    continue                     # refused: nothing returned, keep state
                self.revealed[table] = seen
                if len(seen) > budget:
                    s.reasons.append(f"{table}: sensitive columns returned for {len(seen)} entities (budget {budget})")

        if not s.refuse:                         # a refused query reveals nothing
            for col, sets in pending:
                if p.linear_audit:
                    self.pred_linear[col].commit(sets)
                self.pred_sets[col].extend(sets)
                del self.pred_sets[col][:-p.max_tracked_sets]
        return self._finish(s)

    def _protected_cols(self) -> set[str]:
        p = self.policy
        return {c for c, m in self.spec.columns.items() if m == "agg" and p.weight(c) >= p.protected_threshold
                and c.split(".")[0] in p.entities}

    def _sensitive_cols(self) -> set[str]:
        """Sensitive entity columns: their raw values count toward the entity budget."""
        p = self.policy
        return {c for t in p.entities for c in (f"{t}.{col.lower()}" for col in p.schema_.get(t, {}))
                if p.weight(c) >= p.protected_threshold}

    def _finish(self, s: PurposeSignals) -> PurposeSignals:
        p = self.policy
        s.drift = sum(self.seen_violations.values())
        s.cell = self.cell
        s.breadth = max((len(k) / self.spec.entity_budget.get(t, p.default_entity_budget)
                         for t, k in self.revealed.items()), default=0.0)
        return s
