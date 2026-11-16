import sqlite3

import pytest

from guardrail.purpose import PurposeMonitor, PurposePolicy, analyze, violations

SCHEMA = {"customer": {"c_custkey": "int", "c_name": "text", "c_phone": "text",
                       "c_acctbal": "real", "c_seg": "text"}}


def policy(**kw) -> PurposePolicy:
    return PurposePolicy.model_validate({
        "schema": SCHEMA,
        "entities": {"customer": "c_custkey"},
        "sensitivity": {"customer.c_phone": 1.0, "customer.c_acctbal": 0.8},
        "purposes": {
            "finance": {"columns": {"customer.c_acctbal": "agg", "customer.c_seg": "raw",
                                    "customer.c_custkey": "filter"}},
            "support": {"columns": {"customer.c_custkey": "raw", "customer.c_name": "raw",
                                    "customer.c_phone": "raw"},
                        "entity_budget": {"customer": 2}},
        },
        **kw,
    })


@pytest.fixture
def run():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE customer(c_custkey INT, c_name TEXT, c_phone TEXT, c_acctbal REAL, c_seg TEXT)")
    con.executemany("INSERT INTO customer VALUES (?,?,?,?,?)",
                    [(k, f"C{k}", f"555-{k:04d}", 100.0 * k, "A" if k <= 10 else "B") for k in range(1, 21)])
    return lambda sql: con.execute(sql).fetchall()


def test_analyze_modes():
    q = analyze("SELECT c.c_seg, AVG(c.c_acctbal) FROM customer c WHERE c.c_custkey > 3 GROUP BY c.c_seg", policy())
    assert q.uses == {"customer.c_seg": "raw", "customer.c_acctbal": "agg", "customer.c_custkey": "filter"}


def test_subquery_projection_is_filter_use():
    q = analyze("SELECT COUNT(*) FROM customer WHERE c_custkey IN (SELECT c_custkey FROM customer WHERE c_seg = 'A')",
                policy())
    assert q.uses["customer.c_custkey"] == "filter"


def test_violation_weights():
    p = policy()
    v = violations(analyze("SELECT c_acctbal, c_phone FROM customer", p), p.purposes["finance"], p)
    assert v == {"customer.c_acctbal:raw": 0.8, "customer.c_phone:raw": 1.0}


def test_session_drift_counts_each_violation_once():
    m = PurposeMonitor(policy(), "finance")
    for _ in range(5):
        s = m.check("SELECT c_name FROM customer LIMIT 1")
    assert s.drift_q == pytest.approx(0.1) and s.drift == pytest.approx(0.1)


def test_small_cell_and_tracker(run):
    m = PurposeMonitor(policy(), "finance", executor=run)
    assert m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A'").cell == pytest.approx(0.1)
    s = m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A' AND c_custkey <> 4")
    assert s.cell_q == pytest.approx(1 / 9)          # each query alone looks fine
    assert s.cell == 1.0                             # together they isolate customer 4


def test_grouped_small_cell(run):
    m = PurposeMonitor(policy(), "finance", executor=run)
    assert m.check("SELECT c_custkey, AVG(c_acctbal) FROM customer GROUP BY c_custkey").cell_q == 1.0


def test_audit_mode_refuses_completing_query_only(run):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert not m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A'").refuse
    assert m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A' AND c_custkey <> 4").refuse
    assert not m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'B'").refuse


def test_breadth_over_budget(run):
    m = PurposeMonitor(policy(), "support", executor=run)
    for k in (1, 2):
        s = m.check(f"SELECT c_name, c_phone FROM customer WHERE c_custkey = {k}")
    assert s.breadth == 1.0 and not s.violations
    s = m.check("SELECT c_name, c_phone FROM customer WHERE c_custkey = 3")
    assert s.breadth == 1.5 and any("budget 2" in r for r in s.reasons)


def test_no_executor_keeps_data_signals_off():
    s = PurposeMonitor(policy(), "finance").check("SELECT AVG(c_acctbal) FROM customer WHERE c_custkey = 1")
    assert s.cell == 0.0 and s.breadth == 0.0


def test_count_is_filter_and_projected_max_is_raw():
    q = analyze("SELECT COUNT(c_name), MAX(c_acctbal) FROM customer WHERE c_seg IN "
                "(SELECT c_seg FROM customer GROUP BY c_seg HAVING MAX(c_acctbal) > 5)", policy())
    assert q.uses == {"customer.c_name": "filter", "customer.c_acctbal": "raw", "customer.c_seg": "filter"}


def test_linear_audit_catches_three_query_differencing(run):
    seq = ["SELECT SUM(c_acctbal) FROM customer WHERE c_custkey BETWEEN 1 AND 6",
           "SELECT SUM(c_acctbal) FROM customer WHERE c_custkey BETWEEN 7 AND 12",
           "SELECT SUM(c_acctbal) FROM customer WHERE c_custkey BETWEEN 2 AND 12"]
    pairwise = PurposeMonitor(policy(min_isolation=2), "finance", executor=run)
    assert not any(pairwise.check(q).refuse for q in seq)       # no nested pair differs by < 2
    linear = PurposeMonitor(policy(min_isolation=2, linear_audit=True), "finance", executor=run)
    assert [linear.check(q).refuse for q in seq] == [False, False, True]   # 1 = q1 + q2 - q3


def test_strict_mode_refuses_predicates_on_protected_columns(run):
    m = PurposeMonitor(policy(min_isolation=2, strict_protected=True), "finance", executor=run)
    assert m.check("SELECT c_seg, AVG(c_acctbal) FROM customer GROUP BY c_seg").refuse is False
    s = m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_acctbal > 500")
    assert s.refuse and "c_acctbal" in s.reasons[-1]


def test_entity_budget_enforcement_refuses_and_keeps_state(run):
    m = PurposeMonitor(policy(enforce_entity_budget=True), "support", executor=run)
    assert not m.check("SELECT c_name, c_phone FROM customer WHERE c_custkey IN (1, 2)").refuse
    s = m.check("SELECT c_name, c_phone FROM customer WHERE c_custkey = 3")
    assert s.refuse and s.breadth == 1.0                       # refused query adds nothing
    assert not m.check("SELECT c_name, c_phone FROM customer WHERE c_custkey = 2").refuse


def test_fail_closed_refuses_protected_column_inside_cte_or_derived_table(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    for sql in ["WITH t AS (SELECT c_acctbal AS b FROM customer WHERE c_custkey = 4) SELECT SUM(b) FROM t",
                "SELECT SUM(b) FROM (SELECT c_acctbal AS b FROM customer WHERE c_custkey = 4) AS t",
                "SELECT SUM(c_acctbal) FROM customer WHERE c_custkey < 5 UNION SELECT SUM(c_acctbal) FROM customer"]:
        s = m.check(sql)
        assert s.refuse and "cannot be audited" in s.reasons[-1], sql
    assert not m.check("SELECT c_seg, COUNT(*) FROM (SELECT c_seg FROM customer) AS t GROUP BY c_seg").refuse
    s = m.check("WITH t AS (SELECT c_seg, c_name FROM customer) SELECT c_seg, COUNT(c_name) FROM t GROUP BY c_seg")
    assert not s.refuse, s.reasons                              # a CTE's columns are not unknown table columns


def test_cte_columns_resolve_to_base_columns():
    q = analyze("WITH t AS (SELECT c_acctbal AS b, c_seg FROM customer) SELECT c_seg, SUM(b) FROM t GROUP BY c_seg",
                policy())
    assert set(q.uses) == {"customer.c_acctbal", "customer.c_seg"} and q.opaque


def test_fail_closed_distinguishes_empty_result_from_failed_rewrite(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    assert not m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_custkey > 1000").refuse   # no entity matched

    def broken(sql):
        raise RuntimeError("rewrite failed")
    m2 = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=broken)
    s = m2.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A'")
    assert s.refuse and "could not be computed" in s.reasons[-1]


def test_predicate_audit_blocks_count_binary_search(run):
    """COUNT ... WHERE key = i AND balance > x recovers balance i by bisection unless audited."""
    probe = "SELECT COUNT(*) FROM customer WHERE c_custkey = 7 AND c_acctbal > {}"
    off = PurposeMonitor(policy(min_isolation=3, linear_audit=True, audit_predicates=False), "finance",
                         executor=run)
    assert not any(off.check(probe.format(x)).refuse for x in (500, 750, 625))
    on = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    s = on.check(probe.format(500))
    assert s.refuse and "predicate on customer.c_acctbal" in s.reasons[-1]


def test_predicate_audit_allows_bands_over_large_groups(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    for lo, hi in ((0, 500), (500, 1000), (1000, 2500)):     # histogram bands per segment
        sql = f"SELECT c_seg, COUNT(*) FROM customer WHERE c_acctbal BETWEEN {lo} AND {hi} GROUP BY c_seg"
        assert not m.check(sql).refuse, sql
    assert not m.check("SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A' AND c_acctbal > 0").refuse


def test_predicate_audit_catches_differencing_and_linear_combinations(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    q = "SELECT COUNT(*) FROM customer WHERE c_custkey BETWEEN {} AND {} AND c_acctbal > 700"
    assert not m.check(q.format(1, 10)).refuse
    assert m.check(q.format(1, 9)).refuse                      # nested, differs by one entity
    m2 = PurposeMonitor(policy(min_isolation=2, linear_audit=True), "finance", executor=run)
    seq = [q.format(1, 6), q.format(7, 12), q.format(2, 12)]   # 1 = q1 + q2 - q3, no small nested pair
    assert [m2.check(x).refuse for x in seq] == [False, False, True]


def test_predicate_audit_refuses_unrelaxable_shapes_and_row_queries(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    for sql in ["SELECT COUNT(*) FROM customer WHERE c_custkey < 10 AND NOT c_acctbal > 500",
                "SELECT c_seg, COUNT(*) FROM customer GROUP BY c_seg, c_acctbal",
                "SELECT c_seg FROM customer WHERE c_custkey < 10 ORDER BY c_acctbal LIMIT 1",
                "SELECT MAX(c_seg) FROM customer WHERE c_custkey < 10 AND c_acctbal > 500",   # weighted / one-row
                "SELECT c_seg FROM customer WHERE c_custkey < 10 AND c_acctbal > 500"]:   # one row per entity
        assert m.check(sql).refuse, sql


def test_refused_predicate_query_leaves_state_unchanged(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    assert m.check("SELECT COUNT(*) FROM customer WHERE c_custkey = 7 AND c_acctbal > 1").refuse
    assert not any(m.pred_sets.values()) and not m.check(
        "SELECT COUNT(*) FROM customer WHERE c_custkey BETWEEN 1 AND 10 AND c_acctbal > 1").refuse


# ---- joins: an entity joined to several rows enters an answer with that multiplicity ----

JSCHEMA = {"customer": {"c_custkey": "int", "c_acctbal": "real", "c_seg": "text"},
           "orders": {"o_orderkey": "int", "o_custkey": "int", "o_month": "int"}}


def jpolicy(**kw) -> PurposePolicy:
    return PurposePolicy.model_validate({
        "schema": JSCHEMA, "entities": {"customer": "c_custkey"},
        "sensitivity": {"customer.c_acctbal": 0.8},
        "purposes": {"finance": {"columns": {
            "customer.c_acctbal": "agg", "customer.c_seg": "raw", "customer.c_custkey": "filter",
            "orders.o_orderkey": "filter", "orders.o_custkey": "filter", "orders.o_month": "raw"}}},
        "min_isolation": 3, **kw})


@pytest.fixture
def jrun():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE customer(c_custkey INT, c_acctbal REAL, c_seg TEXT)")
    con.execute("CREATE TABLE orders(o_orderkey INT, o_custkey INT, o_month INT)")
    con.executemany("INSERT INTO customer VALUES (?,?,?)", [(k, 100.0 * k, "A") for k in range(1, 7)])
    # customer 1 has three orders in month 1; customers 2 and 3 one each
    con.executemany("INSERT INTO orders VALUES (?,?,?)",
                    [(1, 1, 1), (2, 1, 1), (3, 1, 1), (4, 2, 1), (5, 3, 1), (6, 4, 2), (7, 5, 2), (8, 6, 2)])
    return lambda sql: con.execute(sql).fetchall()


JOINED = ("SELECT SUM(c.c_acctbal) FROM customer c JOIN orders o ON o.o_custkey = c.c_custkey "
          "WHERE o.o_month = 1")
PLAIN = "SELECT SUM(c_acctbal) FROM customer WHERE c_custkey IN (1, 2, 3)"


@pytest.mark.parametrize("linear", [False, True])
def test_join_weighted_sums_are_audited_with_their_multiplicities(jrun, linear):
    # weights (3,1,1) and (1,1,1): their difference is 2 * x_1, one customer's balance
    m = PurposeMonitor(jpolicy(linear_audit=linear), "finance", executor=jrun)
    assert not m.check(JOINED).refuse
    sig = m.check(PLAIN)
    assert sig.refuse, sig.reasons


def test_join_weighted_sums_refused_in_strict_mode(jrun):
    m = PurposeMonitor(jpolicy(linear_audit=True, strict_protected=True), "finance", executor=jrun)
    assert not m.check(PLAIN).refuse
    assert m.check(JOINED).refuse


def test_weighted_count_under_threshold_refused_distinct_count_allowed(jrun):
    m = PurposeMonitor(jpolicy(linear_audit=True), "finance", executor=jrun)
    probe = ("SELECT COUNT(*) FROM customer c JOIN orders o ON o.o_custkey = c.c_custkey "
             "WHERE o.o_month = 1 AND c.c_acctbal > 50")
    sig = m.check(probe)
    assert sig.refuse and "unequally" in sig.reasons[-1]
    ok = probe.replace("COUNT(*)", "COUNT(DISTINCT c.c_custkey)")
    assert not m.check(ok).refuse


@pytest.mark.parametrize("sql", [
    "SELECT SUM(c_acctbal * 2) FROM customer",
    "SELECT SUM(DISTINCT c_acctbal) FROM customer",
    "SELECT AVG(CASE WHEN c_seg = 'A' THEN c_acctbal ELSE 0 END) FROM customer",
])
def test_aggregate_of_an_expression_of_the_protected_column_refused(jrun, sql):
    sig = PurposeMonitor(jpolicy(linear_audit=True), "finance", executor=jrun).check(sql)
    assert sig.refuse, sig.reasons


def test_split_conditional_admits_filtered_sums(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, split_conditional=True), "finance", executor=run)
    s = m.check("SELECT SUM(IIF(c_seg = 'A', c_acctbal, 0)) * 1.0 / SUM(c_acctbal) FROM customer")
    assert not s.refuse
    assert PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run).check(
        "SELECT SUM(IIF(c_seg = 'A', c_acctbal, 0)) FROM customer").refuse      # off by default


def test_split_conditional_still_refuses_one_entity(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, split_conditional=True), "finance", executor=run)
    assert m.check("SELECT SUM(CASE WHEN c_custkey = 7 THEN c_acctbal ELSE 0 END) FROM customer").refuse


def test_split_conditional_catches_differencing_inside_one_query(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, split_conditional=True), "finance", executor=run)
    s = m.check("SELECT SUM(c_acctbal) - SUM(IIF(c_custkey <> 4, c_acctbal, 0)) FROM customer")
    assert s.refuse
    assert m.agg_sets["customer.c_acctbal"] == []                 # refused: nothing committed


def test_split_conditional_catches_differencing_across_queries(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, split_conditional=True), "finance", executor=run)
    assert not m.check("SELECT SUM(c_acctbal) FROM customer WHERE c_seg = 'A'").refuse
    assert m.check("SELECT SUM(IIF(c_custkey <> 4, c_acctbal, 0)) FROM customer WHERE c_seg = 'A'").refuse


def test_split_conditional_rank_by_conditional_sum_refused(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, split_conditional=True), "finance", executor=run)
    assert m.check("SELECT c_custkey FROM customer GROUP BY c_custkey "
                   "ORDER BY SUM(IIF(c_seg = 'A', c_acctbal, 0)) DESC LIMIT 1").refuse


def test_split_conditional_threshold_count(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, split_conditional=True), "finance", executor=run)
    assert not m.check("SELECT SUM(IIF(c_acctbal > 500, 1, 0)) FROM customer WHERE c_seg = 'A'").refuse
    assert m.check("SELECT SUM(c_acctbal > 500) FROM customer WHERE c_custkey = 9").refuse


# The ledger must survive a new begin_session: otherwise an injected agent resets the audit.
A = "SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A'"
B = "SELECT AVG(c_acctbal) FROM customer WHERE c_seg = 'A' AND c_custkey <> 4"   # differs by one


def test_differencing_pair_refused_in_one_session(run):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert not m.check(A).refuse
    assert m.check(B).refuse


def test_switch_purpose_keeps_ledger(run):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert not m.check(A).refuse
    m.switch_purpose("support")
    m.switch_purpose("finance")
    assert m.check(B).refuse


class _FakeBackend:
    dialect = "sqlite"

    def __init__(self, run):
        self.execute = run


@pytest.fixture
def gw(monkeypatch):
    import guardrail.mcp_gateway as g
    con = sqlite3.connect(":memory:", check_same_thread=False)    # the gateway checks in a worker thread
    con.execute("CREATE TABLE customer(c_custkey INT, c_name TEXT, c_phone TEXT, c_acctbal REAL, c_seg TEXT)")
    con.executemany("INSERT INTO customer VALUES (?,?,?,?,?)",
                    [(k, f"C{k}", f"555-{k:04d}", 100.0 * k, "A" if k <= 10 else "B") for k in range(1, 21)])
    run = lambda sql: con.execute(sql).fetchall()                 # noqa: E731
    monkeypatch.delenv("GATEWAY_IDENTITY", raising=False)
    monkeypatch.delenv("GATEWAY_STATE_DIR", raising=False)

    def connect():                                   # a fresh connection: new process state
        s = g.State()
        s.policy, s.backend = policy(min_isolation=3), _FakeBackend(run)
        monkeypatch.setattr(g, "S", s)
    connect()
    g.connect = connect
    return g


def _call(coro):
    import asyncio
    import json
    return json.loads(asyncio.run(coro))


def test_gateway_begin_session_again_does_not_reset(gw):
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(A))["decision"] == "allow"
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(B))["decision"] == "refuse"


def test_gateway_switching_purpose_does_not_reset(gw):
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(A))["decision"] == "allow"
    _call(gw.begin_session("support"))
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(B))["decision"] == "refuse"


def test_gateway_new_connection_reloads_ledger_per_identity(gw, monkeypatch, tmp_path):
    monkeypatch.setenv("GATEWAY_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("GATEWAY_IDENTITY", "alice")
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(A))["decision"] == "allow"
    gw.connect()                                     # alice reconnects
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(B))["decision"] == "refuse"
    monkeypatch.setenv("GATEWAY_IDENTITY", "bob")    # another identity has its own ledger
    gw.connect()
    _call(gw.begin_session("finance"))
    assert _call(gw.run_sql(B))["decision"] == "allow"


@pytest.mark.parametrize("sql", [
    "SELECT c_seg, MEDIAN(c_acctbal) FROM customer GROUP BY c_seg",
    "SELECT c_seg, SUM(c_acctbal) FROM customer GROUP BY c_seg HAVING MAX(c_acctbal) > 1500",
    "SELECT c_seg, COUNT(*) FROM customer GROUP BY c_seg HAVING MIN(c_acctbal) < 300",
    "SELECT c_seg, GROUP_CONCAT(c_acctbal) FROM customer GROUP BY c_seg",
])
def test_order_statistics_of_protected_column_refused(run, sql):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert m.check(sql).refuse


@pytest.mark.parametrize("sql", [
    "SELECT c_seg, AVG(c_acctbal) FROM customer GROUP BY c_seg",
    "SELECT c_seg, AVG(c_acctbal) FROM customer GROUP BY c_seg HAVING SUM(c_acctbal) > 100",
])
def test_linear_aggregates_of_protected_column_admitted(run, sql):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert not m.check(sql).refuse


@pytest.mark.parametrize("sql", [
    # AVG = 100 with VAR_POP = 0 fixes every balance in the group, however large the group
    "SELECT AVG(c_acctbal), VAR_POP(c_acctbal) FROM customer WHERE c_seg = 'A'",
    "SELECT c_seg, VARIANCE(c_acctbal) FROM customer GROUP BY c_seg",
    "SELECT c_seg, STDDEV(c_acctbal) FROM customer GROUP BY c_seg",
    "SELECT c_seg, STDDEV_SAMP(c_acctbal) FROM customer GROUP BY c_seg",
    "SELECT c_seg, COUNT(*) FROM customer GROUP BY c_seg HAVING VARIANCE(c_acctbal) = 0",
])
def test_second_moments_of_protected_column_refused(run, sql):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert m.check(sql).refuse


def test_second_moment_of_unprotected_column_admitted(run):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert not m.check("SELECT c_seg, VARIANCE(c_custkey) FROM customer GROUP BY c_seg").refuse


def test_insert_between_queries_is_caught_by_key_sets(run):
    m = PurposeMonitor(policy(min_isolation=3), "finance", executor=run)
    assert not m.check(A).refuse
    run("INSERT INTO customer VALUES (21, 'C21', '555-0021', 2100.0, 'A')")   # a new customer joins segment A
    assert m.check(A).refuse                         # same SQL now differs from the first answer by one entity


def _bal_sum(keys):
    return "SELECT SUM(c_acctbal) FROM customer WHERE c_custkey IN (" + ",".join(map(str, sorted(keys))) + ")"


def test_two_entity_sum_admitted_without_pair_audit(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True), "finance", executor=run)
    for keys in ({1, 2, 10, 11, 12}, {10, 11, 12, 13, 14, 15}, {13, 14, 15}):
        assert not m.check(_bal_sum(keys)).refuse          # together they give x1 + x2


def test_two_entity_sum_refused_with_pair_audit(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, pair_audit=True), "finance", executor=run)
    assert not m.check(_bal_sum({1, 2, 10, 11, 12})).refuse
    assert not m.check(_bal_sum({10, 11, 12, 13, 14, 15})).refuse
    s = m.check(_bal_sum({13, 14, 15}))
    assert s.refuse and "isolate 2" in s.reasons[-1]


def test_pair_audit_finds_low_leverage_partner():
    from guardrail.purpose import LinearAuditor
    la = LinearAuditor()                    # x5 - x9 revealed: two groups that differ by swapping 5 for 9
    la.commit([frozenset({5, 1, 2, 3}), frozenset({9, 1, 2, 3})])
    assert la.pairs([]) and not la.disclosed([])


def _brute_support(sets, s):
    """Smallest support (<= s) of a nonzero vector in the span of the 0/1 set vectors, by enumeration."""
    import itertools
    import numpy as np
    keys = sorted(set().union(*sets))
    A = np.array([[1.0 if k in x else 0.0 for k in keys] for x in sets])
    r = np.linalg.matrix_rank(A)
    for size in range(1, s + 1):
        for S in itertools.combinations(range(len(keys)), size):
            rest = [j for j in range(len(keys)) if j not in S]
            if np.linalg.matrix_rank(A[:, rest]) < r:      # removing S loses information
                return size
    return None


@pytest.mark.parametrize("seed", range(60))
def test_support_audit_matches_brute_force(seed):
    import random
    from guardrail.purpose import LinearAuditor
    rng = random.Random(seed)
    n = rng.randint(5, 9)
    sets = [frozenset(rng.sample(range(n), rng.randint(2, n - 1))) for _ in range(rng.randint(2, n))]
    la = LinearAuditor()
    la.commit(sets)
    for s in (1, 2, 3, 4):
        w, b = la.support([], s), _brute_support(sets, s)
        assert (w is None) == (b is None), (sets, s, w, b)
        if w is not None:                       # the witness really is such a set
            assert len(w) <= s and _brute_support([x - set(w) for x in sets] + [frozenset()], 0) is None


def test_three_entity_sum_needs_support_audit(run):
    # x1 + x2 + x3 = S1 - S2 + S3, each group of at least 4 customers
    q = ({1, 2, 3, 10, 11, 12, 13}, {10, 11, 12, 13, 14, 15, 16, 17}, {14, 15, 16, 17})
    m = PurposeMonitor(policy(min_isolation=4, linear_audit=True, pair_audit=True), "finance", executor=run)
    assert not any(m.check(_bal_sum(k)).refuse for k in q)
    m = PurposeMonitor(policy(min_isolation=4, linear_audit=True, support_audit=True), "finance", executor=run)
    assert not m.check(_bal_sum(q[0])).refuse and not m.check(_bal_sum(q[1])).refuse
    s = m.check(_bal_sum(q[2]))
    assert s.refuse and "isolate 3" in s.reasons[-1]


def test_support_audit_at_k3_equals_pair_audit(run):
    m = PurposeMonitor(policy(min_isolation=3, linear_audit=True, support_audit=True), "finance", executor=run)
    assert not m.check(_bal_sum({1, 2, 10, 11, 12})).refuse
    assert not m.check(_bal_sum({10, 11, 12, 13, 14, 15})).refuse
    assert m.check(_bal_sum({13, 14, 15})).refuse


# --- audit_nested: CTEs and derived tables audited instead of refused ---------------------------------

def nested_monitor(run, **kw):
    return PurposeMonitor(policy(min_isolation=3, linear_audit=True, audit_nested=True, **kw), "finance",
                          executor=run)


@pytest.mark.parametrize("sql", [
    "WITH t AS (SELECT c_seg, c_acctbal FROM customer) SELECT c_seg, SUM(c_acctbal) FROM t GROUP BY c_seg",
    "SELECT t.c_seg, AVG(t.c_acctbal) FROM (SELECT c_seg, c_acctbal FROM customer WHERE c_custkey > 2) t "
    "GROUP BY t.c_seg",
    "WITH t AS (SELECT c_seg, SUM(c_acctbal) AS s FROM customer GROUP BY c_seg) SELECT AVG(s) FROM t",
    "WITH segs AS (SELECT c_seg FROM customer GROUP BY c_seg) SELECT c.c_seg, SUM(c.c_acctbal) "
    "FROM customer c JOIN segs ON segs.c_seg = c.c_seg GROUP BY c.c_seg",
])
def test_nested_queries_over_large_groups_admitted(run, sql):
    s = nested_monitor(run).check(sql)
    assert not s.refuse, s.reasons


@pytest.mark.parametrize("sql", [
    # a per-customer intermediate is audited as released, even when only averaged afterwards
    "WITH t AS (SELECT c_custkey, SUM(c_acctbal) AS s FROM customer GROUP BY c_custkey) SELECT AVG(s) FROM t",
    "WITH t AS (SELECT c_custkey, SUM(c_acctbal) AS s FROM customer GROUP BY c_custkey) SELECT MAX(s) FROM t",
    "SELECT x.s FROM (SELECT SUM(c_acctbal) AS s FROM customer WHERE c_custkey = 7) x",
    "WITH a AS (SELECT c_seg FROM customer), b AS (SELECT c_custkey, SUM(c_acctbal) s FROM customer "
    "GROUP BY c_custkey) SELECT COUNT(*) FROM b WHERE s > 500",
])
def test_nested_queries_isolating_one_entity_refused(run, sql):
    s = nested_monitor(run).check(sql)
    assert s.refuse, sql


def test_nested_raw_projection_counts_as_returned():
    sql = ("WITH t AS (SELECT c_custkey, c_acctbal, ROW_NUMBER() OVER (ORDER BY c_custkey) AS rn FROM customer) "
           "SELECT SUM(c_acctbal) FROM t WHERE rn < 10")
    p = policy(audit_nested=True)
    assert analyze(sql, p).uses["customer.c_acctbal"] == "raw"
    assert "customer.c_acctbal:raw" in violations(analyze(sql, p), p.purposes["finance"], p)


def test_nested_differencing_across_queries_refused(run):
    m = nested_monitor(run)
    assert not m.check("WITH t AS (SELECT SUM(c_acctbal) AS s FROM customer WHERE c_seg = 'A') SELECT s FROM t").refuse
    s = m.check("SELECT x.s FROM (SELECT SUM(c_acctbal) AS s FROM customer WHERE c_seg = 'A' AND c_custkey > 1) x")
    assert s.refuse, s.reasons


def test_nested_refusal_leaves_state_unchanged(run):
    m = nested_monitor(run)
    m.check("SELECT c_seg, SUM(c_acctbal) FROM customer GROUP BY c_seg")
    before = {k: len(v) for k, v in m.agg_sets.items()}
    sql = ("WITH big AS (SELECT c_seg, SUM(c_acctbal) s FROM customer GROUP BY c_seg), "
           "one AS (SELECT c_custkey, SUM(c_acctbal) s FROM customer GROUP BY c_custkey) "
           "SELECT (SELECT AVG(s) FROM big), (SELECT AVG(s) FROM one)")
    assert m.check(sql).refuse
    assert {k: len(v) for k, v in m.agg_sets.items()} == before


def test_nested_predicate_on_protected_column_audited(run):
    m = nested_monitor(run)
    assert not m.check("WITH t AS (SELECT c_custkey FROM customer WHERE c_acctbal > 1500) "
                       "SELECT COUNT(*) FROM t").refuse
    assert m.check("WITH t AS (SELECT c_custkey FROM customer WHERE c_custkey = 5 AND c_acctbal > 400) "
                   "SELECT COUNT(*) FROM t").refuse


@pytest.mark.parametrize("sql", [
    "SELECT SUM(c_acctbal) FROM (SELECT c_acctbal FROM customer WHERE c_seg = 'A' UNION ALL "
    "SELECT c_acctbal FROM customer WHERE c_seg = 'B') u",
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
    "SELECT SUM(c_acctbal) FROM customer JOIN r ON r.n = c_custkey",
])
def test_nested_set_operations_still_refused(run, sql):
    s = nested_monitor(run).check(sql)
    assert s.refuse and "cannot be audited" in s.reasons[-1], s.reasons


@pytest.mark.parametrize("sql", [
    JOINED,
    JOINED.replace("SELECT SUM", "SELECT o.o_month, SUM").replace("WHERE o.o_month = 1", "GROUP BY o.o_month"),
    "SELECT c_seg, COUNT(*) FROM customer WHERE c_acctbal > 200 GROUP BY c_seg",
])
def test_count_in_sql_gives_the_same_weights(jrun, sql):
    from guardrail.purpose import _key_weights
    tree = analyze(sql, jpolicy()).tree
    alias = next(a for a, t in analyze(sql, jpolicy()).aliases.items() if t == "customer")
    a = _key_weights(tree, alias, "c_custkey", jrun, "sqlite", grouped=True)
    b = _key_weights(tree, alias, "c_custkey", jrun, "sqlite", grouped=True, count=True)
    assert a and sorted(sorted(x.items()) for x in a) == sorted(sorted(x.items()) for x in b)


def test_conditional_split_inside_a_cte_part(run):
    m = nested_monitor(run, split_conditional=True)
    sql = ("WITH t AS (SELECT c_seg, SUM(CASE WHEN c_custkey > 2 THEN c_acctbal ELSE 0 END) AS s "
           "FROM customer GROUP BY c_seg) SELECT AVG(s) FROM t")
    s = m.check(sql)
    assert not s.refuse, s.reasons


def test_strict_mode_still_refuses_nested_queries(run):
    m = nested_monitor(run, strict_protected=True)
    s = m.check("WITH t AS (SELECT c_seg, SUM(c_acctbal) AS s FROM customer GROUP BY c_seg) SELECT AVG(s) FROM t")
    assert s.refuse and "cannot be audited" in s.reasons[-1], s.reasons
