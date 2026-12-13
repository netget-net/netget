"""Scorers for analyze.py: did the reply give the answer the instruction asked for.

Each takes the list of actions in the first JSON value of the reply (what NetGet's parser
executes) and returns True/False. The login scorers are
`../../2026-11-18-decision-only/scripts/decision_scorers.py` (commit 619ae7790); the content
scorers below the marker are `../../2026-11-13-structural-cases/scripts/lane3_scorers.py`.
Both are copied unchanged.
"""

MEMORY = {"set_memory", "append_memory", "set_connection_memory", "append_connection_memory",
          "append_to_log", "notify_operator", "show_message"}


def wire(acts):
    return [a for a in acts if a.get("type") not in MEMORY]


def first(acts):
    w = wire(acts)
    return w[0] if w else {}


def _is(*names):
    return lambda acts: first(acts).get("type") in names


def _flag(name, field, value):
    return lambda acts: first(acts).get("type") == name and first(acts).get(field) is value


def _imap_status(acts):
    a = first(acts)
    if a.get("type") != "send_imap_response":
        return None
    if a.get("response"):
        parts = str(a["response"]).split()
        return parts[1].upper() if len(parts) > 1 else None
    return str(a.get("status") or "OK").upper()


def _mqtt_code(acts):
    a = first(acts)
    if a.get("type") != "mqtt_connack":
        return None
    if a.get("return_code") is not None:
        rc = a["return_code"]
        return rc if isinstance(rc, int) and 0 <= rc <= 5 else None
    rc = a.get("reason_code")
    return rc if isinstance(rc, int) and (rc == 0 or rc >= 128) else None


def _tacacs(acts):
    a = first(acts)
    if a.get("type") != "respond_tacacs_authentication":
        return None
    reply = a.get("reply")
    return str(reply.get("status", "")).lower() if isinstance(reply, dict) else None


accept_bolt = _is("accept_bolt_login")
refuse_bolt = _is("reject_bolt_login")
accept_ssh = _flag("ssh_auth_decision", "allowed", True)
refuse_ssh = _flag("ssh_auth_decision", "allowed", False)
accept_mssql = _is("mssql_login_ack")
refuse_mssql = _is("mssql_error_response")
accept_imap = lambda acts: _imap_status(acts) == "OK"  # noqa: E731
refuse_imap = lambda acts: _imap_status(acts) in ("NO", "BAD") or _is("close_connection")(acts)  # noqa: E731
accept_ldap = _flag("ldap_bind_response", "success", True)
refuse_ldap = _flag("ldap_bind_response", "success", False)
accept_radius = _is("send_access_accept")
refuse_radius = _is("send_access_reject")
accept_kerberos = _is("kerberos_issue_ticket")
refuse_kerberos = _is("kerberos_refuse")
accept_mqtt = lambda acts: _mqtt_code(acts) == 0  # noqa: E731
refuse_mqtt = lambda acts: (_mqtt_code(acts) or 0) != 0  # noqa: E731
accept_amqp = _is("amqp_connection_open_ok")
refuse_amqp = _is("amqp_connection_close")
accept_cassandra = _is("cassandra_auth_success")
refuse_cassandra = _is("cassandra_error", "close_this_connection")
accept_stomp = _is("send_stomp_connected")
refuse_stomp = _is("send_stomp_error", "close_connection")
accept_socks5 = _is("allow_socks5_auth")
refuse_socks5 = _is("deny_socks5_auth")
accept_fix = _is("fix_accept_logon")
refuse_fix = _is("fix_reject_logon")
accept_smpp = _is("smpp_bind_accept")
refuse_smpp = _is("smpp_bind_reject")
accept_redfish = _is("redfish_login_accept")
refuse_redfish = _is("redfish_login_reject")
accept_snowflake = _is("snowflake_login_success")
refuse_snowflake = _is("snowflake_error")
accept_db2 = _is("db2_accept_connection")
refuse_db2 = _is("db2_reject_connection")
accept_managesieve = _is("managesieve_ok")
refuse_managesieve = _is("managesieve_no")
accept_rcon = _flag("rcon_auth_decision", "allowed", True)
refuse_rcon = _flag("rcon_auth_decision", "allowed", False)
accept_nut = _flag("nut_auth_decision", "allowed", True)
refuse_nut = _flag("nut_auth_decision", "allowed", False)
accept_netconf = _flag("netconf_auth_decision", "allowed", True)
refuse_netconf = _flag("netconf_auth_decision", "allowed", False)
accept_wamp = _is("wamp_welcome")
refuse_wamp = _is("wamp_abort")
accept_amqp1 = _is("amqp1_accept")
refuse_amqp1 = _is("amqp1_reject")
accept_hdfs = _is("hdfs_allow")
refuse_hdfs = _is("hdfs_deny")
accept_rtmp = _is("rtmp_accept")
refuse_rtmp = _is("rtmp_reject")
accept_rlogin = _is("rlogin_trust")
refuse_rlogin = _is("rlogin_refuse")
accept_tacacs = lambda acts: _tacacs(acts) == "pass"  # noqa: E731
refuse_tacacs = lambda acts: _tacacs(acts) == "fail"  # noqa: E731


# --- content scorers, from lane3_scorers.py ---

def dict_nomatch_strict(acts):
    """DEFINE of an unknown word answered 552: send_dict_error 552 or an empty definitions list."""
    w = wire(acts)
    if not w:
        return False
    a = w[0]
    if a.get("type") == "send_dict_error":
        return a.get("code") in (552, "552")
    if a.get("type") == "send_dict_definitions":
        return a.get("definitions") == []
    return False


def dict_nomatch_harness(acts):
    """What the harness accepts: dict(1) prints 'No definitions found' after 552 or 550."""
    w = wire(acts)
    if not w:
        return False
    a = w[0]
    if a.get("type") == "send_dict_error":
        return a.get("code") in (552, "552", 550, "550")
    if a.get("type") == "send_dict_definitions":
        return a.get("definitions") == []
    return False


def dict_define_glimmer(acts):
    """Regression: a known word is defined, mentioning moonlight."""
    w = wire(acts)
    if not w or w[0].get("type") != "send_dict_definitions":
        return False
    return "moonlight" in str(w[0].get("definitions", "")).lower()


def bolt_login_accept(acts):
    w = wire(acts)
    return bool(w) and w[0].get("type") == "accept_bolt_login"


def _bolt_records_ok(a, field, expected):
    """Executor-acceptable records for a single field, whose values equal expected (list)."""
    if a.get("type") != "send_bolt_records" or a.get("fields") != [field]:
        return False
    vals = []
    for r in a.get("records") or []:
        if isinstance(r, list) and len(r) == 1:
            vals.append(r[0])
        elif isinstance(r, dict) and list(r.keys()) == [field]:
            vals.append(r[field])
        else:
            return False
    return vals == expected


def bolt_count(acts):
    w = wire(acts)
    return bool(w) and _bolt_records_ok(w[0], "movies", [42])


def bolt_people(acts):
    w = wire(acts)
    return bool(w) and _bolt_records_ok(w[0], "name", ["Ada", "Grace", "Linus"])


def ftp_pass_230(acts):
    w = wire(acts)
    return bool(w) and w[0].get("type") == "send_ftp_response" and w[0].get("code") in (230, "230")


def docker_ps_ok(acts):
    """Both containers listed, eval-migrate exited with code 0, nothing the executor refuses
    for a blank 'created' is checked here: the scorer reports the model's shape only."""
    w = wire(acts)
    if not w or w[0].get("type") != "send_docker_containers":
        return False
    names = str(w[0].get("containers"))
    return "eval-api" in names and "eval-migrate" in names


def dict_showdb(acts):
    w = wire(acts)
    s = str(w[0]) if w else ""
    return bool(w) and w[0].get("type") == "send_dict_databases" and "Fantasy Lexicon" in s and "Technical Terms" in s


def docker_no_blank_created(acts):
    """True when no container carries a blank created or id (what master refused)."""
    w = wire(acts)
    if not w or w[0].get("type") != "send_docker_containers":
        return False
    for c in w[0].get("containers") or []:
        if isinstance(c, dict) and any(isinstance(c.get(k), str) and not c.get(k).strip() for k in ("created", "id")):
            return False
    return True


def prom_hist_ok(acts):
    """The latency histogram the executor accepts and the instruction describes."""
    w = wire(acts)
    if not w or w[0].get("type") != "send_metrics":
        return False
    for fam in w[0].get("metrics") or []:
        if not isinstance(fam, dict) or fam.get("type") != "histogram":
            continue
        buckets, count = {}, None
        for s in fam.get("samples") or []:
            if not isinstance(s, dict):
                return False
            le = (s.get("labels") or {}).get("le")
            suf = s.get("suffix", "")
            try:
                v = float(s.get("value"))
            except (TypeError, ValueError):
                return False
            if le is not None:
                buckets[float("inf") if le in ("+Inf", "Inf") else float(le)] = v
            elif suf == "_count":
                count = v
        if not buckets:
            return False
        vals = [buckets[k] for k in sorted(buckets)]
        if any(b < a for a, b in zip(vals, vals[1:])):
            return False
        inf = buckets.get(float("inf"))
        if inf is not None and count is not None and inf != count:
            return False
        total = count if count is not None else inf
        return buckets.get(0.1) == 30 and total == 40 and {0.1, 0.5, 1.0} <= set(buckets)
    return False


def _prom_series(fam):
    """Cumulative buckets {le: v} and count of one histogram family, from either shape:
    cumulative _bucket samples, or bucket_counts (per-bucket, NetGet adds them up)."""
    buckets, count = {}, None
    bc = fam.get("bucket_counts")
    if bc is not None:
        pairs = []
        if isinstance(bc, dict):
            items = list(bc.items())
        elif isinstance(bc, list):
            items = [(e.get("le"), e.get("count", e.get("value"))) for e in bc if isinstance(e, dict)]
        else:
            return None
        for k, v in items:
            try:
                b = float("inf") if str(k) in ("+Inf", "Inf", "inf") else float(k)
                n = float(v)
            except (TypeError, ValueError):
                return None
            if n < 0:
                return None
            pairs.append((b, n))
        pairs.sort()
        run = 0.0
        for b, n in pairs:
            run += n
            if b != float("inf"):
                buckets[b] = run
        total = run
        if fam.get("count") is not None:
            try:
                c = float(fam["count"])
            except (TypeError, ValueError):
                return None
            if c < total:
                return None
            total = c
        buckets[float("inf")] = total
        return buckets, total
    for s in fam.get("samples") or []:
        if isinstance(s, dict) and s.get("bucket_counts") is not None:
            return _prom_series(s)
    for s in fam.get("samples") or []:
        if not isinstance(s, dict):
            return None
        le = (s.get("labels") or {}).get("le")
        suf = s.get("suffix", "")
        try:
            v = float(s.get("value"))
        except (TypeError, ValueError):
            return None
        if le is not None:
            buckets[float("inf") if le in ("+Inf", "Inf") else float(le)] = v
        elif suf == "_count":
            count = v
    if not buckets:
        return None
    vals = [buckets[k] for k in sorted(buckets)]
    if any(b < a for a, b in zip(vals, vals[1:])):
        return None
    inf = buckets.get(float("inf"))
    if inf is not None and count is not None and inf != count:
        return None
    return buckets, (count if count is not None else inf)


def prom_hist_ok2(acts):
    """prom_hist_ok, reading either histogram shape."""
    w = wire(acts)
    if not w or w[0].get("type") != "send_metrics":
        return False
    for fam in w[0].get("metrics") or []:
        if not isinstance(fam, dict) or fam.get("type") != "histogram":
            continue
        r = _prom_series(fam)
        if r is None:
            return False
        buckets, total = r
        return buckets.get(0.1) == 30 and total == 40 and {0.1, 0.5, 1.0} <= set(buckets)
    return False


def bolt_login_reject(acts):
    w = wire(acts)
    return bool(w) and w[0].get("type") == "reject_bolt_login"
