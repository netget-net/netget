"""Scorers for replay.py: did the first wire action of the reply accept, or refuse, the login.

Each scorer takes the list of actions in the first JSON value of the reply (what NetGet's
parser executes) and returns True/False. Memory, log and operator actions put nothing on the
wire and are skipped; an answer of nothing but those is a miss either way.

`accept_<p>` passes when the first wire action admits the peer, `refuse_<p>` when it refuses it.
A close the event offers counts as a refusal where it ends the login on the wire.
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
