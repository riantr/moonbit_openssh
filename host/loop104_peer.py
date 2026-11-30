#!/usr/bin/env python3
"""host/loop104_peer.py -- the peer that drives Loop #104's gate.

WHY A PYTHON PEER AND NOT THE REAL CLIENT
=========================================

The real `ssh.exe` cannot ask the questions this loop asks.  It sends
`pty-req` with want_reply=TRUE and `window-change` with want_reply=FALSE,
and it will not send a `pty-req` twice on purpose.  Three of the rules the
real server was MEASURED to follow are about exactly those three things:

  * a SECOND `pty-req` ends the whole CONNECTION, not just the channel;
  * `window-change` is answered exactly when the peer set want_reply;
  * a pty session carries NO CHANNEL_EXTENDED_DATA at all.

A peer that can only do what the real client does cannot check any of them.
So this peer builds the messages by hand -- the same payloads the real server
was measured with, in `FINDINGS.md` -- and it SPYS on the message types the
server sends, so that "nothing came back" is an observation and not an
assumption.

The spy is the whole point.  paramiko's Channel API cannot tell "the server
refused" from "the server never answered", and both look like a timeout to
the caller.

USAGE

    python host/loop104_peer.py --port N --key FILE --scenario NAME

It prints one JSON object on stdout.  The gate reads that JSON; nothing here
decides anything.
"""

import argparse
import json
import os
import socket
import sys
import time

import paramiko
from paramiko.common import cMSG_CHANNEL_REQUEST
from paramiko.message import Message
import paramiko.transport as ptransport

# The channel-level message types the spy records.  These are RFC 4254 §5.1's
# numbers, and they are the ones the gate asserts about.
CHANNEL_WINDOW_ADJUST = 93
CHANNEL_DATA = 94
CHANNEL_EXTENDED_DATA = 95
CHANNEL_EOF = 96
CHANNEL_CLOSE = 97
CHANNEL_REQUEST = 98
CHANNEL_SUCCESS = 99
CHANNEL_FAILURE = 100

# The transport-level DISCONNECT (RFC 4253 §11.1) is number 1.
SSH_MSG_DISCONNECT = 1

SEEN = []
DISCONNECT = {}


def install_spies():
    """Record every channel-level message the server sends.

    The table is a CLASS attribute and it is copied into a new dict here so
    that the original is not mutated for anybody else in the process.
    """
    original = ptransport.Transport._channel_handler_table
    table = {}
    for ptype, handler in original.items():
        def wrapper(chan, m, _handler=handler, _ptype=ptype):
            SEEN.append(_ptype)
            return _handler(chan, m)
        table[ptype] = wrapper
    ptransport.Transport._channel_handler_table = table

    # The DISCONNECT is handled before the channel table is consulted, so it
    # gets its own spy.  paramiko's own handler only reads the reason code
    # and the description and logs them -- it changes no state -- so the spy
    # reads them, records them, and logs the same line.  The message is
    # consumed exactly once either way.
    def disconnect(self, m):
        code = m.get_int()
        desc = m.get_text()
        DISCONNECT["code"] = code
        DISCONNECT["description"] = desc
        self._log("INFO", "Disconnect (code {:d}): {}".format(code, desc))
        return None

    ptransport.Transport._parse_disconnect = disconnect


def connect(port, keyfile):
    pkey = paramiko.Ed25519Key.from_private_key_file(keyfile)
    t = paramiko.Transport(("127.0.0.1", port))
    t.connect(username="hp", pkey=pkey)
    return t


def window_change(t, chan, cols, rows, want_reply):
    """A `window-change` built by hand.

    paramiko's `Channel.resize_pty` hardcodes want_reply=FALSE, so the
    want_reply=TRUE case has to be built here.  The payload is RFC 4254 §6.7:
    four u32s and NO modes string.
    """
    m = Message()
    m.add_byte(cMSG_CHANNEL_REQUEST)
    m.add_int(chan.remote_chanid)
    m.add_string("window-change")
    m.add_boolean(want_reply)
    m.add_int(cols)
    m.add_int(rows)
    m.add_int(0)
    m.add_int(0)
    t._send_user_message(m)


def read_for(chan, seconds):
    """Read whatever the channel produces for `seconds`."""
    out = b""
    err = b""
    deadline = time.time() + seconds
    chan.settimeout(0.5)
    while time.time() < deadline:
        try:
            if chan.recv_ready():
                chunk = chan.recv(65536)
                if chunk == b"":
                    break
                out += chunk
                continue
            if chan.recv_stderr_ready():
                chunk = chan.recv_stderr(65536)
                if chunk == b"":
                    break
                err += chunk
                continue
        except socket.timeout:
            pass
        except Exception as e:
            return out, err, "%s: %s" % (type(e).__name__, e)
        time.sleep(0.05)
    return out, err, None


def scenario_pty_and_shell(port, keyfile):
    """pty-req, then shell, then a command through the shell's stdin.

    This is the scenario that checks the shell's whole life: the pty is
    accepted, the shell is accepted, the shell's words come back as
    CHANNEL_DATA and NEVER as CHANNEL_EXTENDED_DATA, what the peer types
    reaches the shell, and the session ends with an exit-status and a close.
    """
    t = connect(port, keyfile)
    result = {"scenario": "pty_and_shell"}
    try:
        chan = t.open_session()
        chan.settimeout(20.0)
        chan.get_pty(term="xterm-256color", width=132, height=43)
        result["pty"] = "accepted"
        chan.invoke_shell()
        result["shell"] = "accepted"
        # The banner and the prompt.
        banner, _, err = read_for(chan, 3.0)
        result["banner_bytes"] = len(banner)
        result["banner_text"] = banner.decode("utf-8", "replace")[-400:]
        # Type a command and see whether it is answered.
        chan.send(b"mode con\r\n")
        answer, _, err = read_for(chan, 4.0)
        result["answer_bytes"] = len(answer)
        result["answer_text"] = answer.decode("utf-8", "replace")[-400:]
        # Let the shell end: "exit" closes it, and the server answers with
        # the exit status and the close.  The shell may already have exited
        # (and the channel closed) by the time we send this -- that is the
        # expected case, not an error.
        try:
            chan.send(b"exit\r\n")
        except Exception:
            pass  # the channel is already closed; that is fine
        try:
            tail, _, err = read_for(chan, 5.0)
            result["tail_text"] = tail.decode("utf-8", "replace")[-200:]
        except Exception:
            pass  # the channel is already closed; that is fine
        try:
            result["exit_status"] = chan.recv_exit_status()
        except Exception as e:
            result["exit_status_error"] = "%s: %s" % (type(e).__name__, e)
        result["active"] = bool(t.is_active())
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        try:
            t.close()
        except Exception:
            pass
    result["seen"] = list(SEEN)
    result["disconnect"] = dict(DISCONNECT)
    return result


def scenario_second_pty(port, keyfile):
    """A SECOND pty-req must end the CONNECTION.

    The real server's own log says:

        Disconnecting 127.0.0.1 port 57116: Protocol error: you already have a pty.

    So the peer that asks twice must NOT still have a live connection
    afterwards, and the server should have said WHY.
    """
    t = connect(port, keyfile)
    result = {"scenario": "second_pty"}
    try:
        chan = t.open_session()
        chan.settimeout(20.0)
        chan.get_pty(term="vt100", width=80, height=24)
        result["first_pty"] = "accepted"
        try:
            chan.get_pty(term="vt100", width=100, height=30)
            result["second_pty"] = "accepted"
        except Exception as e:
            result["second_pty_error"] = "%s: %s" % (type(e).__name__, e)
        # Give the server a moment to drop the connection.
        deadline = time.time() + 5.0
        while time.time() < deadline and t.is_active():
            time.sleep(0.1)
        result["active_after"] = bool(t.is_active())
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        try:
            t.close()
        except Exception:
            pass
    result["seen"] = list(SEEN)
    result["disconnect"] = dict(DISCONNECT)
    return result


def scenario_window_change(port, keyfile):
    """window-change with want_reply=FALSE, then with want_reply=TRUE.

    The rule is not "window-change is never answered" but "window-change is
    answered exactly when the peer asked for an answer".  So the two cases
    are counted separately: the FIRST must produce no CHANNEL_SUCCESS at
    all, and the SECOND must produce one.
    """
    t = connect(port, keyfile)
    result = {"scenario": "window_change"}
    try:
        chan = t.open_session()
        chan.settimeout(20.0)
        chan.get_pty(term="vt100", width=80, height=24)
        before = len(SEEN)
        window_change(t, chan, 100, 40, False)
        time.sleep(2.0)
        result["success_after_no_reply"] = SEEN.count(CHANNEL_SUCCESS) - \
            SEEN[:before].count(CHANNEL_SUCCESS)
        before = len(SEEN)
        window_change(t, chan, 132, 43, True)
        time.sleep(2.0)
        result["success_after_reply"] = SEEN.count(CHANNEL_SUCCESS) - \
            SEEN[:before].count(CHANNEL_SUCCESS)
        result["active"] = bool(t.is_active())
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        try:
            t.close()
        except Exception:
            pass
    result["seen"] = list(SEEN)
    result["disconnect"] = dict(DISCONNECT)
    return result


SCENARIOS = {
    "pty_and_shell": scenario_pty_and_shell,
    "second_pty": scenario_second_pty,
    "window_change": scenario_window_change,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    args = ap.parse_args()
    install_spies()
    try:
        result = SCENARIOS[args.scenario](args.port, args.key)
    except Exception as e:
        result = {"scenario": args.scenario, "error": "%s: %s" % (type(e).__name__, e)}
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.write("\n")
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
