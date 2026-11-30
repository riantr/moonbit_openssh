"""Mutations for verify_loop104: the gate must be able to say no.

Loop #104 gave the server a terminal -- `pty-req`, `shell`, `window-change` --
and nine of the rules it implements were MEASURED against the real OpenSSH
server rather than read out of RFC 4254.  A gate that passes after that work
is exactly the shape of a gate that would have passed before it, and the two
are indistinguishable except by breaking something on purpose.

Every mutation below is a SMALL edit to the implementation, aimed at one
claim the gate makes.  Each must turn the gate red, and the FIRST `FAIL` line
must name the claim the mutation attacked -- a red produced by an unrelated
error is not evidence about the rule under test.

M0 is not optional and comes first: the UNMUTATED tree must be green.  Without
it, "catches seven mutations" is equally consistent with "red for its own
reasons", and the other seven would prove nothing.

    python host/loop104_mutations.py [--dry-run]

## The caveat this harness shares with loop56/loop71 and cannot fix

It edits the real tree and restores in a `finally`.  A `finally` does not run
when the PROCESS is killed, and this repository has already paid for that once
(`ci/sandbox.py`'s header): `verify_loop40` was interrupted at 44 minutes and
left `src/channel/channel.mbt` with two names swapped, silently.  So:

  * do not run this while any other moon/node process is using the tree;
  * if it IS interrupted, `git status --porcelain` is the check that says so,
    and every mutation's `undo` restores BYTES it read first, so
    `git diff` returning empty is the proof the tree came back.
"""

import io
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = "verify_loop104.mjs"

CH = "src/sshd/channelserver.mbt"
MAIN = "cmd/sshd/main.mbt"


def read(rel):
    return io.open(os.path.join(ROOT, rel), "rb").read()


def write(rel, data):
    io.open(os.path.join(ROOT, rel), "wb").write(data)


def run_gate():
    p = subprocess.run(
        ["cmd", "/c", "node", "host\\" + GATE],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    return p.returncode, p.stdout.decode("utf-8", "replace")


def replace_once(rel, old, new):
    """A byte-exact, UNIQUE replacement, with the uniqueness asserted.

    An anchor that matches twice silently edits the wrong occurrence -- and a
    mutation aimed at the wrong line reports MISSED for a reason that has
    nothing to do with the rule.  The count is checked before the write.
    """
    src = read(rel)
    o, n = old.encode(), new.encode()
    hits = src.count(o)
    if hits != 1:
        raise AssertionError(
            "%s: the anchor %r matched %d times, not once"
            % (rel, old[:60], hits))
    return src, src.replace(o, n, 1)


def mutation(label, want_red, apply_change, undo, expect_named=None):
    try:
        apply_change()
        code, out = run_gate()
        red = code != 0
        named = (expect_named in out) if expect_named else True
        ok = (red == want_red) and named
        first_fail = ""
        for line in out.splitlines():
            if line.strip().startswith("FAIL"):
                first_fail = line.strip()[:110]
                break
        print("%-6s %-58s exit %d  %s" % (
            "CAUGHT" if ok else "MISSED", label, code, first_fail))
        return ok
    finally:
        undo()


# ---------------------------------------------------------------------------
# M0 -- the steady state.  The unmutated tree must be GREEN.
# ---------------------------------------------------------------------------

def m0():
    return (lambda: None), (lambda: None)


# ---------------------------------------------------------------------------
# M1 -- the second pty-req stops ending the connection.
#
# The real server drops the WHOLE CONNECTION (`Protocol error: you already
# have a pty.`).  Answering SUCCESS twice instead is the mistake a "be polite"
# implementation makes, and it is invisible unless the gate checks that the
# peer is DEAD afterwards.
# ---------------------------------------------------------------------------

def m1():
    src, mutated = replace_once(CH, "if pty_requested {", "if false {")
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


# ---------------------------------------------------------------------------
# M2 -- window-change is answered even when the peer did not ask.
#
# Measured: the real server answers exactly when want_reply is set.  The
# anchor carries the comment that records WHY, so it cannot match the
# `if req.want_reply` in the pty-req or shell branches.
# ---------------------------------------------------------------------------

M2_OLD = """          if req.want_reply {
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_SUCCESS,
              sd_bare_payload(peer_channel),
            )
          }
          continue
        }
        if req.request_type == "shell" {"""

M2_NEW = """          if true {
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_SUCCESS,
              sd_bare_payload(peer_channel),
            )
          }
          continue
        }
        if req.request_type == "shell" {"""


def m2():
    src, mutated = replace_once(CH, M2_OLD, M2_NEW)
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


# ---------------------------------------------------------------------------
# M3 -- the exit status is sent as want_reply=TRUE.
#
# RFC 4254 §6.10, and the real server's log (`request exit-status confirm 0`).
# A client that expects no answer will wait for one, so this is a hang and not
# a wrong byte.
# ---------------------------------------------------------------------------

M3_OLD = """      @sshwire.write_ssh_string(sd_ascii("exit-status")),
      FixedArray::from_array([b'\\x00']),"""

M3_NEW = """      @sshwire.write_ssh_string(sd_ascii("exit-status")),
      FixedArray::from_array([b'\\x01']),"""


def m3():
    src, mutated = replace_once(CH, M3_OLD, M3_NEW)
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


# ---------------------------------------------------------------------------
# M4 -- the session ends without an exit status.
#
# The client then has no code to report, so `recv_exit_status()` never
# returns and the gate's claim 9 fails by TIMEOUT rather than by a wrong
# value.  That difference matters: a timeout is the symptom a missing packet
# actually produces.
# ---------------------------------------------------------------------------

M4_OLD = """      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_REQUEST,
        sd_exit_status_payload(peer_channel, outcome.exit_status),
      )"""

M4_NEW = """      let _ = peer_channel"""


def m4():
    src, mutated = replace_once(CH, M4_OLD, M4_NEW)
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


# ---------------------------------------------------------------------------
# M5 -- what the peer types never reaches the shell.
#
# The shell then never answers the typed command, so claim 8 fails.  This is
# the mutation for the half of the pump that is easy to forget: the server
# sends the prompt and never reads the keyboard.
# ---------------------------------------------------------------------------

M5_OLD = "            (handle.write_fn)(data)"
M5_NEW = "            let _ = data"


def m5():
    src, mutated = replace_once(CH, M5_OLD, M5_NEW)
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


# ---------------------------------------------------------------------------
# M6 -- the shell's output goes out as CHANNEL_EXTENDED_DATA.
#
# A pty merges stdout and stderr, and the measured wire traffic had no
# EXTENDED_DATA at all.  Sending it anyway is the shape a "two streams like
# exec" implementation has, and it is legal on the wire -- which is why only a
# gate that looks at the TYPE can catch it.
# ---------------------------------------------------------------------------

M6_OLD = """          @sshwire.SSH_MSG_CHANNEL_DATA,
          sd_data_payload(peer_channel, piece),
        ) {
        done = true
        break
      }
      peer_window = peer_window - take.reinterpret_as_uint()
      outcome.bytes_sent = outcome.bytes_sent + take
      out_off = out_off + take
    }
    if done {
      break
    }
    if out_off >= out.length() {
      out = []
      out_off = 0
    }
    // The shell is gone AND everything it said has gone out.  Anything else
    // and the session ends with the shell's last words still in the buffer.
    if shell_done && out_off >= out.length() {
      break
    }
  }
  // ---- the end of the session ----
  //
  // The same shape the SFTP loop and the forward use, and the same decision
  // function idea: the peer closing first and the shell ending first are two
  // different closings.
  match sd_shell_close_plan(outcome.peer_closed) {"""

M6_NEW = """          @sshwire.SSH_MSG_CHANNEL_EXTENDED_DATA,
          sd_data_payload(peer_channel, piece),
        ) {
        done = true
        break
      }
      peer_window = peer_window - take.reinterpret_as_uint()
      outcome.bytes_sent = outcome.bytes_sent + take
      out_off = out_off + take
    }
    if done {
      break
    }
    if out_off >= out.length() {
      out = []
      out_off = 0
    }
    // The shell is gone AND everything it said has gone out.  Anything else
    // and the session ends with the shell's last words still in the buffer.
    if shell_done && out_off >= out.length() {
      break
    }
  }
  // ---- the end of the session ----
  //
  // The same shape the SFTP loop and the forward use, and the same decision
  // function idea: the peer closing first and the shell ending first are two
  // different closings.
  match sd_shell_close_plan(outcome.peer_closed) {"""


def m6():
    src, mutated = replace_once(CH, M6_OLD, M6_NEW)
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


# ---------------------------------------------------------------------------
# M7 -- the server's own report does not say "shell".
#
# The cheapest of the seven, and it is here because the report is the half a
# human reads when the wire looks fine.  A gate that only watches the wire
# would let this through.
# ---------------------------------------------------------------------------

M7_OLD = '          report.command = "shell"'
M7_NEW = '          report.command = "exec"'


def m7():
    src, mutated = replace_once(CH, M7_OLD, M7_NEW)
    return (lambda: write(CH, mutated)), (lambda: write(CH, src))


MUTATIONS = [
    ("M0  the unmutated tree is green",           False, m0, None),
    ("M1  a second pty-req no longer ends the connection", True, m1,
     "the connection is dead"),
    ("M2  window-change answers without being asked", True, m2,
     "got NOTHING back"),
    ("M3  exit-status is sent as want_reply=TRUE", True, m3,
     "exit status"),
    ("M4  no exit-status at all",                 True, m4, "exit status"),
    ("M5  the peer's keystrokes never reach the shell", True, m5,
     "reached the shell"),
    ("M6  the shell's output is CHANNEL_EXTENDED_DATA", True, m6,
     "EXTENDED_DATA"),
    ("M7  our report does not say the session was a shell", True, m7,
     "command: shell"),
]


def main(argv):
    if "--dry-run" in argv:
        print("would run %d mutations against host/%s" % (len(MUTATIONS), GATE))
        for label, want_red, _f, named in MUTATIONS:
            print("  %-58s expect %s%s" % (
                label, "RED" if want_red else "GREEN",
                ("  naming %r" % named) if named else ""))
        return 0

    print("Loop #104 mutations: the server's terminal, and its gate")
    results = []
    for label, want_red, maker, named in MUTATIONS:
        apply_change, undo = maker()
        results.append(mutation(label, want_red, apply_change, undo,
                                expect_named=named))

    caught = sum(1 for r in results if r)
    missed = len(results) - caught
    print("")
    print("loop104 mutations: %d CAUGHT, %d MISSED" % (caught, missed))
    print("(M0 is the steady state: it must be CAUGHT too, or the gate is "
          "red for its own reasons and the other seven prove nothing)")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
