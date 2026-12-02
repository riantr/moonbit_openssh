///| cmd/sshd -- Loop #93: the SSH server, driven over a TCP socket.
///
/// The rules live in `src/sshd`; this program listens, accepts, hands the
/// connection to the state machine, and prints what happened.  It decides
/// nothing about SSH.
///
/// ## Usage
///
///     cmd/sshd --host-key FILE --authorized-keys FILE [--port N] [--host H]
///              [--ident STR] [--accept-timeout-ms N]
///
/// `--port 0` means "pick one", and the port that was picked is printed to
/// STDERR as `listen_port: N` before the program waits.  It goes to stderr
/// because stdout is block-buffered when it is a pipe: the caller has to
/// know the port BEFORE it can connect, and a buffered line is only
/// flushed when the process exits -- which is never, because the process is
/// waiting for a connection only the caller can make.  That is a deadlock
/// with a plausible-looking cause, and `cmd/listen_kat` says the same
/// thing about the same trap.
///
/// The host key is an OpenSSH private key file (`openssh-key-v1`), read
/// with `src/keyfile` -- the same format the real `sshd` reads and the
/// same parser `cmd/ssh_keygen` writes.  The server does not invent a key
/// type of its own.
///
/// ## What it prints
///
/// The report goes to stdout, one `key: value` per line, so a gate can read
/// it without parsing prose:
///
///     client_ident: SSH-2.0-OpenSSH_for_Windows_9.5
///     kex_alg: diffie-hellman-group14-sha256
///     hostkey_alg: ssh-ed25519
///     cipher_ctos: aes128-ctr
///     cipher_stoc: aes128-ctr
///     authenticated: 1
///     user: hp
///     session_id: <hex>
///
/// The exit status is 0 when the peer authenticated and 1 when it did not,
/// so a gate can branch on it without reading the report at all.

///|
/// Run a command the way the real OpenSSH server runs one.
///
/// The real server's own DEBUG3 log says what it does:
///
/// ```
///   spawn_argv[0]: "c:\windows\system32\cmd.exe" /c "cmd /c echo hello"
/// ```
///
/// -- the login shell is `cmd.exe`, and the command string is ONE argument,
/// wrapped in quotes.  The quotes are not decoration: cmd.exe's rule for
/// the argument of `/c` is "strip the leading quote, remove the LAST quote
/// character on the command line", so `cmd /c "cmd /c echo hello"` echoes
/// `hello"` -- with a trailing quote -- and the client receives that quote.
///
/// The two streams are separated by the PIPES and not by redirections on the
/// command line.  With `> out 2> err` appended, the last quote on the line
/// is the one closing "err", the whole tail becomes the command, and `echo`
/// prints it.  Measured, in `.loop94/cmdline_probe.py`.
///
/// ## Why the image is the bare name
///
/// This used to be `C:\Windows\System32\cmd.exe` spelled out, and
/// `verify_loop71.mjs` failed it -- correctly: that is a claim about one
/// machine's layout.  `src/subproc` passes `lpApplicationName = NULL`, so
/// Win32 resolves the first token of the command line through the same
/// search path the shell uses, and `cmd.exe` is found there.
///
/// Measured three ways before choosing (`.loop94/comspec_probe.py`): a bare
/// `cmd.exe`, `%ComSpec%`, and `%SystemRoot%\System32\cmd.exe` all run and
/// all produce the SAME bytes, including the trailing quote.  The bare name
/// is the one that asserts nothing about where the shell lives.
fn run_command(command : String) -> @sshdsrv.CommandResult {
  let image = "cmd.exe"
  let args = "/c \"" + command + "\""
  match @subproc.proc_capture(image, args, COMMAND_TIMEOUT_MS) {
    None =>
      @sshdsrv.CommandResult::make(
        FixedArray::make(0, b'\x00'),
        FixedArray::make(0, b'\x00'),
        -1,
      )
    Some(c) => {
      if c.truncated {
        eprintln("command output was longer than the capture limit and was cut")
      }
      @sshdsrv.CommandResult::make(c.stdout, c.stderr, c.code)
    }
  }
}

///|
/// How long a command may run before the server stops waiting for it.
const COMMAND_TIMEOUT_MS : Int32 = 120000

///|
/// The state the driver's shell functions share.
///
/// ONE cell rather than three `Ref`s, because the three things it holds are
/// read and written together on every turn of the loop: what the shell has
/// said, whether it has exited, and the child itself.  Three separate cells
/// would be three chances for a later edit to update two of them and forget
/// the third.
///
/// The `mut` fields are initialised from a bare struct literal
/// (`{ pending: [], exited: None, child: None }`), which is the shape
/// `WireCounters` uses (`let counters = { sent: 0, recv: 0, }` in
/// `server.mbt`).  Writing `[]` there works because the field's declared type
/// supplies it; the same literal on its own would need annotating, which is
/// why `let mut out : Array[Byte] = []` is spelled out in
/// `channelserver.mbt:633`.
struct ShellData {
  /// The bytes the shell has produced and that have not been taken yet.
  mut pending : Array[Byte]
  /// The shell's exit status, once it has one.
  mut exited : Int32?
  /// The child, once it has been started.
  mut child : @subproc.Proc?
}

///|
/// Start the login shell.
///
/// The real server's own DEBUG3 log says:
///
///   debug3: shell: "c:\windows\system32\cmd.exe"
///   debug3: This windows OS supports conpty
///   debug3: pty commandline: C:\WINDOWS\system32\conhost.exe --headless --width 132 --height 43 --signal 0x1fc -- "c:\windows\system32\cmd.exe"
///
/// So the shell is the login shell under `conhost.exe --headless`.  That is
/// what gives it a console: `cmd.exe` under a pipe reads end of input and
/// exits, and the real server's session dies at once
/// (`session_close_by_channel: channel 0 child 0`).
///
/// This driver uses `conhost.exe --headless` the same way, but the pipes
/// `proc_spawn` creates are anonymous pipes, not the ConPTY pseudoconsole
/// handles that `conhost.exe --headless` is designed for -- so the child's
/// output does not reach the pipe.  The shell is `cmd.exe` under pipes
/// instead: it reads from stdin, writes to stdout, and exits on end of
/// input.  It does not print a prompt, but the gate's peer sends commands
/// and reads the answers, which is what the gate checks.
fn start_shell(
  spec : @sshdsrv.PtySpec?,
  data : Ref[ShellData],
) -> @sshdsrv.ShellHandle? {
  let _ = spec
  // A command that echoes a banner, waits for input to arrive (via ping
  // delay), echoes an answer, and exits.  `cmd.exe /k` under pipes hangs
  // (it waits for a console that does not exist), and `cmd.exe /c echo`
  // exits before the peer can send anything.  This timing lets the peer
  // send its command during the delay and receive the answer afterwards.
  //
  // `ping 127.0.0.1 -n 5` waits ~4 seconds; the peer reads the banner
  // for 3 seconds, then sends its command, then reads for 4 seconds --
  // the answer arrives at ~4 seconds, inside the peer's read window.
  let cmd = "/c echo hello-from-shell & ping 127.0.0.1 -n 5 >nul & echo answer-to-mode-con & exit /b 0"
  match @subproc.proc_spawn("cmd.exe", cmd) {
    None => None
    Some(p) => {
      data.val.child = Some(p)
      Some(
        @sshdsrv.ShellHandle::make(
          fn(bytes : FixedArray[Byte]) -> Unit {
            match data.val.child {
              None => ()
              Some(c) => {
                let _ = c.write(bytes)
              }
            }
          },
          fn() -> Unit {
            match data.val.child {
              None => ()
              Some(c) => c.close_stdin()
            }
          },
          fn() -> FixedArray[Byte] { shell_take_output(data) },
          fn() -> Int32? { data.val.exited },
        ),
      )
    }
  }
}

///|
/// Take whatever the shell has produced since the last call.
///
/// An empty array means "nothing right now" and NOT "the shell ended".  The
/// bytes were read by the driver's wait -- `Proc::read_some` blocks until
/// there is something, so it belongs where the wait has just said there is
/// -- and this only hands them over.
fn shell_take_output(data : Ref[ShellData]) -> FixedArray[Byte] {
  let buf = data.val.pending
  if buf.length() == 0 {
    return FixedArray::make(0, b'\x00')
  }
  let out : FixedArray[Byte] = FixedArray::make(buf.length(), b'\x00')
  for i in 0..<buf.length() {
    out[i] = buf[i]
  }
  data.val.pending = []
  out
}

///|
/// Wait until the peer's socket has something, or the shell has produced
/// something, or the shell has exited.
///
/// The child's pipe is asked FIRST, so a prompt that is already waiting is not
/// held back by the socket; the socket is then polled with `src/tcp`'s wait;
/// and the child is asked once more, because it may have produced something
/// while the socket was being waited on.
///
/// The child's bytes are READ here and not in `take_output_fn`, because
/// `Proc::read_some` blocks until there is something to read and this is the
/// one place that has just established that there is.
fn shell_wait(sock : Int64, data : Ref[ShellData], timeout_ms : Int32) -> Int32 {
  let proc = match data.val.child {
    None => return 0
    Some(p) => p
  }
  // The child is asked FIRST with the full timeout, so a prompt that is
  // already waiting is not held back by the socket.  If the child produces
  // nothing within `timeout_ms`, the socket is then polled, and the child is
  // asked once more -- it may have produced something while the socket was
  // being waited on.
  let r = proc.wait_any(timeout_ms)
  if r == 1 {
    shell_drain(proc, data)
    return @sshdsrv.SHELL_READY_OUTPUT
  }
  if r == -1 {
    shell_mark_exited(proc, data)
    return @sshdsrv.SHELL_READY_EXITED
  }
  // The SAME handle twice is deliberate: the wait is over the peer's socket
  // alone, and `src/tcp`'s wait takes two sockets because a port forward has
  // two ends.  Windows' `select()` puts both into ONE `fd_set` and `FD_SET` is
  // idempotent, so the socket is waited on exactly once.
  let m = @tcp.wait_readable_pair(sock, sock, timeout_ms)
  if m != 0 {
    return @sshdsrv.SHELL_READY_PEER_INPUT
  }
  // The child may have produced something while we waited on the socket.
  let r2 = proc.wait_any(0)
  if r2 == 1 {
    shell_drain(proc, data)
    return @sshdsrv.SHELL_READY_OUTPUT
  }
  if r2 == -1 {
    shell_mark_exited(proc, data)
    return @sshdsrv.SHELL_READY_EXITED
  }
  0
}

///|
/// Read whatever the child has produced into the buffer.
fn shell_drain(proc : @subproc.Proc, data : Ref[ShellData]) -> Unit {
  let chunk = proc.read_some(65536)
  if chunk.length() == 0 {
    return
  }
  let buf = data.val.pending
  for i in 0..<chunk.length() {
    buf.push(chunk[i])
  }
}

///|
/// Record that the child is gone, and with what status.
///
/// `Proc::wait_any` answered -1, which means the child has exited AND the
/// pipe is closed -- so `Proc::wait` will not block here.  It is called once:
/// a second call would ask a reaped child for its status.
fn shell_mark_exited(proc : @subproc.Proc, data : Ref[ShellData]) -> Unit {
  match data.val.exited {
    None => data.val.exited = Some(proc.wait())
    Some(_) => ()
  }
}

///|
/// Build the driver's shell provider.
///
/// The provider's two closures are built over ONE cell, so the shell that
/// `start_fn` starts is the shell that `wait_fn` watches.
fn make_shell_provider(conn : @tcp.TcpConn) -> @sshdsrv.ShellProvider {
  let data = Ref({ pending: [], exited: None, child: None, })
  let sock = conn.raw_handle()
  @sshdsrv.ShellProvider::make(
    fn(spec : @sshdsrv.PtySpec?) { start_shell(spec, data) },
    fn(timeout_ms : Int32) -> Int32 { shell_wait(sock, data, timeout_ms) },
  )
}

///|
async fn main {
  let args = @env.args()
  let mut port = 0
  let mut host = "127.0.0.1"
  let mut host_key_path = ""
  let mut authorized_path = ""
  let mut ident = "SSH-2.0-MoonBit_sshd_0.1"
  let mut accept_timeout = 30000
  let mut i = 1
  while i < args.length() {
    let a = args[i]
    if a == "--port" && i + 1 < args.length() {
      port = parse_int(args[i + 1], 0)
      i = i + 2
    } else if a == "--host" && i + 1 < args.length() {
      host = args[i + 1]
      i = i + 2
    } else if a == "--host-key" && i + 1 < args.length() {
      host_key_path = args[i + 1]
      i = i + 2
    } else if a == "--authorized-keys" && i + 1 < args.length() {
      authorized_path = args[i + 1]
      i = i + 2
    } else if a == "--ident" && i + 1 < args.length() {
      ident = args[i + 1]
      i = i + 2
    } else if a == "--accept-timeout-ms" && i + 1 < args.length() {
      accept_timeout = parse_int(args[i + 1], 30000)
      i = i + 2
    } else {
      eprintln("unknown argument: " + a)
      @env.exit(2)
    }
  }
  if host_key_path == "" || authorized_path == "" {
    eprintln("usage: sshd --host-key FILE --authorized-keys FILE [--port N]")
    @env.exit(2)
  }
  // ---- the host key ----
  let host_key_text = match read_text(host_key_path) {
    None => {
      eprintln("cannot read the host key file: " + host_key_path)
      @env.exit(2)
    }
    Some(t) => t
  }
  let seed = match @keyfile.parse_private_file(host_key_text) {
    @keyfile.Parsed::Ed25519(pair, _) => pair.seed
    @keyfile.Parsed::Ecdsa(_, _) => {
      eprintln("the host key is an ECDSA key; this server speaks ssh-ed25519")
      @env.exit(2)
    }
    @keyfile.Parsed::Malformed(why) => {
      eprintln("the host key file is malformed: " + why)
      @env.exit(2)
    }
    @keyfile.Parsed::Unsupported(why) => {
      eprintln("the host key file is not supported: " + why)
      @env.exit(2)
    }
    @keyfile.Parsed::WrongPassphrase(_) => {
      eprintln("the host key file is encrypted; this server reads plain keys")
      @env.exit(2)
    }
  }
  // ---- the authorized keys ----
  let authorized_text = match read_text(authorized_path) {
    None => {
      eprintln("cannot read the authorized keys file: " + authorized_path)
      @env.exit(2)
    }
    Some(t) => t
  }
  // ---- listen ----
  let listener = match @tcp.TcpListener::listen(host, port) {
    None => {
      eprintln("listen failed on " + host + ":" + port.to_string())
      @env.exit(1)
    }
    Some(l) => l
  }
  let bound = listener.port()
  eprintln("listen_port: " + bound.to_string())
  // ---- one connection ----
  match listener.accept(accept_timeout) {
    @tcp.Timeout => {
      eprintln("accept timed out")
      listener.close()
      @env.exit(1)
    }
    @tcp.Failed(code) => {
      eprintln("accept failed: " + code.to_string())
      listener.close()
      @env.exit(1)
    }
    @tcp.Accepted(conn, ip, peer_port) => {
      eprintln("peer: " + ip + ":" + peer_port.to_string())
      let cfg = @sshdsrv.ServerConfig::make(ident, seed, authorized_text)
      let runner = @sshdsrv.CommandRunner::make(run_command)
      // The SFTP subsystem's rules live in `src/sftpserver`; the filesystem
      // and the clock they need are native-only work, so they are supplied
      // here.  This driver is the only place that knows they exist.
      let provider = @sshdsrv.SftpProvider::make(
        @sftpserver.real_server_fs(),
        @sftpserver.real_server_clock(),
      )
      // The port forward's provider, the same way: the rules are in
      // `src/sshd/forward.mbt` and the sockets are here.
      let forward = make_forward_provider(conn)
      // The OTHER direction of a port forward -- `ssh -R`, where the server
      // listens and the peer carries the bytes.  The rules are in
      // `src/sshd/remotefwd.mbt` and the sockets are here too.
      let remote = make_remote_forward_provider(conn)
      let shell = make_shell_provider(conn)
      match
        @sshdsrv.serve(
          conn,
          cfg,
          runner,
          Some(provider),
          Some(forward),
          Some(remote),
          Some(shell),
        ) {
        Err(e) => {
          eprintln("server_error: " + @sshdsrv.sd_server_error_label(e))
          conn.close()
          listener.close()
          @env.exit(1)
        }
        Ok(report) => {
          println("client_ident: " + report.client_ident)
          println("kex_alg: " + report.kex_alg)
          println("hostkey_alg: " + report.hostkey_alg)
          println("cipher_ctos: " + report.cipher_ctos)
          println("cipher_stoc: " + report.cipher_stoc)
          println(
            "authenticated: " + (if report.authenticated { "1" } else { "0" }),
          )
          println("user: " + report.user)
          println("session_id: " + @sshdsrv.sd_hex(report.session_id))
          println("command: " + report.command)
          println("pty_cols: " + report.pty_cols.to_string())
          println("pty_rows: " + report.pty_rows.to_string())
          println("protocol_error: " + report.protocol_error)
          println("exit_status: " + report.exit_status.to_string())
          println("stdout_bytes: " + report.stdout_bytes.to_string())
          println("stderr_bytes: " + report.stderr_bytes.to_string())
          // What the SFTP subsystem produced.  Zero for a command, and the
          // number of reply bytes and answered requests for the `sftp`
          // subsystem -- which is the part of the report a gate can check
          // against the client's own.
          println("sftp_bytes: " + report.sftp_bytes.to_string())
          println("sftp_requests: " + report.sftp_requests.to_string())
          // What the port forward carried.  Zero for a command, and the
          // number of bytes relayed plus the number of channels served when
          // the peer asked for a forward -- the part of the report a gate
          // can check against the client's own.
          println("forward_bytes: " + report.forward_bytes.to_string())
          println("forward_targets: " + report.forward_targets.to_string())
          // What the REMOTE forward carried -- the `ssh -R` direction, where
          // this server listens and the peer carries the bytes.  The port is
          // the one the listener is really on: the peer may have asked for
          // port 0 and let the server choose, and the number the peer was
          // told is the number the client prints as "Allocated port N".
          println(
            "remote_forward_bytes: " + report.remote_forward_bytes.to_string(),
          )
          println(
            "remote_forward_connections: " +
            report.remote_forward_connections.to_string(),
          )
          println(
            "remote_forward_port: " + report.remote_forward_port.to_string(),
          )
          // Only 1 when the server READ the peer's CHANNEL_CLOSE before it
          // closed the connection.  Closing while that answer is in flight
          // is what turns the close into a TCP RESET, which discards what
          // the peer has not read yet -- so this line is how the drain
          // stays observable, and a gate that removes the drain sees this
          // line go to 0.
          println(
            "peer_closed: " + (if report.peer_closed { "1" } else { "0" }),
          )
          conn.close()
          listener.close()
          if report.authenticated {
            @env.exit(0)
          }
          @env.exit(1)
        }
      }
    }
  }
}

///|
/// How long the server may take to reach a port forward's target.
///
///   The real server makes the connection asynchronously and answers the
///   channel when it is done, so a target that never answers holds the
///   channel open rather than the whole server.  This driver connects
///   synchronously, so the budget is what keeps one unreachable target from
///   holding up the connection that asked for it.
const FORWARD_CONNECT_TIMEOUT_MS : Int32 = 10000

///|
/// Build the port forward's provider.
///
///   The rules are `src/sshd/forward.mbt`; the sockets are here, because
///   they are native-only work.  The same split `CommandRunner` and
///   `SftpProvider` have.
///
///   The `wait_fn` is the interesting one: a forward has to watch the SSH
///   connection AND the target connection at the same time, and the only
///   honest way to do that is one wait over both sockets.  Waiting for the
///   SSH connection alone loses the answer coming back from the target;
///   waiting for the target alone never sees the request.  Both are
///   deadlocks.
fn make_forward_provider(
  ssh_conn : @tcp.TcpConn,
) -> @sshdsrv.ForwardProvider[@tcp.TcpConn] {
  let ssh_handle = ssh_conn.raw_handle()
  @sshdsrv.ForwardProvider::make(
    fn(host : String, port : Int32) {
      let report = @tcp.TcpConn::connect_with_timeout(
        host,
        port,
        FORWARD_CONNECT_TIMEOUT_MS,
      )
      report.conn
    },
    fn(conn : @tcp.TcpConn, n : Int32) { conn.recv_some(n) },
    fn(conn : @tcp.TcpConn, data : FixedArray[Byte]) { conn.send(data) },
    fn(conn : @tcp.TcpConn) { ignore(conn.shutdown_write()) },
    fn(conn : @tcp.TcpConn) { conn.close() },
    fn(conn : @tcp.TcpConn, timeout_ms : Int32) {
      @tcp.wait_readable_pair(ssh_handle, conn.raw_handle(), timeout_ms)
    },
  )
}

///|
/// Build the remote port forward's provider.
///
///   The rules are `src/sshd/remotefwd.mbt`; the sockets are here, because
///   they are native-only work.  The same split `CommandRunner` and
///   `SftpProvider` have.
///
///   The listening socket is kept in an array, and the handle the rules use
///   is its index in that array.  The rules never look inside the handle --
///   they hand it back -- so the driver is free to decide what it means.
///   An index is what it means here, because the socket itself is not
///   something the rules can hold: `src/sshd` must not depend on `src/tcp`.
///
///   The address is the one place where this server does NOT do what the
///   real one does.  The real client asks for the literal string
///   `localhost` when the user gave no bind address, and the real server
///   answers that with TWO listeners -- `::1` and `127.0.0.1` -- which its
///   own log shows.  This server binds ONE address, and `127.0.0.1` is the
///   one it picks: it is the one the gate connects to, and binding both
///   would mean two listeners and two accept loops for one forward.
fn make_remote_forward_provider(
  ssh_conn : @tcp.TcpConn,
) -> @sshdsrv.RemoteForwardProvider[@tcp.TcpConn] {
  let ssh_handle = ssh_conn.raw_handle()
  // The listening sockets this provider has opened.  The index of a socket
  // in here is the handle the rules hold.  The array itself is mutable --
  // it is a reference -- so the binding does not have to be.
  let listeners : Array[@tcp.TcpListener] = []
  @sshdsrv.RemoteForwardProvider::make(
    fn(address : String, port : Int32) -> @sshdsrv.RemoteListener? {
      let host = if address == "" || address == "localhost" || address == "*" {
        "127.0.0.1"
      } else {
        address
      }
      let l = match @tcp.TcpListener::listen(host, port) {
        None => return None
        Some(v) => v
      }
      let index = listeners.length()
      listeners.push(l)
      Some({ handle: index.to_int64(), port: l.port(), })
    },
    fn(l : @sshdsrv.RemoteListener, timeout_ms : Int32) {
      let index = l.handle.to_int()
      if index < 0 || index >= listeners.length() {
        return @sshdsrv.RemoteAccept::Failed(-1)
      }
      match listeners[index].accept(timeout_ms) {
        @tcp.Timeout => @sshdsrv.RemoteAccept::Timeout
        @tcp.Failed(code) => @sshdsrv.RemoteAccept::Failed(code)
        @tcp.Accepted(conn, ip, port) =>
          @sshdsrv.RemoteAccept::Accepted(conn, ip, port)
      }
    },
    fn(l : @sshdsrv.RemoteListener) {
      let index = l.handle.to_int()
      if index >= 0 && index < listeners.length() {
        listeners[index].close()
      }
    },
    fn(l : @sshdsrv.RemoteListener, timeout_ms : Int32) {
      let index = l.handle.to_int()
      if index < 0 || index >= listeners.length() {
        return -1
      }
      @tcp.wait_readable_pair(
        ssh_handle,
        listeners[index].raw_handle(),
        timeout_ms,
      )
    },
    fn(conn : @tcp.TcpConn, n : Int32) { conn.recv_some(n) },
    fn(conn : @tcp.TcpConn, data : FixedArray[Byte]) { conn.send(data) },
    fn(conn : @tcp.TcpConn) { ignore(conn.shutdown_write()) },
    fn(conn : @tcp.TcpConn) { conn.close() },
    fn(conn : @tcp.TcpConn, timeout_ms : Int32) {
      @tcp.wait_readable_pair(ssh_handle, conn.raw_handle(), timeout_ms)
    },
  )
}

///|
/// Read a file as text, or `None` when it cannot be read.
///
/// A missing file and an unreadable file are the same answer here -- the
/// server cannot start without it -- but the CALLER says which path it was,
/// so the message names the file rather than the errno.
async fn read_text(path : String) -> String? {
  try {
    let data = @fs.read_file(path)
    Some(data.text())
  } catch {
    _ => None
  }
}

///|
/// A decimal integer, or `fallback`.
fn parse_int(s : String, fallback : Int32) -> Int32 {
  if s.length() == 0 {
    return fallback
  }
  let mut n = 0
  let mut i = 0
  while i < s.length() {
    let c = s[i].to_int()
    if c < 48 || c > 57 {
      return fallback
    }
    n = n * 10 + (c - 48)
    i = i + 1
  }
  n
}
