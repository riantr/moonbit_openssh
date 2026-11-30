///| Loop #94: the server's half of the connection protocol (RFC 4254).
///
/// Loop #93 finished the handshake and the authentication.  What is left
/// between a logged-in client and a command is RFC 4254, and every rule in
/// it here was MEASURED against the real OpenSSH server on this machine
/// rather than recalled from the RFC.
///
/// ## The oracle, and what it said
///
/// The peer is the real `sshd` (`C:\Program Files\OpenSSH-Win64\sshd.exe`,
/// OpenSSH_for_Windows_8.0) and the real `ssh.exe`.  Three witnesses were
/// used, because one of them lies:
///
///   * the **server's own DEBUG3 log** (`.loop94/bed-real/sshd.log_loop94v`),
///     which names every packet it sends and receives;
///   * the **real client's** `-vvv` log, which names every packet it sees;
///   * **paramiko** (an independent implementation), which reports the
///     numbers in the CHANNEL_OPEN_CONFIRMATION directly.
///
/// The client's log line `channel 0: open confirm rwindow 0 rmax 32768`
/// says the window is ZERO.  It is not: paramiko read the same bytes and
/// says the window is 2097152.  The client prints the window it has
/// AVAILABLE, not the window the server offered -- so that line is a
/// witness about the client, and believing it would have produced a server
/// that grants the peer nothing.
///
/// ## The message order, as the server actually sends it
///
/// ```
///   <- CHANNEL_OPEN          "session"          (the peer)
///   -> CHANNEL_OPEN_CONFIRMATION                 recipient=peer, sender=ours
///                                                window=2097152, max packet=32768
///   <- GLOBAL_REQUEST        no-more-sessions@openssh.com   (want_reply=FALSE)
///   <- GLOBAL_REQUEST        hostkeys-00@openssh.com        (want_reply=FALSE)
///   <- CHANNEL_REQUEST       "exec"             (want_reply=TRUE)
///   -> CHANNEL_SUCCESS                           (99)
///   -> CHANNEL_DATA           the command's stdout          (94)
///   -> CHANNEL_EXTENDED_DATA  the command's stderr          (95, code 1)
///   -> CHANNEL_EOF                              (96)
///   -> CHANNEL_REQUEST       "exit-status"       (want_reply=FALSE) + u32 code
///   -> CHANNEL_CLOSE                            (97)
///   <- CHANNEL_CLOSE                            (97)
/// ```
///
/// Two things in that list are easy to get wrong:
///
///   * **the EOF comes BEFORE the exit-status.**  The exit status is a
///     CHANNEL_REQUEST, not a byte of stdout, and the real server sends it
///     after it has closed its own output direction.  A client that waits
///     for the exit status before it reads the data deadlocks.
///   * **the exit-status request carries `want_reply = FALSE`.**  The
///     server does not wait for an answer to it.
///
/// ## What the command is
///
/// The real server runs the command through the login shell, and on Windows
/// that shell is `cmd.exe`.  Its DEBUG3 log says:
///
/// ```
///   spawn_argv[0]: "c:\windows\system32\cmd.exe" /c "cmd /c echo loop94-stdout"
/// ```
///
/// -- the command string is ONE argument, wrapped in quotes.  That detail is
/// not cosmetic.  cmd.exe's rule for the argument of `/c` is: if the first
/// character is a quote, strip it and remove the LAST quote character on the
/// command line.  So `cmd /c "cmd /c echo hello"` echoes `hello"` -- with a
/// trailing quote -- and that quote is in the bytes the client receives.
/// The same rule is why the redirections `> out 2> err` CANNOT be used to
/// separate stdout from stderr: with them on the command line the last
/// quote is the one closing `err`, the whole tail becomes the command, and
/// `echo` prints it.  Measured, in `.loop94/cmdline_probe.py`.
///
/// So the separation of the two streams has to happen in the HANDLES, and
/// that is what `src/subproc`'s third pipe is for.

///|
/// The bytes a command produced.
pub struct CommandResult {
  /// Everything the command wrote to its standard output.
  stdout : FixedArray[Byte]
  /// Everything the command wrote to its standard error.
  stderr : FixedArray[Byte]
  /// The command's exit status.
  code : Int32
}

///|
/// Build a `CommandResult`.
pub fn CommandResult::make(
  stdout : FixedArray[Byte],
  stderr : FixedArray[Byte],
  code : Int32,
) -> CommandResult {
  { stdout, stderr, code, }
}

///|
/// Runs commands for the server.
///
/// The server does not know how to start a process: that is native-only
/// work, and `src/sshd` is a package that builds for all four backends.  So
/// the driver hands the state machine a function and the state machine calls
/// it -- the same shape `src/sftpserver`'s `ServerFs` uses for the
/// filesystem.
pub struct CommandRunner {
  /// Run the command and return what it produced.
  run_fn : (String) -> CommandResult
}

///|
/// Build a `CommandRunner`.
pub fn CommandRunner::make(run_fn : (String) -> CommandResult) -> CommandRunner {
  { run_fn, }
}

///|
/// The terminal a peer asked for.
///
/// RFC 4254 §6.2 -- the `pty-req` payload, after the common request prefix:
///
///     string  TERM
///     uint32  terminal width  (COLUMNS)
///     uint32  terminal height (ROWS)
///     uint32  terminal width  (pixels)
///     uint32  terminal height (pixels)
///     string  modes
///
/// The order is WIDTH BEFORE HEIGHT.  The client's
/// `channel_pty_req_payload` writes it that way (`src/channel/channel.mbt:589`)
/// and the real server reads it that way (`session.c:1872`).  A server that
/// read it the other way round would get a transposed terminal -- which is
/// still a legal terminal, which is why it is easy to miss.
///
/// Measured on this machine against the real `sshd`: a `pty-req` for 132
/// columns and 43 rows produced
/// `conhost.exe --headless --width 132 --height 43`, so the width really is
/// the width and the height really is the height.
pub struct PtySpec {
  /// The terminal type the peer asked for ("xterm", "vt100", ...).
  term : String
  /// The width in COLUMNS.
  cols : Int32
  /// The height in ROWS.
  rows : Int32
  /// The width in pixels, or 0.
  pixel_width : Int32
  /// The height in pixels, or 0.
  pixel_height : Int32
}

///|
/// Build a `PtySpec`.
pub fn PtySpec::make(
  term : String,
  cols : Int32,
  rows : Int32,
  pixel_width : Int32,
  pixel_height : Int32,
) -> PtySpec {
  {
    term: term,
    cols: cols,
    rows: rows,
    pixel_width: pixel_width,
    pixel_height: pixel_height,
  }
}

///|
/// Read the `pty-req` payload.
///
/// `extra` is everything after the common CHANNEL_REQUEST prefix.  The modes
/// string is read and thrown away -- this server has nothing to do with it
/// yet -- but it IS consumed, so a peer that sent more bytes than the payload
/// has is not silently accepted.
pub fn sd_parse_pty_req(extra : FixedArray[Byte]) -> PtySpec? {
  let (term_b, off1) = match sd_read_string(extra, 0) {
    None => return None
    Some(v) => v
  }
  let cols = match sd_read_u32(extra, off1) {
    None => return None
    Some(v) => v
  }
  let rows = match sd_read_u32(extra, off1 + 4) {
    None => return None
    Some(v) => v
  }
  let pw = match sd_read_u32(extra, off1 + 8) {
    None => return None
    Some(v) => v
  }
  let ph = match sd_read_u32(extra, off1 + 12) {
    None => return None
    Some(v) => v
  }
  let _modes = match sd_read_string(extra, off1 + 16) {
    None => return None
    Some(v) => v
  }
  Some({
    term: sd_bytes_to_string(term_b),
    cols: cols.reinterpret_as_int(),
    rows: rows.reinterpret_as_int(),
    pixel_width: pw.reinterpret_as_int(),
    pixel_height: ph.reinterpret_as_int(),
  })
}

///|
/// The size a `window-change` carries.
///
/// RFC 4254 §6.7 -- four u32s and NO modes string:
///
///     uint32  columns
///     uint32  rows
///     uint32  pixel width
///     uint32  pixel height
///
/// The real server reads the four and then the end of the packet, so a modes
/// string here would be a protocol error.
pub struct WindowSize {
  /// The new width in COLUMNS.
  cols : Int32
  /// The new height in ROWS.
  rows : Int32
  /// The new width in pixels, or 0.
  pixel_width : Int32
  /// The new height in pixels, or 0.
  pixel_height : Int32
}

///|
/// Build a `WindowSize`.
pub fn WindowSize::make(
  cols : Int32,
  rows : Int32,
  pixel_width : Int32,
  pixel_height : Int32,
) -> WindowSize {
  {
    cols: cols,
    rows: rows,
    pixel_width: pixel_width,
    pixel_height: pixel_height,
  }
}

///|
/// Read a `window-change` payload.
pub fn sd_parse_window_change(extra : FixedArray[Byte]) -> WindowSize? {
  let cols = match sd_read_u32(extra, 0) {
    None => return None
    Some(v) => v
  }
  let rows = match sd_read_u32(extra, 4) {
    None => return None
    Some(v) => v
  }
  let pw = match sd_read_u32(extra, 8) {
    None => return None
    Some(v) => v
  }
  let ph = match sd_read_u32(extra, 12) {
    None => return None
    Some(v) => v
  }
  Some({
    cols: cols.reinterpret_as_int(),
    rows: rows.reinterpret_as_int(),
    pixel_width: pw.reinterpret_as_int(),
    pixel_height: ph.reinterpret_as_int(),
  })
}

///|
/// The shell the driver runs, as the state machine sees it.
///
/// The same problem `CommandRunner` solves, one shape different: a command
/// runs to completion and hands back two finished buffers, while a shell is
/// ALIVE and its bytes have to move in BOTH directions while it is alive.
pub struct ShellHandle {
  /// Write bytes to the shell's standard input.
  write_fn : (FixedArray[Byte]) -> Unit
  /// Close the shell's standard input, so the child sees end of input.
  close_input_fn : () -> Unit
  /// Take whatever the shell has produced since the last call.
  ///
  /// An EMPTY array means "nothing right now" and NOT "the shell ended" --
  /// the shell's end is `exit_fn`.  There is only ONE stream because a pty
  /// merges the child's two, which is what the real server does and what the
  /// measured wire traffic showed: a pty session carries no
  /// CHANNEL_EXTENDED_DATA at all.
  take_output_fn : () -> FixedArray[Byte]
  /// Whether the shell has exited, and with what status.  None = still running.
  exit_fn : () -> Int32?
}

///|
/// Build a `ShellHandle`.
pub fn ShellHandle::make(
  write_fn : (FixedArray[Byte]) -> Unit,
  close_input_fn : () -> Unit,
  take_output_fn : () -> FixedArray[Byte],
  exit_fn : () -> Int32?,
) -> ShellHandle {
  {
    write_fn: write_fn,
    close_input_fn: close_input_fn,
    take_output_fn: take_output_fn,
    exit_fn: exit_fn,
  }
}

///|
/// The driver that starts shells.
///
/// `start_fn` starts the login shell with the terminal the peer asked for
/// (None when the peer asked for no pty).  `wait_fn` is the piece that makes
/// an interactive shell possible at all: it has to say "the peer's socket has
/// something" AND "the shell has produced something" without blocking on one
/// of them, because the peer is waiting for the shell and the shell is
/// waiting for the peer.
pub struct ShellProvider {
  /// Start the login shell with the given terminal.
  start_fn : (PtySpec?) -> ShellHandle?
  /// Wait until something happens, and say what.
  ///
  /// The answer is a bitmask: SHELL_READY_PEER_INPUT when the peer's socket
  /// has something, SHELL_READY_OUTPUT when the shell has produced something,
  /// SHELL_READY_EXITED when the shell is gone, and 0 when the timeout passed
  /// with nothing happening.
  wait_fn : (Int32) -> Int32
}

///|
/// Build a `ShellProvider`.
pub fn ShellProvider::make(
  start_fn : (PtySpec?) -> ShellHandle?,
  wait_fn : (Int32) -> Int32,
) -> ShellProvider {
  { start_fn: start_fn, wait_fn: wait_fn, }
}

///|
/// The peer's socket has something.
pub const SHELL_READY_PEER_INPUT : Int32 = 1

///|
/// The shell has produced something.
pub const SHELL_READY_OUTPUT : Int32 = 2

///|
/// The shell has exited.
pub const SHELL_READY_EXITED : Int32 = 4

///|
/// How long the shell loop waits for something to happen before it looks again.
///
/// Short enough that a prompt feels immediate, long enough that an idle
/// session does not spin.
pub const SHELL_POLL_MS : Int32 = 50

///|
/// The filesystem and the clock the SFTP subsystem answers with.
///
/// The same problem `CommandRunner` solves, one layer down: the server does
/// not know how to touch a filesystem, and `src/sshd` is a package that
/// builds for all four backends.  So the driver hands the state machine the
/// two things the rules need and the state machine calls them.
///
/// The RULES are not here.  Which request produces which reply is
/// `src/sftpserver`'s, and the framing is `src/sftp`'s; this package only
/// moves bytes between the channel and that state machine.  A second copy of
/// those rules would be a second thing to keep in step with the first.
pub struct SftpProvider {
  /// The filesystem the SFTP requests are about.
  fs : @sftpserver.ServerFs
  /// The clock the SFTP replies report times from.
  clock : @sftpserver.ServerClock
}

///|
/// Build an `SftpProvider`.
pub fn SftpProvider::make(
  fs : @sftpserver.ServerFs,
  clock : @sftpserver.ServerClock,
) -> SftpProvider {
  { fs, clock, }
}

///|
/// The name of the one subsystem this server has.
///
/// The real `sshd` runs a program for a subsystem, and the program it runs
/// for `sftp` is `sftp-server`.  This server has the RULES of that program
/// (`src/sftpserver`) and not a program to run, so the subsystem is a name
/// that selects the rules rather than a name that selects an executable.
pub const SUBSYSTEM_SFTP : String = "sftp"

///|
/// What the channel phase did.
///
/// The fields are `mut` because the phase is a sequence of events and the
/// report is filled in as they happen: the channel is opened first, the
/// command is known only once the exec request arrives, and the exit status
/// only after the command has run.  A record that could not be updated in
/// place would have to be rebuilt at every step, which is three copies of
/// the same six fields and three places for them to drift apart.
pub struct ChannelReport {
  /// The channel number the peer opened.
  peer_channel : UInt32
  /// The command that was run, or "" if none was.
  mut command : String
  /// The width of the terminal the peer asked for, in COLUMNS, or 0.
  mut pty_cols : Int32
  /// The height of the terminal the peer asked for, in ROWS, or 0.
  mut pty_rows : Int32
  /// Why the protocol ended the session, or "".
  mut protocol_error : String
  /// The command's exit status, or -1 if none ran.
  mut exit_status : Int32
  /// How many bytes of stdout were sent.
  mut stdout_bytes : Int32
  /// How many bytes of stderr were sent.
  mut stderr_bytes : Int32
  /// How many bytes of SFTP replies were sent on this channel.
  ///
  /// Zero unless the peer asked for the `sftp` subsystem.  It is here
  /// because "the subsystem ran" is a claim, and the number of bytes it
  /// produced is the part of that claim a gate can check against the
  /// client's own.
  mut sftp_bytes : Int32
  /// How many SFTP requests were answered.
  mut sftp_requests : Int32
  /// How many bytes were relayed to the peer on forwarded channels.
  ///
  /// Zero unless the peer asked for a port forward.  It is here because
  /// "the forward worked" is a claim, and the number of bytes that went
  /// through is the part of that claim a gate can check against the
  /// client's own.
  mut forward_bytes : Int32
  /// How many forwarded channels this connection served.
  mut forward_targets : Int32
  /// How many bytes were relayed to the peer on a REMOTE forward -- the
  /// `ssh -R` direction, where the server listens and the peer carries the
  /// bytes.
  ///
  /// Zero unless the peer asked for a remote forward.  It is here for the
  /// same reason `forward_bytes` is: "the forward worked" is a claim, and the
  /// number of bytes that went through is the part of that claim a gate can
  /// check against the client's own.
  mut remote_forward_bytes : Int32
  /// How many connections a remote forward carried to the peer.
  mut remote_forward_connections : Int32
  /// The port a remote forward is listening on, or 0 when there is none.
  ///
  /// The peer may have asked for port 0 and let the server choose, so this is
  /// the port the listener is REALLY on: it is what the peer has to be told,
  /// and it is the number the client prints as "Allocated port N".
  mut remote_forward_port : Int32
  /// Whether the peer closed the channel.
  mut peer_closed : Bool
}

///|
/// The window the server advertises for the peer's data.
///
/// Measured: the real server's CHANNEL_OPEN_CONFIRMATION carried 2097152,
/// read by paramiko from the real server's own bytes.
pub const SERVER_WINDOW : UInt32 = 2097152U

///|
/// The largest packet the server accepts from the peer.
///
/// Measured: 32768, the same value the real server sends.
pub const SERVER_MAX_PACKET : UInt32 = 32768U

///|
/// The channel number this server uses for its own side.
///
/// The server opens no channels of its own in this loop, so the first one is
/// 0 -- and the peer opened 0 too, which is not a problem: the two numbers
/// live in different directions.
pub const SERVER_CHANNEL : UInt32 = 0U

///|
/// The channel type this server accepts.
pub const CHANNEL_TYPE_SESSION : String = "session"

///|
/// The data code that means "standard error" (RFC 4254 §5.2).
pub const EXTENDED_DATA_STDERR : UInt32 = 1U

///|
/// Reason code 3: the channel type is not one this server knows.
///
/// RFC 4254 §5.1 calls it `SSH_OPEN_UNKNOWN_CHANNEL_TYPE`.
pub const OPEN_UNKNOWN_CHANNEL_TYPE : UInt32 = 3U

///|
/// Reason code 1: this server does not allow what the peer asked for.
///
/// RFC 4254 §5.1 calls it `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.  It is the
/// answer for a forward on a server that was started without forwarding:
/// saying "no" is something the client can act on, and a server that
/// accepted the channel and then did nothing would leave the client's local
/// connection hanging with nothing to say.
pub const OPEN_ADMINISTRATIVELY_PROHIBITED : UInt32 = 1U

///|
/// A CHANNEL_OPEN, read off the wire.
pub(all) struct ChannelOpen {
  /// The type the peer asked for.
  channel_type : String
  /// The channel number the peer will use.
  peer_channel : UInt32
  /// How many bytes the peer will take from us.
  peer_window : UInt32
  /// The largest packet the peer accepts.
  peer_max_packet : UInt32
}

///|
/// Read a CHANNEL_OPEN payload.
///
/// RFC 4254 §5.1, in the form the implementations actually use:
///
/// ```
///   string  channel type
///   uint32  sender channel number
///   uint32  initial window size
///   uint32  maximum packet size
/// ```
///
/// There is NO `string sender channel` field between the type and the
/// number.  Reading one is what made Loop #93's server refuse channel
/// 2097152 (the window size) instead of channel 0, and the peer answered
/// `open failure packet referred to nonexistent channel 2097152`.
///
/// Measured: the real `ssh.exe` sends a 23-byte CHANNEL_OPEN payload --
/// `00000007 "session" 00000000 00200000 00008000`.
pub fn sd_parse_channel_open(payload : FixedArray[Byte]) -> ChannelOpen? {
  let (type_b, off1) = match sd_read_string(payload, 0) {
    None => return None
    Some(v) => v
  }
  let peer_channel = match sd_read_u32(payload, off1) {
    None => return None
    Some(v) => v
  }
  let peer_window = match sd_read_u32(payload, off1 + 4) {
    None => return None
    Some(v) => v
  }
  let peer_max_packet = match sd_read_u32(payload, off1 + 8) {
    None => return None
    Some(v) => v
  }
  Some({
    channel_type: sd_bytes_to_string(type_b),
    peer_channel,
    peer_window,
    peer_max_packet,
  })
}

///|
/// The CHANNEL_OPEN_CONFIRMATION payload.
///
/// ```
///   uint32  recipient channel   (the peer's number)
///   uint32  sender channel      (ours)
///   uint32  initial window size
///   uint32  maximum packet size
/// ```
///
/// The two numbers are in the order that surprises people: the RECIPIENT is
/// the peer's number and the SENDER is ours.  Getting them the other way
/// round does not fail the handshake -- it makes every later packet address
/// a channel that does not exist, and the peer ignores all of them.
pub fn sd_open_confirmation_payload(
  peer_channel : UInt32,
  our_channel : UInt32,
  window : UInt32,
  max_packet : UInt32,
) -> FixedArray[Byte] {
  sd_cat2(
    sd_cat2(@sshwire.write_u32(peer_channel), @sshwire.write_u32(our_channel)),
    sd_cat2(@sshwire.write_u32(window), @sshwire.write_u32(max_packet)),
  )
}

///|
/// The CHANNEL_OPEN_FAILURE payload.
///
/// ```
///   uint32  recipient channel
///   uint32  reason code
///   string  description
///   string  language tag
/// ```
///
/// FOUR fields, not three.  Leaving the language tag out leaves the peer
/// reading the next packet's bytes as the tag -- which is how Loop #93's
/// server produced a refusal the client could not parse.
pub fn sd_open_failure_payload(
  peer_channel : UInt32,
  reason : UInt32,
  description : String,
) -> FixedArray[Byte] {
  sd_cat3(
    @sshwire.write_u32(peer_channel),
    @sshwire.write_u32(reason),
    sd_cat2(
      @sshwire.write_ssh_string(sd_ascii(description)),
      // the language tag: present, and empty
      @sshwire.write_ssh_string(FixedArray::make(0, b'\x00')),
    ),
  )
}

///|
/// The CHANNEL_DATA payload: `uint32 recipient || string data`.
pub fn sd_data_payload(
  peer_channel : UInt32,
  data : FixedArray[Byte],
) -> FixedArray[Byte] {
  sd_cat2(@sshwire.write_u32(peer_channel), @sshwire.write_ssh_string(data))
}

///|
/// The CHANNEL_EXTENDED_DATA payload.
///
/// ```
///   uint32  recipient channel
///   uint32  data type code
///   string  data
/// ```
///
/// The code is 1 for standard error, and that is the whole difference
/// between the two streams on the wire.
pub fn sd_extended_data_payload(
  peer_channel : UInt32,
  code : UInt32,
  data : FixedArray[Byte],
) -> FixedArray[Byte] {
  sd_cat3(
    @sshwire.write_u32(peer_channel),
    @sshwire.write_u32(code),
    @sshwire.write_ssh_string(data),
  )
}

///|
/// The payload of the messages that carry nothing but a channel number:
/// CHANNEL_SUCCESS, CHANNEL_FAILURE, CHANNEL_EOF and CHANNEL_CLOSE.
pub fn sd_bare_payload(peer_channel : UInt32) -> FixedArray[Byte] {
  @sshwire.write_u32(peer_channel)
}

///|
/// The SSH_MSG_DISCONNECT payload.
///
/// RFC 4253 §11.1:
///
///     uint32  reason code
///     string  description
///     string  language tag
///
/// THREE fields, and the language tag is present and empty -- the same shape
/// as the CHANNEL_OPEN_FAILURE payload, for the same reason: leaving the tag
/// out makes the peer read the next packet's bytes as the tag.
pub fn sd_disconnect_payload(
  reason : UInt32,
  description : String,
) -> FixedArray[Byte] {
  sd_cat2(
    @sshwire.write_u32(reason),
    sd_cat2(
      @sshwire.write_ssh_string(sd_ascii(description)),
      @sshwire.write_ssh_string(FixedArray::make(0, b'\x00')),
    ),
  )
}

///|
/// Reason code 2: the packet was not allowed by the protocol.
///
/// RFC 4253 §11.1 calls it `SSH2_DISCONNECT_PROTOCOL_ERROR`.
pub const DISCONNECT_PROTOCOL_ERROR : UInt32 = 2U

///|
/// How a shell session ends.
///
/// The peer closing and the shell ending are two different closings, and the
/// difference is a packet the peer either expects or does not.  The same
/// question is asked about a forward, and `sd_forward_close_plan` answers it
/// there; this is the shell's answer.
pub(all) enum ShellClose {
  /// The peer closed: answer with a CLOSE and nothing else.
  AnswerClose
  /// The shell ended: our EOF, then the exit status, then the CLOSE.
  EofThenClose
}

///|
/// Decide how a shell session ends.
///
/// The peer closed first: the channel is over, and an EOF and an exit-status
/// after the peer's CLOSE are packets the peer is not expecting.
///
/// The shell ended first: our EOF comes BEFORE the exit status, because the
/// exit status is a request and not a byte of output, and a client that waits
/// for the status before it reads the data deadlocks.
pub fn sd_shell_close_plan(peer_closed : Bool) -> ShellClose {
  if peer_closed {
    ShellClose::AnswerClose
  } else {
    ShellClose::EofThenClose
  }
}

///|
/// What the shell session did on the channel.
pub(all) struct ShellOutcome {
  /// How many bytes of the shell's output were sent to the peer.
  mut bytes_sent : Int32
  /// The shell's exit status.
  mut exit_status : Int32
  /// Whether the peer's CHANNEL_CLOSE was read.
  mut peer_closed : Bool
  /// How much of the peer's window is left.
  mut window_left : UInt32
}

///|
/// Run the login shell on this channel until the peer or the shell is done.
///
/// The shape is the SFTP loop's, and the difference is what happens BETWEEN
/// two packets: here the shell is ALIVE, and its output has to reach the peer
/// without the peer having said anything.
///
/// That is why this loop cannot simply "read one packet, act on it".  The peer
/// is waiting for the shell's answer and the shell is waiting for the peer's
/// next command, so a loop that only wakes up on the peer's packets
/// deadlocks at the first prompt.  The driver's `wait_fn` is what breaks the
/// deadlock: it says which of the two has something.
fn[T : @transport.Transport] sd_shell_loop(
  conn : T,
  counters : WireCounters,
  send_ctx : @bpacket.SendCtx,
  recv_ctx : @bpacket.RecvCtx,
  peer_channel : UInt32,
  peer_window_in : UInt32,
  peer_max_packet : UInt32,
  provider : ShellProvider,
  handle : ShellHandle,
) -> ShellOutcome {
  let mut peer_window = peer_window_in
  let mut out : Array[Byte] = []
  let mut out_off = 0
  let outcome = {
    bytes_sent: 0,
    exit_status: -1,
    peer_closed: false,
    window_left: peer_window,
  }
  let mut shell_done = false
  let mut done = false
  while !done {
    // ---- wait for something to happen ----
    //
    // The wait comes FIRST, because the loop's job is to answer the peer's
    // next move with the shell's latest words, and the shell's latest words
    // are what the wait is waiting for.  A loop that read the peer first and
    // looked at the shell afterwards holds a prompt back by one turn.
    let mask = (provider.wait_fn)(SHELL_POLL_MS)
    // ---- take what the shell produced ----
    //
    // The handle's contract is that this never blocks: it hands over what has
    // been buffered and returns an empty array when there is nothing.  The
    // BLOCKING read happens in the driver's wait, where it belongs, because
    // that is the one place that knows the child has something to say.
    let chunk = (handle.take_output_fn)()
    if chunk.length() > 0 {
      for i in 0..<chunk.length() {
        out.push(chunk[i])
      }
    }
    // ---- has the shell ended? ----
    if !shell_done {
      match (handle.exit_fn)() {
        Some(code) => {
          shell_done = true
          outcome.exit_status = code
        }
        None => ()
      }
    }
    // ---- read the peer's next packet ----
    if (mask & SHELL_READY_PEER_INPUT) != 0 {
      match sd_recv_packet(conn, counters, recv_ctx) {
        Closed => done = true
        BadPacket(_) => done = true
        Packet(t, payload) => {
          if t == @sshwire.SSH_MSG_CHANNEL_DATA {
            // `uint32 recipient channel || string data`
            let data = match sd_read_string(payload, 4) {
              None => FixedArray::make(0, b'\x00')
              Some((b, _)) => b
            }
            (handle.write_fn)(data)
          } else if t == @sshwire.SSH_MSG_CHANNEL_EOF {
            // The peer will send no more input, so the shell sees end of
            // input.
            (handle.close_input_fn)()
          } else if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
            outcome.peer_closed = true
            done = true
          } else if t == @sshwire.SSH_MSG_CHANNEL_WINDOW_ADJUST {
            match sd_read_u32(payload, 4) {
              None => ()
              Some(n) => peer_window = peer_window + n
            }
          } else {
            ()
          }
        }
      }
    }
    // ---- send what is waiting, as far as the window allows ----
    //
    // AFTER the shell's words have been collected, so that a word the shell
    // produced in this turn goes out in this turn and not in the next one.
    while out_off < out.length() {
      let room = sd_chunk_size(peer_window, peer_max_packet)
      if room <= 0 {
        // The window is empty.  The peer has to send a WINDOW_ADJUST before
        // anything more can go out, and the read above is where that arrives.
        break
      }
      let avail = out.length() - out_off
      let take = if avail < room { avail } else { room }
      let piece : FixedArray[Byte] = FixedArray::make(take, b'\x00')
      for i in 0..<take {
        piece[i] = out[out_off + i]
      }
      if !sd_send_packet(
          conn,
          counters,
          send_ctx,
          @sshwire.SSH_MSG_CHANNEL_DATA,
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
  match sd_shell_close_plan(outcome.peer_closed) {
    ShellClose::AnswerClose => {
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_CLOSE,
        sd_bare_payload(peer_channel),
      )
    }
    ShellClose::EofThenClose => {
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_EOF,
        sd_bare_payload(peer_channel),
      )
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_REQUEST,
        sd_exit_status_payload(peer_channel, outcome.exit_status),
      )
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_CLOSE,
        sd_bare_payload(peer_channel),
      )
      // ---- wait for the peer's CLOSE ----
      //
      // The same drain the exec path has, for the same reason: the client
      // answers our CLOSE with its own, and closing the socket while that
      // answer is in flight turns the close into a TCP RESET, which throws
      // away whatever the peer has not read yet -- including the exit status
      // we just sent.
      let mut drain = 0
      while drain < 64 {
        drain = drain + 1
        match sd_recv_packet(conn, counters, recv_ctx) {
          Closed => break
          BadPacket(_) => break
          Packet(t, _) =>
            if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
              outcome.peer_closed = true
              break
            }
        }
      }
    }
  }
  outcome.window_left = peer_window
  outcome
}

///|
/// The CHANNEL_WINDOW_ADJUST payload.
///
/// ```
///   uint32  recipient channel
///   uint32  bytes to add to the window
/// ```
///
/// The number is an ADDITION and not the new size: RFC 4254 §5.2 says the
/// receiver adds it to what it has already granted.  Sending the new total
/// instead would grant the peer the window twice over.
pub fn sd_window_adjust_payload(
  peer_channel : UInt32,
  add : UInt32,
) -> FixedArray[Byte] {
  sd_cat2(@sshwire.write_u32(peer_channel), @sshwire.write_u32(add))
}

///|
/// Whether the peer's window has fallen below the half and needs topping up.
///
/// The peer may send `window_max` bytes before it has to wait for a
/// WINDOW_ADJUST, so the window is topped back up once it is BELOW half.
/// Waiting until it is empty would stop the peer in the middle of a file,
/// and topping it up on every packet would be a packet per window.
pub fn sd_window_needs_top_up(recv_left : Int32, window_max : Int32) -> Bool {
  recv_left * 2 < window_max
}

///|
/// The CHANNEL_REQUEST payload for "exit-status".
///
/// ```
///   uint32  recipient channel
///   string  "exit-status"
///   boolean FALSE
///   uint32  exit status
/// ```
///
/// `want_reply` is FALSE: the server tells the client the status and does
/// not wait for an answer.
pub fn sd_exit_status_payload(
  peer_channel : UInt32,
  code : Int32,
) -> FixedArray[Byte] {
  sd_cat3(
    @sshwire.write_u32(peer_channel),
    sd_cat2(
      @sshwire.write_ssh_string(sd_ascii("exit-status")),
      FixedArray::from_array([b'\x00']),
    ),
    @sshwire.write_u32(code.reinterpret_as_uint()),
  )
}

///|
/// A CHANNEL_REQUEST, read off the wire.
pub(all) struct ChannelRequest {
  /// The channel the request is about.
  recipient : UInt32
  /// What is being asked for.
  request_type : String
  /// Whether the peer wants an answer.
  want_reply : Bool
  /// The bytes after the common prefix.
  extra : FixedArray[Byte]
}

///|
/// Read a CHANNEL_REQUEST payload.
///
/// ```
///   uint32  recipient channel
///   string  request type
///   boolean want reply
///   ...     type-specific
/// ```
pub fn sd_parse_channel_request(payload : FixedArray[Byte]) -> ChannelRequest? {
  let recipient = match sd_read_u32(payload, 0) {
    None => return None
    Some(v) => v
  }
  let (type_b, off2) = match sd_read_string(payload, 4) {
    None => return None
    Some(v) => v
  }
  let want = match sd_read_u8(payload, off2) {
    None => return None
    Some(v) => v
  }
  let extra = match sd_slice(payload, off2 + 1, payload.length() - off2 - 1) {
    None => return None
    Some(v) => v
  }
  Some({
    recipient,
    request_type: sd_bytes_to_string(type_b),
    want_reply: want != b'\x00',
    extra,
  })
}

///|
/// How many bytes may go into one CHANNEL_DATA.
///
/// The smaller of the two limits: the peer's maximum packet size, and what
/// is left of its window.  A packet that is larger than the peer's maximum
/// is a protocol error, and one that is larger than the window is a lie
/// about the window.
pub fn sd_chunk_size(peer_window : UInt32, peer_max_packet : UInt32) -> Int32 {
  let mut n = if peer_max_packet > 32768U {
    32768
  } else {
    peer_max_packet.reinterpret_as_int()
  }
  // The window is the other limit, and it is compared against what is left
  // AFTER the 32 KiB clamp.  Comparing it against the peer's maximum packet
  // instead would let a window of 40000 and a maximum of 65536 through as
  // 40000 -- a packet bigger than the 32 KiB this server promised, and
  // bigger than the peer ever asked for.
  let w = peer_window.reinterpret_as_int()
  if w < n {
    n = w
  }
  n
}

///|
/// Send one stream as CHANNEL_DATA or CHANNEL_EXTENDED_DATA.
///
/// Returns whether the whole stream went out, and how much of the peer's
/// window is left.  The window is passed in and returned rather than kept
/// in a struct, because a struct that is passed by value would quietly
/// lose the update -- and the window is the one number in this protocol
/// that has to be right across calls.
fn[T : @transport.Transport] sd_send_stream(
  conn : T,
  counters : WireCounters,
  send_ctx : @bpacket.SendCtx,
  peer_channel : UInt32,
  peer_window : UInt32,
  peer_max_packet : UInt32,
  data : FixedArray[Byte],
  extended : Bool,
) -> (Bool, UInt32) {
  let mut window = peer_window
  let mut off = 0
  while off < data.length() {
    let room = sd_chunk_size(window, peer_max_packet)
    if room <= 0 {
      // The window is empty.  The caller has to wait for a WINDOW_ADJUST.
      return (false, window)
    }
    let take = if data.length() - off < room {
      data.length() - off
    } else {
      room
    }
    let piece = match sd_slice(data, off, take) {
      None => return (false, window)
      Some(v) => v
    }
    let msg_type = if extended {
      @sshwire.SSH_MSG_CHANNEL_EXTENDED_DATA
    } else {
      @sshwire.SSH_MSG_CHANNEL_DATA
    }
    let payload = if extended {
      sd_extended_data_payload(peer_channel, EXTENDED_DATA_STDERR, piece)
    } else {
      sd_data_payload(peer_channel, piece)
    }
    if !sd_send_packet(conn, counters, send_ctx, msg_type, payload) {
      return (false, window)
    }
    window = window - take.reinterpret_as_uint()
    off = off + take
  }
  (true, window)
}

///|
/// What the SFTP subsystem did on the channel.
pub(all) struct SftpOutcome {
  /// How many bytes of SFTP replies were sent.
  mut bytes_sent : Int32
  /// How many SFTP requests were answered.
  mut requests : Int32
  /// Whether the peer's CHANNEL_CLOSE was read.
  mut peer_closed : Bool
  /// How much of the peer's window is left.
  mut window_left : UInt32
}

///|
/// Run the SFTP subsystem on this channel until the peer is done.
///
/// The RULES are `src/sftpserver`'s and the FRAMING is `src/sftp`'s.  What
/// this loop owns is the part that is about the CHANNEL and not about SFTP:
///
///   * the peer's bytes go into `SftpInbuf`, which knows the two facts the
///     protocol insists on: one CHANNEL_DATA can carry several requests,
///     and one request can span several of them;
///   * the replies go out in the order the requests came in, cut to what is
///     left of the peer's window -- a READDIR or a READ can be bigger than
///     one packet, and a packet bigger than the window is a lie;
///   * the peer's own window is topped back up, because a peer that has sent
///     `SERVER_WINDOW` bytes may not send another one until it is told there
///     is room.
fn[T : @transport.Transport] sd_sftp_loop(
  conn : T,
  counters : WireCounters,
  send_ctx : @bpacket.SendCtx,
  recv_ctx : @bpacket.RecvCtx,
  peer_channel : UInt32,
  peer_window_in : UInt32,
  peer_max_packet : UInt32,
  provider : SftpProvider,
) -> SftpOutcome {
  let state = @sftpserver.ServerState::new(provider.clock)
  let inbuf = @sftp.SftpInbuf::new()
  // The replies that have not gone out yet, and how far into them we are.
  // A reply that does not fit in what is left of the peer's window waits
  // here until the peer says it has room, and the order is the order the
  // requests came in -- which is what the protocol requires of the replies.
  let mut out : Array[Byte] = []
  let mut out_off = 0
  let mut peer_window = peer_window_in
  // What the peer may still send us, counted against the window this server
  // advertised in its CHANNEL_OPEN_CONFIRMATION.
  let window_max = SERVER_WINDOW.reinterpret_as_int()
  let mut recv_left = window_max
  let outcome = {
    bytes_sent: 0,
    requests: 0,
    peer_closed: false,
    window_left: peer_window,
  }
  let mut peer_eof = false
  let mut transport_gone = false
  let mut done = false
  while !done {
    // ---- send what is waiting, as far as the window allows ----
    while out_off < out.length() {
      let room = sd_chunk_size(peer_window, peer_max_packet)
      if room <= 0 {
        // The window is empty.  The peer has to send a WINDOW_ADJUST
        // before anything more can go out, and the read below is where
        // that arrives.
        break
      }
      let avail = out.length() - out_off
      let take = if avail < room { avail } else { room }
      let piece : FixedArray[Byte] = FixedArray::make(take, b'\x00')
      for i = 0; i < take; i = i + 1 {
        piece[i] = out[out_off + i]
      }
      if !sd_send_packet(
          conn,
          counters,
          send_ctx,
          @sshwire.SSH_MSG_CHANNEL_DATA,
          sd_data_payload(peer_channel, piece),
        ) {
        transport_gone = true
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
      // Everything has gone out; start the next reply from the beginning.
      out = []
      out_off = 0
    }
    if peer_eof && out.length() == 0 {
      // The peer will send no more requests, and everything we had to say
      // has been said.
      break
    }
    // ---- read one packet ----
    match sd_recv_packet(conn, counters, recv_ctx) {
      Closed => {
        transport_gone = true
        done = true
      }
      BadPacket(_) => {
        transport_gone = true
        done = true
      }
      Packet(t, payload) => {
        if t == @sshwire.SSH_MSG_CHANNEL_WINDOW_ADJUST {
          match sd_read_u32(payload, 4) {
            None => ()
            Some(n) => peer_window = peer_window + n
          }
          continue
        }
        if t == @sshwire.SSH_MSG_CHANNEL_DATA {
          // `uint32 recipient channel || string data`
          let data = match sd_read_string(payload, 4) {
            None => FixedArray::make(0, b'\x00')
            Some((b, _)) => b
          }
          inbuf.feed(data)
          recv_left = recv_left - data.length()
          if recv_left < 0 {
            recv_left = 0
          }
          // Top the peer's window back up once it is half spent, so that a
          // peer that sends more than one window's worth is not left
          // waiting for permission that never comes.
          if sd_window_needs_top_up(recv_left, window_max) {
            let give = window_max - recv_left
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_WINDOW_ADJUST,
              sd_window_adjust_payload(peer_channel, give.reinterpret_as_uint()),
            )
            recv_left = window_max
          }
          // Every complete request in what just arrived.  One CHANNEL_DATA
          // can carry several, and one can be split across several.
          let mut again = true
          while again {
            match inbuf.take() {
              None => again = false
              Some(body) => {
                let req = @sftpserver.parse_request(body)
                match state.reply(provider.fs, req) {
                  // An unknown request type gets NO reply at all, and the
                  // real server goes on to answer the next one.
                  None => ()
                  Some(reply) => {
                    let framed = @sftp.sftp_frame(reply)
                    for i = 0; i < framed.length(); i = i + 1 {
                      out.push(framed[i])
                    }
                    outcome.requests = outcome.requests + 1
                  }
                }
              }
            }
          }
          continue
        }
        if t == @sshwire.SSH_MSG_CHANNEL_EOF {
          // The peer will send no more requests.
          peer_eof = true
          continue
        }
        if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
          outcome.peer_closed = true
          done = true
          continue
        }
        // Anything else on this channel is not ours to answer.
      }
    }
  }
  // ---- the closing sequence ----
  //
  // The order is the real server's: our EOF, then the exit status, then the
  // close.  And the close is followed by a READ, because the peer answers a
  // CLOSE with its own, and closing the socket while that answer is in
  // flight turns the close into a TCP RESET -- which throws away whatever
  // the peer has not read yet.  Measured in Loop #94.
  if !transport_gone {
    if outcome.peer_closed {
      // The peer closed first.  The answer to a CLOSE is a CLOSE and
      // nothing else: the channel is over.
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_CLOSE,
        sd_bare_payload(peer_channel),
      )
    } else {
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_EOF,
        sd_bare_payload(peer_channel),
      )
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_REQUEST,
        sd_exit_status_payload(peer_channel, 0),
      )
      let _ = sd_send_packet(
        conn,
        counters,
        send_ctx,
        @sshwire.SSH_MSG_CHANNEL_CLOSE,
        sd_bare_payload(peer_channel),
      )
      let mut drain = 0
      while drain < 64 {
        drain = drain + 1
        match sd_recv_packet(conn, counters, recv_ctx) {
          Closed => break
          BadPacket(_) => break
          Packet(t, _) =>
            if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
              outcome.peer_closed = true
              break
            }
        }
      }
    }
  }
  outcome.window_left = peer_window
  outcome
}

///|
/// Run the connection protocol: accept one session channel, run the command
/// the peer asks for, and report what happened.
///
/// The peer opens a channel as soon as it is authenticated, so this is where
/// the connection ends: the real server sends its data, its exit status and
/// its close, and then the session is over.
pub fn[T : @transport.Transport, U] serve_channels(
  conn : T,
  counters : WireCounters,
  send_ctx : @bpacket.SendCtx,
  recv_ctx : @bpacket.RecvCtx,
  runner : CommandRunner,
  sftp : SftpProvider?,
  forward : ForwardProvider[U]?,
  remote : RemoteForwardProvider[U]?,
  shell : ShellProvider?,
) -> ChannelReport {
  let report = {
    peer_channel: 0U,
    command: "",
    pty_cols: 0,
    pty_rows: 0,
    protocol_error: "",
    exit_status: -1,
    stdout_bytes: 0,
    stderr_bytes: 0,
    sftp_bytes: 0,
    sftp_requests: 0,
    forward_bytes: 0,
    forward_targets: 0,
    remote_forward_bytes: 0,
    remote_forward_connections: 0,
    remote_forward_port: 0,
    peer_closed: false,
  }
  let mut peer_channel = 0U
  let mut peer_window = 0U
  let mut peer_max_packet = 0U
  let mut opened = false
  let mut tries = 0
  // The server's own channel number.  It goes up with every channel this
  // server confirms and is never reused: a peer that has two channels open
  // finds them by this number, so a server that answered every channel with
  // "0" would have two channels wearing the same name.
  let mut our_channel = 0U
  // The CHANNEL_OPENs that arrived while another channel was being served.
  let queue = OpenQueue::new()
  // The remote forward, if the peer asked for one.  The state is here and
  // not inside the request loop because the peer asks for the forward
  // BEFORE it opens any session channel -- measured: the real client's
  // `tcpip-forward` arrives right after the authentication, and `ssh -N`
  // never opens a session channel at all.  A server that only answered
  // global requests inside its session loop would never answer them.
  let remote_state = RemoteForwardState::new()
  while !opened && tries < 4096 {
    // ---- wait for the SSH connection or the listening port ----
    //
    // The same wait the request loop does, and for the same reason: with a
    // listening socket, the peer may go quiet -- which is exactly what
    // `ssh -N` does -- and the connection that arrives on the listening
    // port has to be noticed even when nothing comes over the SSH side.
    let mut wait_for_ssh = true
    match remote {
      Some(provider) =>
        match remote_state.listener {
          Some(l) => {
            let mask = (provider.wait_listener_fn)(l, FORWARD_WAIT_MS)
            if mask < 0 {
              break
            }
            if (mask & WAIT_LISTENER_READABLE) != 0 {
              let step = sd_remote_forward_accept(
                conn, counters, send_ctx, recv_ctx, provider, remote_state, our_channel,
                queue,
              )
              our_channel = step.our_channel
              report.remote_forward_connections = report.remote_forward_connections +
                step.outcome.accepted
              report.remote_forward_bytes = report.remote_forward_bytes +
                step.outcome.bytes_to_peer
              if step.outcome.peer_closed {
                report.peer_closed = true
              }
              if step.listener_broken {
                (provider.close_listener_fn)(l)
                remote_state.listening = false
                remote_state.listener = None
                remote_state.listen_port = 0
                report.remote_forward_port = 0
              }
              continue
            }
            wait_for_ssh = (mask & WAIT_SSH_READABLE) != 0
          }
          None => ()
        }
      None => ()
    }
    if !wait_for_ssh {
      // Nothing happened.  No packet was read, so the counter -- which
      // counts packets -- must not go up.
      continue
    }
    tries = tries + 1
    // An open that arrived while the previous channel was running comes
    // first; only then does this server read for a new one.
    let mut open_payload = FixedArray::make(0, b'\x00')
    let mut have = false
    match queue.pop() {
      Some(p) => {
        open_payload = p
        have = true
      }
      None =>
        match sd_recv_packet(conn, counters, recv_ctx) {
          Closed => break
          BadPacket(_) => break
          Packet(t, payload) =>
            if t == @sshwire.SSH_MSG_CHANNEL_OPEN {
              open_payload = payload
              have = true
            } else if t == @sshwire.SSH_MSG_GLOBAL_REQUEST {
              // The peer asked for a remote forward.  This is answered HERE
              // and not in the request loop, because the request loop only
              // runs once there IS a session channel.
              let gr = match sd_parse_global_request(payload) {
                None => continue
                Some(v) => v
              }
              let outcome = sd_handle_global_request(
                conn,
                counters,
                send_ctx,
                remote,
                remote_state,
                gr.name,
                gr.want_reply,
                gr.data,
              )
              match outcome {
                Bound(port) => report.remote_forward_port = port
                Cancelled => report.remote_forward_port = 0
                _ => ()
              }
            }
        }
    }
    if !have {
      // A packet that was not a channel open.  The old loop read up to 64
      // packets looking for one; this one reads one per turn, and the
      // counter above bounds the whole thing at 4096 -- the same total.
      continue
    }
    match sd_parse_channel_open(open_payload) {
      None => break
      Some(o) => {
        if o.channel_type == CHANNEL_TYPE_DIRECT_TCPIP {
          // ---- a forwarded channel ----
          let provider = match forward {
            None => {
              // This server was started without forwarding.  Saying so is
              // better than answering SUCCESS and then not answering a
              // single byte: a refusal is something the client can act on.
              let _ = sd_send_packet(
                conn,
                counters,
                send_ctx,
                @sshwire.SSH_MSG_CHANNEL_OPEN_FAILURE,
                sd_open_failure_payload(
                  o.peer_channel,
                  OPEN_ADMINISTRATIVELY_PROHIBITED,
                  "port forwarding is not enabled on this server",
                ),
              )
              break
            }
            Some(p) => p
          }
          let d = match sd_parse_direct_tcpip(open_payload) {
            None => break
            Some(v) => v
          }
          // The connect comes BEFORE the confirmation, and the confirmation
          // is sent even when the connect failed.  Measured: the real
          // server's log shows the connect attempt, then `send packet: type
          // 91`, and for a target that is not listening the connect error
          // sits between them.
          let target = (provider.dial_fn)(d.host, d.port)
          let mine = our_channel
          let confirm = sd_open_confirmation_payload(
            o.peer_channel,
            mine,
            SERVER_WINDOW,
            SERVER_MAX_PACKET,
          )
          if !sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
              confirm,
            ) {
            break
          }
          our_channel = our_channel + 1U
          match target {
            None => {
              // The target could not be reached.  The channel closes with no
              // data and no error message -- which is what the real server
              // does, and what the client cannot tell apart from a target
              // that accepted the connection and closed it at once.
              report.forward_targets = report.forward_targets + 1
              let _ = sd_send_packet(
                conn,
                counters,
                send_ctx,
                @sshwire.SSH_MSG_CHANNEL_EOF,
                sd_bare_payload(o.peer_channel),
              )
              let _ = sd_send_packet(
                conn,
                counters,
                send_ctx,
                @sshwire.SSH_MSG_CHANNEL_CLOSE,
                sd_bare_payload(o.peer_channel),
              )
              // Wait for the peer's answer to our close, so that the close
              // is a FIN and not a RESET.
              let mut drain = 0
              while drain < 64 {
                drain = drain + 1
                match sd_recv_packet(conn, counters, recv_ctx) {
                  Closed => break
                  BadPacket(_) => break
                  Packet(t, payload) =>
                    if t == @sshwire.SSH_MSG_CHANNEL_OPEN {
                      queue.push(payload)
                    } else if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
                      report.peer_closed = true
                      break
                    }
                }
              }
            }
            Some(t) => {
              let outcome = sd_forward_loop(
                conn,
                counters,
                send_ctx,
                recv_ctx,
                o.peer_channel,
                mine,
                o.peer_window,
                o.peer_max_packet,
                t,
                provider,
                queue,
              )
              report.forward_targets = report.forward_targets + 1
              report.forward_bytes = report.forward_bytes +
                outcome.bytes_to_peer
              if outcome.peer_closed {
                report.peer_closed = true
              }
            }
          }
          continue
        }
        peer_channel = o.peer_channel
        peer_window = o.peer_window
        peer_max_packet = o.peer_max_packet
        if o.channel_type != CHANNEL_TYPE_SESSION {
          // A channel type we do not have.  The peer is told which one
          // it was, so the refusal is about the channel and not about
          // the connection.
          let _ = sd_send_packet(
            conn,
            counters,
            send_ctx,
            @sshwire.SSH_MSG_CHANNEL_OPEN_FAILURE,
            sd_open_failure_payload(
              peer_channel,
              OPEN_UNKNOWN_CHANNEL_TYPE,
              "only the session channel and direct-tcpip are implemented by this server",
            ),
          )
          break
        }
        let confirm = sd_open_confirmation_payload(
          peer_channel,
          our_channel,
          SERVER_WINDOW,
          SERVER_MAX_PACKET,
        )
        if !sd_send_packet(
            conn,
            counters,
            send_ctx,
            @sshwire.SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
            confirm,
          ) {
          break
        }
        our_channel = our_channel + 1U
        opened = true
      }
    }
  }
  if !opened {
    return report
  }
  // ---- the request loop ----
  //
  // `rounds` is a guard against a peer that never sends anything this loop
  // acts on: every iteration reads one packet, so the bound is "how many
  // packets will this server read before it gives up on getting an exec".
  // The name is not `guard` because that is a MoonBit keyword.
  //
  // Loop #102: the loop also watches a LISTENING socket, because a remote
  // forward is a socket of its own.  A peer that asked for a remote forward
  // and then goes quiet -- which is exactly what `ssh -N -R` does -- leaves
  // this server with nothing to read on the SSH connection and a connection
  // waiting on the listening port.  Waiting for the SSH connection alone
  // would never notice it; waiting for the listener alone would never see
  // the peer's answer.  So the wait is over both.
  //
  // The listening socket, when there is one, and the address and port it is
  // really on (the peer may have asked for port 0 and let the server pick).
  let mut rounds = 0
  // The terminal the peer asked for, and whether it has already asked.
  let mut pty : PtySpec? = None
  let mut pty_requested = false
  while rounds < 4096 {
    // ---- wait for the SSH connection or the listener ----
    //
    // The wait only happens when there IS a listener.  With no listener
    // there is nothing to wait for but the SSH connection, and the read
    // below blocks by itself -- which is how this loop has always worked.
    let mut wait_for_ssh = true
    match remote {
      Some(provider) =>
        match remote_state.listener {
          Some(l) => {
            let mask = (provider.wait_listener_fn)(l, FORWARD_WAIT_MS)
            if mask < 0 {
              break
            }
            if (mask & WAIT_LISTENER_READABLE) != 0 {
              // ---- a connection arrived on the listening port ----
              let step = sd_remote_forward_accept(
                conn, counters, send_ctx, recv_ctx, provider, remote_state, our_channel,
                queue,
              )
              our_channel = step.our_channel
              report.remote_forward_connections = report.remote_forward_connections +
                step.outcome.accepted
              report.remote_forward_bytes = report.remote_forward_bytes +
                step.outcome.bytes_to_peer
              if step.outcome.peer_closed {
                report.peer_closed = true
              }
              if step.listener_broken {
                // The listener is broken.  Stop watching it rather than
                // spinning on a socket that will never work again.
                (provider.close_listener_fn)(l)
                remote_state.listening = false
                remote_state.listener = None
                remote_state.listen_port = 0
                report.remote_forward_port = 0
              }
              continue
            }
            wait_for_ssh = (mask & WAIT_SSH_READABLE) != 0
          }
          None => ()
        }
      None => ()
    }
    if !wait_for_ssh {
      // Nothing happened.  This is not a round: no packet was read, so
      // the round counter -- which counts packets -- must not go up.
      continue
    }
    rounds = rounds + 1
    match sd_recv_packet(conn, counters, recv_ctx) {
      Closed => break
      BadPacket(_) => break
      Packet(t, payload) => {
        if t == @sshwire.SSH_MSG_GLOBAL_REQUEST {
          // The peer asked for a remote forward, or asked for one to stop.
          // The rules are in `src/sshd/remotefwd.mbt`; the sockets are in
          // the driver.
          let gr = match sd_parse_global_request(payload) {
            None => continue
            Some(v) => v
          }
          let outcome = sd_handle_global_request(
            conn,
            counters,
            send_ctx,
            remote,
            remote_state,
            gr.name,
            gr.want_reply,
            gr.data,
          )
          match outcome {
            Bound(port) => report.remote_forward_port = port
            Cancelled => report.remote_forward_port = 0
            _ => ()
          }
          // `no-more-sessions@openssh.com` and `hostkeys-00@openssh.com`,
          // both with want_reply=FALSE.  The real server answers neither,
          // and a server that answered would put a packet in the peer's
          // stream that the peer is not expecting.
          continue
        }
        if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
          report.peer_closed = true
          break
        }
        if t == @sshwire.SSH_MSG_CHANNEL_WINDOW_ADJUST {
          match sd_read_u32(payload, 4) {
            None => ()
            Some(n) => peer_window = peer_window + n
          }
          continue
        }
        if t == @sshwire.SSH_MSG_CHANNEL_DATA ||
          t == @sshwire.SSH_MSG_CHANNEL_EOF {
          // The peer's stdin.  This server runs the command with its stdin
          // closed, so the bytes are counted against the window and dropped.
          continue
        }
        if t != @sshwire.SSH_MSG_CHANNEL_REQUEST {
          continue
        }
        let req = match sd_parse_channel_request(payload) {
          None => break
          Some(v) => v
        }
        if req.request_type == "env" {
          // No reply: RFC 4254 §6.4 says the server returns nothing for an
          // environment request, and a reply here would be a packet the peer
          // is not expecting.
          continue
        }
        if req.request_type == "subsystem" {
          // `subsystem` is RFC 4254 §6.5: a NAME, and the name is what
          // selects what runs.  This server has exactly one subsystem --
          // `sftp` -- and it is refused by name rather than accepted and
          // then ignored, because a peer that asked for something else and
          // got a silent success would wait for bytes that never come.
          let (name_b, _) = match sd_read_string(req.extra, 0) {
            None => break
            Some(v) => v
          }
          let name = sd_bytes_to_string(name_b)
          if name != SUBSYSTEM_SFTP {
            if req.want_reply {
              let _ = sd_send_packet(
                conn,
                counters,
                send_ctx,
                @sshwire.SSH_MSG_CHANNEL_FAILURE,
                sd_bare_payload(peer_channel),
              )
            }
            continue
          }
          let provider = match sftp {
            None => {
              // The server was started without a filesystem for the
              // subsystem.  Saying so is better than answering SUCCESS and
              // then not answering a single request.
              if req.want_reply {
                let _ = sd_send_packet(
                  conn,
                  counters,
                  send_ctx,
                  @sshwire.SSH_MSG_CHANNEL_FAILURE,
                  sd_bare_payload(peer_channel),
                )
              }
              continue
            }
            Some(p) => p
          }
          if req.want_reply {
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_SUCCESS,
              sd_bare_payload(peer_channel),
            )
          }
          // The subsystem owns the channel from here on: it reads the
          // peer's requests and answers them until the peer is done.
          let outcome = sd_sftp_loop(
            conn, counters, send_ctx, recv_ctx, peer_channel, peer_window, peer_max_packet,
            provider,
          )
          peer_window = outcome.window_left
          report.command = "subsystem " + name
          report.sftp_bytes = outcome.bytes_sent
          report.sftp_requests = outcome.requests
          report.peer_closed = outcome.peer_closed
          break
        }
        if req.request_type == "pty-req" {
          // A SECOND pty-req ends the CONNECTION, not the channel.
          //
          // Measured against the real server on this machine:
          //
          //   debug1: session_input_channel_req: session 0 req pty-req
          //   Disconnecting 127.0.0.1 port 57116: Protocol error: you already have a pty.
          //
          // The real server does not answer CHANNEL_FAILURE; it drops the
          // connection.  A server that "refused politely" would be green
          // against a gate that only looks for a refusal, and wrong against a
          // peer that expects the connection to die.
          if pty_requested {
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_DISCONNECT,
              sd_disconnect_payload(
                DISCONNECT_PROTOCOL_ERROR,
                "you already have a pty.",
              ),
            )
            report.protocol_error = "you already have a pty."
            break
          }
          let spec = match sd_parse_pty_req(req.extra) {
            None => break
            Some(v) => v
          }
          pty = Some(spec)
          pty_requested = true
          report.pty_cols = spec.cols
          report.pty_rows = spec.rows
          if req.want_reply {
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
        if req.request_type == "window-change" {
          match sd_parse_window_change(req.extra) {
            None => break
            Some(size) =>
              match pty {
                Some(p) =>
                  pty = Some({
                    term: p.term,
                    cols: size.cols,
                    rows: size.rows,
                    pixel_width: size.pixel_width,
                    pixel_height: size.pixel_height,
                  })
                None => ()
              }
          }
          // The real client sends window-change with want_reply=FALSE and gets
          // nothing back; a peer that set want_reply=TRUE gets
          // CHANNEL_SUCCESS.  Measured: the server logged
          // `request window-change reply 1` and then `send packet: type 99`.
          if req.want_reply {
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
        if req.request_type == "shell" {
          let provider = match shell {
            None => {
              // This server was started without a shell driver.  Saying so is
              // better than answering SUCCESS and then not answering a single
              // packet.
              if req.want_reply {
                let _ = sd_send_packet(
                  conn,
                  counters,
                  send_ctx,
                  @sshwire.SSH_MSG_CHANNEL_FAILURE,
                  sd_bare_payload(peer_channel),
                )
              }
              continue
            }
            Some(p) => p
          }
          let handle = match (provider.start_fn)(pty) {
            None => {
              if req.want_reply {
                let _ = sd_send_packet(
                  conn,
                  counters,
                  send_ctx,
                  @sshwire.SSH_MSG_CHANNEL_FAILURE,
                  sd_bare_payload(peer_channel),
                )
              }
              continue
            }
            Some(h) => h
          }
          if req.want_reply {
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_SUCCESS,
              sd_bare_payload(peer_channel),
            )
          }
          // The shell owns the channel from here on.
          let outcome = sd_shell_loop(
            conn,
            counters,
            send_ctx,
            recv_ctx,
            peer_channel,
            peer_window,
            peer_max_packet,
            provider,
            handle,
          )
          peer_window = outcome.window_left
          report.command = "shell"
          report.stdout_bytes = outcome.bytes_sent
          report.exit_status = outcome.exit_status
          report.peer_closed = outcome.peer_closed
          break
        }
        if req.request_type != "exec" {
          // Any other request type: this server does not do it, and saying so
          // is better than accepting and then doing nothing.
          if req.want_reply {
            let _ = sd_send_packet(
              conn,
              counters,
              send_ctx,
              @sshwire.SSH_MSG_CHANNEL_FAILURE,
              sd_bare_payload(peer_channel),
            )
          }
          continue
        }
        // ---- exec ----
        let (cmd_b, _) = match sd_read_string(req.extra, 0) {
          None => break
          Some(v) => v
        }
        let command = sd_bytes_to_string(cmd_b)
        if req.want_reply {
          let _ = sd_send_packet(
            conn,
            counters,
            send_ctx,
            @sshwire.SSH_MSG_CHANNEL_SUCCESS,
            sd_bare_payload(peer_channel),
          )
        }
        let result = (runner.run_fn)(command)
        report.command = command
        report.exit_status = result.code
        // stdout, then stderr, then the EOF, then the exit status, then the
        // close.  The order is the real server's, and it is measured.
        let (_, window_after_out) = sd_send_stream(
          conn,
          counters,
          send_ctx,
          peer_channel,
          peer_window,
          peer_max_packet,
          result.stdout,
          false,
        )
        peer_window = window_after_out
        let (_, window_after_err) = sd_send_stream(
          conn,
          counters,
          send_ctx,
          peer_channel,
          peer_window,
          peer_max_packet,
          result.stderr,
          true,
        )
        peer_window = window_after_err
        report.stdout_bytes = result.stdout.length()
        report.stderr_bytes = result.stderr.length()
        let _ = sd_send_packet(
          conn,
          counters,
          send_ctx,
          @sshwire.SSH_MSG_CHANNEL_EOF,
          sd_bare_payload(peer_channel),
        )
        let _ = sd_send_packet(
          conn,
          counters,
          send_ctx,
          @sshwire.SSH_MSG_CHANNEL_REQUEST,
          sd_exit_status_payload(peer_channel, result.code),
        )
        let _ = sd_send_packet(
          conn,
          counters,
          send_ctx,
          @sshwire.SSH_MSG_CHANNEL_CLOSE,
          sd_bare_payload(peer_channel),
        )
        // ---- wait for the peer's CLOSE ----
        //
        // This is NOT politeness, and skipping it does not merely leave a
        // packet unanswered: the client answers our CLOSE with its own, and
        // if we close the socket while that answer is still in flight the
        // close is a TCP RESET rather than a FIN.  A reset throws away
        // whatever the peer has not read yet -- including the exit status we
        // just sent -- and the client reports
        //
        //     client_loop: send disconnect: Connection reset
        //
        // and exits 255 with an empty stdout, even though the command ran
        // and its output was sent.  Measured: that is exactly what happened
        // before this drain was added, and the server's own report said
        // `exit_status: 0 / stdout_bytes: 16` at the same moment.
        //
        // The same reasoning is why Loop #93's channel refusal ended with a
        // read rather than an immediate close.
        let mut drain = 0
        while drain < 64 {
          drain = drain + 1
          match sd_recv_packet(conn, counters, recv_ctx) {
            Closed => break
            BadPacket(_) => break
            Packet(t, _) =>
              if t == @sshwire.SSH_MSG_CHANNEL_CLOSE {
                report.peer_closed = true
                break
              }
          }
        }
        break
      }
    }
  }
  report
}
