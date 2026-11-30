#!/usr/bin/env bash
# run_with_timeout <seconds> <command...>
#
# Runs the command in its own process group. When it outlives the timeout, the
# whole group gets TERM, then KILL, and the call returns 124. Otherwise it
# returns the command's own status (128 + signal for a signal).
run_with_timeout() {
  local timeout_seconds="$1"
  shift
  if [[ ! "$timeout_seconds" =~ ^[1-9][0-9]*$ ]]; then
    echo "Process timeout must be a positive integer, got: $timeout_seconds" >&2
    return 2
  fi
  perl -e '
    use POSIX qw(setpgid);
    my $timeout = shift @ARGV;
    my $pid = fork();
    die "fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
      setpgid(0, 0);
      exec @ARGV;
      exit 127;
    }
    setpgid($pid, $pid);
    $SIG{ALRM} = sub {
      kill "TERM", -$pid;
      select undef, undef, undef, 0.5;
      kill "KILL", -$pid;
      waitpid($pid, 0);
      exit 124;
    };
    alarm $timeout;
    waitpid($pid, 0);
    alarm 0;
    my $status = $?;
    exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);
  ' "$timeout_seconds" "$@"
}
