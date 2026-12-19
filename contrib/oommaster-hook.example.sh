#!/bin/sh
# Example action.hook program for oommaster (see oommaster.conf.example for
# every OOMMASTER_* variable). Install as root, mode 0700 or 0755, e.g.:
#   install -m 0755 contrib/oommaster-hook.example.sh /usr/local/sbin/oommaster-hook
# and set `action.hook = /usr/local/sbin/oommaster-hook` in /etc/oommaster/oommaster.conf.
#
# It runs with an empty environment apart from PATH and OOMMASTER_*, with
# stdout/stderr discarded, and is killed after hook_timeout (default 10s).

# Only alert on real kills; drop this line to also be told about dry-run
# "would kill" events while tuning.
[ "$OOMMASTER_DRY_RUN" = 1 ] && exit 0

case "$OOMMASTER_EVENT" in
kill)
    msg="CT $OOMMASTER_CT: sent SIG$OOMMASTER_SIGNAL to pid $OOMMASTER_PID ($OOMMASTER_COMM), rss=$OOMMASTER_RSS bytes"
    ;;
victim_exit)
    msg="CT $OOMMASTER_CT: pid $OOMMASTER_PID ($OOMMASTER_COMM) exited after ${OOMMASTER_AFTER_MS}ms, memory $OOMMASTER_MEM_BEFORE -> $OOMMASTER_MEM_AFTER bytes"
    ;;
kill_stuck)
    msg="CT $OOMMASTER_CT: pid $OOMMASTER_PID ($OOMMASTER_COMM) did not exit after the kill signal"
    ;;
escalate)
    msg="CT $OOMMASTER_CT: whole container killed ($OOMMASTER_REASON), result=$OOMMASTER_RESULT"
    ;;
kernel_oom)
    msg="CT $OOMMASTER_CT: kernel OOM killer fired $OOMMASTER_OOM_KILL_DELTA time(s)"
    ;;
*)
    exit 0
    ;;
esac

# Pick one (or more) delivery method:
logger -t oommaster-hook -- "$msg"
# printf '%s\n' "$msg" | mail -s "oommaster on $(hostname)" root
