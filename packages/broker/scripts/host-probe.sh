#!/bin/sh
# Read-only host facts for mac_system_summary and mac_process_list.
# Locally: /bin/sh host-probe.sh <mode>. On a monitored Mac it is the forced command of a
# dedicated SSH key, so the only input it accepts is one of the two mode words below.
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin

case "${SSH_ORIGINAL_COMMAND:-$1}" in
summary)
  echo "os_version=$(sw_vers -productVersion)"
  echo "kernel=$(uname -sr)"
  echo "arch=$(uname -m)"
  echo "cpu_count=$(sysctl -n hw.ncpu)"
  echo "memory_bytes=$(sysctl -n hw.memsize)"
  echo "boot=$(sysctl -n kern.boottime | sed -n 's/^{ sec = \([0-9]*\),.*/\1/p')"
  echo "now=$(date +%s)"
  echo "load=$(sysctl -n vm.loadavg | tr -d '{}')"
  echo "swap=$(sysctl -n vm.swapusage)"
  echo "cpu=$(top -l 2 -s 1 -n 0 | grep 'CPU usage' | tail -1)"
  echo "memory_free=$(memory_pressure -Q | tail -1)"
  echo "gpu=$(ioreg -r -d 1 -c IOAccelerator | grep -o '"Device Utilization %"=[0-9]*' | head -1)"
  df -klP | sed -n '2,$s/^/volume=/p'
  ;;
processes)
  ps -axo pid=,uid=,pcpu=,rss=,comm=
  ;;
*)
  echo "unsupported probe mode" >&2
  exit 64
  ;;
esac
